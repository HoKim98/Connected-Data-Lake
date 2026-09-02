//! The [`Machine`] a data-path unit is, and where the trait stops reaching
//! it.
//!
//! Emission works and works well: the unit is an ordinary sixty-four-bit
//! core, so a directive becomes one instruction more often here than on any
//! other target in this tree. What the trait cannot say is anything about
//! *when* the body runs, and on this device that is most of what matters.
//!
//! * **A record is triggered, not entered.** [`Machine::enter`] is synchronous:
//!   it takes a record and answers a status. A data-path unit's real interface
//!   is a descriptor arriving on a queue and a completion being posted
//!   afterwards, with nobody waiting in between. There is no way in this trait
//!   to say "this record is what runs when something arrives", so entering is
//!   refused and the arrangement is left to whatever loads the image.
//! * **A host call is a bus crossing and the trait models it as a call.**
//!   Reaching the host is a doorbell write and a completion poll costing
//!   microseconds, during which the unit should be running one of its other
//!   threads. Saying so needs a record that can end and resume, and PolyASM
//!   already has one: [`::polyasm_format::work::Role::Poll`]. So
//!   [`Machine::emit_host_call`] is refused here and a record that must reach
//!   the host is written as a work's `poll` instead. The GPU machine arrives at
//!   the same seam from the other direction.
//! * **The window has to be registered and nothing can say that it is.** A
//!   guest address here is an offset into memory the driver mapped for the bus.
//!   An address outside that mapping is not slow, it is unreachable.
//!   [`::polytime_core::capability::Windows`] carries a size and a base and
//!   nothing about registration, so a placement decision cannot tell a window
//!   this machine can address from one it cannot. It is stated in
//!   [`crate::options::DpuMachineOptions`] instead.
//! * **There are many units and one register file in the trait.** The same
//!   disagreement the GPU machine has, arriving from a device with tens of
//!   threads rather than thousands.
//!
//! Nothing here allocates: the object buffer is a slice the caller lends and
//! the record table is a const-generic array.

use ::polyasm_format::{
    bank::Bank,
    ir::{Program, Step},
    transfer::calls,
};
use ::polytime_core::{
    Result,
    capability::{
        Arch, Banks, Capabilities, Context, Ground, Instructions, Ordering,
        Windows,
    },
    environment::Environment,
    machine::{Emitter, Machine},
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    consts::{FLOAT_SLOTS, REGISTERS as CONVENTION},
    emit, float,
    options::DpuMachineOptions,
    select::{self, Selected},
    sink::Sink,
    vector,
};

/// The machine a data-path unit is.
///
/// `REGISTERS` is the guest file, which lands on the low general registers of
/// the procedure call standard. `RECORDS` is how many records the table
/// holds, because the table an indirect call reads is written once they have
/// all been closed and has to know what they are.
pub struct DpuMachine<'a, const REGISTERS: usize, const RECORDS: usize> {
    emitted: usize,
    frame_bytes: u32,
    linear: [u8; 0],
    object: &'a mut [u8],
    open: Option<u32>,
    opened: [u32; RECORDS],
    opened_at: usize,
    opened_count: usize,
    options: DpuMachineOptions,
    registers: [u64; REGISTERS],
}

impl<'a, const REGISTERS: usize, const RECORDS: usize>
    DpuMachine<'a, REGISTERS, RECORDS>
{
    /// `REGISTERS` in the width every directive and capability states it in.
    ///
    /// A register number is thirty-two bits wherever this machine writes or
    /// answers one, so the narrowing is spelled once here, and never at each
    /// of the twenty places that need the file's width.
    #[inline]
    fn held_registers() -> u32 {
        // SAFETY: `REGISTERS` is the length of the `[u64; REGISTERS]` array
        // this machine holds inline, so a file wider than `u32::MAX` would be
        // an object of more than thirty-two gibibytes held by value and
        // cannot be instantiated.
        unsafe { u32::from_usize_unchecked(REGISTERS) }
    }

    /// Answers how many registers the floating bank was left with.
    ///
    /// The whole file where a caller asked for no packed bank, and what
    /// stands below the division where one was asked for. Every site that
    /// refuses a floating register reads this rather than the architecture's
    /// number, because the two banks are views of one file and a refusal that
    /// named the architecture's number would let a guest assemble a float
    /// onto a register the packed bank owns.
    #[inline]
    fn floating_registers(&self) -> Result<u8> {
        vector::floating_registers(&self.options)
    }

    /// Answers the floating-point shape one operation tag names.
    ///
    /// `None` is an integer step and never a refusal, so a caller may fall
    /// through to the integer tables on it. A float row this machine has no
    /// spelling for is refused *here* rather than falling through, because
    /// falling through is how a float constant comes to be written into the
    /// general file with nothing said about it.
    fn floating(operation: u32) -> Result<Option<float::Shape>> {
        let opcode = emit::named(operation)?;
        if let Some(shape) = float::shape(opcode) {
            return Ok(Some(shape));
        }
        let names_float = opcode
            .banks()
            .slots()
            .iter()
            .flatten()
            .any(|bank| matches!(bank, Bank::Float));
        if names_float && float::accessed(opcode).is_none() {
            float::refuse(opcode)?;
        }
        Ok(None)
    }

    /// Answers whether one operation tag names an access that moves a float.
    ///
    /// Asked before the integer access tables, which refuse a float access
    /// for naming a value kind they do not carry; the refusal is right for
    /// them and wrong for the machine, which has a floating file to move it
    /// through.
    fn float_accessed(operation: u32) -> Result<bool> {
        Ok(float::accessed(emit::named(operation)?).is_some())
    }

    /// Reads a machine that writes into `object` and spells what `options`
    /// asks for.
    pub fn new(
        object: &'a mut [u8],
        options: DpuMachineOptions,
    ) -> Result<Self> {
        if REGISTERS > CONVENTION.to_usize() {
            bail!(
                InvalidInput,
                "this convention leaves {CONVENTION} registers to a guest \
                 and is asked for a file of {REGISTERS}"
            )
        }
        let mut sink = Sink::new(object);
        emit::header(&mut sink)?;
        let emitted = sink.written();
        Ok(Self {
            emitted,
            frame_bytes: 0,
            linear: [],
            object,
            open: None,
            opened: [0; RECORDS],
            opened_at: 0,
            opened_count: 0,
            options,
            registers: [0; REGISTERS],
        })
    }

    /// Answers the assembly emitted so far.
    #[inline]
    pub fn emitted(&self) -> &[u8] {
        self.object.get(..self.emitted).unwrap_or_default()
    }

    /// Answers every record that is emitted, in the order it is emitted.
    #[inline]
    pub fn records(&self) -> &[u32] {
        self.opened.get(..self.opened_count).unwrap_or_default()
    }

    /// Answers the policy this machine spells by.
    #[inline]
    pub const fn options(&self) -> &DpuMachineOptions {
        &self.options
    }

    /// Writes the table an indirect call reads.
    pub fn emit_table(&mut self) -> Result<usize> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record is still open for emission")
        }
        let Self {
            emitted,
            object,
            opened,
            opened_count,
            options,
            ..
        } = self;
        let before = *emitted;
        let (Some(rest), Some(records)) =
            (object.get_mut(before..), opened.get(..*opened_count))
        else {
            bail!(StorageFull, "the object buffer is already full")
        };
        let mut sink = Sink::new(rest);
        emit::table(&mut sink, options, records)?;
        let written = sink.written();
        let Some(after) = before.checked_add(written) else {
            bail!(StorageFull, "the object buffer wrapped its own length")
        };
        *emitted = after;
        Ok(written)
    }

    /// Writes one instruction of the record being emitted.
    fn write(
        &mut self,
        write: impl FnOnce(&mut Sink<'_>, &DpuMachineOptions) -> Result<()>,
    ) -> Result<()> {
        if self.open.is_none() {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        let Self {
            emitted,
            object,
            options,
            ..
        } = self;
        let Some(rest) = object.get_mut(*emitted..) else {
            bail!(StorageFull, "the object buffer is already full")
        };
        let mut sink = Sink::new(rest);
        write(&mut sink, options)?;
        let Some(after) = emitted.checked_add(sink.written()) else {
            bail!(StorageFull, "the object buffer wrapped its own length")
        };
        *emitted = after;
        Ok(())
    }
}

impl<const REGISTERS: usize, const RECORDS: usize> Environment
    for DpuMachine<'_, REGISTERS, RECORDS>
{
    /// Answers what a data-path unit can do, and what this machine spells.
    ///
    /// Two answers are worth reading twice. `vector128` is false although the
    /// hardware has a vector unit: this machine writes none, and a placement
    /// decision has to read what the machine says rather than what the part
    /// number implies, or it will place a record that is then refused.
    /// `floating` is false for the same reason.
    ///
    /// `ordering` is relaxed, because the unit sees host memory through a bus
    /// and nothing it writes is visible until a fence says so. `linear_bytes`
    /// is zero because this machine emits and does not run: the window is the
    /// loader's to map and is handed to a body in the base register, so there
    /// is none here to lend. Whether that window is *registered* for the
    /// bus (which decides whether an address is slow or simply unreachable) has
    /// no field here at all.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            arch: Arch::Aarch64,
            context: Context::None,
            ground: Ground::Bare,
            heap: false,
            held_registers: Self::held_registers(),
            banks: match vector::division(&self.options) {
                Ok(Some(division)) => Banks {
                    floating: Some(u32::from(division)),
                    vector: Some(u32::from(
                        float::FLOAT_REGISTERS.saturating_sub(division),
                    )),
                    vector_over_floating: Some(u32::from(division)),
                },
                Ok(None) | Err(_) => Banks {
                    floating: Some(u32::from(float::FLOAT_REGISTERS)),
                    vector: None,
                    vector_over_floating: None,
                },
            },
            instructions: Instructions::FLOATING
                .union(Instructions::FOLD_IMMEDIATE)
                .union(Instructions::INTEGER_DIVIDE),
            ordering: Ordering::Relaxed,
            requires: crate::consts::REQUIRES,
            windows: Windows {
                linear_bytes: 0,
                stack_base: 0,
                stack_bytes: u64::from(self.options.frame_bytes),
                read_only_bytes: 0,
                max_access_bytes: {
                    // SAFETY: the widest access this machine builds a test at
                    // is one register, and `size_of::<u64>()` is eight.
                    unsafe {
                        u32::from_usize_unchecked(::core::mem::size_of::<u64>())
                    }
                },
                call_depth_limit: None,
            },
            ..Capabilities::DPU
        }
    }

    /// Answers no linear memory, because this machine lends none.
    ///
    /// The window a body addresses is mapped by whatever loads the image and
    /// arrives in the base register. Answering an empty slice is the honest
    /// form of that.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    /// Answers one register file, which a unit of many threads does not have
    /// one of.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Refuses to run what it wrote.
    ///
    /// A body here is what runs when a descriptor arrives, not something a
    /// caller enters. Answering a status synchronously would be answering for
    /// an arrangement this machine did not make.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "a body on this unit is triggered by a descriptor and posts a \
             completion; it is not entered and does not answer to a caller"
        )
    }

    /// Refuses a host call, which is a bus crossing on this device.
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        bail!(
            Unsupported,
            "this machine emits for a device across a bus and serves no host \
             call in this process"
        )
    }
}

impl<const REGISTERS: usize, const RECORDS: usize> Emitter
    for DpuMachine<'_, REGISTERS, RECORDS>
{
    /// One PolyASM step, named rather than spelled.
    ///
    /// A selection carries what a step carries: an operation tag, the guest
    /// registers, the two immediates, the step a transfer names and the guest's
    /// own program counter. Nothing positional is in it (this machine writes
    /// text and the assembler measures the distances), so a selection made one
    /// step at a time is complete without ever being revisited.
    type Emit = Selected;

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    /// Selects the instruction one step becomes, weighing only its opcode.
    ///
    /// Two questions are asked and both are answered by the opcode alone.
    /// [`select::banked`] refuses a step naming a register file this unit
    /// does not have, which is the difference between a machine that cannot
    /// spell `FConst32` and one that spells it as an integer constant and
    /// says nothing; [`select::reached`] refuses the three transfers this
    /// device reaches through something other than an instruction. Whether
    /// the operands fit is [`Emitter::finish`]'s question, because that is
    /// where the text is written.
    ///
    /// A call is the one step whose transfer is dropped. `target` here is an
    /// index into this record's own selection, and what a call reaches is a
    /// whole other record; carrying it would let a landing be written for an
    /// index nothing in the selection names.
    fn select(&self, step: Step, into: &mut [Self::Emit]) -> Result<usize> {
        select::banked(step.opcode, &self.options)?;
        select::reached(step.opcode)?;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the instruction the step \
                 at {} becomes",
                step.pc
            )
        };
        *slot = Selected {
            operation: u32::from(step.opcode.tag()),
            registers: step.registers,
            immediate: step.immediate,
            auxiliary: step.auxiliary,
            target: if calls(step.opcode) {
                None
            } else {
                step.target
            },
            pc: step.pc,
        };
        Ok(1)
    }

    /// Writes the assembly one selection becomes.
    ///
    /// One pass and no second walk. Every other machine in this tree resolves a
    /// transfer by measuring what lies between it and its landing, and this one
    /// does not have to: the text it writes names a landing and the assembler
    /// that reads the text is what turns a name into a distance. So a label is
    /// written wherever some transfer in the selection names that index, and
    /// the transfer is written with the same name, the two are derived from the
    /// same [`Selected::target`] and cannot disagree.
    ///
    /// What comes out is a record's body and not a whole procedure: the
    /// prologue, the symbol and the size directive belong to the record, and
    /// a selection is handed no record ordinal to name one with. That is what
    /// [`Emitter::open`] and [`Emitter::close`] write on the other road.
    fn finish(&self, emits: &[Self::Emit], into: &mut [u8]) -> Result<usize> {
        let mut sink = Sink::new(into);
        for (index, emit) in emits.iter().enumerate() {
            let Some(at) = u32::try_from_usize(index) else {
                bail!(
                    InvalidData,
                    "a selection holds more steps than an index counts"
                )
            };
            if select::landed(emits, at) {
                emit::landing(&mut sink, &self.options, at)?;
            }
            select::lower(
                &mut sink,
                &self.options,
                Self::held_registers(),
                emit,
            )?;
        }
        Ok(sink.written())
    }

    #[::tracing::instrument(
        name = "dpu_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    )]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one is already open")
        }
        if self.opened_count == RECORDS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        self.opened_at = self.emitted;
        self.frame_bytes = 0;
        let Self {
            emitted,
            object,
            options,
            ..
        } = self;
        let Some(rest) = object.get_mut(*emitted..) else {
            bail!(StorageFull, "the object buffer is already full")
        };
        let mut sink = Sink::new(rest);
        emit::open(&mut sink, options, record)?;
        let Some(after) = emitted.checked_add(sink.written()) else {
            bail!(StorageFull, "the object buffer wrapped its own length")
        };
        *emitted = after;
        self.open = Some(record);
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a record closed with none open")
        };
        let Self {
            emitted,
            object,
            options,
            ..
        } = self;
        let Some(rest) = object.get_mut(*emitted..) else {
            bail!(StorageFull, "the object buffer is already full")
        };
        let mut sink = Sink::new(rest);
        emit::close(&mut sink, options, record)?;
        let Some(after) = emitted.checked_add(sink.written()) else {
            bail!(StorageFull, "the object buffer wrapped its own length")
        };
        *emitted = after;
        let Some(slot) = self.opened.get_mut(self.opened_count) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        *slot = record;
        let Some(opened) = self.opened_count.checked_add(1) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        self.opened_count = opened;
        let Some(bytes) = self.emitted.checked_sub(self.opened_at) else {
            bail!(InvalidInput, "a record closed before it is opened")
        };
        Ok(bytes)
    }

    /// Directs a constant into a register, refusing one wider than the file.
    ///
    /// The directive carries a hundred and twenty-eight bits because the
    /// registry has a constant that wide; this machine's registers are not,
    /// so a value past what one holds is refused here rather than written
    /// with its top silently gone.
    fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        let Ok(held) = u64::try_from(value) else {
            bail!(
                Unsupported,
                "a register of this convention holds sixty-four bits and \
                 {value} does not fit one"
            )
        };
        if let Some(shape) = Self::floating(operation)? {
            float::admits(register, self.floating_registers()?)?;
            let slots: [u8; FLOAT_SLOTS] = [register, 0, 0, 0];
            return self
                .write(|sink, _| emit::floating(sink, shape, slots, held));
        }
        emit::admits(Self::held_registers(), register)?;
        self.write(|sink, _| emit::constant(sink, register, held))
    }

    #[inline]
    fn emit_move(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        if let Some(shape) = Self::floating(operation)? {
            for register in [into, from] {
                float::admits(register, self.floating_registers()?)?;
            }
            let slots: [u8; FLOAT_SLOTS] = [into, from, 0, 0];
            return self.write(|sink, _| emit::floating(sink, shape, slots, 0));
        }
        emit::admits(Self::held_registers(), into)?;
        emit::admits(Self::held_registers(), from)?;
        self.write(|sink, _| emit::moved(sink, into, from))
    }

    #[inline]
    fn emit_select(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        let Some(shape) = Self::floating(operation)? else {
            bail!(
                Unsupported,
                "opcode {operation} selects into a file this machine has no \
                 conditional move for; the floating file has `fcsel`"
            )
        };
        for register in [into, when_true, when_false] {
            float::admits(register, self.floating_registers()?)?;
        }
        emit::admits(Self::held_registers(), condition)?;
        let slots: [u8; FLOAT_SLOTS] = [into, condition, when_true, when_false];
        self.write(|sink, _| emit::floating(sink, shape, slots, 0))
    }

    #[inline]
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        if let Some(shape) = Self::floating(operation)? {
            let slots: [u8; FLOAT_SLOTS] = [into, left, right, 0];
            return self.write(|sink, _| emit::floating(sink, shape, slots, 0));
        }
        for register in [into, left, right] {
            emit::admits(Self::held_registers(), register)?;
        }
        let shape = emit::operation(operation)?;
        self.write(|sink, _| emit::binary(sink, shape, into, left, right))
    }

    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        emit::admits(Self::held_registers(), into)?;
        emit::admits(Self::held_registers(), left)?;
        let shape = emit::operation(operation)?;
        self.write(|sink, _| {
            emit::binary_constant(sink, shape, into, left, immediate)
        })
    }

    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        emit::admits(Self::held_registers(), base)?;
        if Self::float_accessed(operation)? {
            float::admits(into, self.floating_registers()?)?;
            let shape = emit::float_accessed(operation)?;
            if !shape.load {
                bail!(Unsupported, "a float store reached a load directive")
            }
            return self.write(|sink, _| {
                emit::float_transfer(sink, shape, into, base, offset)
            });
        }
        emit::admits(Self::held_registers(), into)?;
        let shape = emit::access(operation)?;
        if !shape.loads() {
            bail!(Unsupported, "a store tag reached a load directive")
        }
        self.write(|sink, _| emit::memory(sink, shape, into, base, offset))
    }

    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        emit::admits(Self::held_registers(), base)?;
        if Self::float_accessed(operation)? {
            float::admits(from, self.floating_registers()?)?;
            let shape = emit::float_accessed(operation)?;
            if shape.load {
                bail!(Unsupported, "a float load reached a store directive")
            }
            return self.write(|sink, _| {
                emit::float_transfer(sink, shape, from, base, offset)
            });
        }
        emit::admits(Self::held_registers(), from)?;
        let shape = emit::access(operation)?;
        if shape.loads() {
            bail!(Unsupported, "a load tag reached a store directive")
        }
        self.write(|sink, _| emit::memory(sink, shape, from, base, offset))
    }

    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.write(|sink, options| emit::jump(sink, options, target))
    }

    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        let shape = emit::comparison(operation)?;
        emit::admits(Self::held_registers(), left)?;
        if matches!(shape.right, emit::Right::Second) {
            emit::admits(Self::held_registers(), right)?;
        }
        self.write(|sink, options| {
            emit::branch(sink, options, shape, left, right, immediate, target)
        })
    }

    #[inline]
    fn emit_label(&mut self, step: u32) -> Result<()> {
        self.write(|sink, options| emit::landing(sink, options, step))
    }

    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        emit::admits(Self::held_registers(), into)?;
        self.write(|sink, _| emit::frame_pointer(sink, into))
    }

    #[inline]
    fn emit_call(&mut self, record: u32, arguments: &[u8]) -> Result<()> {
        if !arguments.is_empty() {
            bail!(
                Unsupported,
                "this machine places no call argument, and dropping the ones \
                 a call carries enters the callee with whatever its argument \
                 registers last held"
            )
        }
        self.write(|sink, options| emit::call(sink, options, record))
    }

    /// Writes an indirect call through the table of every emitted record.
    ///
    /// This is the one directive this machine answers that neither the kernel
    /// program nor the synthesised design can. A register holds an ordinal
    /// and a branch needs an address; a real address space is what makes the
    /// two the same thing, and this target has one.
    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        emit::admits(Self::held_registers(), register)?;
        self.write(|sink, options| emit::call_indirect(sink, options, register))
    }

    /// Refuses a host call, and names what a record has to be instead.
    ///
    /// Reaching the host from here is a doorbell write and a completion poll
    /// costing microseconds, during which this unit should be running one of
    /// its other threads. Spelling it as a call would block the thread and
    /// hide the cost; spelling it as a new directive meaning "suspend here"
    /// would be inventing what PolyASM already has.
    ///
    /// What it has is [`::polyasm_format::work::Role::Poll`]. A record that can
    /// end and resume is a work's `poll`: it returns when it cannot make
    /// progress, carries its own state in its own allocation rather than in
    /// registers, and is entered again. So a record placed on this machine asks
    /// the host by storing the request into its own state and returning
    /// (ordinary stores and an ordinary return, both of which this machine
    /// writes), and this directive stays refused rather than growing a second
    /// convention beside the one the format already fixed.
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        bail!(
            Unsupported,
            "reaching host call {ordinal} from this unit is a doorbell and a \
             completion poll; a record that must reach the host \
             is a work's poll, which returns and is entered again"
        )
    }

    fn emit_frame_open(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        let Some(reserved) = self.frame_bytes.checked_add(bytes) else {
            bail!(InvalidInput, "a frame reservation outran its own counter")
        };
        if reserved > self.options.frame_bytes {
            bail!(
                Unsupported,
                "a thread's frame holds {} bytes and this record asked for {}",
                self.options.frame_bytes,
                reserved
            )
        }
        self.frame_bytes = reserved;
        self.write(|sink, _| emit::frame(sink, bytes, true))
    }

    fn emit_frame_close(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        let Some(reserved) = self.frame_bytes.checked_sub(bytes) else {
            bail!(
                InvalidInput,
                "a frame closed by {bytes} bytes, more than it had open"
            )
        };
        self.frame_bytes = reserved;
        self.write(|sink, _| emit::frame(sink, bytes, false))
    }

    #[inline]
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        if let Some(shape) = Self::floating(operation)? {
            let slots: [u8; FLOAT_SLOTS] = [into, from, 0, 0];
            return self.write(|sink, _| emit::floating(sink, shape, slots, 0));
        }
        emit::admits(Self::held_registers(), into)?;
        emit::admits(Self::held_registers(), from)?;
        self.write(|sink, _| emit::unary(sink, operation, into, from))
    }

    /// Refuses the bulk step, having no instruction that moves a run.
    ///
    /// The device does have an engine that moves runs, and reaching it is a
    /// descriptor the driver writes, which is the same boundary
    /// [`Machine::enter`] runs into, met from the other side.
    #[inline]
    fn emit_memory(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this unit moves a run by posting a descriptor to its transfer \
             engine, which is not something a directive becomes"
        )
    }

    /// Declines the constant form, for the same reason.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _bytes: u64,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Writes one NEON instruction over the packed bank.
    ///
    /// The bank exists only where a caller divided the file for it
    /// ([`crate::options::DpuMachineOptions::vector_registers`]), so a
    /// machine asked for none of it refuses here exactly as it did before it
    /// could be asked. What is refused now names the option, and what is
    /// written names a register [`crate::vector::admits`] has divided.
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let opcode = emit::named(operation)?;
        let Some(shape) = vector::shape(opcode) else {
            if vector::division(&self.options)?.is_none() {
                bail!(
                    Unsupported,
                    "{opcode:?} names the packed bank, and this machine was \
                     asked for none of it"
                )
            }
            return vector::refuse(opcode);
        };
        self.write(|sink, options| {
            vector::lower(sink, shape, [into, left, right], options)
        })
    }

    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
        operand: u8,
    ) -> Result<()> {
        for register in [into, base, operand] {
            emit::admits(Self::held_registers(), register)?;
        }
        self.write(|sink, _| {
            emit::atomic(sink, operation, into, base, offset, operand)
        })
    }

    #[inline]
    fn emit_trap(&mut self, kind: u32, _pc: u32) -> Result<()> {
        self.write(|sink, _| emit::trap(sink, kind))
    }

    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.write(|sink, _| emit::ret(sink))
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized, const REGISTERS: usize, const RECORDS: usize>
    Machine<P> for DpuMachine<'_, REGISTERS, RECORDS>
{
    /// One selected step per step, because a selection carries names.
    ///
    /// Exact rather than generous: [`Emitter::select`] answers one emit for
    /// one step whatever this unit then spells it as, so a caller that lends
    /// this lends neither too little nor room that goes unwritten. How many
    /// *instructions* those emits become is a different number entirely, and
    /// it is [`Emitter::finish`] that answers it, in bytes of text, once the
    /// whole selection is in hand.
    #[inline]
    fn upper_bound(&self, program: &P, record: u32) -> usize {
        program.steps(record).to_usize()
    }
}
