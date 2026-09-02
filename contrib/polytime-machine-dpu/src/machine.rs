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

use ::polytime_core::{
    Result,
    capability::{Arch, Capabilities, Ground, Instructions, Ordering, Windows},
    environment::Environment,
    machine::Machine,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    consts::REGISTERS as CONVENTION, emit, options::DpuMachineOptions,
    sink::Sink,
};

/// The machine a data-path unit is.
///
/// `REGISTERS` is the guest file, which lands on the low general registers of
/// the procedure call standard. `RECORDS` is how many records the table
/// holds, because the table an indirect call reads is written once they have
/// all been closed and has to know what they were.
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
    /// answers one, so the narrowing is spelled once here rather than at each
    /// of the twenty places that need the file's width.
    #[inline]
    fn held_registers() -> u32 {
        // SAFETY: `REGISTERS` is the length of the `[u64; REGISTERS]` array
        // this machine holds inline, so a file wider than `u32::MAX` would be
        // an object of more than thirty-two gibibytes held by value and
        // cannot be instantiated.
        unsafe { u32::from_usize_unchecked(REGISTERS) }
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
                 and was asked for a file of {REGISTERS}"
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

    /// Answers every record that was emitted, in the order it was emitted.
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
    /// `ordering` is relaxed, because the unit sees host memory through a
    /// bus and nothing it writes is visible until a fence says so.
    /// `linear_bytes` is zero because this machine emits and does not run:
    /// the window is the loader's to map and is handed to a body in the base
    /// register, so there is none here to lend. Whether that window has been
    /// *registered* for the bus -- which decides whether an address is slow
    /// or simply unreachable -- has no field here at all.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            arch: Arch::Aarch64,
            ground: Ground::Bare,
            heap: false,
            held_registers: Self::held_registers(),
            instructions: Instructions {
                bulk_memory: false,
                floating: false,
                fold_immediate: true,
                fused_branch: false,
                integer_divide: true,
                vector128: false,
                vector256: false,
                vector512: false,
                vector_bitmask: false,
            },
            ordering: Ordering::Relaxed,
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
                call_depth_limit: 0,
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

    /// Refuses a host call, which is a bus crossing rather than a service.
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

impl<const REGISTERS: usize, const RECORDS: usize> Machine
    for DpuMachine<'_, REGISTERS, RECORDS>
{
    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "dpu_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one was already open")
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
            bail!(InvalidInput, "a record closed before it was opened")
        };
        Ok(bytes)
    }

    #[inline]
    fn emit_const(&mut self, register: u8, value: u64) -> Result<()> {
        emit::admits(Self::held_registers(), register)?;
        self.write(|sink, _| emit::constant(sink, register, value))
    }

    #[inline]
    fn emit_move(&mut self, into: u8, from: u8) -> Result<()> {
        emit::admits(Self::held_registers(), into)?;
        emit::admits(Self::held_registers(), from)?;
        self.write(|sink, _| emit::moved(sink, into, from))
    }

    #[inline]
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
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
        emit::admits(Self::held_registers(), into)?;
        emit::admits(Self::held_registers(), base)?;
        let shape = emit::access(operation)?;
        if !shape.load {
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
        emit::admits(Self::held_registers(), from)?;
        emit::admits(Self::held_registers(), base)?;
        let shape = emit::access(operation)?;
        if shape.load {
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
        if shape.second {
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
    fn emit_call(&mut self, record: u32) -> Result<()> {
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
    /// What it has is [`::polyasm_format::work::Role::Poll`]. A record that
    /// can end and resume is a work's `poll`: it returns when it cannot make
    /// progress, carries its own state in its own allocation rather than in
    /// registers, and is entered again. So a record placed on this machine
    /// asks the host by storing the request into its own state and
    /// returning -- ordinary stores and an ordinary return, both of which
    /// this machine writes -- and this directive stays refused rather than
    /// growing a second convention beside the one the format already fixed.
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        bail!(
            Unsupported,
            "reaching host call {ordinal} from this unit is a doorbell and a \
             completion rather than a call; a record that must reach the host \
             is a work's poll, which returns and is entered again"
        )
    }

    fn emit_frame_open(&mut self, bytes: u32) -> Result<()> {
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

    fn emit_frame_close(&mut self, bytes: u32) -> Result<()> {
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
        emit::admits(Self::held_registers(), into)?;
        emit::admits(Self::held_registers(), from)?;
        self.write(|sink, _| emit::unary(sink, operation, into, from))
    }

    /// Refuses the bulk step, having no instruction that moves a run.
    ///
    /// The device does have an engine that moves runs, and reaching it is a
    /// descriptor rather than an instruction -- which is the same boundary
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

    /// Refuses a vector step, because this machine writes none.
    #[inline]
    fn emit_vector(
        &mut self,
        operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "opcode {operation} names a vector step this machine does not \
             write, which is why its capabilities answer that it has none"
        )
    }

    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        operand: u8,
    ) -> Result<()> {
        for register in [into, base, operand] {
            emit::admits(Self::held_registers(), register)?;
        }
        self.write(|sink, _| emit::atomic(sink, operation, into, base, operand))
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
