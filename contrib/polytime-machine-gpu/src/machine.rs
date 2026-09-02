//! The [`Machine`] a GPU is, and the four places the trait does not reach it.
//!
//! Emission works: one record becomes one PTX function, every directive
//! becomes one or two instructions, and the image assembles. What does not
//! work is everything about a GPU that is not "one instruction at a time",
//! and it is worth naming precisely because the emission working hides it.
//!
//! * **There is one register file in the trait and one per lane in the
//!   hardware.** [`Machine::registers`] answers `&mut [u64; REGISTERS]`, which
//!   is a thread's file. A GPU running this body has as many of them as it has
//!   resident threads, and there is no answer to "which one". This machine
//!   refuses to run rather than answering for an arbitrary one.
//! * **There is one linear window in the trait and five address spaces in the
//!   hardware.** A PolyASM load names a width and an addressing family and
//!   never a space, so every access here becomes `ld.global`. Shared memory --
//!   the thing that makes a GPU worth using for a body that reads its
//!   neighbours -- is unreachable, not because PTX cannot spell it but because
//!   no directive can ask for it.
//! * **A branch is a property of a warp and a directive is a property of a
//!   thread.** [`Machine::emit_branch`] hands one comparison for one thread.
//!   Whether the lanes agree decides between one instruction and a
//!   reconvergence, and it is knowable -- a value uniform across a warp is
//!   exactly what a graph optimisation proves -- but there is nowhere in a
//!   [`::polyasm_format::ir::Step`] to carry the proof, so it arrives here as
//!   an option a caller sets.
//! * **A host call cannot happen inside a launch.** A kernel that is running
//!   cannot ask the launching process for anything. Serving one means ending
//!   the kernel, serving the call and launching what is left -- a record that
//!   ends and resumes, which PolyASM already fixes as a work's `poll`
//!   ([`::polyasm_format::work::Role::Poll`]). So the directive is refused and
//!   a record that must reach the host is written as a `poll` instead, which a
//!   launch enters again.
//!
//! The deepest of them is the one none of those four is: **nothing in this
//! trait says what is parallel.** A record is a sequence of steps, and a GPU
//! is fast because one sequence is taken by thousands of lanes at once. The
//! geometry that makes that true is named in
//! [`crate::options::GpuMachineOptions`] and comes from a caller, because it
//! cannot come from the program. A machine that answers "the optimal
//! assembly for each instruction" cannot answer "these instructions are one
//! instruction, executed many times over".
//!
//! Nothing here allocates: the object buffer is a slice the caller lends and
//! the record table is a const-generic array.

use ::polytime_core::{
    Result,
    capability::{
        Arch, Cache, Capabilities, Ground, Instructions, Ordering, Windows,
    },
    environment::Environment,
    machine::Machine,
};
use ::wasm_direct_core::{error::bail, primitive::Primitive};

use crate::{
    consts::REGISTER_BYTES, emit, options::GpuMachineOptions, sink::Sink,
};

/// Where one record's text sits in the object buffer.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Emitted {
    /// How many bytes its function took.
    pub bytes: u32,

    /// The byte its function starts at.
    pub first: u32,

    /// The record that was emitted.
    pub record: u32,
}

/// The machine a GPU is.
///
/// `REGISTERS` is the guest file, which becomes the virtual register file of
/// every emitted function. `RECORDS` is how many records the table holds,
/// because the entry that dispatches between them is written once they have
/// all been closed and has to know what they were.
pub struct GpuMachine<'a, const REGISTERS: usize, const RECORDS: usize> {
    emitted: usize,
    frame_bytes: u32,
    linear: [u8; 0],
    object: &'a mut [u8],
    open: Option<u32>,
    opened: [Emitted; RECORDS],
    opened_at: usize,
    opened_count: usize,
    options: GpuMachineOptions,
    registers: [u64; REGISTERS],
}

impl<'a, const REGISTERS: usize, const RECORDS: usize>
    GpuMachine<'a, REGISTERS, RECORDS>
{
    /// `REGISTERS` in the width every directive and capability states it in.
    ///
    /// A register number is thirty-two bits wherever this machine writes or
    /// answers one, so the narrowing is spelled once here rather than at each
    /// place that needs the file's width.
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
    ///
    /// The module header is written straight away, because every emitted
    /// image opens with one and nothing a caller does can change it.
    pub fn new(
        object: &'a mut [u8],
        options: GpuMachineOptions,
    ) -> Result<Self> {
        let mut sink = Sink::new(object);
        emit::header(&mut sink, &options)?;
        let emitted = sink.written();
        Ok(Self {
            emitted,
            frame_bytes: 0,
            linear: [],
            object,
            open: None,
            opened: [Emitted::default(); RECORDS],
            opened_at: 0,
            opened_count: 0,
            options,
            registers: [0; REGISTERS],
        })
    }

    /// Answers the PTX emitted so far.
    #[inline]
    pub fn emitted(&self) -> &[u8] {
        self.object.get(..self.emitted).unwrap_or_default()
    }

    /// Answers every record that was emitted, in the order it was emitted.
    #[inline]
    pub fn records(&self) -> &[Emitted] {
        self.opened.get(..self.opened_count).unwrap_or_default()
    }

    /// Answers the policy this machine spells by.
    #[inline]
    pub const fn options(&self) -> &GpuMachineOptions {
        &self.options
    }

    /// Writes the entry a launch reaches.
    ///
    /// It is written here rather than by any one record because it names the
    /// launch geometry, and a geometry is a property of the launch and never
    /// of a body.
    pub fn emit_entry(&mut self) -> Result<usize> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record is still open for emission")
        }
        let Some(records) = u32::try_from_usize(self.opened_count) else {
            bail!(
                InvalidInput,
                "more records were emitted than an entry can name"
            )
        };
        let Self {
            emitted,
            object,
            options,
            ..
        } = self;
        let before = *emitted;
        let Some(rest) = object.get_mut(before..) else {
            bail!(StorageFull, "the object buffer is already full")
        };
        let mut sink = Sink::new(rest);
        emit::entry(&mut sink, options, records)?;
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
        write: impl FnOnce(&mut Sink<'_>, &GpuMachineOptions) -> Result<()>,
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
    for GpuMachine<'_, REGISTERS, RECORDS>
{
    /// Answers what a GPU can do, and what it cannot be asked for here.
    ///
    /// The refusals are properties of the target. There is no bulk memory
    /// instruction, so `bulk_memory` is false and `inline_copy_bytes` is a
    /// coalesced access rather than a copy. There is no fused compare and
    /// branch: PTX compares into a predicate and branches on it, which is
    /// two instructions, so `fused_branch` is false and a backend that reads
    /// it will not expect one. `vector128` is false and that is the answer
    /// worth reading twice: the hardware is wide, and the width is the
    /// *lanes*, so a directive asking one lane to do four things at once is
    /// asking for the opposite of what makes this machine fast.
    ///
    /// `ordering` is relaxed, which says fences are needed. It does not say
    /// how far one must reach, and on this target that is most of the cost;
    /// the scope is in [`crate::options::GpuMachineOptions`] instead.
    ///
    /// `linear_bytes` is zero because this machine emits and does not run:
    /// the window a kernel addresses is the launcher's to allocate and is
    /// handed to the entry as a parameter, so there is none here to lend.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            arch: Arch::Nvptx64,
            ground: Ground::Bare,
            heap: false,
            held_registers: Self::held_registers(),
            instructions: Instructions {
                bulk_memory: false,
                floating: true,
                fold_immediate: true,
                fused_branch: false,
                integer_divide: true,
                vector128: false,
                vector256: false,
                vector512: false,
                vector_bitmask: false,
            },
            cache: Cache {
                coherent: false,
                ..Capabilities::GPU.cache
            },
            inline_copy_bytes: REGISTER_BYTES * 2,
            ordering: Ordering::Relaxed,
            windows: Windows {
                linear_bytes: 0,
                stack_base: 0,
                stack_bytes: u64::from(self.options.frame_bytes),
                read_only_bytes: 0,
                max_access_bytes: REGISTER_BYTES,
                call_depth_limit: 0,
            },
            ..Capabilities::GPU
        }
    }

    /// Answers no linear memory, because this machine lends none.
    ///
    /// The window a kernel reads is allocated by whatever launches it and
    /// arrives as a parameter of the entry. Answering an empty slice is the
    /// honest form of that.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    /// Answers one register file, which a GPU does not have one of.
    ///
    /// This is the first place the trait and the target disagree. The array
    /// answered is a thread's file; the hardware has one per resident thread
    /// and nothing here names which. It is answered rather than refused
    /// because a caller staging arguments before a launch means the entry's
    /// arguments, and that is one file.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Refuses to run what it wrote.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "this machine emits PTX; running it is a launch, which needs a \
             driver and a geometry rather than a record ordinal"
        )
    }

    /// Refuses a host call, for the reason a kernel cannot make one.
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        bail!(
            Unsupported,
            "a running kernel cannot ask its launcher for anything"
        )
    }
}

impl<const REGISTERS: usize, const RECORDS: usize> Machine
    for GpuMachine<'_, REGISTERS, RECORDS>
{
    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "gpu_open",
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
        let held_registers = Self::held_registers();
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
        emit::open(&mut sink, options, record, held_registers)?;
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
            emitted, object, ..
        } = self;
        let Some(rest) = object.get_mut(*emitted..) else {
            bail!(StorageFull, "the object buffer is already full")
        };
        let mut sink = Sink::new(rest);
        emit::close(&mut sink)?;
        let Some(after) = emitted.checked_add(sink.written()) else {
            bail!(StorageFull, "the object buffer wrapped its own length")
        };
        *emitted = after;
        let Some(bytes) = self.emitted.checked_sub(self.opened_at) else {
            bail!(InvalidInput, "a record closed before it was opened")
        };
        let (Some(bytes_emitted), Some(first)) = (
            u32::try_from_usize(bytes),
            u32::try_from_usize(self.opened_at),
        ) else {
            bail!(
                InvalidInput,
                "a record was emitted past what its table can name"
            )
        };
        let Some(slot) = self.opened.get_mut(self.opened_count) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        *slot = Emitted {
            bytes: bytes_emitted,
            first,
            record,
        };
        let Some(opened) = self.opened_count.checked_add(1) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        self.opened_count = opened;
        Ok(bytes)
    }

    #[inline]
    fn emit_const(&mut self, register: u8, value: u64) -> Result<()> {
        self.write(|sink, _| emit::constant(sink, register, value))
    }

    #[inline]
    fn emit_move(&mut self, into: u8, from: u8) -> Result<()> {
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
        let shape = emit::operation(operation)?;
        self.write(|sink, _| emit::binary(sink, shape, into, left, right))
    }

    #[inline]
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        let shape = emit::operation(operation)?;
        self.write(|sink, _| {
            emit::binary_constant(sink, shape, into, left, immediate)
        })
    }

    #[inline]
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let shape = emit::access(operation)?;
        if !shape.load {
            bail!(Unsupported, "a store tag reached a load directive")
        }
        self.write(|sink, _| emit::load(sink, shape, into, base, offset))
    }

    #[inline]
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let shape = emit::access(operation)?;
        if shape.load {
            bail!(Unsupported, "a load tag reached a store directive")
        }
        self.write(|sink, _| emit::store(sink, shape, from, base, offset))
    }

    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.write(|sink, _| emit::jump(sink, target))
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
        self.write(|sink, options| {
            emit::branch(sink, options, shape, left, right, immediate, target)
        })
    }

    #[inline]
    fn emit_label(&mut self, step: u32) -> Result<()> {
        self.write(|sink, _| emit::landing(sink, step))
    }

    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.write(|sink, _| emit::frame_pointer(sink, into))
    }

    #[inline]
    fn emit_call(&mut self, record: u32) -> Result<()> {
        let Some(within) = self.open else {
            bail!(InvalidInput, "a call arrived with no record open")
        };
        self.write(|sink, options| emit::call(sink, options, record, within))
    }

    /// Refuses an indirect call.
    ///
    /// PTX spells one only against a prototype naming the callee's whole
    /// parameter list, and a register holding a record ordinal is not that.
    #[inline]
    fn emit_call_indirect(&mut self, _register: u8) -> Result<()> {
        bail!(
            Unsupported,
            "PTX calls indirectly only through a prototype, which a record \
             ordinal in a register is not"
        )
    }

    /// Refuses a host call, and names what a record has to be instead.
    ///
    /// A kernel that is running cannot ask its launcher for anything. Serving
    /// one means ending this kernel, serving the call and launching what is
    /// left of the record -- which is a record that ends and resumes, and
    /// PolyASM already fixes what one of those is:
    /// [`::polyasm_format::work::Role::Poll`]. A work's `poll` returns when
    /// it cannot make progress, carries its own state in its own allocation
    /// rather than in registers, and is entered again; a launch is exactly
    /// that entry. So a record placed here asks the host by storing the
    /// request into its own state and returning -- ordinary stores and an
    /// ordinary return, both of which this machine writes -- and this
    /// directive stays refused rather than growing a second convention beside
    /// the one the format already has.
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        bail!(
            Unsupported,
            "a kernel cannot serve host call {ordinal} while it runs; a \
             record that must reach the host is a work's poll, which returns \
             and is launched again"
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
        self.write(|sink, _| emit::unary(sink, operation, into, from))
    }

    /// Refuses the bulk step, having no instruction that moves a run.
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
            "a GPU moves a run by spreading it over lanes, which is a launch \
             geometry and not an instruction"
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

    /// Refuses a vector step, which is the wrong kind of width here.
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
            "opcode {operation} asks one lane to do several things at once, \
             and this machine is wide across lanes rather than within one"
        )
    }

    #[inline]
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        operand: u8,
    ) -> Result<()> {
        self.write(|sink, options| {
            emit::atomic(sink, options, operation, into, base, operand)
        })
    }

    #[inline]
    fn emit_trap(&mut self, _kind: u32, _pc: u32) -> Result<()> {
        self.write(|sink, _| emit::trap(sink))
    }

    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        let Some(record) = self.open else {
            bail!(InvalidInput, "a return arrived with no record open")
        };
        self.write(|sink, options| emit::ret(sink, options, record))
    }
}
