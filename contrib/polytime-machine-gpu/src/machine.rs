//! The [`Machine`] a GPU is, and the four places the trait does not reach it.
//!
//! Emission works: one record becomes one PTX function, every directive
//! becomes one or two instructions, and the image assembles. What does not
//! work is everything about a GPU that is not "one instruction at a time",
//! and it needs naming precisely because the emission working hides it.
//!
//! * **There is one register file in the trait and one per lane in the
//!   hardware.** [`Machine::registers`] answers `&mut [u64; REGISTERS]`, which
//!   is a thread's file. A GPU running this body has as many of them as it has
//!   resident threads, and there is no answer to "which one". This machine
//!   refuses to run, and answers for no arbitrary one.
//! * **There is one linear window in the trait and five address spaces in the
//!   hardware.** A PolyASM load names a width and an addressing family and
//!   never a space, so every access here becomes `ld.global`. Shared memory
//!   (the thing that makes a GPU worth using for a body that reads its
//!   neighbours) is unreachable, not because PTX cannot spell it but because no
//!   directive can ask for it.
//!
//!   What asking would take is worth stating, because "unreachable" reads
//!   like a limit and this is a missing declaration. `.shared` is per *block*
//!   and every other window in this tree is per body: it is allocated by the
//!   launch, its size is a launch parameter, and two threads reaching the
//!   same address is the point of it rather than a race. So a directive that
//!   asked for it would have to carry three things nothing in
//!   [`::polyasm_format::access::Access`] carries — which space, how large
//!   the block's allocation is, and which threads share it — and
//!   [`::polytime_core::capability::Windows`] would need a fourth window
//!   beside `linear_bytes`, `stack_bytes` and `read_only_bytes` whose extent
//!   is a property of the *geometry* and not of the record.
//!
//!   That is a change to the format and to the capability, not a case in
//!   [`crate::emit::access`]. Adding a `.shared` spelling here without it
//!   would mean this machine deciding on its own which of a guest's accesses
//!   are neighbourly, which is exactly the inference the rest of this crate
//!   refuses to make about a warp.
//! * **A branch is a property of a warp and a directive is a property of a
//!   thread.** [`Machine::emit_branch`] hands one comparison for one thread.
//!   Whether the lanes agree decides between one instruction and a
//!   reconvergence, and it is knowable (a value uniform across a warp is
//!   exactly what a graph optimisation proves), but there is nowhere in a
//!   [`::polyasm_format::ir::Step`] to carry the proof, so it arrives here as
//!   an option a caller sets.
//! * **A host call cannot happen inside a launch.** A kernel that is running
//!   cannot ask the launching process for anything. Serving one means ending
//!   the kernel, serving the call and launching what is left, a record that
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

use polyasm_format::{ir::Program, operands::OpCode};
use polytime_core::{
    Result,
    capability::{
        Arch, Cache, Capabilities, Context, Ground, Instructions, Ordering,
        Windows,
    },
    environment::{Calling, Environment},
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Selecting,
        Trapped,
    },
};
use wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    consts::REGISTER_BYTES,
    emit,
    options::GpuMachineOptions,
    select::{self, Selected},
    sink::Sink,
};

/// Where one record's text sits in the object buffer.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Emitted {
    /// How many bytes its function took.
    pub bytes: u32,

    /// The byte its function starts at.
    pub first: u32,

    /// The record that is emitted.
    pub record: u32,
}

/// The machine a GPU is.
///
/// `REGISTERS` is the guest file, which becomes the virtual register file of
/// every emitted function. `RECORDS` is how many records the table holds,
/// because the entry that dispatches between them is written once they have
/// all been closed and has to know what they are.
pub struct GpuMachine<'a, const REGISTERS: usize, const RECORDS: usize> {
    emitted: usize,
    finalized: bool,
    frame_bytes: u32,
    linear: [u8; 0],
    object: &'a mut [u8],
    open: Option<u32>,
    opened: [Emitted; RECORDS],
    opened_at: usize,
    opened_count: usize,
    options: GpuMachineOptions,
    private_count: usize,
    private_slots: [::polyasm_format::spill::Slot; 128],
    registers: [u64; REGISTERS],
}

impl<'a, const REGISTERS: usize, const RECORDS: usize>
    GpuMachine<'a, REGISTERS, RECORDS>
{
    /// `REGISTERS` in the width every directive and capability states it in.
    ///
    /// A register number is thirty-two bits wherever this machine writes or
    /// answers one, so the narrowing is spelled once here, and never at each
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
        let Some((first, rest)) =
            options.module_prefix.as_bytes().split_first()
        else {
            bail!(InvalidInput, "the GPU module prefix is empty")
        };
        if !(*first == b'_' || first.is_ascii_alphabetic())
            || !rest
                .iter()
                .all(|byte| *byte == b'_' || byte.is_ascii_alphanumeric())
        {
            bail!(
                InvalidInput,
                "the GPU module prefix is not an assembler identifier"
            )
        }
        let Some(target) = options.target.strip_prefix("sm_") else {
            bail!(InvalidInput, "the GPU target is not an sm_ architecture")
        };
        if target.is_empty()
            || !target.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            bail!(InvalidInput, "the GPU target is not an sm_ architecture")
        }
        if !matches!(options.scope.as_str(), "cta" | "gpu" | "sys") {
            bail!(InvalidInput, "the GPU atomic scope is not cta, gpu or sys")
        }
        if options.threads == 0 || options.threads > 1024 {
            bail!(
                InvalidInput,
                "a GPU block must hold between one and 1024 threads"
            )
        }
        if options.frame_bytes == 0 {
            bail!(InvalidInput, "a GPU local frame cannot be empty")
        }
        let mut sink = Sink::new(object);
        emit::header(&mut sink, &options)?;
        let emitted = sink.written();
        Ok(Self {
            emitted,
            finalized: false,
            frame_bytes: 0,
            linear: [],
            object,
            open: None,
            opened: [Emitted::default(); RECORDS],
            opened_at: 0,
            opened_count: 0,
            options,
            private_count: 0,
            private_slots: [::polyasm_format::spill::Slot { index: 0 }; 128],
            registers: [0; REGISTERS],
        })
    }

    /// Answers the PTX emitted so far.
    #[inline]
    pub fn emitted(&self) -> &[u8] {
        self.object.get(..self.emitted).unwrap_or_default()
    }

    /// Answers every record that is emitted, in the order it is emitted.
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
        if self.finalized {
            bail!(InvalidInput, "the launch entry is already emitted")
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
        emit::entry(&mut sink, options, records)?;
        let written = sink.written();
        let Some(after) = before.checked_add(written) else {
            bail!(StorageFull, "the object buffer wrapped its own length")
        };
        *emitted = after;
        self.finalized = true;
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
    /// coalesced access, with no copy behind it. There is no fused compare and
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
            context: Context::None,
            ground: Ground::Bare,
            heap: false,
            held_registers: ::core::num::NonZeroU32::new(Self::held_registers()),
            instructions: Instructions::FLOATING
                .union(Instructions::FOLD_IMMEDIATE)
                .union(Instructions::INTEGER_DIVIDE),
            cache: Cache {
                coherent: false,
                ..Capabilities::GPU.cache
            },
            inline_copy_bytes: ::core::num::NonZeroU32::new(REGISTER_BYTES * 2),
            ordering: Ordering::Relaxed,
            requires: crate::consts::REQUIRES,
            windows: Windows {
                linear_bytes: 0,
                stack_base: 0,
                stack_bytes: u64::from(self.options.frame_bytes),
                read_only_bytes: 0,
                max_access_bytes: REGISTER_BYTES,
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
             driver and a geometry, which no record ordinal names"
        )
    }

    /// Refuses a host call, for the reason a kernel cannot make one.
    #[inline]
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "a running kernel cannot ask its launcher for anything"
        )
    }
}

impl<const REGISTERS: usize, const RECORDS: usize> Emitter
    for GpuMachine<'_, REGISTERS, RECORDS>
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
    /// [`select::banked`] refuses a step naming a register file this machine
    /// writes none of, which is the difference between a machine that cannot
    /// spell `FConst32` and one that spells it as `mov.u64` and says nothing;
    /// [`select::reached`] refuses the transfers this device reaches through
    /// something other than an instruction. Whether the operands fit is
    /// [`Emitter::finish`]'s question, because that is where the text is
    /// written.
    ///
    /// A call is the one step whose transfer is dropped. `target` here is an
    /// index into this record's own selection, and what a call reaches is a
    /// whole other record; carrying it would let a landing be written for an
    /// index nothing in the selection names.
    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { into, opcode } = selecting;
        select::banked(opcode.opcode())?;
        select::reached(opcode.opcode())?;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the instruction it becomes"
            )
        };
        *slot = select::flattened(opcode);
        Ok(1)
    }

    /// Writes the PTX one selection becomes.
    ///
    /// One pass and no second walk. A machine whose target is a byte encoding
    /// resolves a transfer by measuring what lies between it and its landing;
    /// this one does not have to, because the text it writes names a landing
    /// and `ptxas` is what turns a name into a distance. So a label is written
    /// wherever some transfer in the selection names that index, and the
    /// transfer is written with the same name, the two are derived from the
    /// same [`Selected::target`] and cannot disagree.
    ///
    /// What comes out is a record's body and not a whole function: the
    /// signature, the register declarations and the frame array belong to the
    /// record, and a selection is handed no record ordinal to name one with.
    /// That is what [`Emitter::open`] and [`Emitter::close`] write on the
    /// other road.
    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        let mut sink = Sink::new(into);
        let mut frame_bytes = 0_u32;
        let mut private_slots =
            [::polyasm_format::spill::Slot { index: 0 }; 128];
        let mut private_count = 0;
        for (index, selected) in emits.iter().enumerate() {
            let Some(at) = u32::try_from_usize(index) else {
                bail!(
                    InvalidData,
                    "a selection holds more steps than an index counts"
                )
            };
            if select::landed(emits, at) {
                emit::landing(&mut sink, at)?;
            }
            let opcode = selected.opcode()?;
            let named = match opcode {
                ::polyasm_format::executable::Opcode::Bswap16 => {
                    Some(OpCode::Bswap16(
                        ::polyasm_format::operands::carried::Bswap16 {
                            into: ::polyasm_format::register::Banked {
                                register: selected.registers[0],
                                file: ::polyasm_format::bank::IntegerFile,
                            },
                            from: ::polyasm_format::register::Banked {
                                register: selected.registers[1],
                                file: ::polyasm_format::bank::IntegerFile,
                            },
                        },
                    ))
                }
                ::polyasm_format::executable::Opcode::Bswap32 => {
                    Some(OpCode::Bswap32(
                        ::polyasm_format::operands::carried::Bswap32 {
                            into: ::polyasm_format::register::Banked {
                                register: selected.registers[0],
                                file: ::polyasm_format::bank::IntegerFile,
                            },
                            from: ::polyasm_format::register::Banked {
                                register: selected.registers[1],
                                file: ::polyasm_format::bank::IntegerFile,
                            },
                        },
                    ))
                }
                ::polyasm_format::executable::Opcode::Bswap64 => {
                    Some(OpCode::Bswap64(
                        ::polyasm_format::operands::carried::Bswap64 {
                            into: ::polyasm_format::register::Banked {
                                register: selected.registers[0],
                                file: ::polyasm_format::bank::IntegerFile,
                            },
                            from: ::polyasm_format::register::Banked {
                                register: selected.registers[1],
                                file: ::polyasm_format::bank::IntegerFile,
                            },
                        },
                    ))
                }
                ::polyasm_format::executable::Opcode::XSpill64 => {
                    Some(OpCode::XSpill64(
                        ::polyasm_format::operands::carried::XSpill64 {
                            value: ::polyasm_format::register::Banked {
                                register: selected.registers[0],
                                file: ::polyasm_format::bank::IntegerFile,
                            },
                            slot: selected.spill_slot.ok_or_else(|| {
                                error!(
                                    InvalidData,
                                    "a private spill has no slot identity"
                                )
                            })?,
                        },
                    ))
                }
                ::polyasm_format::executable::Opcode::XRestore64 => {
                    Some(OpCode::XRestore64(
                        ::polyasm_format::operands::carried::XRestore64 {
                            answer: ::polyasm_format::register::Banked {
                                register: selected.registers[0],
                                file: ::polyasm_format::bank::IntegerFile,
                            },
                            slot: selected.spill_slot.ok_or_else(|| {
                                error!(
                                    InvalidData,
                                    "a private restore has no slot identity"
                                )
                            })?,
                        },
                    ))
                }
                _ => None,
            };
            if let Some(named) = named {
                let mut body = GpuMachine::<REGISTERS, 0> {
                    emitted: 0,
                    finalized: false,
                    frame_bytes: 0,
                    linear: [],
                    object: sink.remaining(),
                    open: Some(0),
                    opened: [],
                    opened_at: 0,
                    opened_count: 0,
                    // These five roles do not consult launch policy. Empty
                    // strings borrow no allocation for this body-only sink.
                    options: GpuMachineOptions {
                        divergent_branches: self.options.divergent_branches,
                        frame_bytes: self.options.frame_bytes,
                        module_prefix: ::std::string::String::new(),
                        scope: ::std::string::String::new(),
                        target: ::std::string::String::new(),
                        threads: self.options.threads,
                    },
                    private_count,
                    private_slots,
                    registers: [0; REGISTERS],
                };
                body.emit(&named)?;
                private_count = body.private_count;
                private_slots = body.private_slots;
                let written = body.emitted;
                sink.advance(written)?;
                continue;
            }

            if let Some(direction) = ::polyasm_format::frame::frame(opcode) {
                let framed = select::framed(selected, opcode)?;
                let moved = ::polyasm_format::frame::Move {
                    bytes: framed.bytes,
                    held: frame_bytes,
                };
                frame_bytes = match direction {
                    ::polyasm_format::frame::Frame::Reserve => {
                        ::polyasm_format::frame::reserved(moved).ok_or_else(
                            || {
                                ::wasm_direct_core::error::error!(
                                    InvalidInput,
                                    "the selected frame byte count overflowed"
                                )
                            },
                        )?
                    }
                    ::polyasm_format::frame::Frame::Release => {
                        ::polyasm_format::frame::released(moved).ok_or_else(
                            || {
                                ::wasm_direct_core::error::error!(
                                    InvalidInput,
                                    "a selected frame release outran its reservation"
                                )
                            },
                        )?
                    }
                };
                if frame_bytes > self.options.frame_bytes {
                    bail!(
                        InvalidInput,
                        "a selected frame reserves {frame_bytes} bytes from a {} byte frame",
                        self.options.frame_bytes
                    )
                }
            }
            select::lower(
                &mut sink,
                &self.options,
                Self::held_registers(),
                selected,
            )?;
        }
        Ok(sink.written())
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "gpu_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one is already open")
        }
        if self.finalized {
            bail!(InvalidInput, "a record opened after the launch entry")
        }
        if self
            .records()
            .iter()
            .any(|emitted| emitted.record == record)
        {
            bail!(InvalidInput, "record {record} is already emitted")
        }
        if self.opened_count == RECORDS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        self.opened_at = self.emitted;
        self.frame_bytes = 0;
        self.private_count = 0;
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

    #[inline]
    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open else {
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
            bail!(InvalidInput, "a record closed before it is opened")
        };
        let (Some(bytes_emitted), Some(first)) = (
            u32::try_from_usize(bytes),
            u32::try_from_usize(self.opened_at),
        ) else {
            bail!(
                InvalidInput,
                "a record is emitted past what its table can name"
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
        self.open = None;
        Ok(bytes)
    }

    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        self.write(|sink, _| emit::landing(sink, labeled.step))
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        bail!(
            Unsupported,
            "this GPU cannot call record {} on {:?}",
            called.record,
            called.machine
        )
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        let _ = trapped;
        self.write(|sink, _| emit::trap(sink))
    }

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Nop(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Ret(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call { record } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "a call needs an open record")
        })?;
        self.records()
            .iter()
            .map(|closed| closed.record)
            .chain(self.open)
            .find(|declared| *declared == record)
            .ok_or_else(|| {
                error!(
                    Unsupported,
                    "the GPU callee has no preceding declaration"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    { .param .b64 %answer; .param .b64 %given;\n        st.param.b64 [%given], %base;\n        call.uni (%answer), ")?;
        sink.text(&self.options.module_prefix)?;
        sink.text("_r")?;
        sink.decimal(u64::from(record))?;
        sink.text(
            ", (%given);\n        ld.param.b64 %r0, [%answer];\n    }\n",
        )?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this GPU does not place Call1 arguments")
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this GPU does not place Call2 arguments")
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this GPU does not place Call3 arguments")
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this GPU does not place Call4 arguments")
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        let opcode = OpCode::CallIndirect(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Jump(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIf(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfNot(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXeq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXneq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslt32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslteq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXult32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXulteq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXeq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXneq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslt64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslteq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXult64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXulteq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXeq32I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXeq32I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXneq32I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXneq32I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslt32I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslt32I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgt32I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgt32I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslteq32I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslteq32I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgteq32I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgteq32I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXult32U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXult32U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXulteq32U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXulteq32U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugt32U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugt32U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugteq32U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugteq32U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXeq64I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXeq64I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXneq64I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXneq64I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslt64I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslt64I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgt64I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgt64I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslteq64I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXslteq64I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgteq64I8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgteq64I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXult64U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXult64U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXulteq64U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXulteq64U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugt64U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugt64U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugteq64U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugteq64U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrTable32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmov(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xzero(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xone(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xconst8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xconst16(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xconst32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xconst64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xadd32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xadd32U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xadd32U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xadd64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xadd64U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xadd64U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmadd32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmadd64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsub32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsub32U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsub32U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsub64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsub64U8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsub64U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XMul32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmul32S8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmul32S32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XMul64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmul64S8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmul64S32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xctz32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xctz64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xclz32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xclz64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xpopcnt32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xpopcnt64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xlowbits32U6(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xlowbits64U6(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XaddBrIfXneq32I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XaddBrIfXneq64I32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xacc32U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xacc64U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xand32U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xand64U32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xrotl32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xrotl64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xrotr32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xrotr64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshl32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshr32S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshr32U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshl64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshr64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshr64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshl32U6(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshr32SU6(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshr32UU6(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshl64U6(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshr64SU6(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xshr64UU6(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xneg32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xneg64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xeq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xneq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xslt64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xslteq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xult64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xulteq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xeq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xneq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xslt32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xslteq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xult32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xulteq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsgt32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsgteq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xugt32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xugteq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsgt64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsgteq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xugt64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xugteq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgt32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgteq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugt32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugteq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgt64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXsgteq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugt64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::BrIfXugteq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8U32O32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8S32O32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeU32O32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeS32O32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad64LeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore8O32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore16LeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore32LeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore64LeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8U32Z(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8S32Z(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeU32Z(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeS32Z(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad64LeZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore8Z(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore16LeZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore32LeZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore64LeZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8U32G32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8S32G32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeU32G32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeS32G32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeG32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad64LeG32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore8G32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore16LeG32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore32LeG32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore64LeG32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8U32G32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8S32G32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeU32G32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeS32G32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeG32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad64LeG32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore8G32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore16LeG32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore32LeG32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore64LeG32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let opcode = OpCode::PushFrame(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let opcode = OpCode::PopFrame(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        let bytes = operands
            .extent
            .map(::core::num::NonZeroU32::get)
            .unwrap_or(0);
        let Some(frame_bytes) = self.frame_bytes.checked_add(bytes) else {
            bail!(InvalidInput, "the open frame byte count overflowed")
        };
        if frame_bytes > self.options.frame_bytes {
            bail!(
                InvalidInput,
                "PushFrameSave reserves {frame_bytes} bytes from a {} byte frame",
                self.options.frame_bytes
            )
        }
        let opcode = OpCode::PushFrameSave(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })?;
        self.frame_bytes = frame_bytes;
        Ok(())
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        let bytes = operands
            .extent
            .map(::core::num::NonZeroU32::get)
            .unwrap_or(0);
        let Some(frame_bytes) = self.frame_bytes.checked_sub(bytes) else {
            bail!(
                InvalidInput,
                "PopFrameRestore releases beyond the open frame"
            )
        };
        let opcode = OpCode::PopFrameRestore(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })?;
        self.frame_bytes = frame_bytes;
        Ok(())
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let Some(frame_bytes) = self.frame_bytes.checked_add(operands.word)
        else {
            bail!(InvalidInput, "the open frame byte count overflowed")
        };
        if frame_bytes > self.options.frame_bytes {
            bail!(
                InvalidInput,
                "StackAlloc32 reserves {frame_bytes} bytes from a {} byte frame",
                self.options.frame_bytes
            )
        }
        let opcode = OpCode::StackAlloc32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })?;
        self.frame_bytes = frame_bytes;
        Ok(())
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let Some(frame_bytes) = self.frame_bytes.checked_sub(operands.word)
        else {
            bail!(InvalidInput, "StackFree32 releases beyond the open frame")
        };
        let opcode = OpCode::StackFree32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })?;
        self.frame_bytes = frame_bytes;
        Ok(())
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Zext8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Zext16(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Zext32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Sext8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Sext16(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Sext32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XAbs32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XAbs64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XDiv32S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XDiv64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XDiv32U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XDiv64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XRem32S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XRem64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XRem32U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XRem64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XBand32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xband32S8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xband32S32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XBand64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xband64S8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xband64S32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XBor32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xbor32S8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xbor32S32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XBor64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xbor64S8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xbor64S32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XBxor32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xbxor32S8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xbxor32S32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XBxor64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xbxor64S8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xbxor64S32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XBnot32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XBnot64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmin32U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmin32S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmax32U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmax32S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmin64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmin64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmax64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xmax64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XSelect32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XSelect64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Trap(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this GPU has no generic indirect-host-call ABI"
        )
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xpcadd(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XmovFp(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XmovLr(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XSpill64 { slot, value } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "private storage names an unavailable register"
                )
            })?;
        let position = self.private_slots[..self.private_count]
            .iter()
            .position(|held| *held == slot)
            .unwrap_or(self.private_count);
        self.private_slots.get(position).ok_or_else(|| {
            error!(OutOfMemory, "this invocation exceeds 128 private slots")
        })?;
        let offset = u64::try_from(position).map_err(|_| {
            error!(OutOfMemory, "private storage offset exceeds PTX")
        })? * 8;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    st.local.u64 [private_values+")?;
        sink.decimal(offset)?;
        sink.text("], ")?;
        sink.register(value.register)?;
        sink.text(";\n    setp.eq.u32 %private_valid")?;
        sink.decimal(u64::try_from(position).map_err(|_| {
            error!(OutOfMemory, "private validity index exceeds PTX")
        })?)?;
        sink.text(", 0, 0;\n")?;
        self.emitted += sink.written();
        self.private_slots[position] = slot;
        self.private_count = self.private_count.max(position + 1);
        Ok(())
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRestore64 { slot, answer } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(answer.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "private storage names an unavailable register"
                )
            })?;
        let position = self.private_slots[..self.private_count]
            .iter()
            .position(|held| *held == slot)
            .unwrap_or(self.private_count);
        self.private_slots.get(position).ok_or_else(|| {
            error!(OutOfMemory, "this invocation exceeds 128 private slots")
        })?;
        let offset = u64::try_from(position).map_err(|_| {
            error!(OutOfMemory, "private storage offset exceeds PTX")
        })? * 8;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    @!%private_valid")?;
        sink.decimal(u64::try_from(position).map_err(|_| {
            error!(OutOfMemory, "private validity index exceeds PTX")
        })?)?;
        sink.text(" trap;\n    ld.local.u64 ")?;
        sink.register(answer.register)?;
        sink.text(", [private_values+")?;
        sink.decimal(offset)?;
        sink.text("];\n")?;
        self.emitted += sink.written();
        self.private_slots[position] = slot;
        self.private_count = self.private_count.max(position + 1);
        Ok(())
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Bswap16 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable destination"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable source"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(
            ";\n    prmt.b32 %bits, %word, 0, 0x4401;\n    cvt.u64.u32 ",
        )?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Bswap32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable destination"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable source"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(
            ";\n    prmt.b32 %bits, %word, 0, 0x0123;\n    cvt.u64.u32 ",
        )?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Bswap64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable destination"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable source"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.b64 {%word, %bits}, ")?;
        sink.register(from.register)?;
        sink.text(";\n    prmt.b32 %word, %word, 0, 0x0123;\n    prmt.b32 %bits, %bits, 0, 0x0123;\n    mov.b64 ")?;
        sink.register(into.register)?;
        sink.text(", {%bits, %word};\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xadd32UoverflowTrap(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xadd64UoverflowTrap(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XMulHi64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XMulHi64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xbmask32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xbmask64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16BeU32O32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16BeS32O32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32BeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad64BeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore16BeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore32BeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore64BeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fload32BeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fload64BeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fstore32BeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fstore64BeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fload32LeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fload64LeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fstore32LeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fstore64LeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fload32LeZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fload64LeZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fstore32LeZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fstore64LeZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fload32LeG32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fload64LeG32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fstore32LeG32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fstore64LeG32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VLoad128O32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Vstore128LeO32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VLoad128Z(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Vstore128LeZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VLoad128G32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Vstore128LeG32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fmov(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Vmov(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::BitcastIntFromFloat32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::BitcastIntFromFloat64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::BitcastFloatFromInt32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::BitcastFloatFromInt64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::FConst32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::FConst64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Feq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fneq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Flt32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Flteq32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Feq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fneq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Flt64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Flteq64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::FSelect32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::FSelect64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::F32FromF64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::F64FromF32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::F32FromX32S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::F32FromX32U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::F32FromX64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::F32FromX64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::F64FromX32S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::F64FromX32U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::F64FromX64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::F64FromX64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X32FromF32S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X32FromF32U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X32FromF64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X32FromF64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X64FromF32S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X64FromF32U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X64FromF64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X64FromF64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X32FromF32SSat(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X32FromF32USat(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X32FromF64SSat(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X32FromF64USat(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X64FromF32SSat(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X64FromF32USat(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X64FromF64SSat(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let opcode = OpCode::X64FromF64USat(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::FCopySign32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::FCopySign64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fadd32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fsub32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fmul32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fdiv32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fmaximum32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fminimum32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Ftrunc32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Ffloor32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fceil32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fnearest32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fsqrt32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fneg32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fabs32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fadd64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fsub64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fmul64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fdiv64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fmaximum64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fminimum64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Ftrunc64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Ffloor64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fceil64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fnearest64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fsqrt64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fneg64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Fabs64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Vconst128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VLoad8x8SZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VLoad8x8UZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VLoad16x4LeSZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VLoad16x4LeUZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VLoad32x2LeSZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VLoad32x2LeUZ(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XExtractV8x16(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XExtractV16x8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XExtractV32x4(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XExtractV64x2(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let opcode = OpCode::FExtractV32x4(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let opcode = OpCode::FExtractV64x2(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VInsertX8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VInsertX16(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VInsertX32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VInsertX64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VInsertF32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VInsertF64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VShuffle(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xadd128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xsub128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xwidemul64S(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let opcode = OpCode::Xwidemul64U(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicLoadI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicLoadI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicLoadI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicLoadI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicLoadI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicLoadI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicLoadI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicStoreI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicStoreI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicStoreI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicStoreI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicStoreI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicStoreI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicStoreI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicCompareAndSwapI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicCompareAndSwapI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicCompareAndSwapI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicCompareAndSwapI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicCompareAndSwapI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicCompareAndSwapI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicCompareAndSwapI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAddI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAddI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAddI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAddI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAddI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAddI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAddI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSubI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSubI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSubI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSubI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSubI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSubI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSubI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAndI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAndI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAndI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAndI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAndI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAndI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicAndI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicNandI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicNandI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicNandI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicNandI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicNandI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicNandI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicNandI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicOrI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicOrI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicOrI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicOrI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicOrI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicOrI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicOrI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicXorI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicXorI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicXorI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicXorI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicXorI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicXorI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicXorI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicExchangeI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicExchangeI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicExchangeI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicExchangeI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicExchangeI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicExchangeI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicExchangeI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMinI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMinI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMinI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMinI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMinI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMinI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMinI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMaxI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMaxI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMaxI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMaxI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMaxI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMaxI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicSignedMaxI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMinI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMinI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMinI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMinI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMinI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMinI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMinI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMaxI8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMaxI16Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMaxI16Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMaxI32Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMaxI32Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMaxI64Little(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::AtomicUnsignedMaxI64Big(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let opcode = OpCode::AtomicFence(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorSplat8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorLoadX128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorStoreX128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::VectorCompareEq8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorAndX128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorOrX128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorBitmask8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorSwizzle8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::VectorShiftLeft8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorShiftRightUnsigned8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorShiftRightSigned8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorShuffle8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::VectorCompareSlt8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::VectorCompareSlteq8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::VectorCompareUlt8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::VectorCompareUlteq8X128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorSplat8X256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorLoadX256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorStoreX256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::VectorCompareEq8X256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorAndX256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorOrX256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorBitmask8X256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorSwizzle8X256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::VectorShiftLeft8X256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorShiftRightUnsigned8X256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorShiftRightSigned8X256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorShuffle8X256(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorSplat8X512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorLoadX512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorStoreX512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::VectorCompareEq8X512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorAndX512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorOrX512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorBitmask8X512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorSwizzle8X512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        let opcode = OpCode::VectorShiftLeft8X512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorShiftRightUnsigned8X512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorShiftRightSigned8X512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorShuffle8X512(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8U32O64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8S32O64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeU32O64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeS32O64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeO64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad64LeO64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore8O64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore16LeO64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore32LeO64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore64LeO64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8U32G64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8S32G64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeU32G64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeS32G64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeG64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad64LeG64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore8G64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore16LeG64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore32LeG64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore64LeG64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeS64O32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeS64Z(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeS64G32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeS64G32Bne(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeS64O64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeS64G64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32BeS64O32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let opcode = OpCode::VectorXorX128(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8U32X32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8S32X32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeU32X32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeS32X32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeX32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad64LeX32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeS64X32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore8X32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore16LeX32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore32LeX32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore64LeX32(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8U32X64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad8S32X64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeU32X64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad16LeS32X64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeX64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad64LeX64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XLoad32LeS64X64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore8X64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore16LeX64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore32LeX64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::XStore64LeX64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let opcode = OpCode::MemoryCopy(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let opcode = OpCode::MemoryMove(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let opcode = OpCode::MemorySet(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let opcode = OpCode::MemoryCompare(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        let opcode = OpCode::MemoryCopy8(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        let opcode = OpCode::MemoryCopy64(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        let opcode = OpCode::DataAddress(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        let opcode = OpCode::FunctionAddress(*operands);
        let selected = select::flattened(&opcode);
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this GPU has no host-owned ePipe execution ABI"
        )
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this GPU has no runtime work-read ABI")
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this GPU has no runtime work-abort ABI")
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this GPU has no targeted runtime work-wake ABI"
        )
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this GPU has no current runtime work-wake ABI")
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized, const REGISTERS: usize, const RECORDS: usize>
    Machine<P> for GpuMachine<'_, REGISTERS, RECORDS>
{
    /// One selected step per step, because a selection carries names.
    ///
    /// Exact rather than generous: [`Emitter::select`] answers one emit for
    /// one step whatever PTX then spells it as, so a caller that lends this
    /// lends neither too little nor room that goes unwritten. How many
    /// *instructions* those emits become is a different number entirely, and
    /// it is [`Emitter::finish`] that answers it, in bytes of text, once the
    /// whole selection is in hand.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        let Bounding { program, record } = bounding;
        program.length(record).to_usize()
    }
}
