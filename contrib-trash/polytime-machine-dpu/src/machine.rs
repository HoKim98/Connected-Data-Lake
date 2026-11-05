//! The [`Machine`] a data-path unit is, and where the trait stops reaching
//! it.
//!
//! Emission works and works well: the unit is an ordinary sixty-four-bit
//! core, so a directive becomes one instruction more often here than on any
//! other target in this tree. What the trait leaves unsaid is *when* the body
//! runs, and on this device that is most of what matters.
//!
//! * **A record is triggered rather than entered.** [`Machine::enter`] is
//!   synchronous: it takes a record and answers a status. A data-path unit's
//!   real interface is a descriptor arriving on a queue and a completion being
//!   posted afterwards, with nobody waiting in between. There is no way in this
//!   trait to say "this record is what runs when something arrives", so
//!   entering ends with an error and the arrangement belongs to whatever loads
//!   the image.
//! * **A host call is a bus crossing and the trait models it as a call.**
//!   Reaching the host is a doorbell write and a completion poll costing
//!   microseconds, during which the unit should be running one of its other
//!   threads. Saying so needs a record that ends and resumes, and PolyASM
//!   already has one: [`::polyasm_format::work::Role::Poll`]. So
//!   [`Emitter::emit_CallIndirectHost`] and every host-runtime role end with an
//!   error here and a record that must reach the host is written as a work's
//!   `poll` instead. The GPU machine arrives at the same seam from the other
//!   direction.
//! * **The window has to be registered and the trait stays silent on it.** A
//!   guest address here is an offset into memory the driver mapped for the bus.
//!   An address outside that mapping is unreachable rather than slow.
//!   [`::polytime_core::capability::Windows`] carries a size and a base and
//!   nothing about registration, so a placement decision sees the same window
//!   whether this machine reaches it or stays outside it. It is stated in
//!   [`DpuMachine::registered_window`] instead.
//! * **There are many units and one register file in the trait.** The same
//!   disagreement the GPU machine has, arriving from a device with tens of
//!   threads rather than thousands.
//!
//! Nothing here allocates: the object buffer is a slice the caller lends and
//! the record table is a const-generic array.

use ::std::string::String;
use polyasm_format::{executable::Opcode, ir::Program, register::Register};
use polytime_core::{
    Result,
    capability::{
        Arch, Banks, Capabilities, Context, Ground, Instructions, Ordering,
        Windows,
    },
    environment::{Calling, Environment},
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Selecting,
        Trapped,
    },
};
use wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    consts::{FLOAT_REGISTERS, REGISTERS as CONVENTION},
    emit,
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
///
/// The fields a caller reads and sets are the policy one emission is asked
/// for. [`Default`] reads the machine under the default policy with zero
/// bytes of room, and [`TryFrom`] over that policy and a lent buffer reads
/// the machine that writes into the buffer.
#[derive(::clap::Parser)]
#[command(next_help_heading = "Polytime DPU machine")]
pub struct DpuMachine<
    'a,
    const REGISTERS: usize = { crate::consts::OFFER_REGISTERS },
    const RECORDS: usize = { crate::consts::OFFER_RECORDS },
> {
    /// How many bytes of frame one record reserves.
    ///
    /// A data-path unit runs many threads over a small memory, so a frame is
    /// spent once for each of them. A body reserving more than this ends
    /// with an error here, where the error says the number.
    #[arg(
        long = "machine-dpu-frame-bytes",
        env = "POLYTIME_MACHINE_DPU_FRAME_BYTES",
        default_value_t = crate::consts::FRAME_BYTES
    )]
    pub frame_bytes: u32,

    /// The name every emitted body and the table that reaches them carries.
    #[arg(
        long = "machine-dpu-module-prefix",
        env = "POLYTIME_MACHINE_DPU_MODULE_PREFIX",
        default_value = crate::consts::MODULE_PREFIX
    )]
    pub module_prefix: String,

    /// Whether the window a guest addresses is registered for the bus.
    ///
    /// A data-path unit reads host memory through a translation the driver
    /// set up, and an address outside it is unreachable.
    /// [`::polytime_core::capability::Windows`] carries zero registration
    /// state, so a placement decision sees the same window whether this
    /// machine reaches it or stays outside it. The caller states it here.
    #[arg(
        long = "machine-dpu-registered-window",
        env = "POLYTIME_MACHINE_DPU_REGISTERED_WINDOW",
        default_value_t = crate::consts::REGISTERED_WINDOW,
        action = ::clap::ArgAction::Set
    )]
    pub registered_window: bool,

    /// How many of the part's thirty-two vector registers the packed bank
    /// takes, and nothing where this machine is to hold no packed bank.
    ///
    /// `v0` through `v31` are the whole of the file, and the floating bank is
    /// the `s` and `d` views of exactly those registers. PolyASM declares the
    /// floating and the packed banks as two a guest indexes from its own
    /// zero, so a machine writing both has to divide one file between them
    /// and nothing derives where the division falls. It is a caller's
    /// decision, which is why it is here.
    ///
    /// Absent, the whole file is the floating bank and every packed step ends
    /// with an error. A width of zero ends with an error of its own, apart
    /// from the absence: the two are different answers and leaving this unset
    /// spells the absence alone.
    #[arg(
        long = "machine-dpu-vector-registers",
        env = "POLYTIME_MACHINE_DPU_VECTOR_REGISTERS"
    )]
    pub vector_registers: Option<u8>,

    #[arg(skip)]
    emitted: usize,
    #[arg(skip)]
    finalized: bool,
    #[arg(skip)]
    frame_held: u32,
    #[arg(skip)]
    linear: [u8; 0],
    #[arg(skip)]
    object: &'a mut [u8],
    #[arg(skip)]
    open: Option<u32>,
    #[arg(skip = [0; RECORDS])]
    opened: [u32; RECORDS],
    #[arg(skip)]
    opened_at: usize,
    #[arg(skip)]
    opened_count: usize,
    #[arg(skip = [0; REGISTERS])]
    registers: [u64; REGISTERS],
    /// The policy a selected body borrows from the machine that selected it.
    #[arg(skip)]
    selected: Option<DpuMachineOptions<'a>>,
}

impl<const REGISTERS: usize, const RECORDS: usize> Default
    for DpuMachine<'_, REGISTERS, RECORDS>
{
    /// Reads a machine under the default policy with zero bytes of room: it
    /// answers what this machine is, and every write into it stops.
    #[inline]
    fn default() -> Self {
        Self::opened(Opening {
            object: &mut [],
            frame_bytes: crate::consts::FRAME_BYTES,
            module_prefix: crate::consts::MODULE_PREFIX,
            registered_window: crate::consts::REGISTERED_WINDOW,
            vector_registers: None,
        })
    }
}

/// What [`DpuMachine::opened`] reads a machine from.
struct Opening<'a, 'p> {
    /// The bytes the machine writes into.
    object: &'a mut [u8],
    /// How many bytes of frame one record reserves.
    frame_bytes: u32,
    /// The name every emitted body and the table that reaches them carries.
    module_prefix: &'p str,
    /// Whether the window a guest addresses is registered for the bus.
    registered_window: bool,
    /// How many vector registers the packed bank takes.
    vector_registers: Option<u8>,
}

impl<'a, const REGISTERS: usize, const RECORDS: usize>
    TryFrom<(&DpuMachine<'_, REGISTERS, RECORDS>, &'a mut [u8])>
    for DpuMachine<'a, REGISTERS, RECORDS>
{
    type Error = ::wasm_direct_core::error::Error;

    /// Reads a machine that writes into `object` and spells the policy
    /// `settings` holds.
    fn try_from(
        (settings, object): (&DpuMachine<'_, REGISTERS, RECORDS>, &'a mut [u8]),
    ) -> Result<Self> {
        if REGISTERS > CONVENTION.to_usize() {
            bail!(
                InvalidInput,
                "this convention leaves {CONVENTION} registers to a guest \
                and is asked for a file of {REGISTERS}"
            )
        }
        let Some((first, rest)) =
            settings.module_prefix.as_bytes().split_first()
        else {
            bail!(InvalidInput, "the DPU module prefix is empty")
        };
        if !(*first == b'_' || first.is_ascii_alphabetic())
            || !rest
                .iter()
                .all(|byte| *byte == b'_' || byte.is_ascii_alphanumeric())
        {
            bail!(
                InvalidInput,
                "the DPU module prefix lies outside the assembler identifiers"
            )
        }
        if !settings.registered_window {
            bail!(
                InvalidInput,
                "a DPU emits accesses for a registered host window alone"
            )
        }
        let _ = vector::division(&settings.options())?;
        let mut machine = Self::opened(Opening {
            object,
            frame_bytes: settings.frame_bytes,
            module_prefix: &settings.module_prefix,
            registered_window: settings.registered_window,
            vector_registers: settings.vector_registers,
        });
        let mut sink = Sink::new(&mut *machine.object);
        emit::header(&mut sink)?;
        machine.emitted = sink.written();
        Ok(machine)
    }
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
        // an object of more than thirty-two gibibytes held by value, past
        // every instantiation.
        unsafe { u32::from_usize_unchecked(REGISTERS) }
    }

    /// Reads a machine over `object` that has written nothing yet.
    fn opened(opening: Opening<'a, '_>) -> Self {
        let Opening {
            object,
            frame_bytes,
            module_prefix,
            registered_window,
            vector_registers,
        } = opening;
        Self {
            frame_bytes,
            module_prefix: module_prefix.into(),
            registered_window,
            vector_registers,
            emitted: 0,
            finalized: false,
            frame_held: 0,
            linear: [],
            object,
            open: None,
            opened: [0; RECORDS],
            opened_at: 0,
            opened_count: 0,
            registers: [0; REGISTERS],
            selected: None,
        }
    }

    /// Answers the assembly emitted so far.
    #[inline]
    pub fn emitted(&self) -> &[u8] {
        self.object.get(..self.emitted).unwrap_or_default()
    }

    /// Answers every record that is emitted, in the order it is emitted.
    #[inline]
    fn records(&self) -> &[u32] {
        self.opened.get(..self.opened_count).unwrap_or_default()
    }

    /// Answers the policy this machine spells by: the one the machine
    /// that selected it lends, or its own fields.
    #[inline]
    fn options(&self) -> DpuMachineOptions<'_> {
        self.selected.unwrap_or(DpuMachineOptions {
            frame_bytes: self.frame_bytes,
            module_prefix: &self.module_prefix,
            vector_registers: self.vector_registers,
        })
    }

    /// Writes the table an indirect call reads.
    pub fn emit_table(&mut self) -> Result<usize> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record is still open for emission")
        }
        if self.finalized {
            bail!(InvalidInput, "the record table is already emitted")
        }
        let Self {
            emitted,
            object,
            opened,
            opened_count,
            frame_bytes,
            module_prefix,
            vector_registers,
            selected,
            ..
        } = self;
        let options = &selected.unwrap_or(DpuMachineOptions {
            frame_bytes: *frame_bytes,
            module_prefix,
            vector_registers: *vector_registers,
        });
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
        self.finalized = true;
        Ok(written)
    }

    /// Writes one instruction of the record being emitted.
    fn write(
        &mut self,
        write: impl FnOnce(&mut Sink<'_>, &DpuMachineOptions<'_>) -> Result<()>,
    ) -> Result<()> {
        if self.open.is_none() {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        let Self {
            emitted,
            object,
            frame_bytes,
            module_prefix,
            vector_registers,
            selected,
            ..
        } = self;
        let options = &selected.unwrap_or(DpuMachineOptions {
            frame_bytes: *frame_bytes,
            module_prefix,
            vector_registers: *vector_registers,
        });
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
    /// Answers what a data-path unit does, and what this machine spells.
    ///
    /// Two answers are worth reading twice. `vector128` is false although the
    /// hardware has a vector unit: this machine writes none, and a placement
    /// decision has to read what the machine says rather than what the part
    /// number implies, so every record it places runs.
    /// `floating` is false for the same reason.
    ///
    /// `ordering` is relaxed, because the unit sees host memory through a bus
    /// and nothing it writes is visible until a fence says so. `linear_bytes`
    /// is zero because this machine emits and leaves running to the device: the
    /// window is the loader's to map and is handed to a body in the base
    /// register, so there is none here to lend. Whether that window is
    /// *registered* for the bus (which decides whether an address is slow
    /// or simply unreachable) has no field here at all.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            arch: Arch::Aarch64,
            context: Context::None,
            ground: Ground::Bare,
            heap: false,
            held_registers: ::core::num::NonZeroU32::new(Self::held_registers()),
            banks: match vector::division(&self.options()) {
                Ok(Some(division)) => Banks {
                    floating: Some(u32::from(division)),
                    vector: Some(u32::from(
                        FLOAT_REGISTERS.saturating_sub(division),
                    )),
                    vector_over_floating: Some(u32::from(division)),
                },
                Ok(None) | Err(_) => Banks {
                    floating: Some(u32::from(FLOAT_REGISTERS)),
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
                stack_bytes: u64::from(self.options().frame_bytes),
                read_only_bytes: 0,
                max_access_bytes: {
                    // SAFETY: the widest access this machine builds a check at
                    // is one register, and `size_of::<u64>()` is eight.
                    unsafe {
                        u32::from_usize_unchecked(::core::mem::size_of::<u64>())
                    }
                },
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

    /// Answers one register file, which a unit of many threads lacks.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Answers an error: the device runs what this machine writes.
    ///
    /// A body here is what runs when a descriptor arrives, rather than
    /// something a caller enters. Answering a status synchronously would be
    /// answering for an arrangement another component makes.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "a body on this unit is triggered by a descriptor and posts a \
             completion; the loader triggers it rather than a caller"
        )
    }

    /// Answers a host call with an error: on this device it is a bus
    /// crossing.
    #[inline]
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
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
    type Emit = Selected;

    const REGISTERS: usize = REGISTERS;

    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { into, opcode } = selecting;
        // An operator row is selected as the call it executes: this unit
        // has no engines for the operators, so it enters the body.
        let opcode = &::polyasm_format::operator::as_call(opcode);
        match opcode.opcode() {
            Opcode::EpipeRunHost => bail!(
                Unsupported,
                "this data-path unit has no host-owned ePipe execution ABI"
            ),
            Opcode::RuntimeWorkRead => bail!(
                Unsupported,
                "this data-path unit has no runtime work-read ABI"
            ),
            Opcode::RuntimeWorkAbort => bail!(
                Unsupported,
                "this data-path unit has no runtime work-abort ABI"
            ),
            Opcode::RuntimeWorkWake => bail!(
                Unsupported,
                "this data-path unit has no targeted runtime work-wake ABI"
            ),
            Opcode::RuntimeWorkWakeCurrent => bail!(
                Unsupported,
                "this data-path unit has no current runtime work-wake ABI"
            ),
            Opcode::CallIndirectHost => bail!(
                Unsupported,
                "this data-path unit has no generic indirect-host-call ABI"
            ),
            _ => {}
        }
        select::banked(opcode.opcode(), &self.options())?;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the instruction it becomes"
            )
        };
        *slot = select::flattened(opcode);
        Ok(1)
    }

    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        let mut writer = DpuMachine::<REGISTERS, RECORDS> {
            frame_bytes: self.frame_bytes,
            // The prefix is lent through `selected`; this unused string
            // allocates no writer buffer.
            module_prefix: ::std::string::String::new(),
            registered_window: self.registered_window,
            vector_registers: self.vector_registers,
            emitted: 0,
            finalized: false,
            frame_held: 0,
            linear: [],
            object: into,
            open: Some(0),
            opened: [0; RECORDS],
            opened_at: 0,
            opened_count: 0,
            registers: [0; REGISTERS],
            selected: Some(self.options()),
        };
        let mut frame_bytes = 0_u32;
        for (index, selected) in emits.iter().enumerate() {
            let Some(at) = u32::try_from_usize(index) else {
                bail!(
                    InvalidData,
                    "a selection holds more steps than an index counts"
                )
            };
            if select::landed(emits, at) {
                writer
                    .write(|sink, options| emit::landing(sink, options, at))?;
            }
            let opcode = selected.opcode()?;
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
                if frame_bytes > self.options().frame_bytes {
                    bail!(
                        InvalidInput,
                        "a selected frame reserves {frame_bytes} bytes from a {} byte frame",
                        self.options().frame_bytes
                    )
                }
            }
            match select::dedicated(selected)? {
                Some(opcode) => writer.emit(&opcode)?,
                None => writer.write(|sink, options| {
                    select::lower(
                        sink,
                        options,
                        Self::held_registers(),
                        selected,
                    )
                })?,
            }
        }
        Ok(writer.emitted)
    }

    #[inline]
    #[::wasm_direct_core::tracing::instrument(
        name = "dpu_open",
        level = Level::INFO,
        fields(record = ?record),
        err(Display),
    )]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one is already open")
        }
        if self.finalized {
            bail!(InvalidInput, "a record opened after the record table")
        }
        if self.records().contains(&record) {
            bail!(InvalidInput, "record {record} is already emitted")
        }
        if self.opened_count == RECORDS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        self.opened_at = self.emitted;
        self.frame_held = 0;
        let Self {
            emitted,
            object,
            frame_bytes,
            module_prefix,
            vector_registers,
            selected,
            ..
        } = self;
        let options = &selected.unwrap_or(DpuMachineOptions {
            frame_bytes: *frame_bytes,
            module_prefix,
            vector_registers: *vector_registers,
        });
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

    #[inline]
    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open else {
            bail!(InvalidInput, "a record closed with none open")
        };
        let Self {
            emitted,
            object,
            frame_bytes,
            module_prefix,
            vector_registers,
            selected,
            ..
        } = self;
        let options = &selected.unwrap_or(DpuMachineOptions {
            frame_bytes: *frame_bytes,
            module_prefix,
            vector_registers: *vector_registers,
        });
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
        self.open = None;
        Ok(bytes)
    }

    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        let Labeled { step } = labeled;
        self.write(|sink, options| emit::landing(sink, options, step))
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        bail!(
            Unsupported,
            "this data-path unit leaves record {} on {:?} uncalled",
            called.record,
            called.machine
        )
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        self.write(|sink, _| emit::trap(sink, trapped.reason.code()))
    }

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let _ = operands;
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Nop.tag()),
            registers: [
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        sink.text("    mov sp, x29\n    ldr x28, [sp, #16]\n    ldp x29, x30, [sp], #32\n    ret\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        let options = self.selected.unwrap_or(DpuMachineOptions {
            frame_bytes: self.frame_bytes,
            module_prefix: &self.module_prefix,
            vector_registers: self.vector_registers,
        });
        sink.text("    bl ")?;
        sink.text(options.module_prefix)?;
        sink.text("_r")?;
        sink.decimal(u64::from(operands.record))?;
        sink.newline()?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        (usize::from(operands.argument0.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the argument0 register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        let options = self.selected.unwrap_or(DpuMachineOptions {
            frame_bytes: self.frame_bytes,
            module_prefix: &self.module_prefix,
            vector_registers: self.vector_registers,
        });
        sink.text("    mov x0, ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.argument0.register.number()))?;
        sink.text("\n")?;
        sink.text("    bl ")?;
        sink.text(options.module_prefix)?;
        sink.text("_r")?;
        sink.decimal(u64::from(operands.record))?;
        sink.newline()?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        (usize::from(operands.argument0.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the argument0 register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.argument1.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the argument1 register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        let options = self.selected.unwrap_or(DpuMachineOptions {
            frame_bytes: self.frame_bytes,
            module_prefix: &self.module_prefix,
            vector_registers: self.vector_registers,
        });
        sink.text("    sub sp, sp, #32\n")?;
        sink.text("    str ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.argument0.register.number()))?;
        sink.text(", [sp, #0]\n")?;
        sink.text("    str ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.argument1.register.number()))?;
        sink.text(", [sp, #8]\n")?;
        sink.text(
            "    ldr x0, [sp, #0]\n    ldr x1, [sp, #8]\n    add sp, sp, #32\n",
        )?;
        sink.text("    bl ")?;
        sink.text(options.module_prefix)?;
        sink.text("_r")?;
        sink.decimal(u64::from(operands.record))?;
        sink.newline()?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        (usize::from(operands.argument0.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the argument0 register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.argument1.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the argument1 register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.argument2.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the argument2 register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        let options = self.selected.unwrap_or(DpuMachineOptions {
            frame_bytes: self.frame_bytes,
            module_prefix: &self.module_prefix,
            vector_registers: self.vector_registers,
        });
        sink.text("    sub sp, sp, #32\n")?;
        sink.text("    str ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.argument0.register.number()))?;
        sink.text(", [sp, #0]\n")?;
        sink.text("    str ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.argument1.register.number()))?;
        sink.text(", [sp, #8]\n")?;
        sink.text("    str ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.argument2.register.number()))?;
        sink.text(", [sp, #16]\n")?;
        sink.text("    ldr x0, [sp, #0]\n    ldr x1, [sp, #8]\n    ldr x2, [sp, #16]\n    add sp, sp, #32\n")?;
        sink.text("    bl ")?;
        sink.text(options.module_prefix)?;
        sink.text("_r")?;
        sink.decimal(u64::from(operands.record))?;
        sink.newline()?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        (usize::from(operands.argument0.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the argument0 register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.argument1.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the argument1 register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.argument2.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the argument2 register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.argument3.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the argument3 register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        let options = self.selected.unwrap_or(DpuMachineOptions {
            frame_bytes: self.frame_bytes,
            module_prefix: &self.module_prefix,
            vector_registers: self.vector_registers,
        });
        sink.text("    sub sp, sp, #32\n")?;
        sink.text("    str ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.argument0.register.number()))?;
        sink.text(", [sp, #0]\n")?;
        sink.text("    str ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.argument1.register.number()))?;
        sink.text(", [sp, #8]\n")?;
        sink.text("    str ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.argument2.register.number()))?;
        sink.text(", [sp, #16]\n")?;
        sink.text("    str ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.argument3.register.number()))?;
        sink.text(", [sp, #24]\n")?;
        sink.text("    ldr x0, [sp, #0]\n    ldr x1, [sp, #8]\n    ldr x2, [sp, #16]\n    ldr x3, [sp, #24]\n    add sp, sp, #32\n")?;
        sink.text("    bl ")?;
        sink.text(options.module_prefix)?;
        sink.text("_r")?;
        sink.decimal(u64::from(operands.record))?;
        sink.newline()?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        (usize::from(operands.target.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the target register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        let options = self.selected.unwrap_or(DpuMachineOptions {
            frame_bytes: self.frame_bytes,
            module_prefix: &self.module_prefix,
            vector_registers: self.vector_registers,
        });
        sink.text("    adrp x20, ")?;
        sink.text(options.module_prefix)?;
        sink.text("_records\n    add x20, x20, :lo12:")?;
        sink.text(options.module_prefix)?;
        sink.text("_records\n    adrp x21, ")?;
        sink.text(options.module_prefix)?;
        sink.text("_records_end\n    add x21, x21, :lo12:")?;
        sink.text(options.module_prefix)?;
        sink.text("_records_end\n    sub x21, x21, x20\n    lsr x21, x21, #3\n    cmp ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.target.register.number()))?;
        sink.text(", x21\n    b.lo 1f\n    brk #1\n1:\n    ldr x21, [x20, ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.target.register.number()))?;
        sink.text(
            ", lsl #3]\n    cbnz x21, 2f\n    brk #1\n2:\n    blr x21\n",
        )?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Jump.tag()),
            registers: [
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIf.tag()),
            registers: [
                operands.condition.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfNot.tag()),
            registers: [
                operands.condition.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXeq32.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXneq32.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslt32.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslteq32.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXult32.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXulteq32.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXeq64.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXneq64.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslt64.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslteq64.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXult64.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXulteq64.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXeq32I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXeq32I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXneq32I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXneq32I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslt32I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslt32I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgt32I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgt32I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslteq32I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslteq32I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgteq32I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgteq32I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXult32U8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXult32U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXulteq32U8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXulteq32U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugt32U8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugt32U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugteq32U8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugteq32U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXeq64I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXeq64I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXneq64I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXneq64I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslt64I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslt64I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgt64I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgt64I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslteq64I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXslteq64I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgteq64I8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i8::from_ne_bytes([operands.rhs])),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgteq64I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(i32::from_ne_bytes(
                operands.rhs.to_ne_bytes(),
            )),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXult64U8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXult64U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXulteq64U8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXulteq64U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugt64U8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugt64U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugteq64U8.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugteq64U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.rhs),
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrTable32.tag()),
            registers: [
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmov.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xzero.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xone.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xconst8.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xconst16.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xconst32.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xconst64.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: operands.immediate,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xadd32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xadd32U8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xadd32U32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xadd64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xadd64U8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xadd64U32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmadd32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                operands.addend.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmadd64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                operands.addend.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsub32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsub32U8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsub32U32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsub64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsub64U8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsub64U32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XMul32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmul32S8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmul32S32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XMul64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmul64S8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmul64S32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xctz32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xctz64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xclz32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xclz64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xpopcnt32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xpopcnt64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xlowbits32U6.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.by),
            auxiliary: u32::from(operands.by),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xlowbits64U6.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.by),
            auxiliary: u32::from(operands.by),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XaddBrIfXneq32I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.rhs,
            target: Some(operands.landing),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XaddBrIfXneq64I32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.rhs,
            target: Some(operands.landing),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xacc32U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.rhs,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xacc64U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.rhs,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xand32U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.rhs,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xand64U32.tag()),
            registers: [
                operands.lhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.rhs,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xrotl32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xrotl64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xrotr32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xrotr64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshl32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshr32S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshr32U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshl64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshr64S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshr64U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshl32U6.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.by),
            auxiliary: u32::from(operands.by),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshr32SU6.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.by),
            auxiliary: u32::from(operands.by),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshr32UU6.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.by),
            auxiliary: u32::from(operands.by),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshl64U6.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.by),
            auxiliary: u32::from(operands.by),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshr64SU6.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.by),
            auxiliary: u32::from(operands.by),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xshr64UU6.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.by),
            auxiliary: u32::from(operands.by),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xneg32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xneg64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xeq64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xneq64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xslt64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xslteq64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xult64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xulteq64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xeq32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xneq32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xslt32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xslteq32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xult32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xulteq32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsgt32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsgteq32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xugt32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xugteq32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsgt64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsgteq64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xugt64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xugteq64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgt32.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgteq32.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugt32.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugteq32.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgt64.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXsgteq64.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugt64.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BrIfXugteq64.tag()),
            registers: [
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: Some(operands.target),
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8U32O32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8S32O32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeU32O32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeS32O32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad64LeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore8O32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore16LeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore32LeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore64LeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8U32Z.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8S32Z.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeU32Z.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeS32Z.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad64LeZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore8Z.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore16LeZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore32LeZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore64LeZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8U32G32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8S32G32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeU32G32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeS32G32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeG32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad64LeG32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore8G32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore16LeG32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore32LeG32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore64LeG32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8U32G32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8S32G32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeU32G32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeS32G32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeG32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad64LeG32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore8G32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore16LeG32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore32LeG32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore64LeG32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let _ = operands;
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::PushFrame.tag()),
            registers: [
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let _ = operands;
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::PopFrame.tag()),
            registers: [
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let Some(frame_bytes) = self.frame_held.checked_add(bytes) else {
            bail!(InvalidInput, "the open frame byte count overflowed")
        };
        if frame_bytes > self.options().frame_bytes {
            bail!(
                InvalidInput,
                "PushFrameSave reserves {frame_bytes} bytes from a {} byte frame",
                self.options().frame_bytes
            )
        }
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::PushFrameSave.tag()),
            registers: [
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(bytes),
            auxiliary: operands.preserved,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })?;
        self.frame_held = frame_bytes;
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
        let Some(frame_bytes) = self.frame_held.checked_sub(bytes) else {
            bail!(
                InvalidInput,
                "PopFrameRestore releases beyond the open frame"
            )
        };
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::PopFrameRestore.tag()),
            registers: [
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(bytes),
            auxiliary: operands.preserved,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })?;
        self.frame_held = frame_bytes;
        Ok(())
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let Some(frame_bytes) = self.frame_held.checked_add(operands.word)
        else {
            bail!(InvalidInput, "the open frame byte count overflowed")
        };
        if frame_bytes > self.options().frame_bytes {
            bail!(
                InvalidInput,
                "StackAlloc32 reserves {frame_bytes} bytes from a {} byte frame",
                self.options().frame_bytes
            )
        }
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::StackAlloc32.tag()),
            registers: [
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.word,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })?;
        self.frame_held = frame_bytes;
        Ok(())
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let Some(frame_bytes) = self.frame_held.checked_sub(operands.word)
        else {
            bail!(InvalidInput, "StackFree32 releases beyond the open frame")
        };
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::StackFree32.tag()),
            registers: [
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.word,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })?;
        self.frame_held = frame_bytes;
        Ok(())
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Zext8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Zext16.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Zext32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Sext8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Sext16.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Sext32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XAbs32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XAbs64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XDiv32S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XDiv64S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XDiv32U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XDiv64U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XRem32S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XRem64S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XRem32U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XRem64U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XBand32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xband32S8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xband32S32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XBand64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xband64S8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xband64S32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XBor32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xbor32S8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xbor32S32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XBor64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xbor64S8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xbor64S32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XBxor32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xbxor32S8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xbxor32S32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XBxor64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xbxor64S8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.immediate),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xbxor64S32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.immediate,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XBnot32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XBnot64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmin32U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmin32S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmax32U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmax32S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmin64U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmin64S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmax64U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xmax64S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XSelect32.tag()),
            registers: [
                operands.into.register,
                operands.condition.register,
                operands.if_true.register,
                operands.if_false.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XSelect64.tag()),
            registers: [
                operands.into.register,
                operands.condition.register,
                operands.if_true.register,
                operands.if_false.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Trap.tag()),
            registers: [
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: operands.site,
        };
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
            "this data-path unit has no generic indirect-host-call ABI"
        )
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        (usize::from(operands.into.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the into register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        sink.text("    movz ")?;
        sink.text("w")?;
        sink.decimal(u64::from(operands.into.register.number()))?;
        sink.text(", #")?;
        sink.decimal(u64::from(operands.address & 0xffff))?;
        sink.text("\n    movk ")?;
        sink.text("w")?;
        sink.decimal(u64::from(operands.into.register.number()))?;
        sink.text(", #")?;
        sink.decimal(u64::from(operands.address >> 16))?;
        sink.text(", lsl #16\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XmovFp.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XmovLr.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        (usize::from(operands.value.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the value register is outside this DPU guest file"
                )
            })?;
        (operands.slot.index < 128).then_some(()).ok_or_else(|| {
            ::wasm_direct_core::error::error!(InvalidInput, "this DPU invocation holds 128 private slots; slot {} is outside it", operands.slot.index)
        })?;
        let offset = u32::from(operands.slot.index) * 16;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        sink.text("    str ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.value.register.number()))?;
        sink.text(", [x28, #")?;
        sink.decimal(u64::from(offset))?;
        sink.text("]\n    mov x20, #1\n    str x20, [x28, #")?;
        sink.decimal(u64::from(offset + 8))?;
        sink.text("]\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        (usize::from(operands.answer.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the answer register is outside this DPU guest file"
                )
            })?;
        (operands.slot.index < 128).then_some(()).ok_or_else(|| {
            ::wasm_direct_core::error::error!(InvalidInput, "this DPU invocation holds 128 private slots; slot {} is outside it", operands.slot.index)
        })?;
        let offset = u32::from(operands.slot.index) * 16;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        sink.text("    ldr x20, [x28, #")?;
        sink.decimal(u64::from(offset + 8))?;
        sink.text("]\n    cbnz x20, 1f\n    brk #1\n1:\n    ldr ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.answer.register.number()))?;
        sink.text(", [x28, #")?;
        sink.decimal(u64::from(offset))?;
        sink.text("]\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        (usize::from(operands.into.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the into register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.from.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the from register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        sink.text("    rev16 ")?;
        sink.text("w")?;
        sink.decimal(u64::from(operands.into.register.number()))?;
        sink.text(", ")?;
        sink.text("w")?;
        sink.decimal(u64::from(operands.from.register.number()))?;
        sink.text("\n")?;
        sink.text("    uxth ")?;
        sink.text("w")?;
        sink.decimal(u64::from(operands.into.register.number()))?;
        sink.text(", ")?;
        sink.text("w")?;
        sink.decimal(u64::from(operands.into.register.number()))?;
        sink.text("\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        (usize::from(operands.into.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the into register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.from.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the from register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        sink.text("    rev ")?;
        sink.text("w")?;
        sink.decimal(u64::from(operands.into.register.number()))?;
        sink.text(", ")?;
        sink.text("w")?;
        sink.decimal(u64::from(operands.from.register.number()))?;
        sink.text("\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        (usize::from(operands.into.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the into register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.from.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the from register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        sink.text("    rev ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.into.register.number()))?;
        sink.text(", ")?;
        sink.text("x")?;
        sink.decimal(u64::from(operands.from.register.number()))?;
        sink.text("\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xadd32UoverflowTrap.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xadd64UoverflowTrap.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XMulHi64S.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XMulHi64U.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xbmask32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xbmask64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16BeU32O32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16BeS32O32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32BeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad64BeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore16BeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore32BeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore64BeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fload32BeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fload64BeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fstore32BeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fstore64BeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fload32LeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fload64LeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fstore32LeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fstore64LeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fload32LeO64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fload64LeO64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fstore32LeO64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fstore64LeO64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fload32LeZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fload64LeZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fstore32LeZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fstore64LeZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fload32LeG32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fload64LeG32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fstore32LeG32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fstore64LeG32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VLoad128O32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Vstore128LeO32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VLoad128Z.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Vstore128LeZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VLoad128G32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Vstore128LeG32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fmov.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Vmov.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BitcastIntFromFloat32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BitcastIntFromFloat64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BitcastFloatFromInt32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::BitcastFloatFromInt64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::FConst32.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.value),
            auxiliary: operands.value,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::FConst64.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: operands.immediate,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Feq32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fneq32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Flt32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Flteq32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Feq64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fneq64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Flt64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Flteq64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::FSelect32.tag()),
            registers: [
                operands.into.register,
                operands.condition.register,
                operands.if_true.register,
                operands.if_false.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::FSelect64.tag()),
            registers: [
                operands.into.register,
                operands.condition.register,
                operands.if_true.register,
                operands.if_false.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::F32FromF64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::F64FromF32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::F32FromX32S.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::F32FromX32U.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::F32FromX64S.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::F32FromX64U.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::F64FromX32S.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::F64FromX32U.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::F64FromX64S.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::F64FromX64U.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X32FromF32S.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X32FromF32U.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X32FromF64S.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X32FromF64U.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X64FromF32S.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X64FromF32U.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X64FromF64S.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X64FromF64U.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X32FromF32SSat.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X32FromF32USat.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X32FromF64SSat.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X32FromF64USat.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X64FromF32SSat.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X64FromF32USat.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X64FromF64SSat.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::X64FromF64USat.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::FCopySign32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::FCopySign64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fadd32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fsub32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fmul32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fdiv32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fmaximum32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fminimum32.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Ftrunc32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Ffloor32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fceil32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fnearest32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fsqrt32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fneg32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fabs32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fadd64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fsub64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fmul64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fdiv64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fmaximum64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fminimum64.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Ftrunc64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Ffloor64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fceil64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fnearest64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fsqrt64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fneg64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Fabs64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Vconst128.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VLoad8x8SZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VLoad8x8UZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VLoad16x4LeSZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VLoad16x4LeUZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VLoad32x2LeSZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VLoad32x2LeUZ.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XExtractV8x16.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XExtractV16x8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XExtractV32x4.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XExtractV64x2.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::FExtractV32x4.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::FExtractV64x2.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.immediate),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VInsertX8.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                operands.lane_source.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.lane),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VInsertX16.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                operands.lane_source.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.lane),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VInsertX32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                operands.lane_source.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.lane),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VInsertX64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                operands.lane_source.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.lane),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VInsertF32.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                operands.lane_source.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.lane),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VInsertF64.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                operands.lane_source.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: u32::from(operands.lane),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VShuffle.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xadd128.tag()),
            registers: [
                operands.into_low.register,
                operands.into_high.register,
                operands.lhs_low.register,
                operands.lhs_high.register,
                operands.rhs_low.register,
                operands.rhs_high.register,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xsub128.tag()),
            registers: [
                operands.into_low.register,
                operands.into_high.register,
                operands.lhs_low.register,
                operands.lhs_high.register,
                operands.rhs_low.register,
                operands.rhs_high.register,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xwidemul64S.tag()),
            registers: [
                operands.into_low.register,
                operands.into_high.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::Xwidemul64U.tag()),
            registers: [
                operands.into_low.register,
                operands.into_high.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicLoadI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicLoadI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicLoadI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicLoadI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicLoadI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicLoadI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicLoadI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicStoreI8.tag()),
            registers: [
                Register::R0,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicStoreI16Little.tag()),
            registers: [
                Register::R0,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicStoreI16Big.tag()),
            registers: [
                Register::R0,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicStoreI32Little.tag()),
            registers: [
                Register::R0,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicStoreI32Big.tag()),
            registers: [
                Register::R0,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicStoreI64Little.tag()),
            registers: [
                Register::R0,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicStoreI64Big.tag()),
            registers: [
                Register::R0,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicCompareAndSwapI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicCompareAndSwapI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicCompareAndSwapI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicCompareAndSwapI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicCompareAndSwapI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicCompareAndSwapI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicCompareAndSwapI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAddI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAddI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAddI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAddI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAddI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAddI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAddI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSubI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSubI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSubI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSubI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSubI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSubI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSubI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAndI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAndI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAndI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAndI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAndI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAndI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicAndI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicNandI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicNandI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicNandI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicNandI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicNandI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicNandI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicNandI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicOrI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicOrI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicOrI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicOrI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicOrI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicOrI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicOrI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicXorI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicXorI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicXorI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicXorI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicXorI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicXorI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicXorI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicExchangeI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicExchangeI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicExchangeI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicExchangeI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicExchangeI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicExchangeI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicExchangeI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMinI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMinI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMinI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMinI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMinI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMinI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMinI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMaxI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMaxI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMaxI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMaxI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMaxI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMaxI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicSignedMaxI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMinI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMinI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMinI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMinI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMinI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMinI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMinI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMaxI8.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMaxI16Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMaxI16Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMaxI32Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMaxI32Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMaxI64Little.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicUnsignedMaxI64Big.tag()),
            registers: [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let _ = operands;
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::AtomicFence.tag()),
            registers: [
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorSplat8X128.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorLoadX128.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorStoreX128.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorCompareEq8X128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorAndX128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorOrX128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorBitmask8X128.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorSwizzle8X128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShiftLeft8X128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShiftRightUnsigned8X128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShiftRightSigned8X128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShuffle8X128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorCompareSlt8X128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorCompareSlteq8X128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorCompareUlt8X128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorCompareUlteq8X128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorSplat8X256.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorLoadX256.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorStoreX256.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorCompareEq8X256.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorAndX256.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorOrX256.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorBitmask8X256.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorSwizzle8X256.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShiftLeft8X256.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShiftRightUnsigned8X256.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShiftRightSigned8X256.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShuffle8X256.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorSplat8X512.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorLoadX512.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorStoreX512.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorCompareEq8X512.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorAndX512.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorOrX512.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorBitmask8X512.tag()),
            registers: [
                operands.into.register,
                operands.from.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorSwizzle8X512.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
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
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShiftLeft8X512.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShiftRightUnsigned8X512.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShiftRightSigned8X512.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorShuffle8X512.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorLoadX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorLoadX128O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorStoreX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorStoreX128O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorLoadX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorLoadX256O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorStoreX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorStoreX256O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorLoadX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorLoadX512O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorStoreX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorStoreX512O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8U32O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8S32O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeU32O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeS32O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeO64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        (usize::from(operands.value.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the value register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.base.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the base register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        // O64 retains the full base and sign-extends its signed displacement.
        // x20 is outside the guest file, including when value aliases base.
        sink.text("    movz x20, #")?;
        sink.decimal(u64::from(
            operands.displacement.cast_unsigned() & 0xffff,
        ))?;
        sink.text("\n    movk x20, #")?;
        sink.decimal(u64::from(operands.displacement.cast_unsigned() >> 16))?;
        sink.text(", lsl #16\n    sxtw x20, w20\n    add x20, x")?;
        sink.decimal(u64::from(operands.base.register.number()))?;
        sink.text(", x20\n    add x20, x19, x20\n    ldr x")?;
        sink.decimal(u64::from(operands.value.register.number()))?;
        sink.text(", [x20]\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore8O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore16LeO64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore32LeO64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        (usize::from(operands.value.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the value register is outside this DPU guest file"
                )
            })?;
        (usize::from(operands.base.register.number()) < REGISTERS)
            .then_some(())
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the base register is outside this DPU guest file"
                )
            })?;
        self.open.ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "a directive arrived with no record open"
            )
        })?;
        let mut sink = Sink::new(
            self.object.get_mut(self.emitted..).ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    StorageFull,
                    "the object buffer is already full"
                )
            })?,
        );
        // O64 retains the full base and sign-extends its signed displacement.
        // x20 is outside the guest file, including when value aliases base.
        sink.text("    movz x20, #")?;
        sink.decimal(u64::from(
            operands.displacement.cast_unsigned() & 0xffff,
        ))?;
        sink.text("\n    movk x20, #")?;
        sink.decimal(u64::from(operands.displacement.cast_unsigned() >> 16))?;
        sink.text(", lsl #16\n    sxtw x20, w20\n    add x20, x")?;
        sink.decimal(u64::from(operands.base.register.number()))?;
        sink.text(", x20\n    add x20, x19, x20\n    str x")?;
        sink.decimal(u64::from(operands.value.register.number()))?;
        sink.text(", [x20]\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8U32G64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8S32G64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeU32G64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeS32G64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeG64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad64LeG64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore8G64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore16LeG64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore32LeG64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore64LeG64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeS64O32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeS64Z.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeS64G32.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeS64G32Bne.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeS64O64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeS64G64.tag()),
            registers: [
                operands.value.register,
                operands.memory.register,
                operands.bound.register,
                operands.address.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.displacement,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32BeS64O32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::VectorXorX128.tag()),
            registers: [
                operands.into.register,
                operands.lhs.register,
                operands.rhs.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8U32X32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8S32X32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeU32X32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeS32X32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeX32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad64LeX32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeS64X32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore8X32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore16LeX32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore32LeX32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore64LeX32.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8U32X64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad8S32X64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeU32X64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad16LeS32X64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeX64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad64LeX64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XLoad32LeS64X64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore8X64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore16LeX64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore32LeX64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::XStore64LeX64.tag()),
            registers: [
                operands.value.register,
                operands.base.register,
                operands.index.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: i64::from(operands.displacement),
            auxiliary: u32::from(operands.scale),
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::MemoryCopy.tag()),
            registers: [
                operands.destination.register,
                operands.source.register,
                operands.count.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::MemoryMove.tag()),
            registers: [
                operands.destination.register,
                operands.source.register,
                operands.count.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::MemorySet.tag()),
            registers: [
                operands.destination.register,
                operands.fill.register,
                operands.count.register,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::MemoryCompare.tag()),
            registers: [
                operands.answer.register,
                operands.lhs.register,
                operands.rhs.register,
                operands.count.register,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::MemoryCopy8.tag()),
            registers: [
                operands.destination.register,
                operands.source.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::MemoryCopy64.tag()),
            registers: [
                operands.destination.register,
                operands.source.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: 0,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::DataAddress.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.target_index,
            target: None,
            callee: None,
            pc: 0,
        };
        self.write(|sink, options| {
            select::lower(sink, options, Self::held_registers(), &selected)
        })
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        let selected = Selected {
            private_slot: None,
            operation: u32::from(Opcode::FunctionAddress.tag()),
            registers: [
                operands.into.register,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
                Register::R0,
            ],
            immediate: 0,
            auxiliary: operands.target_index,
            target: None,
            callee: None,
            pc: 0,
        };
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
            "this data-path unit has no host-owned ePipe execution ABI"
        )
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this data-path unit has no runtime work-read ABI"
        )
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this data-path unit has no runtime work-abort ABI"
        )
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this data-path unit has no targeted runtime work-wake ABI"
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
        bail!(
            Unsupported,
            "this data-path unit has no current runtime work-wake ABI"
        )
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this data-path unit has no packet-context ABI")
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
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        let Bounding { program, record } = bounding;
        program.length(record).to_usize()
    }
}
