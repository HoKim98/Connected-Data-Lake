//! A running guest presented as the traits a stepping backend reads.
//!
//! `polytime-backend-interpret` performs a body over an [`Environment`], so
//! what a stepping run needs from this crate is a way to present a running
//! guest's two halves, the memory it addresses and the host it reaches, as
//! that one trait.
//!
//! [`Stepped`] is that presentation. It sits beside [`super::memory`] and
//! [`super::hostcall`] because it is made of exactly those two: the design
//! settles the direction as `trait Machine<P>: Environment`, so the
//! environment a host guest runs in is this machine's half. It holds the two
//! register files beside them, because a register file is what
//! [`Environment`] answers and what [`super::memory::Memory`] leaves to its
//! caller.
//!
//! [`window`] opens the guest window a stepped instance runs over: the linear
//! extent every page below the stack boundary spans, the image's data and
//! read-only ranges laid into it, and the capabilities that state its size.
//!
//! [`SteppedMachine`] presents any stepped environment as a
//! [`Machine`], which is the one shape `polytime::Runtime` reaches a record
//! through: a stepping backend reads the environment half, and every
//! directive of the emitting half stops, because a stepped guest runs its
//! records where they stand.

use ::core::{num::NonZeroUsize, ops::Range, panic::Location};
use ::polyasm_format::{
    ir::Program,
    syscall::{Id, PointerWidth},
};
use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::{Calling, Environment, Ranged, VectorFile, Vectors},
    geometry::{
        guest_page_bytes, max_memory_pages_for, stack_base_for, stack_bytes,
    },
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Selecting,
        Trapped,
    },
    portable::{
        abi::{
            Arguments, Entered, FLOATING_REGISTERS, REGISTER_SET_WIDTH,
            RegisterFile, ResultRegister, initialize_arguments,
            initialize_capture_arguments,
        },
        decode::Function,
        error::{Error, ErrorKind, Result as PortableResult},
    },
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{BigPrimitive, Primitive, ShortPrimitive},
};

use crate::{
    fixed::FixedMemory,
    portable::{
        hostcall::PortableHost,
        memory::{Memory, PortableGuestMemory, PrivateStack},
    },
};

cfg_select! {
    target_os = "linux" => {
        /// The linear memory a stepped guest runs over on this host: a
        /// sparse mapping that holds the whole pointer-width budget and
        /// commits a page once the guest writes it.
        pub type Linear = crate::fixed::SparseGuestMemory;
    }
    _ => {
        /// The linear memory a stepped guest runs over on this host: one
        /// zeroed allocation of the whole window.
        pub type Linear = ::alloc::boxed::Box<[u8]>;
    }
}

/// Answers how many guest pages a declared linear memory of `bytes` occupies.
///
/// The wire format declares a memory in bytes and the host allocates in guest
/// pages, so the byte count rounds up to the page that holds its last byte. A
/// declaration wider than a page count answers `None`.
#[inline]
pub fn guest_pages(bytes: u64) -> Option<u32> {
    bytes
        .div_ceil(u64::from_usize(guest_page_bytes()))
        .try_to_u32()
}

/// What [`window`] lays into a fresh guest window.
#[derive(Copy, Clone, Debug)]
pub struct Windowing<'a> {
    /// The image's data, at the offsets the guest addresses it by.
    pub data: &'a [u8],

    /// The bytes of the image the guest reads and leaves unwritten.
    pub read_only: &'a [Range<usize>],

    /// The linear memory the image declares, in bytes.
    pub memory_bytes: u64,

    /// The width every guest address of the image is spelled at.
    pub width: PointerWidth,
}

/// One guest window, opened and laid, with the capabilities that state it.
pub struct Window {
    /// The guest's linear memory and private stack.
    pub memory: Memory<Linear>,

    /// The capabilities a stepped run over this window carries: the host's
    /// own, with the linear extent this window lends.
    pub capabilities: Capabilities,
}

/// Opens one guest window over a fresh allocation and lays an image into it.
///
/// The window spans every page below the stack boundary the image's width
/// selects. The header counts the bytes the image writes down, its data and
/// its bss, while the image links its heap ceiling at that boundary, so the
/// guest allocator forms addresses up to it and the window lends the whole
/// span; the compiled lane lends the same span. A declaration that reaches
/// past the boundary stops here with [`ErrorKind::InvalidModule`], because
/// a linear extent that covered the stack would leave the guest without one.
///
/// The allocation starts zeroed and stays sparse: a fresh mapping already
/// reads as zeros, and the image is written over its head.
#[track_caller]
pub fn window(windowing: Windowing<'_>) -> PortableResult<Window> {
    let Windowing {
        data,
        read_only,
        memory_bytes,
        width,
    } = windowing;
    let origin = Location::caller();
    let stopped = |kind| Error::in_module(kind).from_origin(origin);
    let declared = guest_pages(memory_bytes)
        .ok_or_else(|| stopped(ErrorKind::NumericOverflow))?;
    let Some(pages) =
        max_memory_pages_for(width).filter(|below| *below >= declared)
    else {
        return Err(stopped(ErrorKind::InvalidModule));
    };
    let bytes = pages
        .to_usize()
        .checked_mul(guest_page_bytes())
        .ok_or_else(|| stopped(ErrorKind::NumericOverflow))?;
    let linear: Linear = cfg_select! {
        target_os = "linux" => {
            crate::fixed::SparseGuestMemory::map(pages, width)
                .map_err(|_| stopped(ErrorKind::MemoryUnavailable))?
        }
        _ => ::alloc::vec![0_u8; bytes].into_boxed_slice(),
    };
    let memory = Memory::preserving_with_width(
        linear,
        pages,
        data,
        read_only,
        PrivateStack::Present,
        width,
    )?;
    let mut capabilities = Capabilities::NATIVE;
    capabilities.windows.linear_bytes = u64::from_usize(bytes);
    Ok(Window {
        memory,
        capabilities,
    })
}

/// A running guest presented as the one trait the stepping loop reads.
///
/// The two borrows are what a run holds, so nothing is copied and the
/// adapter lives exactly as long as the invocation it serves.
pub struct Stepped<'a, M, H> {
    /// The geometry the stepping loop reads before it takes its first step.
    capabilities: Capabilities,

    /// What the guest reaches for a host operation.
    host: &'a mut H,

    /// What the guest addresses.
    memory: &'a mut Memory<M>,

    /// The floating register file, apart from the integer file.
    ///
    /// A separate bank from the integer one at the same number: a step
    /// naming `f3` and a step naming `r3` name different registers, and an
    /// environment that answered one file for both would let a float written
    /// by one step be read as an integer by the next.
    floating: [u64; FLOATING_REGISTERS],

    /// Sixteen bytes per register for the portable vector instructions.
    vector: [u8; 16 * REGISTER_SET_WIDTH],

    /// The register file, which [`Memory`] leaves out and [`Environment`]
    /// must answer.
    registers: [u64; REGISTER_SET_WIDTH],

    /// Host placement for a complete, independently proved callee.
    offloader: Option<&'a mut Offloader<'a, M>>,
}

/// The host's placement decision for one record entry: the record, the
/// source program counter, the invocation's memory and its register file,
/// answering whether the host served the call.
pub type Offloader<'a, M> = dyn FnMut(
        u32,
        u32,
        &mut Memory<M>,
        &mut [u64; REGISTER_SET_WIDTH],
    ) -> Result<bool>
    + 'a;

impl<'a, M, H> Stepped<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Opens an adapter over one invocation's memory and host.
    ///
    /// The stack window is stated here rather than read from the memory,
    /// because the stepping loop takes its first stack pointer from
    /// [`Capabilities::windows`], and the private stack's base and length are
    /// what this run's host answered rather than what this build wrote down.
    ///
    /// A host that states no stack leaves the window exactly as the caller
    /// handed it over: this is where a window is narrowed to what the host
    /// lends, and a host that lends nothing gets no invented window.
    #[inline]
    pub fn opened_over(
        memory: &'a mut Memory<M>,
        host: &'a mut H,
        capabilities: Capabilities,
    ) -> Self {
        let mut capabilities = capabilities;
        if let Some(base) = stack_base_for(memory.layout().pointer_width())
            && let Some(bytes) = stack_bytes()
        {
            capabilities.windows.stack_base = base;
            capabilities.windows.stack_bytes = u64::from_usize(bytes);
        }
        Self {
            capabilities,
            floating: [0; FLOATING_REGISTERS],
            vector: [0; 16 * REGISTER_SET_WIDTH],
            host,
            memory,
            registers: [0; REGISTER_SET_WIDTH],
            offloader: None,
        }
    }

    /// Arms record entry with the host's placement decision.
    #[inline]
    pub fn with_offloader(
        mut self,
        offloader: &'a mut Offloader<'a, M>,
    ) -> Self {
        self.offloader = Some(offloader);
        self
    }

    /// Lands one call's arguments in the registers the ABI names for them,
    /// and answers where that call will leave its result.
    ///
    /// Both halves are [`::polytime_core::portable::abi`]'s and neither is
    /// restated here. A caller that placed arguments by position would land a
    /// float in an integer register and a narrow argument with its upper bits
    /// still on it, and the guest would answer confidently and wrongly rather
    /// than stop; the classification, the canonicalisation and the register
    /// ceilings are one statement so that every lane entering a guest gives it
    /// the same inputs.
    ///
    /// The site every stop names is this body's entry, because that is the
    /// furthest the machine got: nothing has been stepped yet.
    #[inline]
    pub fn initialize(
        &mut self,
        function: &Function,
        args: &[u64],
    ) -> PortableResult<ResultRegister> {
        let result = ResultRegister::of(Entered {
            function,
            entry: function.start,
        })?;
        initialize_arguments(Arguments {
            entered: Entered {
                function,
                entry: function.start,
            },
            args,
            registers: &mut self.registers,
            floating: &mut self.floating,
        })?;
        Ok(result)
    }

    /// Land a captured constructor call carrying a hidden first sret pointer.
    pub fn initialize_capture(
        &mut self,
        function: &Function,
        args: &[u64],
    ) -> PortableResult<ResultRegister> {
        let entered = Entered {
            function,
            entry: function.start,
        };
        let result = ResultRegister::of(entered)?;
        initialize_capture_arguments(Arguments {
            entered,
            args,
            registers: &mut self.registers,
            floating: &mut self.floating,
        })?;
        Ok(result)
    }

    /// Reads back what the entered call left, out of the file its declared
    /// result names.
    #[inline]
    pub fn result(&self, register: ResultRegister) -> PortableResult<u64> {
        register.read(RegisterFile {
            registers: &self.registers,
            floating: &self.floating,
        })
    }
}

impl<M, H> Environment for Stepped<'_, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Answers one host operation through the provider this run is armed
    /// with.
    ///
    /// The ordinal is narrowed to the one byte a `.poly` spells an operation
    /// in, and an ordinal outside them stops here, before it reaches a
    /// provider that would have to stop it again.
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        let Calling {
            ordinal,
            arguments,
            answers,
        } = calling;
        let Some(id) = u8::try_from(ordinal).ok().and_then(Id::from_byte)
        else {
            bail!(InvalidInput, "no host operation is spelled {ordinal}")
        };
        let Some(slot) = answers.first_mut() else {
            bail!(InvalidInput, "a host call is given nowhere to answer")
        };
        let answered = self
            .host
            .call(id, arguments, self.memory, None)
            .map_err(|failure| {
                error!(
                    InvalidData,
                    "host operation {id:?} with {arguments:?} failed: {failure}"
                )
            })?;
        *slot = answered;
        Ok(1)
    }

    /// Answers the geometry this invocation runs under.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// Answers an error, because the stepping loop owns the call.
    ///
    /// It keeps its own frame stack and enters a callee by walking into that
    /// body, so serving an entry here would run one body twice, once by the
    /// loop and once by this. The error is the statement that the loop owns
    /// the call, which is the whole reason it needs no machine.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "the stepping loop enters record {record} itself, and an \
             environment that entered it too would run it twice"
        )
    }

    #[inline]
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        operand: u64,
    ) -> Result<u64> {
        self.host
            .runtime_work(opcode, operand, None)
            .map_err(|failure| {
                ::wasm_direct_core::error::error!(
                    Unsupported,
                    "`{opcode:?}` stops at the host: {failure:?}"
                )
            })
    }

    fn offload(&mut self, record: u32, source_pc: u32) -> Result<bool> {
        match self.offloader.as_mut() {
            Some(offloader) => {
                offloader(record, source_pc, self.memory, &mut self.registers)
            }
            None => Ok(false),
        }
    }

    /// Answers the linear window the guest addresses from zero.
    ///
    /// Borrowed straight out of the fixed allocation rather than rebuilt from
    /// a base and a length: [`FixedMemory`] answers the one mapping
    /// it is built over, so nothing here has to restate its extent and
    /// there is no pointer arithmetic to get wrong.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.memory.linear_mut().as_mut_slice()
    }

    /// Answers whichever of this instance's two extents the address names.
    ///
    /// [`Memory`] already decides this for every other reader of a guest
    /// address, and it is the one place able to: the private stack is a
    /// separate allocation that the guest names at the top of its own address
    /// space, so which extent an address belongs to is a fact about this
    /// instance, apart from the address. Deciding it again here would be a
    /// second opinion, and a stepping loop that held one would disagree with
    /// the compiled lane about where a frame lives.
    ///
    /// No site is passed, because a failure is answered as absence and the
    /// step that asked names its own place when it reports one.
    #[inline]
    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        let Ranged { at, len } = ranged;
        self.memory.read(at, len, None).ok()
    }

    /// Mutably answers whichever of the two extents the address names, for
    /// the reason [`Self::read_at`] answers the reading half.
    ///
    /// The failure is named on its way out rather than dropped. The trait
    /// answers an absence and that is the whole of what a caller reads, but
    /// the memory answered a kind — past the window, or inside a span the
    /// image marked non-writable — and a build carrying tracing is the one
    /// place that kind is still said. `polytime-backend-interpret` asks the
    /// reading half and rebuilds the same distinction for the message it
    /// stops with; this is the memory's own answer, said before anything
    /// downstream infers it.
    #[inline]
    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        let Ranged { at, len } = ranged;
        match self.memory.write(at, len, None) {
            Ok(cells) => Some(cells),
            Err(failure) => {
                ::wasm_direct_core::tracing::debug!(
                    address = at,
                    len,
                    kind = ?failure.kind(),
                    "a stepped write misses writable memory",
                );
                None
            }
        }
    }

    /// Answers the guest register file.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Answers the guest's floating register file, which this machine carries.
    ///
    /// Presence in place of absence, because the host machine has a floating
    /// bank and a run over it is entered with float arguments placed in that
    /// bank. The default absence would make every float step stop as a file
    /// this environment lacks, which would be this adapter's answer in place
    /// of the machine's.
    #[inline]
    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floating)
    }

    #[inline]
    fn vectors(&mut self) -> Option<Vectors<'_>> {
        Vectors::try_whole_registers(VectorFile {
            file: &mut self.vector,
            width: NonZeroUsize::new(16).expect("vector register width"),
        })
    }
}

/// One stepped environment presented as a [`Machine`].
///
/// A stepping backend reaches a record through the same [`Machine`] bound an
/// emitting backend does, and reads the [`Environment`] half of it: every
/// method of that half forwards to the environment this borrows, so a run
/// through the wrapper answers exactly what a run over the environment
/// answers. Every directive of the [`Emitter`] half stops with
/// [`::wasm_direct_core::error::ErrorKind::Unsupported`], because a stepped
/// guest runs its records where they stand and spells no instruction.
pub struct SteppedMachine<'a, E: ?Sized> {
    /// The environment every method of the environment half reaches.
    environment: &'a mut E,
}

impl<'a, E: ?Sized> SteppedMachine<'a, E> {
    /// Presents one environment as a machine.
    #[inline]
    pub const fn new(environment: &'a mut E) -> Self {
        Self { environment }
    }
}

impl<E: Environment + ?Sized> Environment for SteppedMachine<'_, E> {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.environment.capabilities()
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.environment.linear()
    }

    #[inline]
    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        self.environment.read_at(ranged)
    }

    #[inline]
    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        self.environment.write_at(ranged)
    }

    #[inline]
    fn packet(
        &mut self,
        lookup: ::polytime_core::packet::Lookup,
    ) -> Option<::polytime_core::packet::Context<'_>> {
        self.environment.packet(lookup)
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        self.environment.registers()
    }

    #[inline]
    fn floats(&mut self) -> Option<&mut [u64]> {
        self.environment.floats()
    }

    #[inline]
    fn vectors(&mut self) -> Option<Vectors<'_>> {
        self.environment.vectors()
    }

    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        self.environment.enter(record)
    }

    #[inline]
    fn offload(&mut self, record: u32, source_pc: u32) -> Result<bool> {
        self.environment.offload(record, source_pc)
    }

    #[inline]
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        operand: u64,
    ) -> Result<u64> {
        self.environment.runtime_work(opcode, operand)
    }

    #[inline]
    fn retired(&mut self, record: u32, index: u32) {
        self.environment.retired(record, index);
    }

    #[inline]
    fn entered(&mut self, record: u32) {
        self.environment.entered(record);
    }

    #[inline]
    fn returned(&mut self) {
        self.environment.returned();
    }

    #[inline]
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        self.environment.call(calling)
    }
}

/// Every row of the registry, stopped: a stepped guest spells no instruction.
macro stepped_rows {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => $banks:tt => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        $(stepped_row! { $name $($family)? })+
    },
}

/// Writes one row of [`stepped_rows`].
macro stepped_row {
    ($name:ident described) => {},
    ($name:ident $($family:ident)?) => {
        #[inline]
        fn ${concat(emit_, $name)}(
            &mut self,
            _operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            bail!(
                Unsupported,
                "a stepped guest runs its records where they stand and spells \
                 no `{}`",
                ::core::stringify!($name)
            )
        }
    },
}

/// The emitting half, stopped at every directive.
#[allow(non_snake_case)]
impl<E: Environment + ?Sized> Emitter for SteppedMachine<'_, E> {
    /// The unit, because a stepped guest selects no instruction.
    type Emit = ();

    /// The PolyASM register set, which is the file a stepped guest holds.
    const REGISTERS: usize = REGISTER_SET_WIDTH;

    ::polyasm_format::opcode_registry!(stepped_rows);

    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        bail!(
            Unsupported,
            "a stepped guest runs record {record} where it stands and opens \
             no emission"
        )
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        bail!(Unsupported, "a stepped guest closes no emission")
    }

    #[inline]
    fn select(
        &self,
        _selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        bail!(Unsupported, "a stepped guest selects no instruction")
    }

    #[inline]
    fn finish(&self, _finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        bail!(Unsupported, "a stepped guest writes no byte")
    }

    #[inline]
    fn emit_label(&mut self, _labeled: Labeled) -> Result<()> {
        bail!(Unsupported, "a stepped guest marks no label")
    }

    #[inline]
    fn emit_call_foreign(&mut self, _called: Called) -> Result<()> {
        bail!(Unsupported, "a stepped guest spells no foreign call")
    }

    #[inline]
    fn emit_trap(&mut self, _trapped: Trapped) -> Result<()> {
        bail!(Unsupported, "a stepped guest spells no trap")
    }
}

impl<P, E> Machine<P> for SteppedMachine<'_, E>
where
    P: Program + ?Sized,
    E: Environment + ?Sized,
{
    /// No emits, which is what a machine that selects nothing produces.
    #[inline]
    fn upper_bound(&self, _bounding: Bounding<'_, P>) -> usize {
        0
    }
}
