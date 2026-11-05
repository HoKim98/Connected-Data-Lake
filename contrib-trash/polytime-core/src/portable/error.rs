use ::wasm_direct_core::error::error;
use core::{fmt, panic::Location};

use crate::portable::{container::ContainerReason, site::Site};

/// A PolyASM execution failure category.
///
/// The representation is `u8` and the order fixes each discriminant, because
/// the compiled lane carries a stop back from its host shim as one number: a
/// kind whose position moves reads as a different kind entirely.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorKind {
    CallDepthExceeded,
    DivisionByZero,
    InvalidArgument,
    InvalidModule,
    InvalidWasm,
    KernelLoaderInfrastructure,
    KernelRejected,
    LaneUnavailable,
    MemoryOutOfBounds,
    MemoryReadOnly,
    MemoryUnavailable,
    MissingDemandBounds,
    NumericOverflow,
    OpenEbpfRegion,
    TerminationPending,
    Trap,
    UnsupportedEbpfAbiType,
    UnsupportedEbpfArity,
    UnsupportedInstruction,
    UnsupportedSyscall,
    /// The image publishes a record under the guest namespace that neither
    /// its work table nor wasm-direct-core owns. It stands last so every
    /// kind above keeps the number the compiled lane carries it as.
    UnownedPublication,
}

/// A location-aware PolyASM execution error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// Which of the container pass's stops answered and what it had read,
    /// and nothing where the failure comes from another pass.
    ///
    /// A category and a coordinate say what failed and where in the guest;
    /// this half says *why a reader turned the bytes down*. The container
    /// pass reads two candidate layouts, and this half tells a rejected
    /// layout from a skipped one. It is a closed name per stop, so a stop
    /// that gains a cause gains a variant.
    container: Option<ContainerReason>,
    /// The body the failure belongs to, and nothing when it belongs to the
    /// module rather than to a body.
    function: Option<u32>,
    /// The category the failure falls in.
    kind: ErrorKind,
    /// The instruction the failure belongs to, and nothing when it belongs to
    /// a whole body.
    pc: Option<u32>,
    /// The place in this tree that stops, and nothing where a stop
    /// records none.
    ///
    /// A category and a record name what failed and where in the guest. This
    /// half names which of the many stops of one pass answered, so a pass
    /// that stops in seventeen places reports seventeen distinct places. It
    /// is a source coordinate from [`Location::caller`] rather than an
    /// invented tag, so every stop carries the right one for free.
    origin: Option<&'static Location<'static>>,
}

/// Whichever of the two places a failure is known at.
///
/// `function` and `pc` are both `Option<u32>`, so named fields fix which is
/// which: a struct literal spells each name, and the instruction and the body
/// it sits in keep their places all the way to every reader.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct At {
    /// The body the failure belongs to, and nothing where it belongs to the
    /// module rather than to a body.
    pub function: Option<u32>,
    /// The category the failure falls in.
    pub kind: ErrorKind,
    /// The instruction the failure belongs to, and nothing where it belongs
    /// to a whole body.
    pub pc: Option<u32>,
}

/// One failure that belongs to a whole body.
///
/// Named fields keep the category and the body apart by name, independent of
/// whether their two types differ.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InFunction {
    /// The body the failure belongs to.
    pub function: u32,
    /// The category the failure falls in.
    pub kind: ErrorKind,
}

/// One failure at the place a machine is executing for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AtSite {
    /// The category the failure falls in.
    pub kind: ErrorKind,
    /// The body and instruction the failure belongs to.
    pub site: Site,
}

/// One failure at a place a host-originated access leaves absent.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InSite {
    /// The category the failure falls in.
    pub kind: ErrorKind,
    /// The body and instruction the failure belongs to, and nothing where no
    /// guest instruction answers for it.
    pub site: Option<Site>,
}

impl Error {
    /// Creates a failure that belongs to one function and to no instruction.
    ///
    /// Linking and placement fail for a whole body (an alignment the slot is
    /// too small for, a relocation that names nothing), so the instruction
    /// half is absent in the type and every reader matches `None` for it.
    #[inline]
    pub const fn in_function(at: InFunction) -> Self {
        let InFunction { function, kind } = at;
        Self {
            container: None,
            function: Some(function),
            kind,
            pc: None,
            origin: None,
        }
    }

    /// Creates a failure that belongs to the module and to no function.
    ///
    /// A header that disagrees with its own image, a missing section, a failed
    /// allocation: each of these concerns the module as a whole, so both
    /// halves are absent.
    #[inline]
    pub const fn in_module(kind: ErrorKind) -> Self {
        Self {
            container: None,
            function: None,
            kind,
            pc: None,
            origin: None,
        }
    }

    /// Creates a failure at whichever of the two places is known.
    ///
    /// The other constructors take the shapes a caller usually holds. This
    /// one takes both halves as `Option`s, for a caller that already carries
    /// them that way, so the pairing stays exactly as the caller holds it.
    #[inline]
    pub const fn at(at: At) -> Self {
        let At { function, kind, pc } = at;
        Self {
            container: None,
            function,
            kind,
            pc,
            origin: None,
        }
    }

    /// Creates a failure at the place a machine is executing for.
    ///
    /// A machine that carries a [`Site`] holds both halves paired, so
    /// this is the constructor it reaches for. Two loose `u32`s of the same
    /// type accept a swapped argument list without complaint, and the site
    /// fixes their order in the type.
    #[inline]
    pub const fn at_site(at: AtSite) -> Self {
        let AtSite { kind, site } = at;
        Self {
            container: None,
            function: Some(site.function),
            kind,
            pc: Some(site.pc),
            origin: None,
        }
    }

    /// Creates a failure at a place that a host-originated access leaves
    /// absent.
    ///
    /// Runtime allocation and the stepped switch loop reach guest memory on
    /// their own behalf, and no guest instruction answers for the access.
    /// They pass `None`, and the failure names the module.
    #[inline]
    pub const fn in_site(at: InSite) -> Self {
        let InSite { kind, site } = at;
        match site {
            Some(site) => Self::at_site(AtSite { kind, site }),
            None => Self::in_module(kind),
        }
    }

    /// Returns this failure with the place that stopped recorded on it.
    ///
    /// A caller that stops in one of many places passes
    /// [`Location::caller`] from a `#[track_caller]` helper, so the coordinate
    /// names the branch that answered rather than the helper every branch
    /// shares.
    #[inline]
    pub const fn from_origin(self, origin: &'static Location<'static>) -> Self {
        Self {
            origin: Some(origin),
            ..self
        }
    }

    /// Returns this failure with what the container pass had read recorded
    /// on it.
    ///
    /// The container pass consults two candidate payload layouts and stops
    /// when neither answers a table. Which layout a reader rejected, which one
    /// the decoder skipped, and what each reader said are what a producer
    /// fixes its output by, and this records all three beside the category.
    #[inline]
    pub const fn from_container(self, stop: ContainerReason) -> Self {
        Self {
            container: Some(stop),
            ..self
        }
    }

    /// Returns what the container pass had read when it stopped, and nothing
    /// where the failure comes from another pass.
    #[inline]
    pub const fn container(&self) -> Option<ContainerReason> {
        self.container
    }

    /// Returns the failing function index, and nothing when the failure
    /// belongs to the module rather than to a body.
    #[inline]
    pub const fn function(&self) -> Option<u32> {
        self.function
    }

    /// Returns the place in this tree that stopped, and nothing where the
    /// stop recorded none.
    #[inline]
    pub const fn origin(&self) -> Option<&'static Location<'static>> {
        self.origin
    }

    /// Returns the error category.
    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the failing instruction index, and nothing when the failure
    /// belongs to a whole body rather than to one of its instructions.
    #[inline]
    pub const fn pc(&self) -> Option<u32> {
        self.pc
    }
}

impl ::core::error::Error for Error {}

/// Converts a location-aware PolyASM failure into the common core failure.
///
/// The core error records a category and a sentence, so every arm writes the
/// whole failure (the function, the instruction, the container stop and the
/// origin) into the sentence on its way through: the category is what the
/// caller branches on and the sentence is what a reader fixes the fault by.
///
/// Each arm answers the core category that says what a caller does about the
/// failure: a budget that ran out, a wrong input, a malformed image, a failed
/// loader, a denied access, an unsupported request, a busy region or an
/// interrupted run. Arms share one category where the core vocabulary names
/// both with one word.
impl From<Error> for ::wasm_direct_core::error::Error {
    fn from(error: Error) -> Self {
        match error.kind() {
            ErrorKind::CallDepthExceeded | ErrorKind::MemoryUnavailable => {
                error!(OutOfMemory, "a PolyASM budget ran out: {error}")
            }
            ErrorKind::DivisionByZero
            | ErrorKind::InvalidArgument
            | ErrorKind::MemoryOutOfBounds
            | ErrorKind::MissingDemandBounds
            | ErrorKind::NumericOverflow => error!(
                InvalidInput,
                "a value the PolyASM run was handed is wrong: {error}"
            ),
            ErrorKind::InvalidModule | ErrorKind::InvalidWasm => {
                error!(InvalidData, "a PolyASM image is malformed: {error}")
            }
            ErrorKind::KernelLoaderInfrastructure => error!(
                Other,
                "the machinery that loads a PolyASM image failed: {error}"
            ),
            ErrorKind::UnownedPublication => error!(
                PermissionDenied,
                "a PolyASM image publishes a record outside its work table \
                 and wasm-direct-core: {error}"
            ),
            ErrorKind::KernelRejected | ErrorKind::MemoryReadOnly => {
                error!(
                    PermissionDenied,
                    "an authority stopped a PolyASM access: {error}"
                )
            }
            ErrorKind::LaneUnavailable
            | ErrorKind::UnsupportedEbpfAbiType
            | ErrorKind::UnsupportedEbpfArity
            | ErrorKind::UnsupportedInstruction
            | ErrorKind::UnsupportedSyscall => error!(
                Unsupported,
                "the PolyASM image asks for what this host lacks: {error}"
            ),
            ErrorKind::OpenEbpfRegion => error!(
                ResourceBusy,
                "a PolyASM region is still held open: {error}"
            ),
            ErrorKind::TerminationPending | ErrorKind::Trap => error!(
                Interrupted,
                "the PolyASM run stopped where it stood: {error}"
            ),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.function, self.pc) {
            (None, _) => write!(f, "PolyASM {:?} in this module", self.kind)?,
            (Some(record), None) => {
                write!(f, "PolyASM {:?} in record {record}", self.kind)?
            }
            (Some(function), Some(pc)) => write!(
                f,
                "PolyASM {:?} in function {function} at instruction {pc}",
                self.kind
            )?,
        }
        if let Some(stop) = self.container {
            write!(f, ", because {stop}")?;
        }
        match self.origin {
            None => Ok(()),
            Some(origin) => {
                write!(f, ", stopped at {}:{}", origin.file(), origin.line())
            }
        }
    }
}

/// A PolyASM execution result.
pub type Result<T> = ::core::result::Result<T, Error>;
