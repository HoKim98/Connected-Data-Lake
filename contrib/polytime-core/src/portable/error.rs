use core::{fmt, panic::Location};

use crate::portable::{container::ContainerRefusal, site::Site};

/// A PolyASM execution failure category.
///
/// The discriminants are explicit because the compiled lane carries a refusal
/// back from its host shim as one number: a kind whose value moved would be
/// reported as a different kind entirely.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorKind {
    CallDepthExceeded,
    DivisionByZero,
    InvalidArgument,
    InvalidModule,
    InvalidWasm,
    KernelLoaderInfrastructure,
    KernelVerifierRejected,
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
    /// Which of the container pass's refusals answered and what it had read,
    /// and nothing where the failure did not come from that pass.
    ///
    /// A category and a coordinate say what failed and where in the guest.
    /// They say nothing of *why a reader turned the bytes down*, and the
    /// container pass reads two candidate layouts, so its category alone left
    /// a reader unable to tell a rejected layout from one nothing had
    /// consulted. This is that half, and it is a closed name per refusal so a
    /// refusal that gains a cause cannot be given a number instead.
    container: Option<ContainerRefusal>,
    /// The body the failure belongs to, and nothing when it belongs to the
    /// module rather than to a body.
    function: Option<u32>,
    /// The category the failure falls in.
    kind: ErrorKind,
    /// The instruction the failure belongs to, and nothing when it belongs to
    /// a whole body.
    pc: Option<u32>,
    /// The place in this tree that refuses, and nothing where a refusal
    /// records none.
    ///
    /// A category and a record name what failed and where in the guest. They
    /// leave open which of the many refusals of one pass answered, and a pass
    /// that refuses in seventeen places reports all seventeen alike. This is
    /// the half a reader needs to tell them apart, and it is a source
    /// coordinate and never an invented tag, so every refusal carries one for
    /// free and none of them can be given the wrong one.
    origin: Option<&'static Location<'static>>,
}

/// Whichever of the two places a failure is known at.
///
/// `function` and `pc` stood as two neighbouring `Option<u32>` parameters.
/// Nothing separates them but their position, so a call that exchanged them
/// reported an instruction as the body it sits in and the body as the
/// instruction, and every reader downstream of it read a coordinate that
/// verifies against nothing.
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
/// The category and the body stood as two parameters. A caller writing them
/// the other way round is caught here only because the two types differ
/// today; a category that ever became a number would make the pair silent.
/// Named fields do not depend on that accident.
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
    /// Linking and placement fail for a whole body (an alignment that will not
    /// fit, a relocation that names nothing), and there is no instruction to
    /// point at. The absent instruction is absent in the type, so no reader has
    /// to know which number stands for it.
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
    /// A header that disagrees with its own image, a section that is not
    /// there, an allocation that failed: none of these is about a particular
    /// body. Both halves are absent.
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
    /// The three constructors above are the shapes a caller usually holds.
    /// This is the one for a caller that carries both halves as
    /// `Option`s: taking them apart to pick a constructor and putting them
    /// back together is where a wrong pairing gets written.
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

    /// Returns this failure with the place that refused recorded on it.
    ///
    /// A caller that refuses in one of many places passes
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
    /// The container pass consults two candidate payload layouts and refuses
    /// when neither answers. Which of them was rejected, which was never
    /// consulted, and what each reader said are what a producer is fixed by,
    /// and the category alone carries none of it.
    #[inline]
    pub const fn from_container(self, refusal: ContainerRefusal) -> Self {
        Self {
            container: Some(refusal),
            ..self
        }
    }

    /// Returns what the container pass had read when it refused, and nothing
    /// where the failure did not come from that pass.
    #[inline]
    pub const fn container(&self) -> Option<ContainerRefusal> {
        self.container
    }

    /// Returns the failing function index, and nothing when the failure
    /// belongs to the module rather than to a body.
    #[inline]
    pub const fn function(&self) -> Option<u32> {
        self.function
    }

    /// Returns the place in this tree that refused, and nothing where the
    /// refusal recorded none.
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
/// The core error records only a category, so this is where the function, the
/// instruction, the container refusal and the origin stop being values a
/// caller can read. That is exactly why every arm states the whole sentence
/// on its way through: the category is what the caller branches on and the
/// sentence is what a reader is fixed by, and a boundary that keeps only the
/// first throws the second away with nothing to show for it.
///
/// The categories are as many as the core vocabulary has words for. Fifteen
/// of these twenty once arrived as `InvalidData`, so a lane that was missing,
/// a divisor that was zero, a region still held open and a run that had been
/// asked to stop were one value by the time a caller read them, and no caller
/// could act differently on any of them. Each arm now answers the core word
/// that says what a caller can do about it, and the arms that still share one
/// are the ones the core vocabulary genuinely does not separate.
impl From<Error> for ::wasm_direct_core::error::Error {
    fn from(error: Error) -> Self {
        match error.kind() {
            ErrorKind::CallDepthExceeded | ErrorKind::MemoryUnavailable => {
                refused!(OutOfMemory, "a PolyASM budget ran out: {error}")
            }
            ErrorKind::DivisionByZero
            | ErrorKind::InvalidArgument
            | ErrorKind::MemoryOutOfBounds
            | ErrorKind::MissingDemandBounds
            | ErrorKind::NumericOverflow => refused!(
                InvalidInput,
                "a value the PolyASM run was handed is wrong: {error}"
            ),
            ErrorKind::InvalidModule | ErrorKind::InvalidWasm => {
                refused!(InvalidData, "a PolyASM image is malformed: {error}")
            }
            ErrorKind::KernelLoaderInfrastructure => refused!(
                Other,
                "the machinery that loads a PolyASM image failed: {error}"
            ),
            ErrorKind::UnownedPublication => refused!(
                PermissionDenied,
                "a PolyASM image publishes a record outside its work table \
                 and wasm-direct-core: {error}"
            ),
            ErrorKind::KernelVerifierRejected | ErrorKind::MemoryReadOnly => {
                refused!(
                    PermissionDenied,
                    "an authority refused a PolyASM access: {error}"
                )
            }
            ErrorKind::LaneUnavailable
            | ErrorKind::UnsupportedEbpfAbiType
            | ErrorKind::UnsupportedEbpfArity
            | ErrorKind::UnsupportedInstruction
            | ErrorKind::UnsupportedSyscall => refused!(
                Unsupported,
                "this host cannot run what the PolyASM image asks for: {error}"
            ),
            ErrorKind::OpenEbpfRegion => refused!(
                ResourceBusy,
                "a PolyASM region is still held open: {error}"
            ),
            ErrorKind::TerminationPending | ErrorKind::Trap => refused!(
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
        if let Some(refusal) = self.container {
            write!(f, ", because {refusal}")?;
        }
        match self.origin {
            None => Ok(()),
            Some(origin) => {
                write!(f, ", refused at {}:{}", origin.file(), origin.line())
            }
        }
    }
}

/// A PolyASM execution result.
pub type Result<T> = ::core::result::Result<T, Error>;
