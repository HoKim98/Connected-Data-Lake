use core::{fmt, panic::Location};

use crate::portable::site::Site;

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
}

/// A location-aware PolyASM execution error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Error {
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
/// The core error records only a category, so this is the one place the
/// function and instruction are dropped; every boundary that reports a
/// PolyASM failure to `wasm-direct-core` agrees on the category here.
impl From<Error> for ::wasm_direct_core::error::Error {
    fn from(error: Error) -> Self {
        use ::wasm_direct_core::error::ErrorKind as CoreErrorKind;

        let category = match error.kind() {
            ErrorKind::MemoryUnavailable => CoreErrorKind::OutOfMemory,
            ErrorKind::MemoryReadOnly => CoreErrorKind::PermissionDenied,
            ErrorKind::LaneUnavailable
            | ErrorKind::UnsupportedInstruction
            | ErrorKind::UnsupportedSyscall => CoreErrorKind::Unsupported,
            ErrorKind::CallDepthExceeded
            | ErrorKind::DivisionByZero
            | ErrorKind::InvalidArgument
            | ErrorKind::InvalidModule
            | ErrorKind::InvalidWasm
            | ErrorKind::KernelLoaderInfrastructure
            | ErrorKind::KernelVerifierRejected
            | ErrorKind::MemoryOutOfBounds
            | ErrorKind::MissingDemandBounds
            | ErrorKind::NumericOverflow
            | ErrorKind::OpenEbpfRegion
            | ErrorKind::TerminationPending
            | ErrorKind::Trap
            | ErrorKind::UnsupportedEbpfAbiType
            | ErrorKind::UnsupportedEbpfArity => CoreErrorKind::InvalidData,
        };

        Self::from_kind(category)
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
