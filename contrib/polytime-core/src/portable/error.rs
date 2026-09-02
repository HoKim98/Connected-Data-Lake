use core::fmt;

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
}

impl Error {
    /// Creates a failure that belongs to one function and to no instruction.
    ///
    /// Linking and placement fail for a whole body (an alignment that will not
    /// fit, a relocation that names nothing), and there is no instruction to
    /// point at. The absent instruction is absent in the type, so no reader has
    /// to know which number stands for it.
    #[inline]
    pub const fn in_function(kind: ErrorKind, function: u32) -> Self {
        Self {
            function: Some(function),
            kind,
            pc: None,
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
        }
    }

    /// Creates a failure at whichever of the two places is known.
    ///
    /// The three constructors above are the shapes a caller usually holds.
    /// This is the one for a caller that already carries both halves as
    /// `Option`s: taking them apart to pick a constructor and putting them
    /// back together is where a wrong pairing gets written.
    #[inline]
    pub const fn at(
        kind: ErrorKind,
        function: Option<u32>,
        pc: Option<u32>,
    ) -> Self {
        Self { function, kind, pc }
    }

    /// Creates a failure at the place a machine is executing for.
    ///
    /// A machine that carries a [`Site`] holds both halves already paired, so
    /// this is the constructor it reaches for. Two loose `u32`s of the same
    /// type accept a swapped argument list without complaint, and the site
    /// fixes their order in the type.
    #[inline]
    pub const fn at_site(kind: ErrorKind, site: Site) -> Self {
        Self {
            function: Some(site.function()),
            kind,
            pc: Some(site.pc()),
        }
    }

    /// Creates a failure at a place that a host-originated access leaves
    /// absent.
    ///
    /// Runtime allocation and the stepped switch loop reach guest memory on
    /// their own behalf, and no guest instruction answers for the access.
    /// They pass `None`, and the failure names the module.
    #[inline]
    pub const fn in_site(kind: ErrorKind, site: Option<Site>) -> Self {
        match site {
            Some(site) => Self::at_site(kind, site),
            None => Self::in_module(kind),
        }
    }

    /// Returns the failing function index, and nothing when the failure
    /// belongs to the module rather than to a body.
    #[inline]
    pub const fn function(&self) -> Option<u32> {
        self.function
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

        Self::from_kind(match error.kind() {
            ErrorKind::MemoryUnavailable => CoreErrorKind::OutOfMemory,
            ErrorKind::MemoryReadOnly => CoreErrorKind::PermissionDenied,
            ErrorKind::LaneUnavailable
            | ErrorKind::UnsupportedInstruction
            | ErrorKind::UnsupportedSyscall => CoreErrorKind::Unsupported,
            _ => CoreErrorKind::InvalidData,
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.function, self.pc) {
            (None, _) => {
                write!(f, "PolyASM {:?} in this module", self.kind)
            }
            (Some(function), None) => {
                write!(f, "PolyASM {:?} in function {function}", self.kind)
            }
            (Some(function), Some(pc)) => write!(
                f,
                "PolyASM {:?} in function {function} at instruction {pc}",
                self.kind
            ),
        }
    }
}

/// A PolyASM execution result.
pub type Result<T> = ::core::result::Result<T, Error>;
