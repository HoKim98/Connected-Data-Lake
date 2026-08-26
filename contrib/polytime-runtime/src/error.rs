use core::fmt;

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
    FuelExhausted,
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
    function: u32,
    kind: ErrorKind,
    pc: u32,
}

impl Error {
    /// Creates a new execution error.
    #[inline]
    pub const fn new(kind: ErrorKind, function: u32, pc: u32) -> Self {
        Self { function, kind, pc }
    }

    /// Returns the failing function index.
    #[inline]
    pub const fn function(&self) -> u32 {
        self.function
    }

    /// Returns the error category.
    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the failing instruction index.
    #[inline]
    pub const fn pc(&self) -> u32 {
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
            ErrorKind::FuelExhausted => CoreErrorKind::TimedOut,
            ErrorKind::LaneUnavailable
            | ErrorKind::UnsupportedInstruction
            | ErrorKind::UnsupportedSyscall => CoreErrorKind::Unsupported,
            _ => CoreErrorKind::InvalidData,
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolyASM {:?} in function {} at instruction {}",
            self.kind, self.function, self.pc
        )
    }
}

/// A PolyASM execution result.
pub type Result<T> = ::core::result::Result<T, Error>;
