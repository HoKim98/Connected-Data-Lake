use core::fmt;

/// A PolyASM execution failure category.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    CallDepthExceeded,
    DivisionByZero,
    FuelExhausted,
    InvalidArgument,
    InvalidModule,
    InvalidWasm,
    KernelLoaderInfrastructure,
    KernelVerifierRejected,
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

impl core::error::Error for Error {}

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
pub type Result<T> = core::result::Result<T, Error>;
