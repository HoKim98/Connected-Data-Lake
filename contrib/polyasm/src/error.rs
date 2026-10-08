//! Failures of PolyASM module decoding, encoding and structural checks.

use core::fmt;

/// A PolyASM validation or decoding failure category.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Two functions share one name.
    DuplicateFunction,
    /// A branch lands outside its function.
    InvalidBranch,
    /// A call names a function the module leaves undefined.
    InvalidCall,
    /// Debug metadata names a scope, range or place the function leaves
    /// undefined.
    InvalidDebugInfo,
    /// The entry names a function the module leaves undefined.
    InvalidEntry,
    /// A hint names an instruction range the function leaves undefined.
    InvalidHint,
    /// An instruction spells its operands in a non-canonical form.
    InvalidInstruction,
    /// The magic bytes name another format.
    InvalidMagic,
    /// The module declares an empty linear memory.
    InvalidMemory,
    /// A compiler property stays unsettled for the code it names.
    InvalidProof,
    /// An operand names a register the function leaves undeclared.
    InvalidRegister,
    /// A section holds bytes its kind leaves undefined.
    InvalidSection,
    /// A source record names a language or a span the format leaves undefined.
    InvalidSource,
    /// An operand carries a type the instruction leaves undefined.
    InvalidType,
    /// A count or a length exceeds the field that carries it.
    LimitExceeded,
    /// Bytes follow the last structure the module declares.
    TrailingData,
    /// The module ends inside a structure it declares.
    UnexpectedEnd,
    /// An instruction names an opcode this build leaves undefined.
    UnsupportedInstruction,
}

/// Where one instruction-level failure happened, and what it was.
///
/// A struct and not three parameters because two of the three are a `u32`:
/// the function's ordinal and the instruction's sat side by side, they
/// accepted each other's value, and the error that resulted named a real
/// function and a real instruction and the wrong pair of them. Named fields
/// make that swap a different sentence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Site {
    /// What kind of failure this is.
    pub kind: ErrorKind,

    /// The ordinal of the function it happened in.
    pub function: u32,

    /// The ordinal of the instruction within that function.
    pub instruction: u32,
}

/// A location-aware PolyASM bytecode error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Error {
    function: Option<u32>,
    instruction: Option<u32>,
    kind: ErrorKind,
    offset: Option<u32>,
}

impl Error {
    /// Creates a decoding error at `offset`.
    #[inline]
    pub const fn at_offset(kind: ErrorKind, offset: u32) -> Self {
        Self {
            function: None,
            instruction: None,
            kind,
            offset: Some(offset),
        }
    }

    /// Creates an instruction-level verification error.
    #[inline]
    pub const fn instruction(site: Site) -> Self {
        let Site {
            kind,
            function,
            instruction,
        } = site;
        Self {
            function: Some(function),
            instruction: Some(instruction),
            kind,
            offset: None,
        }
    }

    /// Creates a module-level error.
    #[inline]
    pub const fn module(kind: ErrorKind) -> Self {
        Self {
            function: None,
            instruction: None,
            kind,
            offset: None,
        }
    }

    /// Returns the function index, when known.
    #[inline]
    pub const fn function(&self) -> Option<u32> {
        self.function
    }

    /// Returns the instruction index, when known.
    #[inline]
    pub const fn instruction_index(&self) -> Option<u32> {
        self.instruction
    }

    /// Returns the error category.
    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the byte offset, when known.
    #[inline]
    pub const fn offset(&self) -> Option<u32> {
        self.offset
    }
}

impl ::core::error::Error for Error {}

impl fmt::Display for Error {
    /// Prints the kind, then whichever coordinates are known.
    ///
    /// Each coordinate is optional and printed only when present, because a
    /// module level failure has no instruction to name and printing a
    /// placeholder would read as instruction zero. The order is widening
    /// (function, instruction, byte), so a reader narrows down the location as
    /// the line goes on.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PolyASM {:?}", self.kind)?;
        if let Some(function) = self.function {
            write!(f, " in function {function}")?;
        }
        if let Some(instruction) = self.instruction {
            write!(f, " at instruction {instruction}")?;
        }
        if let Some(offset) = self.offset {
            write!(f, " at byte {offset}")?;
        }
        Ok(())
    }
}

impl From<::polyasm_format::Error> for Error {
    /// Folds a wire-format failure into this crate's error kinds.
    ///
    /// The mapping is many-to-one in places (a bad header and a bad section
    /// both become `InvalidSection`), because a caller of this crate acts on
    /// the kind and cannot do anything different about the two. The conversion
    /// exists so that `?` works across the boundary without every call site
    /// restating it.
    fn from(error: ::polyasm_format::Error) -> Self {
        use polyasm_format::ErrorKind as WireErrorKind;

        let kind = match error.kind() {
            WireErrorKind::InvalidEntry => ErrorKind::InvalidEntry,
            WireErrorKind::InvalidHeader | WireErrorKind::InvalidSection => {
                ErrorKind::InvalidSection
            }
            WireErrorKind::InvalidMagic => ErrorKind::InvalidMagic,
            WireErrorKind::InvalidType => ErrorKind::InvalidType,
            WireErrorKind::LimitExceeded => ErrorKind::LimitExceeded,
            WireErrorKind::TrailingData => ErrorKind::TrailingData,
            WireErrorKind::UnexpectedEnd => ErrorKind::UnexpectedEnd,
        };
        match error.offset() {
            Some(offset) => Self::at_offset(kind, offset),
            None => Self::module(kind),
        }
    }
}
