use core::fmt;
use ::wasm_direct_core::primitive::{Primitive};

/// A compiler error category.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    AlwaysViolation,
    ArithmeticOverflow,
    DuplicateDefinition,
    EmptyModule,
    GlobalPlacementLimit,
    InvalidControlFlow,
    InvalidEntry,
    InvalidImmediate,
    InvalidMemory,
    InvalidProperty,
    InvalidRegister,
    InvalidSignature,
    MissingMachineClock,
    MissingTargetCost,
    NativeCompilation,
    NativeRelocation,
    OpenEbpfRegion,
    TargetIneligible,
    UnmodeledGlobalConstraint,
    UnsupportedArchitecture,
    UnsupportedEbpfAbiType,
    UnsupportedEbpfArity,
    UnsupportedOpcode,
    /// The graph lane has no representation for a PolyASM value type.
    ///
    /// PolyASM carries vector types the graph IR is scalar-only over, so a
    /// guest naming one is refused by name here rather than silently becoming
    /// a scalar of some other width.
    UnsupportedValueType,
}

/// A location-aware compiler error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    function: Option<u32>,
    block: Option<u32>,
    instruction: Option<u32>,
}

impl Error {
    /// Creates an error without a source location.
    #[inline]
    pub const fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            function: None,
            block: None,
            instruction: None,
        }
    }

    /// Attaches a function index.
    #[inline]
    pub const fn at_function(mut self, function: u32) -> Self {
        self.function = Some(function);
        self
    }

    /// Attaches a basic-block index.
    #[inline]
    pub const fn at_block(mut self, block: u32) -> Self {
        self.block = Some(block);
        self
    }

    /// Attaches an instruction index.
    #[inline]
    pub const fn at_instruction(mut self, instruction: u32) -> Self {
        self.instruction = Some(instruction);
        self
    }

    /// Attaches a function index counted by a walk rather than named by the IR.
    ///
    /// A walk counts in [`usize`] while a diagnostic names a function in
    /// [`u32`], and a position the narrower width cannot name is better
    /// reported as no position than as the wrong one, which is what the
    /// `Option` field already says.
    #[inline]
    pub const fn at_function_index(mut self, function: usize) -> Self {
        self.function = u32::try_from_usize(function);
        self
    }

    /// Attaches a basic-block index counted by a walk rather than named by the
    /// IR. See [`Self::at_function_index`] for why it may answer none.
    #[inline]
    pub const fn at_block_index(mut self, block: usize) -> Self {
        self.block = u32::try_from_usize(block);
        self
    }

    /// Attaches an instruction index counted by a walk rather than named by
    /// the IR. See [`Self::at_function_index`] for why it may answer none.
    #[inline]
    pub const fn at_instruction_index(mut self, instruction: usize) -> Self {
        self.instruction = u32::try_from_usize(instruction);
        self
    }

    /// Returns the basic-block index, if available.
    #[inline]
    pub const fn block(&self) -> Option<u32> {
        self.block
    }

    /// Returns the function index, if available.
    #[inline]
    pub const fn function(&self) -> Option<u32> {
        self.function
    }

    /// Returns the instruction index, if available.
    #[inline]
    pub const fn instruction(&self) -> Option<u32> {
        self.instruction
    }

    /// Returns the error category.
    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl ::core::error::Error for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.kind == ErrorKind::AlwaysViolation {
            f.write_str("PolyASM `Always` proof obligation was not satisfied")?;
        } else {
            write!(f, "PolyASM compiler error: {:?}", self.kind)?;
        }
        if let Some(function) = self.function {
            write!(f, " in function {function}")?;
        }
        if let Some(block) = self.block {
            write!(f, ", block {block}")?;
        }
        if let Some(instruction) = self.instruction {
            write!(f, ", instruction {instruction}")?;
        }
        Ok(())
    }
}

/// A compiler result.
pub type Result<T> = ::core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use crate::error::{Error, ErrorKind};

    #[test]
    fn preserves_location() {
        let error = Error::new(ErrorKind::UnsupportedOpcode)
            .at_function(3)
            .at_block(2)
            .at_instruction(1);
        assert_eq!(error.function(), Some(3));
        assert_eq!(error.block(), Some(2));
        assert_eq!(error.instruction(), Some(1));
    }

    #[test]
    fn global_optimizer_fail_closed_categories_are_explicit() {
        assert!(
            Error::new(ErrorKind::GlobalPlacementLimit)
                .to_string()
                .contains("GlobalPlacementLimit")
        );
        assert!(
            Error::new(ErrorKind::UnmodeledGlobalConstraint)
                .to_string()
                .contains("UnmodeledGlobalConstraint")
        );
    }
}
