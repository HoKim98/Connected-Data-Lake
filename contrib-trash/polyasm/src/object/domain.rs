//! The relocatable semantic graph one object carries beside its Pulley
//! records.
//!
//! The graph is the compiler's portable description of every scalar body it
//! reads, and the final link closes it into the domain records of the
//! `.poly` container. Its registers, value types, scopes, hints, sources and
//! debug records are [`polyasm`]'s own; what stays relocatable here is the
//! instruction stream, whose calls and data addresses still name symbols
//! through [`Fragment::index_names`], and the compiler-private closure
//! attestation the final link consumes.

pub mod capability;
pub mod signature;

pub use crate::{
    AlwaysScope, AlwaysScopeKind, DebugLocation, DebugProjection, DebugRange,
    DebugScope, DebugVariable, Hint, HintKind, Register, Source,
    SourceLanguage, ValueType,
};
use alloc::{string::String, vec::Vec};
use polyasm_format::{ir::Request, stable_enum};

pub use crate::consts::object::domain::OFFLOAD_CALL_HINT_TAG;

stable_enum! {
    /// One relocatable semantic opcode.
    ///
    /// Every tag is the public PolyASM opcode of the same name, and
    /// `DataAddress` is the compiler-private symbolic data address: the final
    /// link rewrites every one into a public `Const` holding a guest
    /// linear-memory offset.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Opcode: u8 {
        Const = 0x01,
        Move = 0x02,
        Neg = 0x03,
        Not = 0x04,
        ReinterpretLittle = 0x05,
        ReinterpretBig = 0x06,
        Add = 0x10,
        And = 0x11,
        Div = 0x12,
        Mul = 0x13,
        Or = 0x14,
        Rem = 0x15,
        ShiftLeft = 0x16,
        ShiftRight = 0x17,
        Sub = 0x18,
        Xor = 0x19,
        CompareEq = 0x20,
        CompareGe = 0x21,
        CompareGt = 0x22,
        CompareLe = 0x23,
        CompareLt = 0x24,
        CompareNe = 0x25,
        LoadLittle = 0x30,
        DataAddress = 0x36,
        Branch = 0x40,
        BranchIf = 0x41,
        Call = 0x42,
        Return = 0x43,
        Trap = 0x45,
        PortableFallback = 0x46,
        VectorSplat8 = 0x60,
        VectorLoad = 0x61,
        VectorStore = 0x62,
        VectorCompareEq8 = 0x63,
        VectorAnd = 0x64,
        VectorOr = 0x65,
        VectorBitmask8 = 0x66,
    }
    from_byte(u8), "Decodes one relocatable semantic opcode.",
    to_byte() -> u8, "Encodes this relocatable semantic opcode."
}

/// One relocatable semantic instruction.
///
/// The public [`polyasm::Instruction`] with the relocatable [`Opcode`]: a
/// call's immediate and a data address name entries of
/// [`Fragment::index_names`] until the final link resolves them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    /// Which operation this is.
    pub opcode: Opcode,
    /// The type every register operand is read at.
    pub ty: ValueType,
    /// The register written, where one is.
    pub dst: Option<Register>,
    /// The first register read, where one is.
    pub src0: Option<Register>,
    /// The second register read, where one is.
    pub src1: Option<Register>,
    /// The immediate the instruction carries.
    pub immediate: i64,
}

impl Instruction {
    /// One two-operand operation.
    pub fn binary(
        opcode: Opcode,
        ty: ValueType,
        dst: Register,
        lhs: Register,
        rhs: Register,
    ) -> Self {
        Self::new(opcode, ty, Some(dst), Some(lhs), Some(rhs), 0)
    }

    /// One unconditional branch to a pc of the same body.
    pub fn branch(target: u32) -> Self {
        Self::new(
            Opcode::Branch,
            ValueType::I32,
            None,
            None,
            None,
            i64::from(target),
        )
    }

    /// One branch taken where `condition` holds.
    pub fn branch_if(condition: Register, target: u32) -> Self {
        Self::new(
            Opcode::BranchIf,
            ValueType::I32,
            None,
            Some(condition),
            None,
            i64::from(target),
        )
    }

    /// One call to a function this graph names.
    ///
    /// Only the first argument register is carried. How many arguments follow
    /// it is the callee's declared parameter list, stated once by the callee:
    /// the third register slot of a `.poly` `Call` stays empty, and the
    /// arguments of this constructor carry zero counts.
    pub fn call(
        ty: ValueType,
        dst: Option<Register>,
        first_arg: Option<Register>,
        function: u32,
    ) -> Self {
        Self::new(Opcode::Call, ty, dst, first_arg, None, i64::from(function))
    }

    /// One constant.
    pub fn constant(ty: ValueType, dst: Register, immediate: i64) -> Self {
        Self::new(Opcode::Const, ty, Some(dst), None, None, immediate)
    }

    /// One symbolic data address: the entry `symbol` of
    /// [`Fragment::index_names`] plus `offset`.
    pub fn data_address(
        ty: ValueType,
        dst: Register,
        symbol: u32,
        offset: u32,
    ) -> Self {
        let reference = (u64::from(symbol) << 32) | u64::from(offset);
        Self::new(
            Opcode::DataAddress,
            ty,
            Some(dst),
            None,
            None,
            reference.cast_signed(),
        )
    }

    /// One little-endian load from a guest address.
    pub fn load_little(
        ty: ValueType,
        dst: Register,
        address: Register,
    ) -> Self {
        Self::new(Opcode::LoadLittle, ty, Some(dst), Some(address), None, 0)
    }

    /// The opaque fallback to a function's own interchange record.
    pub fn portable_fallback(function: u32) -> Self {
        Self::new(
            Opcode::PortableFallback,
            ValueType::I32,
            None,
            None,
            None,
            i64::from(function),
        )
    }

    /// One bit-reinterpretation in an explicit byte order.
    pub fn reinterpret(
        big_endian: bool,
        ty: ValueType,
        dst: Register,
        source: Register,
    ) -> Self {
        Self::new(
            if big_endian {
                Opcode::ReinterpretBig
            } else {
                Opcode::ReinterpretLittle
            },
            ty,
            Some(dst),
            Some(source),
            None,
            0,
        )
    }

    /// One return of a value.
    pub fn return_(ty: ValueType, source: Register) -> Self {
        Self::new(Opcode::Return, ty, None, Some(source), None, 0)
    }

    /// One return of the unit value.
    pub fn return_void() -> Self {
        Self::new(Opcode::Return, ValueType::I32, None, None, None, 0)
    }

    /// One trap.
    pub fn trap() -> Self {
        Self::new(Opcode::Trap, ValueType::I32, None, None, None, 0)
    }

    /// One one-operand operation.
    pub fn unary(
        opcode: Opcode,
        ty: ValueType,
        dst: Register,
        source: Register,
    ) -> Self {
        Self::new(opcode, ty, Some(dst), Some(source), None, 0)
    }

    fn new(
        opcode: Opcode,
        ty: ValueType,
        dst: Option<Register>,
        src0: Option<Register>,
        src1: Option<Register>,
        immediate: i64,
    ) -> Self {
        Self {
            opcode,
            ty,
            dst,
            src0,
            src1,
            immediate,
        }
    }
}

/// How a zero-argument closure's unit environment reaches the interchange
/// signature.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum ClosureEnvironment {
    /// The empty environment attestation.
    #[default]
    None,
    /// The exact unit environment of a zero-argument closure is absent from
    /// the interchange signature.
    Elided,
    /// The exact unit environment of a zero-argument closure is represented
    /// by one compiler-synthetic target-width interchange parameter. Final
    /// linkage proves that the corresponding register is unread before
    /// granting capability.
    Retained,
}

/// One relocatable semantic function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// The property reports for the function and its statements.
    pub always_scopes: Vec<AlwaysScope>,
    /// The instruction stream.
    pub code: Vec<Instruction>,
    /// The caller-owned compiler hints.
    pub hints: Vec<Hint>,
    /// The compiler-authored lexical source scopes.
    pub debug_scopes: Vec<DebugScope>,
    /// The compiler-authored lexical variable bindings.
    pub debug_variables: Vec<DebugVariable>,
    /// The instruction-to-source mappings.
    pub locations: Vec<DebugLocation>,
    /// The symbol the function is linked under.
    pub name: String,
    /// The parameter types.
    pub params: Vec<ValueType>,
    /// The virtual-register types.
    pub registers: Vec<ValueType>,
    /// The result type, where the function answers one.
    pub result: Option<ValueType>,
    /// The source the function was read from, by index.
    pub source: Option<u32>,
    /// Compiler-private attestation for the signature-specific representation
    /// of an exact unit environment. Final linkage checks and consumes it;
    /// the public ABI leaves it out.
    pub closure_environment: ClosureEnvironment,
}

/// A relocatable semantic graph.
///
/// Call targets and compiler-private symbolic data addresses index
/// `index_names`, and they gain executable authority at final linkage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    /// The marked direct calls the final link places requests on.
    pub call_requests: Vec<CallRequest>,
    /// The semantic functions.
    pub functions: Vec<Function>,
    /// The symbols a call or a data address names, by index.
    pub index_names: Vec<String>,
    /// The sources the functions were read from.
    pub sources: Vec<Source>,
}

/// A source marker's exact direct call within one caller.
///
/// The offset is the original interchange relocation byte offset, before
/// executable framing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallRequest {
    /// The calling function's symbol.
    pub caller: String,
    /// The called function's symbol.
    pub callee: String,
    /// The relocation offset of the call in the caller's buffer.
    pub offset: u32,
    /// The request the marker made.
    pub request: Request,
}
