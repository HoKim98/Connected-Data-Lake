extern crate alloc;

use alloc::{boxed::Box, string::String, vec::Vec};
use ::wasm_direct_core::primitive::{ShortPrimitive};

pub use polyasm::ByteOrder;

/// A basic-block index.
pub type BlockId = u32;

/// A virtual-register index.
pub type Register = u16;

macro_rules! scalar_types {
    ($($variant:ident($native:ty): $width:literal, $signed:literal,
        $float:literal),+ $(,)?) => {
        /// A PolyASM scalar value type used by compiler analyses.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum ValueType {
            $($variant),+
        }

        impl ValueType {
            /// Returns whether the type is floating point.
            #[inline]
            pub const fn is_float(self) -> bool {
                match self {
                    $(Self::$variant => $float),+
                }
            }

            /// Returns the scalar width in bits.
            #[inline]
            pub const fn width(self) -> u8 {
                match self {
                    $(Self::$variant => $width),+
                }
            }

            /// Returns whether this is a signed integer or floating-point type.
            #[inline]
            pub const fn is_signed(self) -> bool {
                match self {
                    $(Self::$variant => $signed),+
                }
            }

            /// Returns whether `source` has the one permitted bitcast shape.
            #[inline]
            pub const fn reinterprets(self, source: Self) -> bool {
                matches!(
                    (source, self),
                    (Self::F32, Self::U32)
                        | (Self::U32, Self::F32)
                        | (Self::F64, Self::U64)
                        | (Self::U64, Self::F64)
                )
            }
        }

        /// A typed immediate value.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Immediate {
            $($variant($native)),+
        }

        impl Immediate {
            /// Classifies an integer divisor as zero and negative one.
            #[inline]
            pub(crate) const fn integer_divisor_flags(self) -> Option<(bool, bool)> {
                match self {
                    Self::I32(value) => Some((value == 0, value == -1)),
                    Self::I64(value) => Some((value == 0, value == -1)),
                    Self::U32(value) => Some((value == 0, false)),
                    Self::U64(value) => Some((value == 0, false)),
                    Self::F32(_) | Self::F64(_) => None,
                }
            }

            /// Returns the immediate value type.
            #[inline]
            pub const fn value_type(self) -> ValueType {
                match self {
                    $(Self::$variant(_) => ValueType::$variant),+
                }
            }
        }

        impl TryFrom<::polyasm::ValueType> for ValueType {
            type Error = crate::error::Error;

            /// Refuses any PolyASM type this scalar IR cannot represent.
            ///
            /// PolyASM has vector types and this enum does not, so the
            /// conversion is fallible: a total one would have to answer a
            /// scalar for `V128`, which is a confident wrong answer rather
            /// than a refusal.
            #[inline]
            fn try_from(
                value: ::polyasm::ValueType,
            ) -> crate::error::Result<Self> {
                match value {
                    $(::polyasm::ValueType::$variant => Ok(Self::$variant),)+
                    _ => Err(crate::error::Error::new(
                        crate::error::ErrorKind::UnsupportedValueType,
                    )),
                }
            }
        }
    };
}

scalar_types! {
    I32(i32): 32, true, false,
    I64(i64): 64, true, false,
    U32(u32): 32, false, false,
    U64(u64): 64, false, false,
    F32(u32): 32, true, true,
    F64(u64): 64, true, true,
}

/// An instruction operand.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    Register(Register),
    Immediate(Immediate),
}

/// A unary operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UnaryOperator {
    Not,
    Neg,
    Reinterpret(ByteOrder),
}

/// A binary operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BinaryOperator {
    Add,
    Sub,
    Mul,
    DivSigned,
    DivUnsigned,
    RemSigned,
    RemUnsigned,
    And,
    Or,
    Xor,
    ShiftLeft,
    ShiftRightSigned,
    ShiftRightUnsigned,
}

macro_rules! integer_division_operators {
    () => {
        $crate::graph::BinaryOperator::DivSigned
            | $crate::graph::BinaryOperator::DivUnsigned
            | $crate::graph::BinaryOperator::RemSigned
            | $crate::graph::BinaryOperator::RemUnsigned
    };
}

pub(crate) use integer_division_operators;

macro_rules! signed_integer_division_operators {
    () => {
        $crate::graph::BinaryOperator::DivSigned
            | $crate::graph::BinaryOperator::RemSigned
    };
}

pub(crate) use signed_integer_division_operators;

/// A comparison operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CompareOperator {
    Equal,
    NotEqual,
    LessSigned,
    LessUnsigned,
    LessOrEqualSigned,
    LessOrEqualUnsigned,
    GreaterSigned,
    GreaterUnsigned,
    GreaterOrEqualSigned,
    GreaterOrEqualUnsigned,
}

impl CompareOperator {
    /// Returns the relation symbol shared by source-like emitter dialects.
    #[inline]
    pub const fn relation_symbol(self) -> &'static str {
        match self {
            Self::Equal => "==",
            Self::NotEqual => "!=",
            Self::LessSigned | Self::LessUnsigned => "<",
            Self::LessOrEqualSigned | Self::LessOrEqualUnsigned => "<=",
            Self::GreaterSigned | Self::GreaterUnsigned => ">",
            Self::GreaterOrEqualSigned | Self::GreaterOrEqualUnsigned => ">=",
        }
    }
}

/// A memory access width.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemoryWidth {
    U8,
    U16,
    U32,
    U64,
}

impl MemoryWidth {
    /// Returns the access width in bytes.
    #[inline]
    pub const fn bytes(self) -> u8 {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }
}

/// A compiler-proven inclusive upper bound for an effective memory address.
///
/// The numeric value is observable, but only verified lowering can construct
/// the proof token.
///
/// ```compile_fail
/// use polytime_compiler::graph::MemoryUpperBound;
///
/// let _forged = MemoryUpperBound::new(65_535);
/// ```
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MemoryUpperBound(u32);

impl MemoryUpperBound {
    #[inline]
    pub(crate) const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the proven inclusive upper bound.
    #[inline]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A statically classifiable memory address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemoryAddress {
    /// An offset in the eBPF frame rooted at register 10.
    Stack(i16),
    /// A fixed offset in the PolyASM/Wasm linear guest memory.
    Fixed(u32),
    /// A register-relative address with an optional proven upper bound.
    Register {
        base: Register,
        offset: i32,
        /// Inclusive upper bound of the effective address after `offset`.
        upper_bound: Option<MemoryUpperBound>,
    },
}

impl MemoryAddress {
    /// Returns the address register, if one exists.
    #[inline]
    pub const fn base(self) -> Option<Register> {
        match self {
            Self::Register { base, .. } => Some(base),
            Self::Stack(_) | Self::Fixed(_) => None,
        }
    }

    /// Returns whether a finite address upper bound is statically known.
    #[inline]
    pub const fn is_bounded(self) -> bool {
        match self {
            Self::Register { upper_bound, .. } => upper_bound.is_some(),
            Self::Stack(_) | Self::Fixed(_) => true,
        }
    }
}

macro_rules! atomic_operators {
    ($($variant:ident = $marker:literal),+ $(,)?) => {
        /// An atomic memory operation.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum AtomicOperator {
            $($variant),+
        }

        impl AtomicOperator {
            /// Returns whether the previous value is written to the destination.
            #[inline]
            pub const fn defines_destination(self) -> bool {
                !matches!(self, Self::Store)
            }

            /// Decodes the stable internal-Wasm marker number.
            #[inline]
            pub const fn from_wasm_marker(number: u32) -> Option<Self> {
                match number {
                    $($marker => Some(Self::$variant),)+
                    _ => None,
                }
            }

            /// Returns whether the source operand register is read.
            #[inline]
            pub const fn reads_source(self) -> bool {
                !matches!(self, Self::Load)
            }

            /// Returns the stable internal-Wasm marker number.
            #[inline]
            pub const fn wasm_marker(self) -> u32 {
                match self {
                    $(Self::$variant => $marker),+
                }
            }
        }
    };
}

atomic_operators! {
    Add = 0,
    And = 1,
    Or = 2,
    Xor = 3,
    Exchange = 4,
    CompareExchange = 5,
    Load = 6,
    Store = 7,
}

macro_rules! for_each_atomic_rmw_operator {
    ($consumer:ident) => {
        $consumer! {
            Add => Add,
            And => And,
            Or => Or,
            Xor => Xor,
            Exchange => Xchg,
        }
    };
}

pub(crate) use for_each_atomic_rmw_operator;

/// A normalized compiler instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Instruction {
    Nop,
    Const {
        dst: Register,
        value: Immediate,
    },
    Move {
        dst: Register,
        src: Register,
    },
    Unary {
        operator: UnaryOperator,
        ty: ValueType,
        dst: Register,
        src: Register,
    },
    Binary {
        operator: BinaryOperator,
        ty: ValueType,
        dst: Register,
        lhs: Operand,
        rhs: Operand,
    },
    Compare {
        operator: CompareOperator,
        ty: ValueType,
        dst: Register,
        lhs: Operand,
        rhs: Operand,
    },
    Select {
        ty: ValueType,
        dst: Register,
        condition: Register,
        when_true: Register,
        when_false: Register,
    },
    Load {
        order: ByteOrder,
        ty: ValueType,
        width: MemoryWidth,
        dst: Register,
        address: MemoryAddress,
    },
    Store {
        order: ByteOrder,
        width: MemoryWidth,
        address: MemoryAddress,
        src: Register,
    },
    Atomic {
        order: ByteOrder,
        operator: AtomicOperator,
        width: MemoryWidth,
        dst: Register,
        address: MemoryAddress,
        src: Register,
        expected: Option<Register>,
    },
    Call {
        function: u32,
        args: Vec<Register>,
        results: Vec<Register>,
    },
    Syscall {
        number: u16,
        args: Vec<Register>,
        results: Vec<Register>,
    },
    MemoryGrow {
        dst: Register,
        pages: Register,
    },
    MemorySize {
        dst: Register,
    },
    HeapAlloc {
        dst: Register,
        bytes: Register,
    },
}

impl Instruction {
    /// Visits every register read by this instruction.
    pub fn visit_inputs<F>(&self, mut visit: F)
    where
        F: FnMut(Register),
    {
        let mut operand = |operand: Operand| {
            if let Operand::Register(register) = operand {
                visit(register);
            }
        };
        match self {
            Self::Nop | Self::Const { .. } | Self::MemorySize { .. } => {}
            Self::Move { src, .. } | Self::Unary { src, .. } => visit(*src),
            Self::Binary { lhs, rhs, .. } | Self::Compare { lhs, rhs, .. } => {
                operand(*lhs);
                operand(*rhs);
            }
            Self::Select {
                condition,
                when_true,
                when_false,
                ..
            } => {
                visit(*condition);
                visit(*when_true);
                visit(*when_false);
            }
            Self::Load { address, .. } => {
                if let Some(base) = address.base() {
                    visit(base);
                }
            }
            Self::Store { address, src, .. } => {
                if let Some(base) = address.base() {
                    visit(base);
                }
                visit(*src);
            }
            Self::Atomic {
                operator,
                address,
                src,
                expected,
                ..
            } => {
                if let Some(base) = address.base() {
                    visit(base);
                }
                if operator.reads_source() {
                    visit(*src);
                }
                if let Some(expected) = expected {
                    visit(*expected);
                }
            }
            Self::Call { args, .. } | Self::Syscall { args, .. } => {
                for register in args {
                    visit(*register);
                }
            }
            Self::MemoryGrow { pages, .. } => visit(*pages),
            Self::HeapAlloc { bytes, .. } => visit(*bytes),
        }
    }

    /// Visits every register written by this instruction.
    pub fn visit_outputs<F>(&self, mut visit: F)
    where
        F: FnMut(Register),
    {
        match self {
            Self::Const { dst, .. }
            | Self::Move { dst, .. }
            | Self::Unary { dst, .. }
            | Self::Binary { dst, .. }
            | Self::Compare { dst, .. }
            | Self::Select { dst, .. }
            | Self::Load { dst, .. }
            | Self::MemoryGrow { dst, .. }
            | Self::MemorySize { dst }
            | Self::HeapAlloc { dst, .. } => visit(*dst),
            Self::Atomic { operator, dst, .. } => {
                if operator.defines_destination() {
                    visit(*dst);
                }
            }
            Self::Call { results, .. } | Self::Syscall { results, .. } => {
                for register in results {
                    visit(*register);
                }
            }
            Self::Nop | Self::Store { .. } => {}
        }
    }

    pub(crate) fn try_map_registers<E, F>(&self, mut map: F) -> Result<Self, E>
    where
        F: FnMut(Register) -> Result<Register, E>,
    {
        Ok(match self {
            Self::Nop => Self::Nop,
            Self::Const { dst, value } => Self::Const {
                dst: map(*dst)?,
                value: *value,
            },
            Self::Move { dst, src } => Self::Move {
                dst: map(*dst)?,
                src: map(*src)?,
            },
            Self::Unary {
                operator,
                ty,
                dst,
                src,
            } => Self::Unary {
                operator: *operator,
                ty: *ty,
                dst: map(*dst)?,
                src: map(*src)?,
            },
            Self::Binary {
                operator,
                ty,
                dst,
                lhs,
                rhs,
            } => Self::Binary {
                operator: *operator,
                ty: *ty,
                dst: map(*dst)?,
                lhs: try_map_operand(*lhs, &mut map)?,
                rhs: try_map_operand(*rhs, &mut map)?,
            },
            Self::Compare {
                operator,
                ty,
                dst,
                lhs,
                rhs,
            } => Self::Compare {
                operator: *operator,
                ty: *ty,
                dst: map(*dst)?,
                lhs: try_map_operand(*lhs, &mut map)?,
                rhs: try_map_operand(*rhs, &mut map)?,
            },
            Self::Select {
                ty,
                dst,
                condition,
                when_true,
                when_false,
            } => Self::Select {
                ty: *ty,
                dst: map(*dst)?,
                condition: map(*condition)?,
                when_true: map(*when_true)?,
                when_false: map(*when_false)?,
            },
            Self::Load {
                order,
                ty,
                width,
                dst,
                address,
            } => Self::Load {
                order: *order,
                ty: *ty,
                width: *width,
                dst: map(*dst)?,
                address: try_map_address(*address, &mut map)?,
            },
            Self::Store {
                order,
                width,
                address,
                src,
            } => Self::Store {
                order: *order,
                width: *width,
                address: try_map_address(*address, &mut map)?,
                src: map(*src)?,
            },
            Self::Atomic {
                order,
                operator,
                width,
                dst,
                address,
                src,
                expected,
            } => Self::Atomic {
                order: *order,
                operator: *operator,
                width: *width,
                dst: if operator.defines_destination() {
                    map(*dst)?
                } else {
                    *dst
                },
                address: try_map_address(*address, &mut map)?,
                src: if operator.reads_source() {
                    map(*src)?
                } else {
                    *src
                },
                expected: expected.map(&mut map).transpose()?,
            },
            Self::Call {
                function,
                args,
                results,
            } => Self::Call {
                function: *function,
                args: try_map_register_list(args, &mut map)?,
                results: try_map_register_list(results, &mut map)?,
            },
            Self::Syscall {
                number,
                args,
                results,
            } => Self::Syscall {
                number: *number,
                args: try_map_register_list(args, &mut map)?,
                results: try_map_register_list(results, &mut map)?,
            },
            Self::MemoryGrow { dst, pages } => Self::MemoryGrow {
                dst: map(*dst)?,
                pages: map(*pages)?,
            },
            Self::MemorySize { dst } => Self::MemorySize { dst: map(*dst)? },
            Self::HeapAlloc { dst, bytes } => Self::HeapAlloc {
                dst: map(*dst)?,
                bytes: map(*bytes)?,
            },
        })
    }
}

fn try_map_address<E, F>(
    address: MemoryAddress,
    map: &mut F,
) -> Result<MemoryAddress, E>
where
    F: FnMut(Register) -> Result<Register, E>,
{
    match address {
        MemoryAddress::Register {
            base,
            offset,
            upper_bound,
        } => Ok(MemoryAddress::Register {
            base: map(base)?,
            offset,
            upper_bound,
        }),
        value => Ok(value),
    }
}

fn try_map_operand<E, F>(operand: Operand, map: &mut F) -> Result<Operand, E>
where
    F: FnMut(Register) -> Result<Register, E>,
{
    match operand {
        Operand::Register(register) => map(register).map(Operand::Register),
        Operand::Immediate(value) => Ok(Operand::Immediate(value)),
    }
}

fn try_map_register_list<E, F>(
    registers: &[Register],
    map: &mut F,
) -> Result<Vec<Register>, E>
where
    F: FnMut(Register) -> Result<Register, E>,
{
    registers.iter().copied().map(map).collect()
}

/// A basic-block terminator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Terminator {
    Return(Vec<Register>),
    Jump(BlockId),
    Branch {
        condition: Register,
        when_true: BlockId,
        when_false: BlockId,
    },
    /// Transfers the whole function to its linked fixed-memory fallback.
    PortableFallback {
        record: u32,
    },
    Unreachable,
}

impl Terminator {
    /// Visits every successor block.
    pub fn visit_successors<F>(&self, mut visit: F)
    where
        F: FnMut(BlockId),
    {
        match self {
            Self::Jump(block) => visit(*block),
            Self::Branch {
                when_true,
                when_false,
                ..
            } => {
                visit(*when_true);
                visit(*when_false);
            }
            Self::PortableFallback { .. }
            | Self::Return(_)
            | Self::Unreachable => {}
        }
    }

    /// Visits every register read by this terminator.
    pub fn visit_inputs<F>(&self, mut visit: F)
    where
        F: FnMut(Register),
    {
        match self {
            Self::Return(registers) => {
                for register in registers {
                    visit(*register);
                }
            }
            Self::Branch { condition, .. } => visit(*condition),
            Self::Jump(_)
            | Self::PortableFallback { .. }
            | Self::Unreachable => {}
        }
    }
}

/// A normalized function basic block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicBlock {
    /// The successor predicted by a compiler hint, when this block branches.
    pub branch_likelihood: Option<BranchLikelihood>,
    pub instructions: Vec<Instruction>,
    pub terminator: Terminator,
    /// A finite execution bound required for a cyclic CFG.
    pub loop_bound: Option<u64>,
}

impl BasicBlock {
    /// Creates a basic block.
    #[inline]
    pub const fn new(
        instructions: Vec<Instruction>,
        terminator: Terminator,
    ) -> Self {
        Self {
            branch_likelihood: None,
            instructions,
            terminator,
            loop_bound: None,
        }
    }

    /// Attaches a predicted branch direction.
    #[inline]
    pub const fn with_branch_likelihood(
        mut self,
        branch_likelihood: BranchLikelihood,
    ) -> Self {
        self.branch_likelihood = Some(branch_likelihood);
        self
    }

    /// Attaches a finite loop execution bound.
    #[inline]
    pub const fn with_loop_bound(mut self, loop_bound: u64) -> Self {
        self.loop_bound = Some(loop_bound);
        self
    }
}

/// The successor predicted by a compiler branch hint.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BranchLikelihood {
    False,
    True,
}

impl BranchLikelihood {
    /// Decodes the bytecode hint convention: zero predicts false.
    #[inline]
    pub const fn from_hint(value: u64) -> Self {
        if value == 0 { Self::False } else { Self::True }
    }

    /// Returns the predicted branch direction.
    #[inline]
    pub const fn predicts_true(self) -> bool {
        matches!(self, Self::True)
    }
}

/// A function signature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signature {
    pub params: Vec<ValueType>,
    pub returns: Vec<ValueType>,
}

/// One lexical source scope retained by the compiler debug profile.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DebugScope {
    pub parent: Option<u32>,
}

/// One typed projection in a compiler-retained MIR place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DebugProjection {
    Deref,
    Field(u32),
    Index(u32),
    ConstantIndex {
        offset: u32,
        min_length: u32,
        from_end: bool,
    },
    Subslice {
        from: u32,
        to: u32,
        from_end: bool,
    },
    Downcast(u32),
    OpaqueCast,
    UnwrapUnsafeBinder,
}

/// One nonempty half-open executable range for a lexical binding.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DebugRange {
    pub start: u32,
    pub end: u32,
}

/// A compiler-authored variable binding, independent of embedded source text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugVariable {
    pub name: String,
    pub scope: u32,
    pub local: u32,
    pub register: Option<Register>,
    pub projections: Vec<DebugProjection>,
    pub ranges: Vec<DebugRange>,
}

/// A normalized function graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    pub signature: Signature,
    /// Register types. Parameters occupy the leading registers in order.
    pub registers: Vec<ValueType>,
    pub blocks: Vec<BasicBlock>,
    pub entry: BlockId,
    /// Opaque keys selecting runtime telemetry for this function.
    pub runtime_hints: Vec<u64>,
    pub(crate) debug_scopes: Vec<DebugScope>,
    pub(crate) debug_variables: Vec<DebugVariable>,
    callable_kind: CallableKind,
    capability_ceiling: u32,
    call_contracts: Option<Box<[Signature]>>,
    proof_shape: Option<Box<FunctionProofShape>>,
}

/// Compiler-preserved source callable identity.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum CallableKind {
    Closure,
    Function,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FunctionProofShape {
    signature: Signature,
    registers: Vec<ValueType>,
    blocks: Vec<BasicBlock>,
    entry: BlockId,
}

impl FunctionProofShape {
    fn matches(&self, function: &Function) -> bool {
        self.signature == function.signature
            && self.registers == function.registers
            && self.blocks == function.blocks
            && self.entry == function.entry
    }
}

impl Function {
    /// Creates a function graph with block zero as its entry.
    pub fn new(name: impl Into<String>, signature: Signature) -> Self {
        let registers = signature.params.clone();
        Self {
            name: name.into(),
            signature,
            registers,
            blocks: Vec::new(),
            entry: 0,
            runtime_hints: Vec::new(),
            debug_scopes: Vec::new(),
            debug_variables: Vec::new(),
            callable_kind: CallableKind::Function,
            capability_ceiling: ::polyasm::ALWAYS_CAPABILITY_MASK,
            call_contracts: None,
            proof_shape: None,
        }
    }

    pub(crate) fn from_verified_parts(
        name: String,
        signature: Signature,
        registers: Vec<ValueType>,
        blocks: Vec<BasicBlock>,
        entry: BlockId,
        runtime_hints: Vec<u64>,
        call_contracts: Option<&[Signature]>,
    ) -> Self {
        let mut function = Self {
            name,
            signature,
            registers,
            blocks,
            entry,
            runtime_hints,
            debug_scopes: Vec::new(),
            debug_variables: Vec::new(),
            callable_kind: CallableKind::Function,
            capability_ceiling: ::polyasm::ALWAYS_CAPABILITY_MASK,
            call_contracts: None,
            proof_shape: None,
        };
        if function.has_calls() {
            function.call_contracts =
                call_contracts.map(|contracts| contracts.into());
        }
        if function.has_memory_proofs() || function.call_contracts.is_some() {
            function.proof_shape = Some(Box::new(FunctionProofShape {
                signature: function.signature.clone(),
                registers: function.registers.clone(),
                blocks: function.blocks.clone(),
                entry: function.entry,
            }));
        }
        function
    }

    pub(crate) fn set_debug(
        &mut self,
        scopes: Vec<DebugScope>,
        variables: Vec<DebugVariable>,
    ) {
        self.debug_scopes = scopes;
        self.debug_variables = variables;
    }

    /// Returns the callable identity retained by verified bytecode lowering.
    #[inline]
    pub(crate) const fn callable_kind(&self) -> CallableKind {
        self.callable_kind
    }

    /// Retains a compiler-verified callable identity across graph lowering.
    #[inline]
    pub(crate) fn set_callable_kind(&mut self, kind: CallableKind) {
        self.callable_kind = kind;
    }

    /// Returns the fail-closed capability ceiling carried by compiler-issued
    /// negative `Always` evidence.
    #[inline]
    pub(crate) const fn capability_ceiling(&self) -> u32 {
        self.capability_ceiling
    }

    /// Intersects this graph with compiler-issued negative evidence. Serialized
    /// metadata can therefore only remove eligibility and can never forge a
    /// positive proof.
    #[inline]
    pub(crate) fn restrict_capabilities(&mut self, capabilities: u32) {
        self.capability_ceiling &= capabilities;
    }

    #[inline]
    pub(crate) fn call_contracts(&self) -> Option<&[Signature]> {
        self.call_contracts.as_deref()
    }

    #[inline]
    pub(crate) fn call_contracts_valid(&self) -> bool {
        self.call_contracts.is_none() || self.proof_shape_matches()
    }

    #[inline]
    pub(crate) fn memory_proofs_valid(&self) -> bool {
        !self.has_memory_proofs() || self.proof_shape_matches()
    }

    pub(crate) fn verified_call_signature(
        &self,
        function: u32,
    ) -> Option<&Signature> {
        self.call_contracts_valid()
            .then_some(())
            .and(self.call_contracts.as_deref())
            .and_then(|contracts| contracts.get(function.to_usize()))
    }

    fn has_calls(&self) -> bool {
        self.blocks.iter().any(|block| {
            block.instructions.iter().any(|instruction| {
                matches!(instruction, Instruction::Call { .. })
            })
        })
    }

    fn has_memory_proofs(&self) -> bool {
        self.blocks.iter().any(|block| {
            block.instructions.iter().any(|instruction| {
                let address = match instruction {
                    Instruction::Load { address, .. }
                    | Instruction::Store { address, .. }
                    | Instruction::Atomic { address, .. } => address,
                    _ => return false,
                };
                matches!(
                    address,
                    MemoryAddress::Register {
                        upper_bound: Some(_),
                        ..
                    }
                )
            })
        })
    }

    fn proof_shape_matches(&self) -> bool {
        self.proof_shape
            .as_deref()
            .is_some_and(|shape| shape.matches(self))
    }
}

/// A source-PC association retained in an exact debug profile.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SourceMapping {
    pub function: u32,
    pub block: BlockId,
    pub instruction: u32,
    pub source_start: u32,
    pub source_end: u32,
}

/// Exact source information used by the reverse Rust emitter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DebugSource {
    pub rust: Vec<u8>,
    pub mappings: Vec<SourceMapping>,
}

/// A normalized PolyASM module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    pub functions: Vec<Function>,
    /// A no-argument/no-result function used as the Wasm start function.
    pub entry: Option<u32>,
    /// Fixed 64-KiB guest-memory pages. Wasm min and max are identical.
    pub memory_pages: u32,
    pub debug: Option<DebugSource>,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            functions: Vec::new(),
            entry: None,
            memory_pages: 1,
            debug: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use crate::graph::{
        BasicBlock, Function, Immediate, Instruction, Signature, Terminator,
        ValueType,
    };

    #[test]
    fn parameters_are_leading_registers() {
        let mut function = Function::new(
            "add",
            Signature {
                params: vec![ValueType::I64, ValueType::I64],
                returns: vec![ValueType::I64],
            },
        );
        function.registers.push(ValueType::I64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Const {
                dst: 2,
                value: Immediate::I64(1),
            }],
            Terminator::Return(vec![2]),
        ));
        assert_eq!(function.registers[0], ValueType::I64);
        assert_eq!(function.entry, 0);
    }
}
