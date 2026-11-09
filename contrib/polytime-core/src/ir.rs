//! PolyASM IR: the instruction set, the virtual registers and the program
//! every role reads.

use ::alloc::{string::String, vec::Vec};

/// The type of one value: an integer or a float of 32 or 64 bits.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Type {
    I32,
    I64,
    F32,
    F64,
}

impl Type {
    /// Answers the bytes one value of this type spans.
    pub const fn bytes(self) -> Bytes {
        match self {
            Self::I32 | Self::F32 => Bytes::Four,
            Self::I64 | Self::F64 => Bytes::Eight,
        }
    }

    /// Answers `true` for the float types.
    pub const fn float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
}

/// One virtual register of a record: its number and the type it holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Register {
    pub index: u32,
    pub ty: Type,
}

/// One landing within a record, which a transfer names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Label(pub u32);

/// One constant, each float held as its bits.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Value {
    I32(u32),
    I64(u64),
    F32(u32),
    F64(u64),
}

impl Value {
    /// Answers the type of this value.
    pub const fn ty(self) -> Type {
        match self {
            Self::I32(_) => Type::I32,
            Self::I64(_) => Type::I64,
            Self::F32(_) => Type::F32,
            Self::F64(_) => Type::F64,
        }
    }
}

/// The bytes one access to linear memory moves.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Bytes {
    One,
    Two,
    Four,
    Eight,
}

impl Bytes {
    /// Answers the count of bytes.
    pub const fn count(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Four => 4,
            Self::Eight => 8,
        }
    }
}

/// One access to linear memory at `address` plus `offset`, sequentially
/// consistent where `atomic` holds.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub address: Register,
    pub offset: u64,
    pub bytes: Bytes,
    pub atomic: bool,
}

/// An operation on one value; each follows the WebAssembly operation of its
/// name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Unary {
    Clz,
    Ctz,
    Popcnt,
    Eqz,
    Extend8S,
    Extend16S,
    Extend32S,
    Abs,
    Neg,
    Sqrt,
    Ceil,
    Floor,
    Trunc,
    Nearest,
}

/// An operation on two values of one type; each follows the WebAssembly
/// operation of its name, `Div` dividing floats.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Binary {
    Add,
    Sub,
    Mul,
    DivS,
    DivU,
    RemS,
    RemU,
    And,
    Or,
    Xor,
    Shl,
    ShrS,
    ShrU,
    Rotl,
    Rotr,
    Div,
    Min,
    Max,
    Copysign,
}

/// A comparison of two values of one type into a 32-bit `0` or `1`; the
/// signed and unsigned forms compare integers, the plain forms floats.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Compare {
    Eq,
    Ne,
    LtS,
    LtU,
    GtS,
    GtU,
    LeS,
    LeU,
    GeS,
    GeU,
    Lt,
    Gt,
    Le,
    Ge,
}

/// A conversion between the types of its two registers; each follows the
/// WebAssembly operation of its name, `FloatS` and `FloatU` converting
/// integers to floats.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Convert {
    Wrap,
    ExtendS,
    ExtendU,
    TruncS,
    TruncU,
    TruncSatS,
    TruncSatU,
    FloatS,
    FloatU,
    Demote,
    Promote,
    Reinterpret,
}

/// The operation an atomic read-modify-write applies.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Atomic {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Swap,
}

/// One instruction of the core instruction set of PolyASM: an instruction of
/// WebAssembly over virtual registers.
///
/// Labels and transfers take the place of the blocks of WebAssembly, and
/// registers the place of its locals and of its operand stack. A register of
/// the address type of the program holds each address, count and reference:
/// a reference to a function holds the ordinal of its record, and the null
/// reference holds all ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Instruction {
    /// Marks the landing the label names.
    Label(Label),
    /// Transfers to the landing.
    Jump(Label),
    /// Transfers to `to` where `condition` holds a value other than zero.
    Branch { condition: Register, to: Label },
    /// Transfers to the landing of `targets` that `index` selects, and to
    /// `default` past their end.
    Switch {
        index: Register,
        targets: Vec<Label>,
        default: Label,
    },
    /// Calls the record of the ordinal `record`.
    Call {
        record: u32,
        arguments: Vec<Register>,
        results: Vec<Register>,
    },
    /// Calls the record whose ordinal `callee` holds.
    CallIndirect {
        callee: Register,
        arguments: Vec<Register>,
        results: Vec<Register>,
    },
    /// Calls the import of the ordinal `import`, which the environment serves.
    Host {
        import: u32,
        arguments: Vec<Register>,
        results: Vec<Register>,
    },
    /// Returns the values to the caller.
    Return(Vec<Register>),
    /// Stops the guest.
    Trap,
    /// Writes a constant.
    Const { to: Register, value: Value },
    /// Copies one register into another.
    Move { to: Register, from: Register },
    /// Writes `then` where `condition` holds a value other than zero, and
    /// `otherwise` elsewhere.
    Select {
        to: Register,
        condition: Register,
        then: Register,
        otherwise: Register,
    },
    /// Applies an operation to one value.
    Unary {
        op: Unary,
        to: Register,
        from: Register,
    },
    /// Applies an operation to two values.
    Binary {
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    },
    /// Compares two values.
    Compare {
        op: Compare,
        to: Register,
        a: Register,
        b: Register,
    },
    /// Converts a value to the type of `to`.
    Convert {
        op: Convert,
        to: Register,
        from: Register,
    },
    /// Reads linear memory, widening a narrow read with its sign where
    /// `signed` holds and with zero bits elsewhere.
    Load {
        to: Register,
        access: Access,
        signed: bool,
    },
    /// Writes the low bytes of a register to linear memory.
    Store { from: Register, access: Access },
    /// Applies an atomic read-modify-write and writes the value it read.
    Atomic {
        op: Atomic,
        to: Register,
        access: Access,
        value: Register,
    },
    /// Writes `replacement` where memory holds `expected`, atomically, and
    /// writes the value it read.
    Exchange {
        to: Register,
        access: Access,
        expected: Register,
        replacement: Register,
    },
    /// Wakes up to `count` waiters at the address of `access` and writes the
    /// count it woke.
    Notify {
        to: Register,
        access: Access,
        count: Register,
    },
    /// Waits at the address of `access` while memory holds `expected`, for
    /// `timeout` nanoseconds or, where `timeout` is negative, until a wake,
    /// and writes `0` on a wake, `1` where memory holds another value and `2`
    /// past the timeout.
    Wait {
        to: Register,
        access: Access,
        expected: Register,
        timeout: Register,
    },
    /// Orders every access around it, sequentially consistent.
    Fence,
    /// Reads a global.
    GlobalGet { to: Register, global: u32 },
    /// Writes a global.
    GlobalSet { global: u32, from: Register },
    /// Writes the count of pages linear memory spans.
    MemorySize { to: Register },
    /// Grows linear memory by `pages` and writes the count of pages before,
    /// or all ones where it keeps its size.
    MemoryGrow { to: Register, pages: Register },
    /// Copies `length` bytes from `from` to `to`, the two ranges free to
    /// overlap.
    MemoryCopy {
        to: Register,
        from: Register,
        length: Register,
    },
    /// Writes the low byte of `value` over `length` bytes from `to`.
    MemoryFill {
        to: Register,
        value: Register,
        length: Register,
    },
    /// Copies `length` bytes of the passive data segment `segment` from
    /// `from` on into linear memory at `to`.
    MemoryInit {
        segment: u32,
        to: Register,
        from: Register,
        length: Register,
    },
    /// Drops the bytes of the passive data segment `segment`.
    DataDrop { segment: u32 },
    /// Reads the reference at `index` of the table `table`.
    TableGet {
        to: Register,
        table: u32,
        index: Register,
    },
    /// Writes the reference `from` at `index` of the table `table`.
    TableSet {
        table: u32,
        index: Register,
        from: Register,
    },
    /// Writes the count of references the table `table` holds.
    TableSize { to: Register, table: u32 },
    /// Grows the table `table` by `count` references of `value` and writes
    /// the count it held before, or all ones where it keeps its size.
    TableGrow {
        to: Register,
        table: u32,
        value: Register,
        count: Register,
    },
    /// Writes the reference `value` over `count` references of the table
    /// `table` from `to`.
    TableFill {
        table: u32,
        to: Register,
        value: Register,
        count: Register,
    },
    /// Copies `count` references of the table `source` from `from` into the
    /// table `table` at `to`, the two ranges free to overlap.
    TableCopy {
        table: u32,
        source: u32,
        to: Register,
        from: Register,
        count: Register,
    },
    /// Copies `count` references of the passive element segment `segment`
    /// from `from` on into the table `table` at `to`.
    TableInit {
        table: u32,
        segment: u32,
        to: Register,
        from: Register,
        count: Register,
    },
    /// Drops the references of the passive element segment `segment`.
    ElemDrop { segment: u32 },
}

impl Instruction {
    /// Answers the families this instruction belongs to.
    pub fn families(&self) -> Families {
        let float = match self {
            Self::Const { to, .. }
            | Self::Move { to, .. }
            | Self::Select { to, .. }
            | Self::Unary { to, .. }
            | Self::Load { to, .. }
            | Self::Atomic { to, .. }
            | Self::Exchange { to, .. }
            | Self::GlobalGet { to, .. }
            | Self::Binary { a: to, .. }
            | Self::Compare { a: to, .. }
            | Self::Store { from: to, .. }
            | Self::GlobalSet { from: to, .. } => to.ty.float(),
            Self::Convert { to, from, .. } => to.ty.float() || from.ty.float(),
            _ => false,
        };
        let mut families = match self {
            Self::Binary {
                op: Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU,
                ..
            } => Families::DIVIDE,
            Self::Load { access, .. } | Self::Store { access, .. }
                if access.atomic =>
            {
                Families::ATOMIC
            }
            Self::Atomic { .. } | Self::Exchange { .. } | Self::Fence => {
                Families::ATOMIC
            }
            Self::Notify { .. } | Self::Wait { .. } => Families::WAIT,
            Self::Host { .. } => Families::HOST,
            Self::CallIndirect { .. } => Families::INDIRECT,
            Self::MemorySize { .. } | Self::MemoryGrow { .. } => Families::GROW,
            Self::MemoryCopy { .. } | Self::MemoryFill { .. } => {
                Families::MEMORY
            }
            Self::MemoryInit { .. } | Self::DataDrop { .. } => {
                Families::SEGMENT
            }
            Self::TableGet { .. }
            | Self::TableSet { .. }
            | Self::TableSize { .. }
            | Self::TableGrow { .. }
            | Self::TableFill { .. }
            | Self::TableCopy { .. }
            | Self::TableInit { .. }
            | Self::ElemDrop { .. } => Families::TABLE,
            _ => Families::empty(),
        };
        families.set(Families::FLOAT, float);
        families
    }
}

::bitflags::bitflags! {
    /// The families of instructions a machine spells or accelerates beside
    /// the integer base every machine spells.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct Families: u16 {
        /// Instructions over float values.
        const FLOAT = 1 << 0;
        /// Atomic accesses and fences.
        const ATOMIC = 1 << 1;
        /// Integer division and remainder.
        const DIVIDE = 1 << 2;
        /// Calls into the environment.
        const HOST = 1 << 3;
        /// Calls through a register.
        const INDIRECT = 1 << 4;
        /// The size and the growth of linear memory.
        const GROW = 1 << 5;
        /// Bulk copies and fills of linear memory.
        const MEMORY = 1 << 6;
        /// The tables of references and their passive element segments.
        const TABLE = 1 << 7;
        /// The passive data segments of linear memory.
        const SEGMENT = 1 << 8;
        /// Waits and wakes at an address of linear memory.
        const WAIT = 1 << 9;
    }

    /// The properties a plugin establishes of a record, and a machine
    /// demands of every record it takes.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct Attributes: u8 {
        /// Every access stays inside linear memory.
        const BOUNDED_MEMORY = 1 << 0;
        /// Every run stays inside a cost.
        const BOUNDED_COST = 1 << 1;
        /// Every run ends within a count of steps.
        const BOUNDED_STEPS = 1 << 2;
        /// Every loop carries a bound.
        const BOUNDED_LOOPS = 1 << 3;
    }
}

/// The identity of an extension function, an `extern "polyasm" fn` of an
/// extension instruction set: the name of its group and its own name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    pub namespace: String,
    pub name: String,
}

/// One record: a body of PolyASM IR a caller enters, and the unit of
/// placement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    /// The extension function whose fallback body this record holds.
    pub extension: Option<Extension>,
    /// The registers holding the arguments at entry.
    pub parameters: Vec<Register>,
    /// The types of the values the record returns.
    pub results: Vec<Type>,
    pub body: Vec<Instruction>,
}

/// The architecture an offload hint asks for, as each machine names its own
/// in its capabilities.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Architecture {
    /// The architecture of the machine an instance enters on, the first one
    /// offered.
    #[default]
    Current,
    Polyasm,
    Host,
    Wasm,
    Gpu,
    Npu,
    Dpu,
    Fpga,
    Ebpf,
}

/// One runtime heterogeneous offload hint: the call of ordinal `call` among
/// the `Call` rows of the record `record` asks a machine of `architecture`
/// to run the record it enters, which holds `attributes`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Hint {
    pub record: u32,
    pub call: u32,
    pub attributes: Attributes,
    pub architecture: Architecture,
}

/// One operation the environment serves, which `Host` calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    pub name: String,
    pub parameters: Vec<Type>,
    pub results: Vec<Type>,
}

/// The bytes linear memory holds from the address `at` on entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Data {
    pub at: u64,
    pub bytes: Vec<u8>,
}

/// One program of PolyASM IR.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Program {
    /// The record a run enters.
    pub entry: Option<u32>,
    /// The records, by ordinal.
    pub records: Vec<Record>,
    /// The operations the program reaches in its environment, by ordinal.
    pub imports: Vec<Import>,
    /// The globals, each with the value it holds on entry.
    pub globals: Vec<Value>,
    /// The count of pages linear memory spans on entry.
    pub pages: u64,
    /// The bytes linear memory holds on entry.
    pub data: Vec<Data>,
    /// The passive data segments `MemoryInit` reads, by ordinal.
    pub segments: Vec<Vec<u8>>,
    /// The tables, each with the references it holds on entry, by ordinal.
    pub tables: Vec<Vec<u32>>,
    /// The passive element segments `TableInit` reads, by ordinal.
    pub elements: Vec<Vec<u32>>,
    /// The offload hints of the calls of the records.
    pub hints: Vec<Hint>,
}
