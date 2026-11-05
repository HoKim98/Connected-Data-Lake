//! The Region IR: one lifted record as structured statements over one
//! interned value graph.
//!
//! A value is a word of up to 128 bits: integers and floats as the bits a
//! register holds them in (a binary32 value in the low half of its word, the
//! high half clear), vectors as all sixteen bytes. Every node is either an
//! atom the region takes as given ([`Node::Entry`], [`Node::Header`],
//! [`Node::Exit`], [`Node::Result`], constants) or a pure operation over
//! other nodes. Memory, calls and the host are statements, and statements
//! run in program order under the predicate each carries.
//!
//! Control flow is structured: a record body and every loop body is one list
//! of predicated statements, blocks are if-converted into predicates, and a
//! natural loop is one [`Loop`] statement whose carried locations enter
//! through [`Node::Header`] atoms and leave through [`Node::Exit`] atoms.

pub(crate) use crate::consts::lift::ir::{FILE, REGISTERS, STACK};
use polyasm_format::executable::{AtomicOperation, Opcode};

/// One value of a region.
pub(crate) type V = u32;

/// Which register file a location or an atom belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Bank {
    Int,
    Float,
    Vector,
}

/// The position of one register in [`FILE`] order.
pub(crate) const fn slot(bank: Bank, register: u8) -> usize {
    match bank {
        Bank::Int => register as usize,
        Bank::Float => REGISTERS + register as usize,
        Bank::Vector => 2 * REGISTERS + register as usize,
    }
}

/// The register at one position of [`FILE`] order.
pub(crate) const fn register_at(slot: usize) -> (Bank, u8) {
    match slot / REGISTERS {
        0 => (Bank::Int, slot as u8),
        1 => (Bank::Float, (slot - REGISTERS) as u8),
        _ => (Bank::Vector, (slot - 2 * REGISTERS) as u8),
    }
}

/// Single-operand operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Un {
    Zext8,
    Zext16,
    Zext32,
    Sext8,
    Sext16,
    Sext32,
    Not32,
    Not64,
    Neg32,
    Neg64,
    Abs32,
    Abs64,
    Clz32,
    Clz64,
    Ctz32,
    Ctz64,
    Popcnt32,
    Popcnt64,
    Bswap16,
    Bswap32,
    Bswap64,
    FNeg32,
    FNeg64,
    FAbs32,
    FAbs64,
    FSqrt32,
    FSqrt64,
    FExp32,
    FTrunc32,
    FTrunc64,
    FFloor32,
    FFloor64,
    FCeil32,
    FCeil64,
    FNearest32,
    FNearest64,
    /// One elementary row of the registry, answered by
    /// `polytime_core::elementary::unary`.
    Elementary(Opcode),
    F32FromF64,
    F64FromF32,
    /// Float to integer: source binary64 or binary32, destination 64 or 32
    /// bits, signed, saturating. A trapping conversion is this value beside a
    /// [`Kind::Trap`] on the operands it traps on.
    ToInt {
        wide_source: bool,
        wide_destination: bool,
        signed: bool,
    },
    /// Whether a trapping float-to-integer conversion traps on its operand.
    Traps {
        wide_source: bool,
        wide_destination: bool,
        signed: bool,
    },
    /// Integer to float, rounding to nearest with ties to even.
    ToFloat {
        source_bits: u8,
        signed: bool,
        wide_destination: bool,
    },
    /// Every byte of a vector set to the low byte of an integer.
    VSplat8,
    /// The top bit of each byte of a vector, as an integer.
    VBitmask8,
    /// The low 64 bits of a vector.
    VLow,
    /// Lane `lane` of `bytes` bytes of a vector, widened to the register it
    /// lands in with its sign where `signed` says so.
    VExtract {
        bytes: u8,
        lane: u8,
        signed: bool,
    },
}

/// Two-operand operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Bin {
    Add32,
    Add64,
    Sub32,
    Sub64,
    Mul32,
    Mul64,
    And32,
    And64,
    Or32,
    Or64,
    Xor32,
    Xor64,
    Shl32,
    Shl64,
    ShrU32,
    ShrU64,
    ShrS32,
    ShrS64,
    Rotl32,
    Rotl64,
    Rotr32,
    Rotr64,
    DivU32,
    DivU64,
    DivS32,
    DivS64,
    RemU32,
    RemU64,
    RemS32,
    RemS64,
    MinU32,
    MinU64,
    MaxU32,
    MaxU64,
    MinS32,
    MinS64,
    MaxS32,
    MaxS64,
    Eq32,
    Eq64,
    Ne32,
    Ne64,
    Ult32,
    Ult64,
    Ule32,
    Ule64,
    Ugt32,
    Ugt64,
    Uge32,
    Uge64,
    Slt32,
    Slt64,
    Sle32,
    Sle64,
    Sgt32,
    Sgt64,
    Sge32,
    Sge64,
    MulHiS64,
    MulHiU64,
    FAdd32,
    FAdd64,
    FSub32,
    FSub64,
    FMul32,
    FMul64,
    FDiv32,
    FDiv64,
    FCopySign32,
    FCopySign64,
    FEq32,
    FEq64,
    FNe32,
    FNe64,
    FLt32,
    FLt64,
    FLe32,
    FLe64,
    FMax32,
    FMax64,
    FMin32,
    FMin64,
    /// One two-operand elementary row (`pow`).
    Elementary(Opcode),
    VAnd,
    VOr,
    VXor,
    VEq8,
    /// Byte lanes compared signed and unsigned: all ones where the left
    /// lane orders below (or at) the right one.
    VLtS8,
    VLeS8,
    VLtU8,
    VLeU8,
    /// Every byte lane of the vector on the left shifted by the whole count
    /// on the right; a count of 8 or more leaves zero (left, unsigned right)
    /// or the lane's sign (signed right).
    VShl8,
    VShrU8,
    VShrS8,
    /// The vector on the left read at the byte indices of the vector on the
    /// right: an index of 128 or more reads zero, a smaller one reads its
    /// lane modulo 16.
    VSwizzle8,
    /// The vector on the left with lane `lane` of `bytes` bytes set to the
    /// low bytes of the scalar on the right.
    VInsert {
        bytes: u8,
        lane: u8,
    },
}

/// Wide operations over two register pairs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Wide {
    Add128Low,
    Add128High,
    Sub128Low,
    Sub128High,
}

/// One node of the value graph.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Node {
    Const(u128),
    /// A register as the record was entered.
    Entry(Bank, u8),
    /// One carried slot of one loop at the head of an iteration.
    Header(u32, u32),
    /// One carried slot of one loop as the loop left; slot `u32::MAX` is the
    /// ordinal of the exit taken.
    Exit(u32, u32),
    /// Result `k` of statement `s`.
    Result(u32, u8),
    Un(Un, V),
    Bin(Bin, V, V),
    /// `taken` where the low `condition_bits` of `condition` are nonzero,
    /// else `other`, cut to the low `bits`.
    Select {
        condition: V,
        condition_bits: u8,
        taken: V,
        other: V,
        bits: u8,
    },
    /// `left * right + addend` at 32 or 64 bits.
    Madd {
        bits: u8,
        left: V,
        right: V,
        addend: V,
    },
    /// A 128-bit sum or difference of two pairs, low or high word.
    Wide(Wide, [V; 4]),
}

impl Node {
    /// The values the node reads.
    pub(crate) fn operands(&self) -> Vec<V> {
        match *self {
            Node::Un(_, a) => vec![a],
            Node::Bin(_, a, b) => vec![a, b],
            Node::Select {
                condition,
                taken,
                other,
                ..
            } => vec![condition, taken, other],
            Node::Madd {
                left,
                right,
                addend,
                ..
            } => vec![left, right, addend],
            Node::Wide(_, operands) => operands.to_vec(),
            _ => Vec::new(),
        }
    }
}

/// How one access reads or writes its bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Element {
    Unsigned,
    Signed,
    Float,
    Vector,
}

/// One memory access: how many bytes, read as what.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Mem {
    pub(crate) bytes: u8,
    pub(crate) element: Element,
}

/// The record a call enters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Callee {
    Record(u32),
    /// A computed call: the value is a program counter of the image.
    Address(V),
}

/// One statement: what it does, under which predicate, from which step.
#[derive(Clone, Debug)]
pub(crate) struct Stmt {
    /// Nonzero where the statement runs.
    pub(crate) when: V,
    /// Program index of the step it came from.
    pub(crate) at: u32,
    pub(crate) kind: Kind,
}

/// What one statement does.
#[derive(Clone, Debug)]
pub(crate) enum Kind {
    /// Computes one pure node, so every later reader finds it.
    Def(V),
    Load {
        mem: Mem,
        address: V,
        result: V,
    },
    Store {
        mem: Mem,
        address: V,
        value: V,
    },
    /// A frame save writing a register the record keeps for its caller into
    /// its slot: a store whose value no later step of the record reads back
    /// from memory, since the restore answers the value saved.
    Save {
        mem: Mem,
        address: V,
        value: V,
    },
    /// Bytes copied front to back, one at a time.
    Copy {
        destination: V,
        source: V,
        bytes: V,
    },
    /// Bytes copied as `memmove` does.
    Move {
        destination: V,
        source: V,
        bytes: V,
    },
    Fill {
        destination: V,
        byte: V,
        bytes: V,
    },
    /// -1, 0 or 1 as the first differing byte orders the two runs.
    Compare {
        left: V,
        right: V,
        bytes: V,
        result: V,
    },
    /// A read-modify-write; `result` is the value found.
    Atomic {
        op: AtomicOperation,
        mem: Mem,
        address: V,
        expected: V,
        source: V,
        result: V,
    },
    /// Enters a record with every register of [`FILE`] and answers every
    /// register of [`FILE`] as it left.
    Call {
        callee: Callee,
        arguments: Vec<V>,
        results: Vec<V>,
    },
    /// A host call by ordinal; its answers land in the first registers.
    Host {
        arguments: Vec<V>,
        results: Vec<V>,
    },
    /// A row whose meaning belongs to the runtime driving the work.
    Opaque {},
    Loop(Box<Loop>),
    /// The run stops here.
    Trap,
}

/// One natural loop.
#[derive(Clone, Debug)]
pub(crate) struct Loop {
    pub(crate) id: u32,
    /// Carried slots: the atom at the head, the value entering.
    pub(crate) headers: Vec<V>,
    pub(crate) inits: Vec<V>,
    pub(crate) body: Vec<Stmt>,
    /// Nonzero where the iteration continues.
    pub(crate) continues: V,
    /// The carried values the next iteration enters with.
    pub(crate) nexts: Vec<V>,
    pub(crate) exits: Vec<LoopExit>,
    /// The atoms after the loop, one per carried slot.
    pub(crate) leaves: Vec<V>,
    /// The ordinal of the exit taken.
    pub(crate) which: V,
    /// The PolyASM blocks of the loop, as program index ranges.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) span: Vec<(u32, u32)>,
}

/// One way out of a loop.
#[derive(Clone, Debug)]
pub(crate) struct LoopExit {
    pub(crate) when: V,
    pub(crate) values: Vec<V>,
}

/// One lifted record.
#[derive(Clone, Debug, Default)]
pub(crate) struct Region {
    pub(crate) record: u32,
    pub(crate) nodes: Vec<Node>,
    pub(crate) body: Vec<Stmt>,
    /// Every register of [`FILE`] as the record returns, empty for a record
    /// that ends in a trap.
    pub(crate) returns: Vec<V>,
    /// Registers of [`FILE`] the record returns as it found them.
    pub(crate) transparent: Vec<bool>,
    pub(crate) one: V,
    pub(crate) loops: u32,
    /// The scope each node is computed in: 0 for the record body, `1 + id`
    /// for the body of loop `id`.
    pub(crate) scopes: Vec<u32>,
    /// The scope each loop's statement stands in.
    pub(crate) around: Vec<u32>,
}

/// The predicates the traps of one statement list run under.
pub(crate) fn guards(statements: &[Stmt]) -> std::collections::BTreeSet<V> {
    statements
        .iter()
        .filter(|statement| matches!(statement.kind, Kind::Trap))
        .map(|statement| statement.when)
        .collect()
}

impl Region {
    pub(crate) fn node(&self, value: V) -> Node {
        self.nodes[value as usize]
    }

    /// Whether scope `inner` lies within scope `outer`, itself included.
    pub(crate) fn within(&self, inner: u32, outer: u32) -> bool {
        let mut at = inner;
        loop {
            if at == outer {
                return true;
            }
            if at == 0 {
                return false;
            }
            at = self.around[at as usize - 1];
        }
    }

    /// Every loop statement of the record, outer loops first.
    pub(crate) fn loops(&self) -> Vec<&Loop> {
        let mut found = Vec::new();
        fn go<'a>(statements: &'a [Stmt], found: &mut Vec<&'a Loop>) {
            for statement in statements {
                if let Kind::Loop(looped) = &statement.kind {
                    found.push(looped);
                    go(&looped.body, found);
                }
            }
        }
        go(&self.body, &mut found);
        found
    }

    /// Every statement outside a guard, loop bodies included, in program
    /// order: a statement guards when a trap of its own list runs under its
    /// very predicate, so the run stops there.
    pub(crate) fn walk_unguarded(&self, mut visit: impl FnMut(&Stmt, u32)) {
        fn go(
            statements: &[Stmt],
            depth: u32,
            visit: &mut dyn FnMut(&Stmt, u32),
        ) {
            let traps = guards(statements);
            for statement in statements {
                if !matches!(statement.kind, Kind::Def(_) | Kind::Trap)
                    && traps.contains(&statement.when)
                {
                    continue;
                }
                visit(statement, depth);
                if let Kind::Loop(looped) = &statement.kind {
                    go(&looped.body, depth + 1, visit);
                }
            }
        }
        go(&self.body, 0, &mut visit);
    }

    /// Every statement, loop bodies included, in program order.
    pub(crate) fn walk(&self, mut visit: impl FnMut(&Stmt, u32)) {
        fn go(
            statements: &[Stmt],
            depth: u32,
            visit: &mut dyn FnMut(&Stmt, u32),
        ) {
            for statement in statements {
                visit(statement, depth);
                if let Kind::Loop(looped) = &statement.kind {
                    go(&looped.body, depth + 1, visit);
                }
            }
        }
        go(&self.body, 0, &mut visit);
    }
}
