//! Every constant of this crate.

use ::polytime_core::ir::{
    Binary::{self, *},
    Bytes::{self, *},
    Compare::{self, *},
    Convert::{self, *},
    Families,
    Type::{self, *},
    Unary::{self, *},
};

/// The families the machine spells with engines of its own: the bulk copy
/// and fill of linear memory, and the vectors of 128 bits over arrays and
/// matrices.
pub(crate) const ACCELERATES: Families = Families::MEMORY
    .union(Families::ARRAY)
    .union(Families::MATRIX);

/// The bytes every module opens with: the magic `\0asm` and format 1.
pub(crate) const HEADER: [u8; 8] = *b"\0asm\x01\0\0\0";

/// The ids of the sections a module holds, in their order: types, imports,
/// functions, tables, exports, elements and code.
pub(crate) const SECTIONS: [u8; 7] = [1, 2, 3, 4, 7, 9, 10];

/// The module of the imports the machine serves: the absent record, linear
/// memory and each global by its ordinal.
pub(crate) const MACHINE: &str = "polytime";

/// The module of the imports of the program, each by its name.
pub(crate) const HOST: &str = "host";

/// The import each record outside the machine calls.
pub(crate) const ABSENT: &str = "absent";

/// The import of linear memory.
pub(crate) const MEMORY: &str = "memory";

/// The kinds of the imports and exports: a function, a memory and a global.
pub(crate) const FUNCTION_KIND: u8 = 0x00;
pub(crate) const MEMORY_KIND: u8 = 0x02;
pub(crate) const GLOBAL_KIND: u8 = 0x03;

/// The flag of the limits of a memory of 64-bit addresses, which a memory of
/// 32-bit addresses holds at zero.
pub(crate) const WIDE: u8 = 0x04;

/// The flag of a mutable global.
pub(crate) const MUTABLE: u8 = 0x01;

/// The form of a function type, and the element type of a table of
/// functions.
pub(crate) const FUNCTION: u8 = 0x60;
pub(crate) const FUNCREF: u8 = 0x70;

/// The body of a record outside the machine: zero locals, a call of the
/// absent import and a trap.
pub(crate) const STUB: [u8; 5] = [0x00, 0x10, 0x00, 0x00, 0x0b];

/// The value types `I32`, `I64`, `F32` and `F64`, and the vector of 128
/// bits.
pub(crate) const VALUES: [u8; 4] = [0x7f, 0x7e, 0x7d, 0x7c];
pub(crate) const V128: u8 = 0x7b;

/// The control instructions, and the empty type of a block.
pub(crate) const UNREACHABLE: u8 = 0x00;
pub(crate) const BLOCK: u8 = 0x02;
pub(crate) const LOOP: u8 = 0x03;
pub(crate) const IF: u8 = 0x04;
pub(crate) const END: u8 = 0x0b;
pub(crate) const BR: u8 = 0x0c;
pub(crate) const BR_IF: u8 = 0x0d;
pub(crate) const BR_TABLE: u8 = 0x0e;
pub(crate) const RETURN: u8 = 0x0f;
pub(crate) const CALL: u8 = 0x10;
pub(crate) const CALL_INDIRECT: u8 = 0x11;
pub(crate) const EMPTY: u8 = 0x40;

/// The parametric and variable instructions.
pub(crate) const SELECT: u8 = 0x1b;
pub(crate) const LOCAL_GET: u8 = 0x20;
pub(crate) const LOCAL_SET: u8 = 0x21;
pub(crate) const GLOBAL_GET: u8 = 0x23;
pub(crate) const GLOBAL_SET: u8 = 0x24;

/// The size and the growth of linear memory, each naming memory 0.
pub(crate) const MEMORY_SIZE: [u8; 2] = [0x3f, 0x00];
pub(crate) const MEMORY_GROW: [u8; 2] = [0x40, 0x00];

/// The bulk copy and fill of linear memory.
pub(crate) const MEMORY_COPY: [u8; 4] = [0xfc, 0x0a, 0x00, 0x00];
pub(crate) const MEMORY_FILL: [u8; 3] = [0xfc, 0x0b, 0x00];

/// The constants by the types `I32`, `I64`, `F32` and `F64`.
pub(crate) const CONSTS: [u8; 4] = [0x41, 0x42, 0x43, 0x44];

/// The integer instructions the machine writes by name: `eqz` of each
/// width, the conjunction and the disjunction of 32 bits, and the
/// conversions between the integer widths.
pub(crate) const I32_EQZ: u8 = 0x45;
pub(crate) const I64_EQZ: u8 = 0x50;
pub(crate) const I32_AND: u8 = 0x71;
pub(crate) const I32_OR: u8 = 0x72;
pub(crate) const WRAP: u8 = 0xa7;
pub(crate) const EXTEND_S: u8 = 0xac;
pub(crate) const EXTEND_U: u8 = 0xad;

/// The arithmetic of addresses by the widths of 32 and 64 bits.
pub(crate) const ADD: [u8; 2] = [0x6a, 0x7c];
pub(crate) const SUB: [u8; 2] = [0x6b, 0x7d];
pub(crate) const MUL: [u8; 2] = [0x6c, 0x7e];
pub(crate) const LT_U: [u8; 2] = [0x49, 0x54];
pub(crate) const LE_U: [u8; 2] = [0x4d, 0x58];

/// The multiplication and the addition by the types `I32`, `I64`, `F32` and
/// `F64`.
pub(crate) const PRODUCTS: [[u8; 2]; 4] =
    [[0x6c, 0x6a], [0x7e, 0x7c], [0x94, 0x92], [0xa2, 0xa0]];

/// The prefix of the atomic instructions, the fence, and the opcodes of the
/// first atomic load, store, read-modify-write and compare-exchange. Each
/// family runs through the `FORMS` forms of the accesses, and the
/// read-modify-write families follow one another in the order of `Atomic`.
pub(crate) const ATOMIC: u8 = 0xfe;
pub(crate) const FENCE: [u8; 3] = [0xfe, 0x03, 0x00];
pub(crate) const ATOMIC_LOAD: u8 = 0x10;
pub(crate) const ATOMIC_STORE: u8 = 0x17;
pub(crate) const ATOMIC_RMW: u8 = 0x1e;
pub(crate) const ATOMIC_EXCHANGE: u8 = 0x48;
pub(crate) const FORMS: u8 = 7;

/// The prefix of the vector instructions, the load and the store of one
/// vector, and the splats by the types `I32`, `I64`, `F32` and `F64`.
pub(crate) const LANES: u8 = 0xfd;
pub(crate) const V128_LOAD: u8 = 0x00;
pub(crate) const V128_STORE: u8 = 0x0b;
pub(crate) const SPLAT: [u8; 4] = [0x11, 0x12, 0x13, 0x14];

/// The lane multiplication and addition by the types `I32`, `I64`, `F32`
/// and `F64`.
pub(crate) const LANE_PRODUCTS: [[u8; 2]; 4] =
    [[0xb5, 0xae], [0xd5, 0xce], [0xe6, 0xe4], [0xf2, 0xf0]];

/// The bytes one vector spans.
pub(crate) const VECTOR: u64 = 16;

/// A number of five bytes, whose low bits a later write fills with the depth
/// of a branch.
pub(crate) const PADDED: [u8; 5] = [0x80, 0x80, 0x80, 0x80, 0x00];

/// The accesses of linear memory by the type of the register and the bytes
/// they move: the load that widens with zero bits, the load that widens with
/// the sign, the store, and the form in each atomic family, which a float
/// takes from the integer of its width.
pub(crate) const ACCESSES: [(Type, Bytes, [u8; 4]); 9] = [
    (I32, One, [0x2d, 0x2c, 0x3a, 2]),
    (I32, Two, [0x2f, 0x2e, 0x3b, 3]),
    (I32, Four, [0x28, 0x28, 0x36, 0]),
    (I64, One, [0x31, 0x30, 0x3c, 4]),
    (I64, Two, [0x33, 0x32, 0x3d, 5]),
    (I64, Four, [0x35, 0x34, 0x3e, 6]),
    (I64, Eight, [0x29, 0x29, 0x37, 1]),
    (F32, Four, [0x2a, 0x2a, 0x38, 0]),
    (F64, Eight, [0x2b, 0x2b, 0x39, 1]),
];

/// The conversions: the operation, the type of the answer, the type of the
/// operand and the opcode.
pub(crate) const CONVERSIONS: [(Convert, Type, Type, &[u8]); 33] = [
    (Wrap, I32, I64, &[0xa7]),
    (ExtendS, I64, I32, &[0xac]),
    (ExtendU, I64, I32, &[0xad]),
    (TruncS, I32, F32, &[0xa8]),
    (TruncU, I32, F32, &[0xa9]),
    (TruncS, I32, F64, &[0xaa]),
    (TruncU, I32, F64, &[0xab]),
    (TruncS, I64, F32, &[0xae]),
    (TruncU, I64, F32, &[0xaf]),
    (TruncS, I64, F64, &[0xb0]),
    (TruncU, I64, F64, &[0xb1]),
    (FloatS, F32, I32, &[0xb2]),
    (FloatU, F32, I32, &[0xb3]),
    (FloatS, F32, I64, &[0xb4]),
    (FloatU, F32, I64, &[0xb5]),
    (Demote, F32, F64, &[0xb6]),
    (FloatS, F64, I32, &[0xb7]),
    (FloatU, F64, I32, &[0xb8]),
    (FloatS, F64, I64, &[0xb9]),
    (FloatU, F64, I64, &[0xba]),
    (Promote, F64, F32, &[0xbb]),
    (Reinterpret, I32, F32, &[0xbc]),
    (Reinterpret, I64, F64, &[0xbd]),
    (Reinterpret, F32, I32, &[0xbe]),
    (Reinterpret, F64, I64, &[0xbf]),
    (TruncSatS, I32, F32, &[0xfc, 0x00]),
    (TruncSatU, I32, F32, &[0xfc, 0x01]),
    (TruncSatS, I32, F64, &[0xfc, 0x02]),
    (TruncSatU, I32, F64, &[0xfc, 0x03]),
    (TruncSatS, I64, F32, &[0xfc, 0x04]),
    (TruncSatU, I64, F32, &[0xfc, 0x05]),
    (TruncSatS, I64, F64, &[0xfc, 0x06]),
    (TruncSatU, I64, F64, &[0xfc, 0x07]),
];

/// The integer operations on two values in the order of their opcodes.
pub(crate) const INTEGER_BINARY: [Binary; 15] = [
    Add, Sub, Mul, DivS, DivU, RemS, RemU, And, Or, Xor, Shl, ShrS, ShrU, Rotl,
    Rotr,
];

/// The float operations on two values in the order of their opcodes.
pub(crate) const FLOAT_BINARY: [Binary; 7] =
    [Add, Sub, Mul, Div, Min, Max, Copysign];

/// The float operations on one value in the order of their opcodes.
pub(crate) const FLOAT_UNARY: [Unary; 7] =
    [Abs, Neg, Ceil, Floor, Trunc, Nearest, Sqrt];

/// The integer comparisons in the order of their opcodes.
pub(crate) const INTEGER_COMPARE: [Compare; 10] =
    [Eq, Ne, LtS, LtU, GtS, GtU, LeS, LeU, GeS, GeU];

/// The float comparisons in the order of their opcodes.
pub(crate) const FLOAT_COMPARE: [Compare; 6] = [Eq, Ne, Lt, Gt, Le, Ge];

/// The float operations on two vectors in the order of their opcodes.
pub(crate) const LANE_FLOAT: [Binary; 6] = [Add, Sub, Mul, Div, Min, Max];

/// The opcodes of the operations on one value by the types `I32`, `I64`,
/// `F32` and `F64`: runs of operations, each holding the opcode of its first
/// operation and the next opcode for each operation after it.
pub(crate) const UNARY: [&[(&[Unary], u8)]; 4] = [
    &[
        (&[Clz, Ctz, Popcnt], 0x67),
        (&[Eqz], 0x45),
        (&[Extend8S, Extend16S], 0xc0),
    ],
    &[
        (&[Clz, Ctz, Popcnt], 0x79),
        (&[Eqz], 0x50),
        (&[Extend8S, Extend16S, Extend32S], 0xc2),
    ],
    &[(&FLOAT_UNARY, 0x8b)],
    &[(&FLOAT_UNARY, 0x99)],
];

/// The opcodes of the operations on two values, in the runs of `UNARY`.
pub(crate) const BINARY: [&[(&[Binary], u8)]; 4] = [
    &[(&INTEGER_BINARY, 0x6a)],
    &[(&INTEGER_BINARY, 0x7c)],
    &[(&FLOAT_BINARY, 0x92)],
    &[(&FLOAT_BINARY, 0xa0)],
];

/// The opcodes of the comparisons, in the runs of `UNARY`.
pub(crate) const COMPARE: [&[(&[Compare], u8)]; 4] = [
    &[(&INTEGER_COMPARE, 0x46)],
    &[(&INTEGER_COMPARE, 0x51)],
    &[(&FLOAT_COMPARE, 0x5b)],
    &[(&FLOAT_COMPARE, 0x61)],
];

/// The opcodes of the lane operations on one vector, in the runs of
/// `UNARY`: the float operations of `Map` whose lanes answer what each
/// element answers alone.
pub(crate) const LANE_UNARY: [&[(&[Unary], u8)]; 4] = [
    &[],
    &[],
    &[
        (&[Abs, Neg], 0xe0),
        (&[Sqrt], 0xe3),
        (&[Ceil, Floor, Trunc, Nearest], 0x67),
    ],
    &[
        (&[Abs, Neg], 0xec),
        (&[Sqrt], 0xef),
        (&[Ceil, Floor], 0x74),
        (&[Trunc], 0x7a),
        (&[Nearest], 0x94),
    ],
];

/// The opcodes of the lane operations on two vectors, in the runs of
/// `UNARY`: the operations of `Zip` whose lanes answer what each element
/// answers alone.
pub(crate) const LANE_BINARY: [&[(&[Binary], u8)]; 4] = [
    &[
        (&[Add], 0xae),
        (&[Sub], 0xb1),
        (&[Mul], 0xb5),
        (&[And], 0x4e),
        (&[Or, Xor], 0x50),
    ],
    &[
        (&[Add], 0xce),
        (&[Sub], 0xd1),
        (&[Mul], 0xd5),
        (&[And], 0x4e),
        (&[Or, Xor], 0x50),
    ],
    &[(&LANE_FLOAT, 0xe4)],
    &[(&LANE_FLOAT, 0xf0)],
];
