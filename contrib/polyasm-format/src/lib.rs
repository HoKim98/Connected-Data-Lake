//! The PolyASM bytecode format: PolyASM IR as bytes.
//!
//! PolyASM is the CISC form of WebAssembly, and its bytecode spells the
//! records of a [`Program`] over virtual registers alone. Each instruction
//! takes one row: the byte of its opcode, then its operands in the order its
//! variant names them. A number takes the unsigned LEB128 form, a register its
//! number and then its type, a list its length and then its items, a name its
//! UTF-8 bytes as a list, and an image the magic `POLY` and then its program.
//! A record spells the extension function it holds the fallback body of, as
//! its namespace and its name, ahead of its registers.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

pub mod consts;

use ::alloc::{string::String, vec::Vec};
use ::polytime_core::{
    Result,
    ir::{
        Access, Architecture, Atomic, Attributes, Binary, Bytes, Compare,
        Convert, Data, Extension, Hint, Import, Instruction, Label, Program,
        Record, Register, Type, Unary, Value,
    },
};
use ::wasm_direct_core::error::{bail, error};

use crate::consts::MAGIC;

/// The bytecode form of one piece of PolyASM IR.
pub trait Bytecode: Sized {
    /// Writes this piece at the end of `out`.
    fn write(&self, out: &mut Vec<u8>);

    /// Reads one piece from the front of `input` and moves `input` past it.
    fn read(input: &mut &[u8]) -> Result<Self>;
}

/// Answers the image of `program`: the magic, then the program.
pub fn encode(program: &Program) -> Vec<u8> {
    let mut image = MAGIC.to_vec();
    program.write(&mut image);
    image
}

/// Reads the program of `image`.
pub fn decode(image: &[u8]) -> Result<Program> {
    let Some(mut program) = image.strip_prefix(&MAGIC) else {
        bail!(InvalidData, "a PolyASM image opens with the magic POLY")
    };
    Program::read(&mut program)
}

impl Bytecode for u8 {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(*self);
    }

    fn read(input: &mut &[u8]) -> Result<Self> {
        let (&byte, rest) = input.split_first().ok_or_else(|| {
            error!(UnexpectedEof, "the bytecode ends in a row")
        })?;
        *input = rest;
        Ok(byte)
    }
}

impl Bytecode for bool {
    fn write(&self, out: &mut Vec<u8>) {
        u8::from(*self).write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self> {
        Ok(u8::read(input)? != 0)
    }
}

impl Bytecode for u32 {
    fn write(&self, out: &mut Vec<u8>) {
        u64::from(*self).write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self> {
        Self::try_from(u64::read(input)?)
            .map_err(|_| error!(InvalidData, "a number runs past 32 bits"))
    }
}

impl Bytecode for u64 {
    fn write(&self, out: &mut Vec<u8>) {
        let mut rest = *self;
        while rest >= 0x80 {
            out.push(rest.to_le_bytes()[0] | 0x80);
            rest >>= 7;
        }
        out.push(rest.to_le_bytes()[0]);
    }

    fn read(input: &mut &[u8]) -> Result<Self> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = u8::read(input)?;
            value |= Self::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Ok(value);
            }
        }
        bail!(InvalidData, "a number runs past 64 bits")
    }
}

impl Bytecode for Attributes {
    fn write(&self, out: &mut Vec<u8>) {
        self.bits().write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self> {
        u8::read(input).map(Self::from_bits_retain)
    }
}

impl Bytecode for Label {
    fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self> {
        u32::read(input).map(Self)
    }
}

impl Bytecode for String {
    fn write(&self, out: &mut Vec<u8>) {
        self.as_bytes().to_vec().write(out);
    }

    fn read(input: &mut &[u8]) -> Result<Self> {
        Self::from_utf8(Vec::read(input)?)
            .map_err(|_| error!(InvalidData, "a name spells UTF-8"))
    }
}

impl<T: Bytecode> Bytecode for Option<T> {
    fn write(&self, out: &mut Vec<u8>) {
        self.is_some().write(out);
        if let Some(value) = self {
            value.write(out);
        }
    }

    fn read(input: &mut &[u8]) -> Result<Self> {
        bool::read(input)?.then(|| T::read(input)).transpose()
    }
}

impl<T: Bytecode> Bytecode for Vec<T> {
    fn write(&self, out: &mut Vec<u8>) {
        u64::try_from(self.len()).unwrap_or(u64::MAX).write(out);
        self.iter().for_each(|item| item.write(out));
    }

    fn read(input: &mut &[u8]) -> Result<Self> {
        (0..u64::read(input)?).map(|_| T::read(input)).collect()
    }
}

/// Implements [`Bytecode`] for each struct as its fields in order, and for
/// each enum as the tag of its variant and then the fields of the variant.
macro bytecode(
    $(struct $name:ident { $($field:ident),* })*
    $(enum $kind:ident {
        $($tag:literal $variant:ident
            $(($($item:ident),*))? $({ $($named:ident),* })?),* $(,)?
    })*
) {
    $(impl Bytecode for $name {
        fn write(&self, out: &mut Vec<u8>) {
            $(self.$field.write(out);)*
        }

        fn read(input: &mut &[u8]) -> Result<Self> {
            Ok(Self { $($field: Bytecode::read(input)?),* })
        }
    })*

    $(impl Bytecode for $kind {
        fn write(&self, out: &mut Vec<u8>) {
            match self {
                $(Self::$variant $(($($item),*))? $({ $($named),* })? => {
                    out.push($tag);
                    $($($item.write(out);)*)?
                    $($($named.write(out);)*)?
                })*
            }
        }

        fn read(input: &mut &[u8]) -> Result<Self> {
            Ok(match u8::read(input)? {
                $($tag => {
                    $($(let $item = Bytecode::read(input)?;)*)?
                    $($(let $named = Bytecode::read(input)?;)*)?
                    Self::$variant $(($($item),*))? $({ $($named),* })?
                })*
                tag => bail!(
                    InvalidData,
                    "{tag} lies outside the rows of {}",
                    stringify!($kind),
                ),
            })
        }
    })*
}

bytecode! {
    struct Access { address, offset, bytes, atomic }
    struct Data { at, bytes }
    struct Extension { namespace, name }
    struct Hint { record, call, attributes, architecture }
    struct Import { name, parameters, results }
    struct Program {
        entry, records, imports, globals, pages, data, segments, tables,
        elements, hints
    }
    struct Record { name, extension, parameters, results, body }
    struct Register { index, ty }
    enum Architecture {
        0 Current, 1 Polyasm, 2 Host, 3 Wasm, 4 Gpu, 5 Npu, 6 Dpu, 7 Fpga,
        8 Ebpf,
    }
    enum Atomic { 0 Add, 1 Sub, 2 And, 3 Or, 4 Xor, 5 Swap }
    enum Binary {
        0 Add, 1 Sub, 2 Mul, 3 DivS, 4 DivU, 5 RemS, 6 RemU, 7 And, 8 Or,
        9 Xor, 10 Shl, 11 ShrS, 12 ShrU, 13 Rotl, 14 Rotr, 15 Div, 16 Min,
        17 Max, 18 Copysign,
    }
    enum Bytes { 0 One, 1 Two, 2 Four, 3 Eight }
    enum Compare {
        0 Eq, 1 Ne, 2 LtS, 3 LtU, 4 GtS, 5 GtU, 6 LeS, 7 LeU, 8 GeS, 9 GeU,
        10 Lt, 11 Gt, 12 Le, 13 Ge,
    }
    enum Convert {
        0 Wrap, 1 ExtendS, 2 ExtendU, 3 TruncS, 4 TruncU, 5 TruncSatS,
        6 TruncSatU, 7 FloatS, 8 FloatU, 9 Demote, 10 Promote, 11 Reinterpret,
    }
    enum Instruction {
        0 Label(label),
        1 Jump(to),
        2 Branch { condition, to },
        3 Switch { index, targets, default },
        4 Call { record, arguments, results },
        5 CallIndirect { callee, arguments, results },
        6 Host { import, arguments, results },
        7 Return(values),
        8 Trap,
        9 Const { to, value },
        10 Move { to, from },
        11 Select { to, condition, then, otherwise },
        12 Unary { op, to, from },
        13 Binary { op, to, a, b },
        14 Compare { op, to, a, b },
        15 Convert { op, to, from },
        16 Load { to, access, signed },
        17 Store { from, access },
        18 Atomic { op, to, access, value },
        19 Exchange { to, access, expected, replacement },
        20 Fence,
        21 GlobalGet { to, global },
        22 GlobalSet { global, from },
        23 MemorySize { to },
        24 MemoryGrow { to, pages },
        25 MemoryCopy { to, from, length },
        26 MemoryFill { to, value, length },
        27 MemoryInit { segment, to, from, length },
        28 DataDrop { segment },
        29 TableGet { to, table, index },
        30 TableSet { table, index, from },
        31 TableSize { to, table },
        32 TableGrow { to, table, value, count },
        33 TableFill { table, to, value, count },
        34 TableCopy { table, source, to, from, count },
        35 TableInit { table, segment, to, from, count },
        36 ElemDrop { segment },
        37 Notify { to, access, count },
        38 Wait { to, access, expected, timeout },
    }
    enum Type { 0 I32, 1 I64, 2 F32, 3 F64 }
    enum Unary {
        0 Clz, 1 Ctz, 2 Popcnt, 3 Eqz, 4 Extend8S, 5 Extend16S, 6 Extend32S,
        7 Abs, 8 Neg, 9 Sqrt, 10 Ceil, 11 Floor, 12 Trunc, 13 Nearest,
    }
    enum Value { 0 I32(bits), 1 I64(bits), 2 F32(bits), 3 F64(bits) }
}
