//! The bounds Plugin, which guards every access of linear memory in PolyASM
//! IR.
//!
//! The rewrite plants a guard ahead of each instruction that reads or writes
//! linear memory. A guard widens each address and count to 64 bits, compares
//! every region the instruction reaches with the bytes linear memory spans,
//! and branches to a trap at the head of the record where a region passes the
//! end. Linear memory spans the pages of the program where zero records grow
//! it, and the pages `MemorySize` answers in a program that grows it. The
//! data of the program lies inside its pages, or the rewrite stops with
//! `InvalidInput`. Every record of the rewritten program thus holds
//! `BOUNDED_MEMORY`.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

use ::alloc::{vec, vec::Vec};
use ::core::mem::take;
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Attributes, Binary, Bytes, Compare, Convert, Gemm, Instruction,
        Label, Matrix, Program, Register, Type, Unary, Value,
    },
    machine::Capabilities,
    plugin::{Guard, Plugin},
};
use ::wasm_direct_core::error::{bail, error};

/// The Plugin of memory bounds.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BoundsPlugin;

/// Establishes `BOUNDED_MEMORY` of every record, whose accesses the rewrite
/// guards.
impl Guard for BoundsPlugin {
    fn establish(&self, _record: u32) -> Attributes {
        Attributes::BOUNDED_MEMORY
    }

    fn names(&self, visit: &mut dyn FnMut(&str)) {
        visit("bounds");
    }
}

/// Plants the guard of every access ahead of the access.
impl Plugin for BoundsPlugin {
    fn transform(
        &self,
        program: &mut Program,
        _offers: &[Capabilities],
    ) -> Result<()> {
        let pages = program.pages.saturating_mul(PAGE);
        for data in &program.data {
            let (at, length) = (data.at, u64::try_from(data.bytes.len()).ok());
            let end = length.and_then(|length| at.checked_add(length));
            if end.is_none_or(|end| end > pages) {
                bail!(InvalidInput, "the data at {at} passes linear memory")
            }
        }
        let mut bodies = program.records.iter().flat_map(|each| &each.body);
        let grows =
            bodies.any(|each| matches!(each, Instruction::MemoryGrow { .. }));
        let bytes = (!grows).then_some(pages);
        for record in &mut program.records {
            let body = take(&mut record.body);
            let labels = body.iter().filter_map(|each| match *each {
                Instruction::Label(Label(label)) => Some(label),
                _ => None,
            });
            let mut labels = self::above(labels);
            let start = Label(self::fresh(&mut labels)?);
            let trap = Label(self::fresh(&mut labels)?);
            let mut names = Vec::new();
            record.parameters.add(&mut names);
            body.add(&mut names);
            let mut next = self::above(names.iter().map(|each| each.index));
            let (index, ty) = (self::fresh(&mut next)?, Type::I32);
            let mut rewrite = Rewrite {
                body: vec![
                    Instruction::Jump(start),
                    Instruction::Label(trap),
                    Instruction::Trap,
                    Instruction::Label(start),
                ],
                bytes,
                next,
                flag: Register { index, ty },
                trap,
            };
            let head = rewrite.body.len();
            let length = head + body.len();
            for each in body {
                rewrite.guard(&each)?;
                rewrite.body.push(each);
            }
            record.body = if rewrite.body.len() > length {
                rewrite.body
            } else {
                rewrite.body.split_off(head)
            };
        }
        Ok(())
    }
}

/// The rewrite of one record.
struct Rewrite {
    /// The rewritten body.
    body: Vec<Instruction>,
    /// The bytes linear memory spans in a program that keeps its size.
    bytes: Option<u64>,
    /// The number of the next fresh register.
    next: u64,
    /// The register each comparison of a guard writes, numbered below every
    /// other register a guard writes.
    flag: Register,
    /// The landing of the trap.
    trap: Label,
}

impl Rewrite {
    /// Writes `op` over `a` and `b` into a fresh register.
    fn apply(&mut self, op: Binary, [a, b]: [Register; 2]) -> Result<Register> {
        self.emit(|to| Instruction::Binary { op, to, a, b })
    }

    /// Branches to the trap where `a` passes `b`.
    fn beyond(&mut self, a: Register, b: Register) {
        let (op, to) = (Compare::GtU, self.flag);
        self.body.push(Instruction::Compare { op, to, a, b });
        let (condition, to) = (to, self.trap);
        self.body.push(Instruction::Branch { condition, to });
    }

    /// Writes `value` into a fresh register.
    fn constant(&mut self, value: u64) -> Result<Register> {
        let value = Value::I64(value);
        self.emit(|to| Instruction::Const { to, value })
    }

    /// Writes the instruction `write` answers for a fresh 64-bit register,
    /// and answers the register.
    fn emit(
        &mut self,
        write: impl FnOnce(Register) -> Instruction,
    ) -> Result<Register> {
        let (index, ty) = (self::fresh(&mut self.next)?, Type::I64);
        let to = Register { index, ty };
        self.body.push(write(to));
        Ok(to)
    }

    /// Answers the address of `matrix` and the elements it spans over `rows`
    /// by `columns`: `(rows - 1) · stride + columns`, and zero for zero rows.
    /// A 64-bit size past `u32::MAX`, the range of BLAS, traps, so the
    /// product stays inside 64 bits.
    fn extent(
        &mut self,
        matrix: Matrix,
        rows: Register,
        columns: Register,
    ) -> Result<(Register, Register)> {
        let mut sizes = [rows, columns, matrix.stride];
        for size in &mut sizes {
            if size.ty == Type::I64 {
                let most = self.constant(u32::MAX.into())?;
                self.beyond(*size, most);
            }
            *size = self.wide(*size)?;
        }
        let [rows, columns, stride] = sizes;
        let one = self.constant(1)?;
        let last = self.apply(Binary::Sub, [rows, one])?;
        let span = self.apply(Binary::Mul, [last, stride])?;
        let otherwise = self.apply(Binary::Add, [span, columns])?;
        let (op, to, from) = (Unary::Eqz, self.flag, rows);
        self.body.push(Instruction::Unary { op, to, from });
        let (condition, then) = (to, rows);
        let count = self.emit(|to| Instruction::Select {
            to,
            condition,
            then,
            otherwise,
        })?;
        Ok((matrix.address, count))
    }

    /// Plants the guard of every region `instruction` reaches: each region,
    /// a base address and a count of elements of `width` bytes, ends inside
    /// linear memory. The guard reuses the registers above the flag.
    fn guard(&mut self, instruction: &Instruction) -> Result<()> {
        self.next = u64::from(self.flag.index) + 1;
        let width = match *instruction {
            Instruction::Map { element, .. }
            | Instruction::Zip { element, .. }
            | Instruction::Softmax { element, .. }
            | Instruction::Gemm(Gemm { element, .. }) => element.bytes(),
            Instruction::Reduce { to: value, .. }
            | Instruction::Dot { to: value, .. }
            | Instruction::Axpy { alpha: value, .. } => value.ty.bytes(),
            _ => Bytes::One,
        };
        let regions = match *instruction {
            Instruction::Load { access, .. }
            | Instruction::Store { access, .. }
            | Instruction::Atomic { access, .. }
            | Instruction::Exchange { access, .. } => {
                let bytes = u64::from(access.bytes.count());
                let end = self.constant(access.offset.saturating_add(bytes))?;
                vec![(access.address, end)]
            }
            Instruction::MemoryCopy { to, from, length } => {
                vec![(to, length), (from, length)]
            }
            Instruction::MemoryFill { to, length, .. } => vec![(to, length)],
            Instruction::Map {
                to, from, count, ..
            }
            | Instruction::Softmax {
                to, from, count, ..
            } => {
                vec![(to, count), (from, count)]
            }
            Instruction::Zip {
                to, a, b, count, ..
            } => {
                vec![(to, count), (a, count), (b, count)]
            }
            Instruction::Reduce { from, count, .. } => vec![(from, count)],
            Instruction::Dot { a, b, count, .. }
            | Instruction::Axpy {
                x: a, y: b, count, ..
            } => {
                vec![(a, count), (b, count)]
            }
            Instruction::Gemm(gemm) => vec![
                self.extent(gemm.a, gemm.rows, gemm.depth)?,
                self.extent(gemm.b, gemm.depth, gemm.columns)?,
                self.extent(gemm.c, gemm.rows, gemm.columns)?,
            ],
            _ => return Ok(()),
        };
        let limit = match self.bytes {
            Some(bytes) => self.constant(bytes)?,
            None => {
                let pages = self.emit(|to| Instruction::MemorySize { to })?;
                let page = self.constant(PAGE)?;
                self.apply(Binary::Mul, [pages, page])?
            }
        };
        for (base, count) in regions {
            let base = self.wide(base)?;
            self.beyond(base, limit);
            let mut room = self.apply(Binary::Sub, [limit, base])?;
            if width != Bytes::One {
                let shift = width.count().trailing_zeros();
                let shift = self.constant(shift.into())?;
                room = self.apply(Binary::ShrU, [room, shift])?;
            }
            let count = self.wide(count)?;
            self.beyond(count, room);
        }
        Ok(())
    }

    /// Answers `from` widened to 64 bits with zero bits.
    fn wide(&mut self, from: Register) -> Result<Register> {
        if from.ty == Type::I64 {
            return Ok(from);
        }
        let op = Convert::ExtendU;
        self.emit(|to| Instruction::Convert { op, to, from })
    }
}

/// Answers the number above every number of `numbers`.
fn above(numbers: impl Iterator<Item = u32>) -> u64 {
    numbers.map(|each| u64::from(each) + 1).max().unwrap_or(0)
}

/// Answers the fresh number `next` holds and moves `next` past it.
fn fresh(next: &mut u64) -> Result<u32> {
    let number = u32::try_from(*next);
    *next += 1;
    number.map_err(|_| error!(InvalidInput, "a guard name passes u32::MAX"))
}

/// A piece of PolyASM IR, which names registers.
trait Names {
    /// Adds every register this piece names to `names`.
    fn add(&self, _names: &mut Vec<Register>) {}
}

impl Names for Access {
    fn add(&self, names: &mut Vec<Register>) {
        names.push(self.address);
    }
}

impl Names for Gemm {
    fn add(&self, names: &mut Vec<Register>) {
        names.extend([self.rows, self.columns, self.depth]);
        for matrix in [self.a, self.b, self.c] {
            names.extend([matrix.address, matrix.stride]);
        }
    }
}

impl Names for Register {
    fn add(&self, names: &mut Vec<Register>) {
        names.push(*self);
    }
}

impl<T: Names> Names for [T] {
    fn add(&self, names: &mut Vec<Register>) {
        self.iter().for_each(|each| each.add(names));
    }
}

impl Names for Label {}

names! {
    Label(label), Jump(label), Branch { condition }, Switch { index },
    Call { arguments, results }, CallIndirect { callee, arguments, results },
    Host { arguments, results }, Return(values), Trap, Const { to },
    Move { to, from }, Select { to, condition, then, otherwise },
    Unary { to, from }, Binary { to, a, b }, Compare { to, a, b },
    Convert { to, from }, Load { to, access }, Store { from, access },
    Atomic { to, access, value },
    Exchange { to, access, expected, replacement }, Fence, GlobalGet { to },
    GlobalSet { from }, MemorySize { to }, MemoryGrow { to, pages },
    MemoryCopy { to, from, length }, MemoryFill { to, value, length },
    Exp { to, from }, Map { to, from, count }, Zip { to, a, b, count },
    Reduce { to, from, count }, Dot { to, a, b, count },
    Axpy { alpha, x, y, count }, Gemm(gemm), Softmax { to, from, count },
}

/// Writes the names of every instruction from one row per variant: the
/// variant and each of its fields that names registers.
macro names($(
    $variant:ident $(($item:ident))? $({ $($field:ident),* })?
),* $(,)?) {
    impl Names for Instruction {
        fn add(&self, names: &mut Vec<Register>) {
            match self {
                $(Self::$variant $(($item))? $({ $($field,)* .. })? => {
                    $($item.add(names);)?
                    $($($field.add(names);)*)?
                })*
            }
        }
    }
}
