//! The fuel Plugin, which bounds the steps of every run of PolyASM IR.
//!
//! Under a budget the rewrite adds a global that holds the fuel, the budget on
//! entry, after every global of the program. It charges each run of
//! instructions at the landing that opens it, the entry of the record or a
//! label: a charge takes the count of instructions up to the next label,
//! labels apart, from the fuel, and branches to a trap at the head of the
//! record where the fuel holds less than that count. Every transfer lands on a
//! label and every call returns into a run its landing already charged, so the
//! fuel pays for each instruction ahead of its step: the instructions of one
//! instance take the budget in steps at most, and every record holds
//! `BOUNDED_STEPS`. The charges are base instructions, alike on every machine
//! and in every form, so the guard admits every step a stepping form asks. A
//! record of labels alone stays as it stands, and the default plugin names
//! zero budget and keeps every program as it stands.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

use ::alloc::vec;
use ::core::mem::take;
use ::polytime_core::{
    Result,
    ir::{
        Access, Attributes, Binary, Compare, Gemm, Instruction, Label, Program,
        Register, Type, Value,
    },
    machine::Capabilities,
    plugin::{Guard, Plugin},
};
use ::wasm_direct_core::error::bail;

/// The Plugin of execution fuel.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FuelPlugin {
    /// The steps the runs of one instance take in all, where a caller names a
    /// budget.
    budget: Option<u64>,
}

/// Builds the plugin under the budget a caller names.
impl From<Option<u64>> for FuelPlugin {
    fn from(budget: Option<u64>) -> Self {
        Self { budget }
    }
}

/// Establishes `BOUNDED_STEPS` of every record under a budget, whose runs the
/// rewrite charges.
impl Guard for FuelPlugin {
    fn establish(&self, _record: u32) -> Attributes {
        self.budget
            .map_or(Attributes::empty(), |_| Attributes::BOUNDED_STEPS)
    }

    fn names(&self, visit: &mut dyn FnMut(&str)) {
        visit("fuel");
    }
}

/// Plants the charge of every run at the landing that opens the run.
impl Plugin for FuelPlugin {
    fn transform(
        &self,
        program: &mut Program,
        _offers: &[Capabilities],
    ) -> Result<()> {
        let Some(budget) = self.budget else {
            return Ok(());
        };
        let Ok(global) = u32::try_from(program.globals.len()) else {
            bail!(InvalidInput, "the fuel global passes u32::MAX")
        };
        program.globals.push(Value::I64(budget));
        let landing =
            |each: &Instruction| matches!(each, Instruction::Label(_));
        for record in &mut program.records {
            if record.body.iter().all(landing) {
                continue;
            }
            // Labels and registers count apart, so the numbers from `n` on,
            // above every label and register of the record, name both.
            let above = record.parameters.above().max(record.body.above());
            let Ok(n) = u32::try_from(above + 2).map(|last| last - 2) else {
                bail!(InvalidInput, "the fuel names pass u32::MAX")
            };
            let (start, trap, ty) = (Label(n), Label(n + 1), Type::I64);
            let [fuel, price] = [n, n + 1].map(|index| Register { index, ty });
            let (index, ty) = (n + 2, Type::I32);
            let flag = Register { index, ty };
            let (op, to, a, b) = (Compare::LtU, flag, fuel, price);
            let compare = Instruction::Compare { op, to, a, b };
            let (op, to) = (Binary::Sub, fuel);
            let spend = Instruction::Binary { op, to, a, b };
            let (condition, to) = (flag, trap);
            let charge = [
                Instruction::GlobalGet { to: fuel, global },
                compare,
                Instruction::Branch { condition, to },
                spend,
                Instruction::GlobalSet { global, from: fuel },
            ];
            let body = take(&mut record.body);
            record.body = vec![
                Instruction::Jump(start),
                Instruction::Label(trap),
                Instruction::Trap,
                Instruction::Label(start),
            ];
            for run in body.split_inclusive(landing) {
                let steps = run.iter().map(|each| u64::from(!landing(each)));
                let value = Value::I64(steps.sum());
                if value != Value::I64(0) {
                    record.body.push(Instruction::Const { to: price, value });
                    record.body.extend_from_slice(&charge);
                }
                record.body.extend_from_slice(run);
            }
        }
        Ok(())
    }
}

/// A piece of PolyASM IR, which names registers and labels.
trait Names {
    /// Answers the number above every register and every label this piece
    /// names.
    fn above(&self) -> u64;
}

impl Names for Access {
    fn above(&self) -> u64 {
        self.address.above()
    }
}

impl Names for Gemm {
    fn above(&self) -> u64 {
        let sizes = [self.rows, self.columns, self.depth];
        let matrices = [self.a, self.b, self.c].map(|m| [m.address, m.stride]);
        sizes.above().max(matrices.as_flattened().above())
    }
}

impl Names for Label {
    fn above(&self) -> u64 {
        u64::from(self.0) + 1
    }
}

impl Names for Register {
    fn above(&self) -> u64 {
        u64::from(self.index) + 1
    }
}

impl<T: Names> Names for [T] {
    fn above(&self) -> u64 {
        self.iter().map(T::above).max().unwrap_or(0)
    }
}

names! {
    Label(label), Jump(label), Branch { condition, to },
    Switch { index, targets, default }, Call { arguments, results },
    CallIndirect { callee, arguments, results }, Host { arguments, results },
    Return(values), Trap, Const { to }, Move { to, from },
    Select { to, condition, then, otherwise }, Unary { to, from },
    Binary { to, a, b }, Compare { to, a, b }, Convert { to, from },
    Load { to, access }, Store { from, access }, Atomic { to, access, value },
    Exchange { to, access, expected, replacement }, Fence, GlobalGet { to },
    GlobalSet { from }, MemorySize { to }, MemoryGrow { to, pages },
    MemoryCopy { to, from, length }, MemoryFill { to, value, length },
    Exp { to, from }, Map { to, from, count }, Zip { to, a, b, count },
    Reduce { to, from, count }, Dot { to, a, b, count },
    Axpy { alpha, x, y, count }, Gemm(gemm), Softmax { to, from, count },
}

/// Writes the names of every instruction from one row per variant: the
/// variant and each of its fields that names registers or labels.
macro names($(
    $variant:ident $(($item:ident))? $({ $($field:ident),* })?
),* $(,)?) {
    impl Names for Instruction {
        fn above(&self) -> u64 {
            match self {
                $(Self::$variant $(($item))? $({ $($field,)* .. })? => {
                    0_u64 $(.max($item.above()))? $($(.max($field.above()))*)?
                })*
            }
        }
    }
}
