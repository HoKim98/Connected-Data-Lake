//! The PolyASM machine, whose target is PolyASM bytecode.
//!
//! The machine writes each instruction it receives as its own row of the
//! PolyASM image, the complex instructions included, so the image keeps every
//! complex instruction for the machine that reads the image to spell with its
//! own engines.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

use ::alloc::{borrow::ToOwned, vec::Vec};
use ::core::mem::take;
use ::polyasm_format::Bytecode;
use ::polytime_core::{
    Result,
    ir::{
        Access, Architecture, Atomic, Binary, Compare, Convert, Families, Gemm,
        Instruction, Label, Matrix, Program, Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::wasm_direct_core::error::bail;

/// The Machine of PolyASM bytecode; `Vec::<u8>::from(&machine)` answers the
/// image it writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolyasmMachine {
    /// The program the machine opens, each record it closes holding the rows
    /// it wrote.
    image: Program,
    /// The ordinal of the open record.
    open: Option<usize>,
    /// The rows of the open record.
    body: Vec<Instruction>,
    /// The number of the next fresh register.
    registers: u32,
    /// The number of the next fresh label.
    labels: u32,
}

/// Answers the PolyASM image of the program this machine writes.
impl From<&PolyasmMachine> for Vec<u8> {
    fn from(machine: &PolyasmMachine) -> Self {
        ::polyasm_format::encode(&machine.image)
    }
}

rows! {
    emit_label Label(label: Label);
    emit_jump Jump(to: Label);
    emit_branch Branch { condition, to: Label };
    emit_switch Switch { index, targets: &[Label], default: Label };
    emit_call Call {
        record: u32, arguments: &[Register], results: &[Register]
    };
    emit_call_indirect CallIndirect {
        callee, arguments: &[Register], results: &[Register]
    };
    emit_host Host {
        import: u32, arguments: &[Register], results: &[Register]
    };
    emit_return Return(values: &[Register]);
    emit_trap Trap;
    emit_const Const { to, value: Value };
    emit_move Move { to, from };
    emit_select Select { to, condition, then, otherwise };
    emit_unary Unary { op: Unary, to, from };
    emit_binary Binary { op: Binary, to, a, b };
    emit_compare Compare { op: Compare, to, a, b };
    emit_convert Convert { op: Convert, to, from };
    emit_load Load { to, access: Access, signed: bool };
    emit_store Store { from, access: Access };
    emit_atomic Atomic { op: Atomic, to, access: Access, value };
    emit_exchange Exchange { to, access: Access, expected, replacement };
    emit_fence Fence;
    emit_global_get GlobalGet { to, global: u32 };
    emit_global_set GlobalSet { global: u32, from };
    emit_memory_size MemorySize { to };
    emit_memory_grow MemoryGrow { to, pages };
    emit_memory_copy MemoryCopy { to, from, length };
    emit_memory_fill MemoryFill { to, value, length };
    emit_exp Exp { to, from };
    emit_map Map { op: Unary, element: Type, to, from, count };
    emit_zip Zip { op: Binary, element: Type, to, a, b, count };
    emit_reduce Reduce { op: Binary, to, from, count };
    emit_dot Dot { to, a, b, count };
    emit_axpy Axpy { alpha, x, y, count };
    emit_gemm Gemm(gemm: &Gemm);
    emit_softmax Softmax { element: Type, to, from, count };
}

/// The guest state of the bytecode target, which runs zero guests and holds
/// zero bytes of memory.
impl Environment for PolyasmMachine {
    fn memory(&mut self) -> &mut [u8] {
        &mut []
    }
}

/// The PolyASM target, which spells every family as its own rows.
impl Machine for PolyasmMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: Families::all(),
            architecture: Architecture::Polyasm,
            ..Capabilities::default()
        }
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        let ordinal = usize::try_from(record).ok();
        let Some(source) = ordinal.and_then(|k| program.records.get(k)) else {
            bail!(InvalidInput, "record {record} lies outside the program")
        };
        if self.image.records.is_empty() {
            self.image.clone_from(program);
        }
        (self.registers, self.labels) = (0, 0);
        source.parameters.raise(self);
        source.body.raise(self);
        self.body.clear();
        self.open = ordinal;
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let open = self.open.take();
        let Some(record) = open.and_then(|k| self.image.records.get_mut(k))
        else {
            bail!(InvalidInput, "a close arrives with zero records open")
        };
        let mut code = Vec::new();
        self.body.iter().for_each(|row| row.write(&mut code));
        record.body = take(&mut self.body);
        Ok(code.len())
    }
}

/// A piece of PolyASM IR, which names registers and labels.
trait Names {
    /// Raises the fresh names of `machine` above every number this piece
    /// names.
    fn raise(&self, _machine: &mut PolyasmMachine) {}
}

impl Names for Register {
    fn raise(&self, machine: &mut PolyasmMachine) {
        machine.registers = machine.registers.max(self.index + 1);
    }
}

impl Names for Label {
    fn raise(&self, machine: &mut PolyasmMachine) {
        machine.labels = machine.labels.max(self.0 + 1);
    }
}

impl Names for Access {
    fn raise(&self, machine: &mut PolyasmMachine) {
        self.address.raise(machine);
    }
}

impl Names for Matrix {
    fn raise(&self, machine: &mut PolyasmMachine) {
        [self.address, self.stride].raise(machine);
    }
}

impl Names for Gemm {
    fn raise(&self, machine: &mut PolyasmMachine) {
        [self.rows, self.columns, self.depth].raise(machine);
        [self.a, self.b, self.c].raise(machine);
    }
}

impl<T: Names> Names for [T] {
    fn raise(&self, machine: &mut PolyasmMachine) {
        self.iter().for_each(|item| item.raise(machine));
    }
}

impl Names for Atomic {}
impl Names for Binary {}
impl Names for Compare {}
impl Names for Convert {}
impl Names for Type {}
impl Names for Unary {}
impl Names for Value {}
impl Names for bool {}
impl Names for u32 {}

/// Names the type of one operand: the type it states, or `Register`.
macro operand {
    () => { Register },
    ($ty:ty) => { $ty },
}

/// Writes the Emitter of the machine and the names of every instruction from
/// one row each: the method, the variant and its operands, each operand
/// holding the type it states and a bare operand holding a `Register`.
macro rows($(
    $method:ident $variant:ident $(($item:ident: $item_ty:ty))?
    $({ $($field:ident $(: $field_ty:ty)?),* })?;
)*) {
    /// Writes every instruction as its row, the complex instructions
    /// included, each argument in its owned form.
    impl Emitter for PolyasmMachine {
        fn register(&mut self, ty: Type) -> Register {
            let index = self.registers;
            self.registers += 1;
            Register { index, ty }
        }

        fn label(&mut self) -> Label {
            let label = Label(self.labels);
            self.labels += 1;
            label
        }

        $(fn $method(
            &mut self,
            $($item: $item_ty)? $($($field: operand!($($field_ty)?)),*)?
        ) -> Result<()> {
            $(let $item = $item.to_owned();)?
            $($(let $field = $field.to_owned();)*)?
            self.body
                .push(Instruction::$variant $(($item))? $({ $($field),* })?);
            Ok(())
        })*
    }

    /// Raises the fresh names above the operands of each instruction.
    impl Names for Instruction {
        fn raise(&self, machine: &mut PolyasmMachine) {
            match self {
                $(Self::$variant $(($item))? $({ $($field),* })? => {
                    $($item.raise(machine);)?
                    $($($field.raise(machine);)*)?
                })*
            }
        }
    }
}
