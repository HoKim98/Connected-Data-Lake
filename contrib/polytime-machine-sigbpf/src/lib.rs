//! The sigBPF Machine, whose target is a signal transition laid as one
//! circuit of multiplexers.
//!
//! A signal transition is a record whose parameters hold the words one step
//! reads and whose return answers the words the step writes, the form of one
//! sigBPF step. The machine writes each record as its PolyASM rows through
//! the PolyASM Machine, each bulk move of linear memory through the rows of
//! its default body, and lays a record with every record its calls reach as one
//! circuit: a reduced ordered decision diagram over the bits of the
//! parameters, each node a multiplexer whose select line is one input bit.
//! Integer sums, products, quotients, bitwise operations, shifts, rotations,
//! counts, extensions, comparisons, selections, branches, switches and calls
//! follow their WebAssembly meaning bit for bit, a float value passes as its
//! bits, and each loop turns until zero inputs reach its next turn, so the
//! machine demands `BOUNDED_LOOPS` of every record it takes.
//!
//! The circuit answers the bits of each result, the lowest first, and one
//! stop bit, which a trap, a zero divisor, the quotient of the least value by
//! -1 and a call past the eighth frame set. `Environment::enter` runs the
//! circuit of a record over its arguments and stops with `Interrupted` where
//! the stop bit holds one, and `Vec::<u8>::try_from(&machine)` answers the
//! gates of the circuit of the entry. Linear memory, globals, imports, calls
//! through a register and float operations lie outside the circuit, and a
//! circuit past its budgets of rows and nodes stops with `InvalidInput`.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

mod circuit;
mod consts;

use ::alloc::{collections::BTreeMap, vec::Vec};
use ::polytime_core::{
    Result,
    ir::{
        Architecture, Attributes, Binary, Compare, Convert, Families, Label,
        Program, Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::U64Primitive,
};

use crate::circuit::Circuit;

/// The Machine of sigBPF; `Vec::<u8>::try_from(&machine)` answers the gates
/// of the circuit of the entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SigbpfMachine {
    /// The PolyASM Machine, which writes the rows of every record.
    rows: PolyasmMachine,
    /// The record a run of the program enters.
    entry: Option<u32>,
    /// The ordinal of the open record.
    open: Option<u32>,
    /// Each record the machine closes, by ordinal, with its circuit once a
    /// run lays it.
    laid: BTreeMap<u32, Option<Circuit>>,
}

/// Lays the circuit of the entry and answers its gates as little-endian words
/// of eight bytes: the counts of the input bits, the gates and the output
/// bits, the wire of each output bit, then the select, clear and set wires of
/// each gate. Wire 0 holds zero and wire 1 one, the input bits follow from
/// wire 2 parameter by parameter, the lowest bit first, and the gates follow
/// in their order, each one after the gates it reads.
impl TryFrom<&SigbpfMachine> for Vec<u8> {
    type Error = Error;

    fn try_from(machine: &SigbpfMachine) -> Result<Self> {
        let Some(entry) = machine.entry else {
            bail!(InvalidInput, "the program names zero entries")
        };
        let words = machine.lay(entry)?.gates();
        Ok(words
            .iter()
            .flat_map(|w| w.to_u64().to_le_bytes())
            .collect())
    }
}

emits! {
    emit_label(label: Label), emit_jump(to: Label),
    emit_branch(condition, to: Label),
    emit_switch(index, targets: &[Label], default: Label),
    emit_call(record: u32, arguments: &[Register], results: &[Register]),
    emit_return(values: &[Register]), emit_trap(),
    emit_const(to, value: Value), emit_move(to, from),
    emit_select(to, condition, then, otherwise),
    emit_unary(op: Unary, to, from), emit_binary(op: Binary, to, a, b),
    emit_compare(op: Compare, to, a, b), emit_convert(op: Convert, to, from),
}

/// The guest state of the sigBPF target: the circuit of each record, run over
/// its arguments, with zero bytes of memory.
impl Environment for SigbpfMachine {
    fn memory(&mut self) -> &mut [u8] {
        &mut []
    }

    fn enter(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        if self.laid.get(&record).is_some_and(Option::is_none) {
            let circuit = self.lay(record)?;
            self.laid.insert(record, Some(circuit));
        }
        let Some(Some(circuit)) = self.laid.get(&record) else {
            bail!(Unsupported, "record {record} lies outside this environment")
        };
        circuit.run(arguments, results)
    }
}

/// The sigBPF target, which spells the integer base and division and demands
/// loops that end.
impl Machine for SigbpfMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: Families::DIVIDE,
            accelerates: Families::empty(),
            demands: Attributes::BOUNDED_LOOPS,
            architecture: Architecture::Ebpf,
            extensions: &[],
        }
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        self.rows.open(program, record)?;
        (self.entry, self.open) = (program.entry, Some(record));
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let bytes = self.rows.close()?;
        // Every circuit lays afresh over the rows the records hold from here.
        self.laid.values_mut().for_each(|circuit| *circuit = None);
        self.laid
            .extend(self.open.take().map(|record| (record, None)));
        Ok(bytes)
    }
}

impl SigbpfMachine {
    /// Lays the circuit of `record` over the rows of the records the machine
    /// closes.
    fn lay(&self, record: u32) -> Result<Circuit> {
        let program = ::polyasm_format::decode(&Vec::<u8>::from(&self.rows))?;
        Circuit::lay(&program, &self.laid, record)
    }
}

/// Writes the Emitter of the machine from one row per method the circuit
/// spells, each operand of the register type where the row spells its name
/// alone: each such method hands its operands to the same method of the
/// PolyASM Machine, and every other method keeps the body the trait defines.
macro emits($($method:ident($($name:ident $(: $ty:ty)?),*)),* $(,)?) {
    /// Writes every row the circuit spells through the PolyASM Machine.
    impl Emitter for SigbpfMachine {
        fn register(&mut self, ty: Type) -> Register {
            self.rows.register(ty)
        }

        fn label(&mut self) -> Label {
            self.rows.label()
        }

        $(fn $method(&mut self, $($name: operand!($($ty)?)),*) -> Result<()> {
            self.rows.$method($($name),*)
        })*
    }
}

/// Answers the type of an operand: the type its row names, or `Register`.
macro operand {
    () => { Register },
    ($ty:ty) => { $ty },
}
