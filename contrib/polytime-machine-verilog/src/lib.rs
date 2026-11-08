//! The Verilog Machine, whose target is one hardware design in the Verilog of
//! IEEE 1364-2005.
//!
//! The machine writes each record as arms of one `case` over the arm `pc` of
//! the module `polytime`, one arm for each clock, and
//! `Vec::<u8>::from(&machine)` answers that module with the arms of every
//! record it closes. Each register is a 64-bit cell of the frame `x[d]` at the
//! depth `d` of the run, a 32-bit value with zero over its upper half. A call
//! writes its arguments into the frame `x[d + 1]` and the arm it returns to
//! into `back[d + 1]`, a return writes its values into `answer` and resumes at
//! `back[d]`, and a call past the 64th frame traps. Linear memory is the byte
//! array `memory`, laid with the data of the program, the globals are the
//! cells `g`, and linear memory keeps its size. Integer division traps on a
//! zero divisor and on the quotient of the least value by -1, an atomic access
//! traps off its alignment, and each complex instruction writes the arms of
//! the base instructions of its default body. Float arithmetic, imports and
//! calls through a register lie outside the design.
//!
//! The module samples `record` and the packed `arguments`, parameter 0 in the
//! lowest bits, while `rst_n` holds zero, and steps one arm at each rising
//! edge of `clk` until `done` or `trapped` holds one, with the values of the
//! return packed into `results` the same way. A call into a record outside
//! the design traps. `Environment::enter` steps the same arms over linear
//! memory and the globals of the machine, and stops with `Interrupted` where
//! the run traps or reaches past linear memory. The design reaches linear
//! memory with zero bound guards, so the machine demands `BOUNDED_MEMORY` of
//! every record it takes.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

mod consts;
mod design;
mod emit;

use ::alloc::{collections::BTreeMap, format, string::ToString, vec, vec::Vec};
use ::core::mem::take;
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{Architecture, Attributes, Families, Program, Record, Value},
    machine::{Capabilities, Environment, Machine},
};
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::{
    consts::{ARMS, DONE, FRAMES, FUNCTIONS, SPELLS, TRAP},
    design::{Arm, Cell, Expr, Run, Text},
};

/// The Machine of Verilog; `Vec::<u8>::from(&machine)` answers the design it
/// writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerilogMachine {
    /// The PolyASM Machine, which names the fresh registers and labels of the
    /// open record.
    names: PolyasmMachine,
    /// The program the machine opens.
    program: Program,
    /// The text of each record the machine closes, by ordinal.
    laid: BTreeMap<u32, Text>,
    /// The ordinal of the open record.
    open: Option<u32>,
    /// The text of the open record.
    text: Text,
    /// Linear memory.
    memory: Vec<u8>,
    /// The globals.
    globals: Vec<Value>,
}

/// Lays linear memory, its data and the globals of `program`.
impl TryFrom<&Program> for VerilogMachine {
    type Error = Error;

    fn try_from(program: &Program) -> Result<Self> {
        let mut machine = Self::default();
        machine.lay(program)?;
        Ok(machine)
    }
}

/// Answers the module `polytime`: the arms of every record the machine
/// closes, after the arm where a run that returns rests and the arm where a
/// run that traps rests.
impl From<&VerilogMachine> for Vec<u8> {
    fn from(machine: &VerilogMachine) -> Self {
        let program = &machine.program;
        let (arms, landings) = self::layout(&machine.laid, program);
        let records = machine.laid.keys().filter_map(|&record| {
            Some((record, program.records.get(record.to_usize())?))
        });
        let records: Vec<(u32, &Record)> = records.collect();
        let widest = |count: fn(&Record) -> usize| {
            let counts = records.iter().map(|&(_, each)| count(each));
            counts.max().unwrap_or(0).max(1)
        };
        let arguments = 64 * widest(|each| each.parameters.len()) - 1;
        let answers = widest(|each| each.results.len());
        let (results, last) = (64 * answers - 1, answers - 1);
        let cells = machine.laid.values().map(|text| text.cells).max();
        let (frames, cells) = (FRAMES - 1, cells.unwrap_or(0).max(1) - 1);
        let globals = program.globals.len().max(1) - 1;
        let bytes = program.pages.saturating_mul(PAGE).max(1) - 1;
        let packed: Vec<_> =
            (0..answers).rev().map(|k| format!("answer[{k}]")).collect();
        let packed = packed.join(", ");
        let mut text = format!(
            "module polytime (
  input wire clk,
  input wire rst_n,
  input wire [63:0] record,
  input wire [{arguments}:0] arguments,
  output wire done,
  output wire trapped,
  output wire [{results}:0] results
);
  reg [63:0] pc;
  reg [63:0] d;
  reg [63:0] x [0:{frames}][0:{cells}];
  reg [63:0] back [0:{frames}];
  reg [63:0] answer [0:{last}];
  reg [63:0] g [0:{globals}];
  reg [7:0] memory [0:{bytes}];
  integer i;
{FUNCTIONS}  assign done = pc == 64'd{DONE};
  assign trapped = pc == 64'd{TRAP};
  assign results = {{{packed}}};
"
        );
        for (&(record, label), arm) in &landings {
            let name = Expr::Landing(record, label);
            text += &format!("  localparam [63:0] {name} = 64'd{arm};\n");
        }
        text += &format!(
            "  initial begin
    for (i = 0; i <= {bytes}; i = i + 1) memory[i] = 8'd0;
"
        );
        for data in &program.data {
            for (at, byte) in (data.at..).zip(&data.bytes) {
                text += &format!("    memory[{at}] = 8'd{byte};\n");
            }
        }
        for (k, &global) in program.globals.iter().enumerate() {
            let bits = design::bits(global);
            text += &format!("    g[{k}] = 64'd{bits};\n");
        }
        text += &format!(
            "  end
  always @(posedge clk) begin
    if (!rst_n) begin
      d <= 64'd0;
      back[0] <= 64'd{DONE};
      case (record)
"
        );
        for &(record, source) in &records {
            text += &format!("        64'd{record}: begin\n");
            let lowest = (0..).step_by(64);
            for (lowest, parameter) in lowest.zip(&source.parameters) {
                let index = parameter.index;
                let bits = 8 * u32::from(parameter.ty.bytes().count());
                let highest = lowest + bits - 1;
                text += &format!(
                    "          x[0][{index}] <= arguments[{highest}:{lowest}];\n"
                );
            }
            let start = Expr::Landing(record, None);
            text += &format!("          pc <= {start};\n        end\n");
        }
        text += &format!(
            "        default: pc <= 64'd{TRAP};
      endcase
    end else begin
      case (pc)
"
        );
        for (n, arm) in (ARMS..).zip(&arms) {
            text += &format!("        64'd{n}: {arm}\n");
        }
        text += "        default: ;
      endcase
    end
  end
endmodule
";
        text.into_bytes()
    }
}

/// The guest state of the design: linear memory, the globals, and a run of
/// the arms of each record the machine closes.
impl Environment for VerilogMachine {
    fn memory(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn globals(&mut self) -> &mut [Value] {
        &mut self.globals
    }

    fn enter(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let source = self.program.records.get(record.to_usize());
        let Some(source) = source.filter(|_| self.laid.contains_key(&record))
        else {
            bail!(Unsupported, "record {record} lies outside this environment")
        };
        let (arms, landings) = self::layout(&self.laid, &self.program);
        let mut run = Run {
            cells: BTreeMap::new(),
            memory: &mut self.memory,
            globals: &mut self.globals,
            landings: &landings,
        };
        // the reset of the module
        run.cells.insert(Cell::Pc, landings[&(record, None)]);
        run.cells.insert(Cell::Back(0), DONE);
        for (parameter, &argument) in source.parameters.iter().zip(arguments) {
            let bits = design::bits(argument);
            let bits = design::bits(design::value(parameter.ty, bits));
            run.cells.insert(Cell::Register(0, parameter.index), bits);
        }
        if run.steps(&arms)? == TRAP {
            bail!(Interrupted, "record {record} traps")
        }
        let answers = results.iter_mut().zip(&source.results).zip(0..);
        for ((result, &ty), k) in answers {
            let bits = run.cells.get(&Cell::Answer(k)).copied();
            *result = design::value(ty, bits.unwrap_or(0));
        }
        Ok(())
    }
}

/// The Verilog target, which spells the integer base, atomics, division, the
/// size of linear memory and the complex instructions over integers, and
/// demands bounded memory.
impl Machine for VerilogMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: SPELLS,
            accelerates: Families::empty(),
            demands: Attributes::BOUNDED_MEMORY,
            architecture: Architecture::Fpga,
        }
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        self.names.open(program, record)?;
        if self.program.records.is_empty() {
            self.program.clone_from(program);
        }
        // an empty guest state takes the state of the program
        if self.memory.is_empty() && self.globals.is_empty() {
            self.lay(program)?;
        }
        let parameters = &program.records[record.to_usize()].parameters;
        let cells = parameters.iter().map(|each| each.index.saturating_add(1));
        self.text = Text {
            cells: cells.max().unwrap_or(0),
            ..Text::default()
        };
        self.open = Some(record);
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a close arrives with zero records open")
        };
        self.names.close()?;
        // past the end of its body the record answers zeros
        let results = self.program.records.get(record.to_usize());
        let results = results.map_or(0, |source| source.results.len());
        self.leave(vec![Expr::Const(0); results]);
        let text = take(&mut self.text);
        let landed = |label: &&u32| !text.landings.contains_key(label);
        if let Some(label) = text.named.iter().find(landed) {
            bail!(InvalidData, "label {label} lies outside record {record}")
        }
        let bytes = text.arms.iter().map(|arm| arm.to_string().len()).sum();
        self.laid.insert(record, text);
        Ok(bytes)
    }
}

impl VerilogMachine {
    /// Lays linear memory, its data and the globals of `program`.
    fn lay(&mut self, program: &Program) -> Result<()> {
        let pages = program.pages;
        let bytes = pages
            .checked_mul(PAGE)
            .and_then(|n| usize::try_from(n).ok());
        let mut memory = Vec::new();
        let reserved = |&n: &usize| memory.try_reserve_exact(n).is_ok();
        let Some(bytes) = bytes.filter(reserved) else {
            bail!(OutOfMemory, "{pages} pages pass the memory of the host")
        };
        memory.resize(bytes, 0);
        for data in &program.data {
            let start = usize::try_from(data.at).ok();
            let span = |at: usize| Some(at..at.checked_add(data.bytes.len())?);
            let place = start.and_then(span).and_then(|at| memory.get_mut(at));
            let Some(place) = place else {
                bail!(InvalidInput, "the data at {} lies past memory", data.at)
            };
            place.copy_from_slice(&data.bytes);
        }
        (self.memory, self.globals) = (memory, program.globals.clone());
        Ok(())
    }
}

/// Answers the arms of every record of `laid` in ordinal order, the first at
/// `ARMS`, and the arm of each landing: the first arm of each record of
/// `program`, the trap for a record outside the design, and the arm of each
/// label.
fn layout<'a>(
    laid: &'a BTreeMap<u32, Text>,
    program: &Program,
) -> (Vec<&'a Arm>, BTreeMap<(u32, Option<u32>), u64>) {
    let records = (0..).zip(&program.records);
    let mut landings: BTreeMap<_, _> =
        records.map(|(record, _)| ((record, None), TRAP)).collect();
    let mut arms = Vec::new();
    for (&record, text) in laid {
        let start = ARMS + arms.len().to_u64();
        landings.insert((record, None), start);
        for (&label, &arm) in &text.landings {
            landings.insert((record, Some(label)), start + arm.to_u64());
        }
        arms.extend(&text.arms);
    }
    (arms, landings)
}
