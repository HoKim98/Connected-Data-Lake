//! The eBPF Machine, whose target is the virtual machine of the Linux kernel.
//!
//! The machine writes each record as one function of the version 4 eBPF
//! instruction set, and `Vec::<u8>::try_from(&machine)` links the entry and
//! every record its calls reach into one program, the entry first. Each
//! virtual register holds one eight-byte slot of the frame below `r10`, and
//! every complex instruction expands into the base instructions of its
//! default body. Integer division traps on a zero divisor and on the quotient
//! of the least value by `-1`, an atomic access traps off its alignment, and
//! linear memory keeps its size: `MemoryGrow` answers the size for zero pages
//! and all ones for every other count.
//!
//! The program reaches two array maps through the `fd_array` its loader
//! passes: linear memory is the value of map 0, which `r6` holds in every
//! record, and the globals are the value of map 1, eight bytes each in
//! ordinal order, a 32-bit global with zero over its upper half. The frame of
//! the entry holds the exchange area, whose address `r1` carries into each
//! call: the stop word, then one word for each value a call passes or a
//! return answers. A trap writes the stop word and leaves with `r0` at zero,
//! and each caller leaves after a call that wrote it, so a stop answers zero
//! to the kernel. The entry takes the context of the kernel as its first
//! parameter, zero in every other one, and answers its first value in `r0`.
//! The kernel loads a program whose accesses stay inside its maps and whose
//! loops end, so the machine demands `BOUNDED_MEMORY` and `BOUNDED_LOOPS` of
//! every record it takes.

#![feature(decl_macro)]
#![no_std]

extern crate alloc;

mod consts;
mod emit;

use ::alloc::{collections::BTreeMap, vec, vec::Vec};
use ::core::mem::take;
use ::polytime_core::{
    Result,
    ir::{
        Access, Architecture, Families, Gemm, Instruction, Label, Program,
        Register, Type,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::wasm_direct_core::{
    error::{Error, bail},
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::consts::{DEMANDS, SLOTS, SPELLS};

/// The Machine of eBPF; `Vec::<u8>::try_from(&machine)` answers the program
/// it links.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EbpfMachine {
    /// The record a run of the program enters.
    entry: Option<u32>,
    /// The count of pages linear memory spans.
    pages: u64,
    /// The count of globals.
    globals: usize,
    /// The words of the exchange area.
    area: u8,
    /// The text of each record the machine closes, by ordinal.
    laid: BTreeMap<u32, Text>,
    /// The ordinal of the open record.
    open: Option<u32>,
    /// The text of the open record.
    text: Text,
}

/// Links the entry and every record its calls reach, the entry first, and
/// answers the words of the program.
impl TryFrom<&EbpfMachine> for Vec<u8> {
    type Error = Error;

    fn try_from(machine: &EbpfMachine) -> Result<Self> {
        let Some(entry) = machine.entry else {
            bail!(InvalidInput, "the program names zero entries")
        };
        let (mut order, mut starts, mut length) =
            (vec![entry], BTreeMap::new(), 0);
        while let Some(&record) = order.get(starts.len()) {
            let Some(text) = machine.laid.get(&record) else {
                bail!(InvalidInput, "record {record} lies outside this machine")
            };
            starts.insert(record, length);
            length += text.words.len();
            for &(_, callee) in &text.calls {
                if !order.contains(&callee) {
                    order.push(callee);
                }
            }
        }
        let mut code = Vec::with_capacity(8 * length);
        for record in &order {
            let text = &machine.laid[record];
            let mut words = text.words.clone();
            for &(at, callee) in &text.calls {
                let from = starts[record] + at + 1;
                let span = starts[&callee].to_i64() - from.to_i64();
                let Ok(span) = i32::try_from(span) else {
                    bail!(InvalidInput, "a call spans {span} words")
                };
                words[at] |= u64::from(span.cast_unsigned()) << 32;
            }
            code.extend(words.iter().flat_map(|word| word.to_le_bytes()));
        }
        Ok(code)
    }
}

/// The guest state of the eBPF target, which the maps of the kernel hold: the
/// machine holds zero bytes of memory and runs zero guests.
impl Environment for EbpfMachine {
    fn memory(&mut self) -> &mut [u8] {
        &mut []
    }
}

/// The eBPF target, which spells the integer base, atomics of four and eight
/// bytes, division, the size of linear memory and the complex instructions
/// over integers, and demands bounded memory and bounded loops.
impl Machine for EbpfMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: SPELLS,
            accelerates: Families::empty(),
            demands: DEMANDS,
            architecture: Architecture::Ebpf,
        }
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        let Some(source) = program.records.get(record.to_usize()) else {
            bail!(InvalidInput, "record {record} lies outside the program")
        };
        let widths = program.records.iter();
        let widths =
            widths.map(|each| each.parameters.len().max(each.results.len()));
        let widest = widths.max().unwrap_or(0);
        let area = u8::try_from(widest + 1).ok().filter(|&area| area < SLOTS);
        let Some(area) = area else {
            bail!(InvalidInput, "{widest} values pass the frame of 512 bytes")
        };
        let above = source.parameters.above().max(source.body.above());
        let Ok(fresh) = u32::try_from(above) else {
            bail!(InvalidInput, "the names of record {record} pass u32::MAX")
        };
        let entry = program.entry == Some(record);
        (self.entry, self.pages) = (program.entry, program.pages);
        (self.globals, self.area) = (program.globals.len(), area);
        self.text = Text {
            record,
            entry,
            parameters: source.parameters.clone(),
            results: source.results.len(),
            taken: if entry { area + 1 } else { 1 },
            reached: true,
            registers: fresh,
            labels: fresh,
            ..Text::default()
        };
        self.open = Some(record);
        for &parameter in &source.parameters {
            self.slot(parameter)?;
        }
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a close arrives with zero records open")
        };
        if self.text.reached {
            // Past the end of its body the record answers a fresh register,
            // whose slot the prologue sets to zero.
            let zero = self.register(Type::I64);
            self.emit_return(&vec![zero; self.text.results])?;
        }
        self.finish()?;
        let text = take(&mut self.text);
        let bytes = 8 * text.words.len();
        self.laid.insert(record, text);
        Ok(bytes)
    }
}

/// The text of one record: its words, its frame and the landings its
/// transfers wait for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Text {
    /// The ordinal of the record.
    record: u32,
    /// `true` for the entry, whose frame holds the exchange area.
    entry: bool,
    /// The parameters of the record.
    parameters: Vec<Register>,
    /// The count of values the record returns.
    results: usize,
    /// The words of the record.
    words: Vec<u64>,
    /// The word of each call and the record it calls.
    calls: Vec<(usize, u32)>,
    /// The frame offset of the slot of each register, by number.
    slots: BTreeMap<u32, i16>,
    /// The count of slots the frame spans.
    taken: u8,
    /// The word each label marks.
    landings: BTreeMap<u32, usize>,
    /// Each transfer waiting for its landing.
    waiting: Vec<(usize, Target)>,
    /// `true` where a path reaches the next word, and `false` past a transfer
    /// up to the next label, whose words stay out of the record.
    reached: bool,
    /// The number of the next fresh register.
    registers: u32,
    /// The number of the next fresh label.
    labels: u32,
}

/// The landing a transfer waits for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Target {
    /// The landing of a label.
    Label(Label),
    /// The tail that writes the stop word and leaves.
    Trap,
    /// The tail that leaves.
    Leave,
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
