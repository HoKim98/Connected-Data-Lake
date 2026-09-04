//! The one operand a step cannot carry, and what this machine writes for it.
//!
//! Three rows of the registry spell a constant lane order beside their three
//! registers. The order is a hundred and twenty-eight bits, which is wider
//! than either immediate a [`Step`] holds, so the format keeps it out of the
//! step and answers it through [`Program::mask`]. That split is the whole
//! subject here: a machine that only ever sees a step cannot learn the order,
//! and one that encodes what the step carried would write sixteen zero bytes.
//!
//! # Why zero is not the harmless answer
//!
//! Sixteen zero bytes are a lane order and not an absent one: every output
//! lane takes the first source's first lane. So a shuffle that loses its
//! order still decodes, still runs and answers a broadcast of one byte. No
//! decoder refuses it and no length disagrees with it. The only thing that
//! catches it is a judge that names an order and reads the bytes back, which
//! is what stands below.
//!
//! # What is asserted, and against what
//!
//! The bytes, and never a second reading of what the machine happened to
//! write. The tag is [`Opcode::tag`]'s, the three registers are the ones
//! handed in, and the order is the little-endian spelling of the number the
//! program answers, each written out at the assertion.
//!
//! [`Step`]: ::polyasm_format::ir::Step

use ::polyasm_format::{
    executable::{Opcode, OperandLayout},
    ir::{Attributes, Program, Record, STEP_REGISTERS, Step},
    register::Register,
    result::Result as FormatResult,
};
use ::polytime_core::machine::{Emitter, Machine};
use ::polytime_machine_polyasm::{
    PolyasmMachine, body::Body, select::Selected,
};

/// A machine wide enough for every body here.
type Written = PolyasmMachine<32, 4096, 256>;

/// The instruction pitch every body here is encoded at.
///
/// The machine's own, so the two encoders in this crate measure a program
/// counter in one unit.
const PITCH: u16 = ::polytime_machine_polyasm::consts::OPERAND_OFFSET;

/// The record every fixture here holds its one step in.
const RECORD: u32 = 0;

/// One record of steps, each with the wide immediate it carries.
///
/// The smallest thing that answers [`Program`]: what is under test is which
/// of the trait's two halves the machine reads, so the implementation says
/// exactly what a step carries and what stands beside it and nothing more.
struct Ordered {
    /// The steps of the single record, in order.
    steps: Vec<Step>,

    /// The lane order each step carries, at the same index.
    ///
    /// Parallel to `steps` and not a field of one, because that is the
    /// separation the format makes and the one this judge is about.
    masks: Vec<u128>,
}

impl Ordered {
    /// Answers a record of one shuffle, ordered as named.
    fn one(opcode: Opcode, registers: [u8; 3], order: u128) -> Self {
        let mut named = [Register::ZERO; STEP_REGISTERS];
        for (slot, register) in named.iter_mut().zip(registers) {
            *slot = Register::new(register);
        }
        Self {
            steps: ::std::vec![Step {
                opcode,
                registers: named,
                immediate: 0,
                auxiliary: 0,
                mask: 0,
                target: None,
                callee: None,
                pc: 0,
            }],
            masks: ::std::vec![order],
        }
    }
}

impl Program for Ordered {
    fn entry(&self) -> Option<u32> {
        Some(RECORD)
    }

    fn records(&self) -> u32 {
        1
    }

    fn record(&self, ordinal: u32) -> Option<Record> {
        if ordinal != RECORD {
            return None;
        }
        Some(Record {
            ordinal,
            steps: u32::try_from(self.steps.len()).ok()?,
            pc: 0,
            code_size: 0,
            answers: None,
        })
    }

    fn record_name(&self, _ordinal: u32) -> &str {
        ""
    }

    fn attributes(&self, _record: u32) -> Attributes {
        Attributes::NONE
    }

    fn steps(&self, record: u32) -> u32 {
        if record != RECORD {
            return 0;
        }
        u32::try_from(self.steps.len()).unwrap_or(0)
    }

    fn step(&self, record: u32, index: u32) -> Option<Step> {
        if record != RECORD {
            return None;
        }
        self.steps.get(usize::try_from(index).ok()?).copied()
    }

    fn callee(&self, _record: u32, _index: u32) -> Option<u32> {
        None
    }

    fn replace_step(
        &mut self,
        _record: u32,
        index: u32,
        step: Step,
    ) -> FormatResult<()> {
        match usize::try_from(index)
            .ok()
            .and_then(|at| self.steps.get_mut(at))
        {
            Some(slot) => {
                *slot = step;
                Ok(())
            }
            None => panic!("a fixture replaced a step it does not hold"),
        }
    }

    fn table(
        &self,
        _record: u32,
        _index: u32,
        _arms: &mut [Option<u32>],
    ) -> usize {
        0
    }

    fn mask(&self, record: u32, index: u32) -> u128 {
        if record != RECORD {
            return 0;
        }
        usize::try_from(index)
            .ok()
            .and_then(|at| self.masks.get(at))
            .copied()
            .unwrap_or(0)
    }

    fn constants(&self) -> &[u8] {
        &[]
    }

    fn stage(
        &mut self,
        record: u32,
        index: u32,
        step: Step,
    ) -> FormatResult<()> {
        self.replace_step(record, index, step)
    }

    fn commit(&mut self) -> FormatResult<()> {
        Ok(())
    }
}

/// Selects one whole record and answers the bytes it becomes.
///
/// Through [`Machine::region`] and never [`Emitter::select`] alone, because
/// the difference between the two is the subject: `region` is handed the
/// program and can reach the order, and `select` is handed a step and cannot.
fn written(program: &Ordered) -> Vec<u8> {
    let machine = Written::default();
    let room = Machine::upper_bound(&machine, program, RECORD);
    let mut emits = ::std::vec![Selected::default(); room];
    let count = Machine::region(&machine, program, RECORD, &mut emits)
        .expect("a record is selected");
    let mut bytes = ::std::vec![0_u8; 64];
    let length = Emitter::finish(&machine, &emits[..count], &mut bytes)
        .expect("a selection is written");
    bytes.truncate(length);
    bytes
}

/// Answers the operand bytes [`Body`] writes for the same shuffle.
fn spelled(opcode: Opcode, registers: [u8; 3], order: u128) -> Vec<u8> {
    let mut body = Body::new(PITCH);
    let [destination, left, right] = registers;
    body.shuffle(opcode, destination, left, right, order)
        .expect("a lane order is written");
    let emitted = body.finish().expect("a body frames");
    let framed = ::polyasm_format::executable::instructions(
        emitted.stream.bytes(),
        emitted.stream.code_size(),
    )
    .expect("the format framed a body it cannot read");
    framed.flat_map(|frame| frame.operands().to_vec()).collect()
}

/// A lane order in which no two bytes agree and none is zero.
///
/// So a byte written at the wrong offset, a byte dropped and a byte left
/// unwritten are three different failures rather than one.
fn distinct_order() -> u128 {
    let mut order = 0_u128;
    for lane in 0..size_of::<u128>() {
        let index = u8::try_from(lane).unwrap_or(0).wrapping_add(1);
        let shift = u32::try_from(lane).unwrap_or(0) * u8::BITS;
        order |= u128::from(index) << shift;
    }
    order
}

#[test]
fn a_shuffle_is_its_tag_three_registers_and_the_order_little_end_first() {
    let order = distinct_order();
    let program = Ordered::one(Opcode::VectorShuffle8X128, [4, 2, 3], order);

    let bytes = written(&program);

    let tag = Opcode::VectorShuffle8X128.tag().to_le_bytes();
    let mut expected = tag.to_vec();
    expected.extend_from_slice(&[4, 2, 3]);
    expected.extend_from_slice(&order.to_le_bytes());
    assert_eq!(bytes, expected);
}

#[test]
fn the_schema_this_machine_measures_is_the_one_the_format_frames() {
    let order = distinct_order();
    let program = Ordered::one(Opcode::VectorShuffle8X128, [4, 2, 3], order);

    let bytes = written(&program);

    let operands = ::polytime_machine_polyasm::select::operand_bytes(
        Opcode::VectorShuffle8X128,
    )
    .expect("this machine spells the schema");
    assert_eq!(
        bytes.len(),
        operands + usize::from(PITCH),
        "the length this machine measures is the length it wrote"
    );
    assert_eq!(
        spelled(Opcode::VectorShuffle8X128, [4, 2, 3], order),
        bytes[usize::from(PITCH)..],
        "the frontend's encoder and the backend's write one schema"
    );
}

#[test]
fn a_different_order_is_a_different_instruction() {
    let first = distinct_order();
    let second = distinct_order().reverse_bits();
    assert_ne!(first, second, "the two orders this compares differ");

    let one =
        written(&Ordered::one(Opcode::VectorShuffle8X128, [4, 2, 3], first));
    let other =
        written(&Ordered::one(Opcode::VectorShuffle8X128, [4, 2, 3], second));

    assert_ne!(
        one, other,
        "an encoder that dropped the order would write these alike"
    );
}

#[test]
fn an_order_of_zero_is_written_and_never_skipped() {
    let program = Ordered::one(Opcode::VectorShuffle8X128, [4, 2, 3], 0);

    let bytes = written(&program);

    let tag = Opcode::VectorShuffle8X128.tag().to_le_bytes();
    let mut expected = tag.to_vec();
    expected.extend_from_slice(&[4, 2, 3]);
    expected.extend_from_slice(&0_u128.to_le_bytes());
    assert_eq!(
        bytes, expected,
        "a broadcast of the first lane is an order and takes its bytes"
    );
}

#[test]
fn every_width_that_carries_an_order_reaches_this_spelling() {
    for opcode in [
        Opcode::VectorShuffle8X128,
        Opcode::VectorShuffle8X256,
        Opcode::VectorShuffle8X512,
    ] {
        assert_eq!(
            opcode.operand_layout(),
            OperandLayout::ThreeRegistersU128,
            "{opcode:?} is one of the rows that carry a lane order"
        );
        let order = distinct_order();
        let bytes = written(&Ordered::one(opcode, [1, 2, 3], order));

        let mut expected = opcode.tag().to_le_bytes().to_vec();
        expected.extend_from_slice(&[1, 2, 3]);
        expected.extend_from_slice(&order.to_le_bytes());
        assert_eq!(bytes, expected, "{opcode:?} writes its own order");
    }
}

#[test]
fn a_step_alone_carries_no_order_and_the_selection_says_so() {
    let machine = Written::default();
    let order = distinct_order();
    let program = Ordered::one(Opcode::VectorShuffle8X128, [4, 2, 3], order);
    let step = Program::step(&program, RECORD, 0).expect("the record steps");

    let mut alone = [Selected::default(); 1];
    let count = Emitter::select(&machine, step, &mut alone)
        .expect("a shuffle is selected");
    assert_eq!(count, 1);

    assert_eq!(
        alone[0].mask, 0,
        "a step names no order, so a selection made from one names none"
    );
    let mut carried = ::std::vec![Selected::default(); 1];
    Machine::region(&machine, &program, RECORD, &mut carried)
        .expect("a record is selected");
    assert_eq!(
        carried[0].mask, order,
        "the order reaches the selection through the program and not the step"
    );
}
