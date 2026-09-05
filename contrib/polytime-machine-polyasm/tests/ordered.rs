//! The lane order three rows carry, and the bytes this machine writes for it.
//!
//! Three rows of the registry spell a constant lane order beside their three
//! registers. The order is a hundred and twenty-eight bits, wider than either
//! immediate the rest of the registry names, and it rides in the row's own
//! `mask` field under that name. That field is the whole subject here: a
//! machine that dropped it would write sixteen zero bytes and nothing on the
//! wire would disagree.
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
//! row carries, each written out at the assertion.

use ::polyasm_format::{
    bank::VectorFile,
    error::{Error, ErrorKind},
    executable::{Opcode, OperandLayout},
    ir::{Program, Record, Site},
    operands::{self, OpCode},
    register::{Banked, Register},
    result::Result as FormatResult,
};
use ::polytime_core::machine::{
    Bounding, Emitter, Finishing, Machine, Regioning, Selecting,
};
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

/// One record of instructions, each carrying whatever its own row carries.
///
/// The smallest thing that answers [`Program`]: what is under test is that
/// the order reaches the wire, so the implementation says exactly what a
/// record holds and nothing more.
struct Ordered {
    /// The instructions of the single record, in order.
    steps: Vec<OpCode<'static>>,
}

impl Ordered {
    /// Answers a record holding the one instruction named.
    fn one(step: OpCode<'static>) -> Self {
        Self {
            steps: ::std::vec![step],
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

    fn length(&self, record: u32) -> u32 {
        if record != RECORD {
            return 0;
        }
        u32::try_from(self.steps.len()).unwrap_or(0)
    }

    fn at(&self, site: Site) -> Option<OpCode<'_>> {
        if site.record != RECORD {
            return None;
        }
        self.steps.get(usize::try_from(site.index).ok()?).copied()
    }

    fn callee(&self, _site: Site) -> Option<u32> {
        None
    }

    /// Answers no counter: these records have no image behind them.
    fn counter(&self, _site: Site) -> Option<u32> {
        None
    }

    /// Refuses, because these fixtures rewrite nothing.
    fn replace(
        &mut self,
        _site: Site,
        _opcode: &OpCode<'_>,
    ) -> FormatResult<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    fn constants(&self) -> &[u8] {
        &[]
    }

    /// Refuses, because these fixtures insert nothing.
    fn stage(&mut self, _site: Site, _opcode: &OpCode<'_>) -> FormatResult<()> {
        Err(Error::module(ErrorKind::InvalidSection))
    }

    fn commit(&mut self) -> FormatResult<()> {
        Ok(())
    }
}

/// Selects one whole record and answers the bytes it becomes.
///
/// Through [`Machine::region`], which is handed the program and reaches every
/// instruction of the record in the order the record holds them.
fn written(program: &Ordered) -> Vec<u8> {
    let machine = Written::default();
    let room = Machine::upper_bound(
        &machine,
        Bounding {
            program,
            record: RECORD,
        },
    );
    let mut emits = ::std::vec![Selected::default(); room];
    let count = Machine::region(
        &machine,
        Regioning {
            into: &mut emits,
            program,
            record: RECORD,
        },
    )
    .expect("a record is selected");
    let mut bytes = ::std::vec![0_u8; 64];
    let length = Emitter::finish(
        &machine,
        Finishing {
            emits: &emits[..count],
            into: &mut bytes,
        },
    )
    .expect("a selection is written");
    bytes.truncate(length);
    bytes
}

/// Answers the operand bytes [`Body`] writes for the same shuffle.
fn spelled(step: OpCode<'_>) -> Vec<u8> {
    let mut body = Body::new(PITCH);
    Emitter::emit(&mut body, &step).expect("a lane order is written");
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
    let program = Ordered::one(OpCode::VectorShuffle8X128(
        operands::VectorShuffle8X128 {
            into: Banked {
                register: Register::R4,
                file: VectorFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: VectorFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: VectorFile,
            },
            mask: order,
        },
    ));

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
    let step = OpCode::VectorShuffle8X128(operands::VectorShuffle8X128 {
        into: Banked {
            register: Register::R4,
            file: VectorFile,
        },
        lhs: Banked {
            register: Register::R2,
            file: VectorFile,
        },
        rhs: Banked {
            register: Register::R3,
            file: VectorFile,
        },
        mask: order,
    });
    let program = Ordered::one(step);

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
        spelled(step),
        bytes[usize::from(PITCH)..],
        "the frontend's encoder and the backend's write one schema"
    );
}

#[test]
fn a_different_order_is_a_different_instruction() {
    let first = distinct_order();
    let second = distinct_order().reverse_bits();
    assert_ne!(first, second, "the two orders this compares differ");

    let one = written(&Ordered::one(OpCode::VectorShuffle8X128(
        operands::VectorShuffle8X128 {
            into: Banked {
                register: Register::R4,
                file: VectorFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: VectorFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: VectorFile,
            },
            mask: first,
        },
    )));
    let other = written(&Ordered::one(OpCode::VectorShuffle8X128(
        operands::VectorShuffle8X128 {
            into: Banked {
                register: Register::R4,
                file: VectorFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: VectorFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: VectorFile,
            },
            mask: second,
        },
    )));

    assert_ne!(
        one, other,
        "an encoder that dropped the order would write these alike"
    );
}

#[test]
fn an_order_of_zero_is_written_and_never_skipped() {
    let program = Ordered::one(OpCode::VectorShuffle8X128(
        operands::VectorShuffle8X128 {
            into: Banked {
                register: Register::R4,
                file: VectorFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: VectorFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: VectorFile,
            },
            mask: 0,
        },
    ));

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
    let order = distinct_order();
    let widths = [
        OpCode::VectorShuffle8X128(operands::VectorShuffle8X128 {
            into: Banked {
                register: Register::R1,
                file: VectorFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: VectorFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: VectorFile,
            },
            mask: order,
        }),
        OpCode::VectorShuffle8X256(operands::VectorShuffle8X256 {
            into: Banked {
                register: Register::R1,
                file: VectorFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: VectorFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: VectorFile,
            },
            mask: order,
        }),
        OpCode::VectorShuffle8X512(operands::VectorShuffle8X512 {
            into: Banked {
                register: Register::R1,
                file: VectorFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: VectorFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: VectorFile,
            },
            mask: order,
        }),
    ];
    for step in widths {
        let opcode = step.opcode();
        assert_eq!(
            opcode.operand_layout(),
            OperandLayout::ThreeRegistersU128,
            "{opcode:?} is one of the rows that carry a lane order"
        );
        let bytes = written(&Ordered::one(step));

        let mut expected = opcode.tag().to_le_bytes().to_vec();
        expected.extend_from_slice(&[1, 2, 3]);
        expected.extend_from_slice(&order.to_le_bytes());
        assert_eq!(bytes, expected, "{opcode:?} writes its own order");
    }
}

/// The order travels with the instruction and reaches the selection.
///
/// Selecting the one instruction the record holds, by itself, still carries
/// the order: it is a field of the row rather than something standing beside
/// it, so there is no path by which a machine sees the registers and not the
/// order.
#[test]
fn the_order_reaches_a_selection_made_from_the_instruction_alone() {
    let machine = Written::default();
    let order = distinct_order();
    let program = Ordered::one(OpCode::VectorShuffle8X128(
        operands::VectorShuffle8X128 {
            into: Banked {
                register: Register::R4,
                file: VectorFile,
            },
            lhs: Banked {
                register: Register::R2,
                file: VectorFile,
            },
            rhs: Banked {
                register: Register::R3,
                file: VectorFile,
            },
            mask: order,
        },
    ));
    let step = Program::at(
        &program,
        Site {
            record: RECORD,
            index: 0,
        },
    )
    .expect("the record holds the step");

    let mut alone = [Selected::default(); 1];
    let count = Emitter::select(
        &machine,
        Selecting {
            into: &mut alone,
            opcode: &step,
        },
    )
    .expect("a shuffle is selected");
    assert_eq!(count, 1);
    assert_eq!(
        alone[0].mask, order,
        "the order is a field of the row and travels with it"
    );
}
