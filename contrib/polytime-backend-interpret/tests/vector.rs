//! What a run does with the vector file, checked against the state it holds.
//!
//! An interpreter holding two of the three register files refuses every step
//! naming [`::polyasm_format::bank::Bank::Vector`] by name, and no fixture can
//! then ask what one computes. Such a refusal is green whatever the operation
//! does, which is the state four wrong answers in this crate sat in until
//! something walked them.
//!
//! So this asks the vector steps the same questions the scalar fixtures ask
//! the integer ones, and it asks them of an image encoded, written to disk,
//! read back and decoded. The store schema is why that matters: a store names
//! its base and its displacement before the register it reads, and a decoder
//! taking them in the load's order swaps the two slots of every vector store
//! with nothing to say so.
//!
//! # Which steps are asked, and why the set is stated twice
//!
//! [`SETTLED`] names them, and
//! [`the_settled_vector_steps_are_the_ones_the_registry_carries_a_schema_for`]
//! holds that list against the registry. The registry is the only place that
//! knows the whole set, so a list beside it goes short with nothing saying
//! so: this tree has met that shape seven times. Two statements of one set,
//! held to each other, is what stops the eighth.

mod fixture;

use core::num::NonZeroUsize;

use ::wasm_direct_core::{
    error::ErrorKind,
    primitive::{BigPrimitive, Primitive, SignedPrimitive, UnsignedPrimitive},
};

use ::polyasm_format::{
    access::access,
    bank::{Bank, FloatFile, IntegerFile, VectorFile},
    executable::{Opcode, OperandLayout},
    operands::{self, OpCode},
    packed::{Lane, packed},
    register::{Banked, Register},
};
use ::polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, Reach,
};
use ::polytime_backend_jit::analysis::Bodies;
use ::polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    environment::{VectorFile as VectorEnvironmentFile, Vectors},
    machine::Emitter,
};

use crate::fixture::{
    Body, Guest, LINEAR_BYTES as LINEAR, MAX_ACCESS_BYTES, OPERAND_OFFSET,
    STACK_BASE, STACK_BYTES,
};

/// The guest integer register file every fixture here runs against.
///
/// The format's own width, for the reason the scalar fixtures state: the
/// stack pointer is a slot of this file and the contract fixes which slot.
const REGISTERS: usize = ::polyasm_format::executable::REGISTER_SET_WIDTH;

/// How many vector registers the file lent below carries.
const VECTORS: usize = 4;

const INTO: Register = Register::R1;
const FIRST: Register = Register::R2;
const SECOND: Register = Register::R3;
const THIRD: Register = Register::R4;

const INTEGER_INTO: Banked<IntegerFile> = Banked {
    register: INTO,
    file: IntegerFile,
};
const INTEGER_FIRST: Banked<IntegerFile> = Banked {
    register: FIRST,
    file: IntegerFile,
};
const INTEGER_SECOND: Banked<IntegerFile> = Banked {
    register: SECOND,
    file: IntegerFile,
};
const INTEGER_THIRD: Banked<IntegerFile> = Banked {
    register: THIRD,
    file: IntegerFile,
};
const FLOAT_INTO: Banked<FloatFile> = Banked {
    register: INTO,
    file: FloatFile,
};
const FLOAT_SECOND: Banked<FloatFile> = Banked {
    register: SECOND,
    file: FloatFile,
};
const VECTOR_INTO: Banked<VectorFile> = Banked {
    register: INTO,
    file: VectorFile,
};
const VECTOR_FIRST: Banked<VectorFile> = Banked {
    register: FIRST,
    file: VectorFile,
};
const VECTOR_SECOND: Banked<VectorFile> = Banked {
    register: SECOND,
    file: VectorFile,
};

/// Every vector step this backend performs.
///
/// Fifty-four. Thirty-six are twelve operations at each of three widths;
/// thirteen are [`THE_LANE_ROWS`], the vector file's own move and the twelve
/// rows carrying one lane between a vector register and a scalar file; and
/// five are [`THE_BYTE_ORDERS_AND_THE_EXCLUSIVE_OR`], declared at the
/// narrowest width alone. The rest of the vector registry answers
/// [`OperandLayout::Unsupported`], which is the registry saying its operands
/// are unsettled, and a decoder refuses those before a walk ever sees one.
const SETTLED: [Opcode; 54] = [
    Opcode::VectorSplat8X128,
    Opcode::VectorLoadX128,
    Opcode::VectorStoreX128,
    Opcode::VectorCompareEq8X128,
    Opcode::VectorCompareSlt8X128,
    Opcode::VectorCompareSlteq8X128,
    Opcode::VectorCompareUlt8X128,
    Opcode::VectorCompareUlteq8X128,
    Opcode::VectorAndX128,
    Opcode::VectorOrX128,
    Opcode::VectorXorX128,
    Opcode::VectorBitmask8X128,
    Opcode::VectorSwizzle8X128,
    Opcode::VectorShiftLeft8X128,
    Opcode::VectorShiftRightUnsigned8X128,
    Opcode::VectorShiftRightSigned8X128,
    Opcode::VectorShuffle8X128,
    Opcode::VectorSplat8X256,
    Opcode::VectorLoadX256,
    Opcode::VectorStoreX256,
    Opcode::VectorCompareEq8X256,
    Opcode::VectorAndX256,
    Opcode::VectorOrX256,
    Opcode::VectorBitmask8X256,
    Opcode::VectorSwizzle8X256,
    Opcode::VectorShiftLeft8X256,
    Opcode::VectorShiftRightUnsigned8X256,
    Opcode::VectorShiftRightSigned8X256,
    Opcode::VectorShuffle8X256,
    Opcode::VectorSplat8X512,
    Opcode::VectorLoadX512,
    Opcode::VectorStoreX512,
    Opcode::VectorCompareEq8X512,
    Opcode::VectorAndX512,
    Opcode::VectorOrX512,
    Opcode::VectorBitmask8X512,
    Opcode::VectorSwizzle8X512,
    Opcode::VectorShiftLeft8X512,
    Opcode::VectorShiftRightUnsigned8X512,
    Opcode::VectorShiftRightSigned8X512,
    Opcode::VectorShuffle8X512,
    Opcode::Vmov,
    Opcode::XExtractV8x16,
    Opcode::XExtractV16x8,
    Opcode::XExtractV32x4,
    Opcode::XExtractV64x2,
    Opcode::FExtractV32x4,
    Opcode::FExtractV64x2,
    Opcode::VInsertX8,
    Opcode::VInsertX16,
    Opcode::VInsertX32,
    Opcode::VInsertX64,
    Opcode::VInsertF32,
    Opcode::VInsertF64,
];

/// The state one run is handed, carrying all three register files.
#[derive(Clone, Debug)]
struct Lent {
    linear: Vec<u8>,
    registers: [u64; REGISTERS],
    floats: [u64; REGISTERS],
    vectors: Vec<u8>,
    width: Option<NonZeroUsize>,
}

impl Lent {
    /// Answers a state whose vector registers are `width` bytes wide.
    fn wide(width: usize) -> Self {
        Self {
            linear: vec![0; LINEAR],
            registers: [0; REGISTERS],
            floats: [0; REGISTERS],
            vectors: vec![0; width.saturating_mul(VECTORS)],
            width: NonZeroUsize::new(width),
        }
    }

    /// Answers a state carrying no vector file at all.
    ///
    /// Different from a file of no registers, and deliberately: one refuses
    /// every register as out of range and this refuses every vector step by
    /// name. Nothing here may turn the second into the first.
    fn scalar() -> Self {
        Self {
            linear: vec![0; LINEAR],
            registers: [0; REGISTERS],
            floats: [0; REGISTERS],
            vectors: Vec::new(),
            width: None,
        }
    }

    /// Answers one vector register's bytes.
    fn vector(&self, register: Register) -> Vec<u8> {
        let width = self.width.map_or(0, NonZeroUsize::get);
        let start = usize::from(register.number()).saturating_mul(width);
        self.vectors
            .get(start..start.saturating_add(width))
            .unwrap_or_default()
            .to_vec()
    }

    /// Places one vector register's bytes before a run.
    fn place(&mut self, register: Register, bytes: &[u8]) {
        let width = self.width.map_or(0, NonZeroUsize::get);
        let start = usize::from(register.number()).saturating_mul(width);
        let Some(cells) =
            self.vectors.get_mut(start..start.saturating_add(width))
        else {
            panic!("register {register:?} is past the file this test lent")
        };
        for (cell, byte) in cells.iter_mut().zip(bytes) {
            *cell = *byte;
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: u64::from_usize(LINEAR),
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: 0,
                max_access_bytes: MAX_ACCESS_BYTES,
            },
            ..Capabilities::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// The floating file, carried because six of the thirteen lane rows name
    /// it.
    ///
    /// `FExtractV32x4` writes a float and `VInsertF64` reads one, and the
    /// registry is what says so, slot by slot. A state that answered nothing
    /// here would turn those six away for the file rather than for the
    /// operation, and a census run against it would count six rows this
    /// backend performs as rows it has not got.
    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    fn vectors(&mut self) -> Option<Vectors<'_>> {
        Vectors::try_whole_registers(VectorEnvironmentFile {
            file: &mut self.vectors,
            width: self.width?,
        })
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        Ok(0)
    }
}

/// Runs one body against one state and answers what the run said.
fn ran(body: Body, lent: &mut Lent) -> Result<()> {
    let mut guest = Guest::default();
    let record = guest.record("vector/one", body);
    guest.enter(record);
    let program = guest.build().expect("a guest that will not be written");
    let bodies = Bodies::open(&program).expect("a program opened");
    let entry = bodies.entry().expect("a program with an entry record");
    InterpretBackend::default()
        .perform::<Lent>(&bodies, Reach::Entered(entry), lent)
        .map(|_ran| ())
}

/// Answers whether one body is turned away, at whichever stage turns it away.
///
/// A row this backend has no operation for meets two refusals: the decoder
/// refuses an operand word it cannot read, and the walk refuses a slot it
/// cannot serve. Either is a refusal and neither is a run, which is the whole
/// of what a caller asking "is this ever executed" reads. [`ran`] answers
/// only the second, because it expects the open to succeed and panics at the
/// first.
fn refused(body: Body) -> bool {
    refused_against(body, width_of(Opcode::VectorLoadX512))
}

/// Answers whether one body is turned away against a file of a stated width.
///
/// The width is a parameter because a census of the whole vector registry
/// cannot lend one file to every row: a hundred-and-twenty-eight-bit step
/// named against a five-hundred-and-twelve-bit file is refused for the file
/// and not for the operation, and a walk that lent the widest file to
/// everything would count thirty-six rows this backend performs as rows it
/// has not got. That is the shape of a false zero, and it is what
/// [`the_declared_vector_rows_this_backend_performs_none_of_are_these`] asks
/// [`width_of_step`] for.
fn refused_against(body: Body, width: usize) -> bool {
    let mut guest = Guest::default();
    let record = guest.record("vector/one", body);
    guest.enter(record);
    let Ok(program) = guest.build() else {
        return true;
    };
    let Ok(bodies) = Bodies::open(&program) else {
        return true;
    };
    let Some(entry) = bodies.entry() else {
        return true;
    };
    let mut lent = Lent::wide(width);
    InterpretBackend::default()
        .perform::<Lent>(&bodies, Reach::Entered(entry), &mut lent)
        .is_err()
}

/// Runs one body that is expected to finish, and refuses to guess if it does
/// not.
fn finished(body: Body, lent: &mut Lent) {
    if let Err(error) = ran(body, lent) {
        panic!("a run this test expects to finish meets a refusal: {error}")
    }
}

/// How wide the widest vector the registry declares is, in bytes.
///
/// Read off the load's own access rather than written again, because the
/// registry is where a width is declared and a number here would be a second
/// statement of it.
fn width_of(opcode: Opcode) -> usize {
    access(opcode)
        .map(|shape| usize::from(shape.width.bytes()))
        .expect("a vector load declares the bytes it moves")
}

/// The list this file asks about is inside the set the registry carries a
/// schema for, and everything outside it is refused by name.
///
/// Equality between the two is the wrong claim: which rows carry a schema is
/// the registry's business and which rows this backend performs is its own,
/// and the registry declaring operands for the packed accesses, the lane
/// indices and the vector constant leaves the list short by twenty-six with
/// every fixture below still passing. So this makes the two claims equality
/// stood in for.
///
/// **Nothing here names a row the registry leaves unsettled.** A schema is
/// what a decoder advances by, so a step this backend ran without one would
/// be a step no image can hold.
///
/// **A row this backend has no operation for is refused and never run.** That
/// is the half a subset check cannot make on its own: twenty-six rows a
/// decoder now admits reach this walk, [`::polytime_backend_interpret`] has no
/// shape for any of them, and a walk that answered zero for one would give a
/// guest a vector it never computed.
#[test]
fn the_settled_vector_steps_are_inside_the_schemas_and_the_rest_are_refused() {
    let carried = declared();
    let unsettled: Vec<Opcode> = SETTLED
        .into_iter()
        .filter(|opcode| !carried.contains(opcode))
        .collect();

    assert!(
        unsettled.is_empty(),
        "{unsettled:?} are asked about here and the registry declares no \
         operands for them, so no image can hold one",
    );
    for opcode in carried {
        if SETTLED.contains(&opcode) {
            continue;
        }
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &example(opcode)).expect("a vector row");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");

        assert!(
            refused(body),
            "{opcode:?} carries a schema this backend has no operation for \
             and ran anyway",
        );
    }
}

/// How many of [`SETTLED`] are refused for a lane order nothing writes down.
///
/// Four, and [`a_lane_order_wider_than_one_register_of_lanes_is_refused_by_name`]
/// is where that refusal is stated and held. The census below subtracts them
/// rather than counting them as rows this backend has not got, because the
/// refusal is deliberate and a number that folded the two together would
/// move when either did.
const WIDER_THAN_ONE_REGISTER_OF_LANES: usize = 4;

/// The thirteen the census was built to find, now the thirteen it walks.
///
/// The vector file's own move, the six extractions that read one lane into a
/// scalar and the six insertions that write one scalar into one lane. Each
/// carries an operand schema and a bank list in the registry, and each was a
/// row no walk in this crate performed until one did.
///
/// Written down separately from the census's own list so the census is
/// checked against something: a counting method that quietly stopped seeing
/// them would answer a shorter list and agree with itself, and this is what
/// refuses that. It is the same reason [`SETTLED`] is stated twice.
///
/// The claim it carries is now the opposite of the one it was written with,
/// and the list is unchanged: what moved is which side of the census these
/// stand on, which is the whole of what a written gap is for.
/// The five the registry declares at one width and not at three.
///
/// The four byte-lane order comparisons and the whole-vector exclusive or.
/// They stand apart from the thirty-six because the thirty-six are twelve
/// operations spelled once per width and these are spelled at a hundred and
/// twenty-eight bits alone, so a walk that counted twelve times three would
/// answer a number this set is not in.
///
/// They were declared rows this backend performed none of. `named` answered
/// absent for all five, so a body naming one was refused by the decoder, and
/// the census below is what said so — a fixture would not have, because a
/// fixture is written for a row somebody thought of.
const THE_BYTE_ORDERS_AND_THE_EXCLUSIVE_OR: [Opcode; 5] = [
    Opcode::VectorCompareSlt8X128,
    Opcode::VectorCompareSlteq8X128,
    Opcode::VectorCompareUlt8X128,
    Opcode::VectorCompareUlteq8X128,
    Opcode::VectorXorX128,
];

const THE_LANE_ROWS: [Opcode; 13] = [
    Opcode::Vmov,
    Opcode::XExtractV8x16,
    Opcode::XExtractV16x8,
    Opcode::XExtractV32x4,
    Opcode::XExtractV64x2,
    Opcode::FExtractV32x4,
    Opcode::FExtractV64x2,
    Opcode::VInsertX8,
    Opcode::VInsertX16,
    Opcode::VInsertX32,
    Opcode::VInsertX64,
    Opcode::VInsertF32,
    Opcode::VInsertF64,
];

/// Every row the registry declares operands for and names the vector file in.
///
/// The whole tag space and not a list, for the reason [`SETTLED`]'s own
/// guard states: only the registry knows the set. A row naming the file in
/// **any** slot is here, which is what puts `XExtractV8x16` in reach at all,
/// since that row reads a vector and writes an integer and a filter asking
/// only about the destination would never have met it.
fn declared() -> Vec<Opcode> {
    (0..=u16::MAX)
        .filter_map(Opcode::from_tag)
        .filter(|opcode| {
            opcode
                .banks()
                .slots()
                .iter()
                .any(|slot| matches!(slot, Some(Bank::Vector)))
        })
        .collect()
}

/// The census of what this backend does with the vector rows the registry
/// declares, and the rows it does nothing with, named.
///
/// # Why a count and not only a refusal
///
/// [`the_settled_vector_steps_are_inside_the_schemas_and_the_rest_are_refused`]
/// already drives every declared row and holds the unsettled ones to being
/// refused. What it cannot say is **how many** and **which**: a refusal
/// asserted one row at a time is green whether the number is two or forty,
/// so a row that stops being walked hides inside it and a row that starts
/// being walked turns it red with no number to compare against.
///
/// So this prints the census the way `polytime-machine-verilog`'s registry
/// walk does and names the list. The list is the claim. A row that leaves it
/// reddens this, and so does a row that joins it, which is what a written
/// gap is for.
///
/// # What the list holds
///
/// Six whole-vector accesses of the older spelling, the vector constant, six
/// widening loads, the unwidthed shuffle and the four lane orders wider than
/// one register's worth. None of the thirteen lane rows is here any longer:
/// `Vmov`, the six extractions and the six insertions all walk, and
/// [`THE_LANE_ROWS`] is held against `walked` below rather than against this
/// list.
///
/// What that buys is not abstract. Teddy's sixteen-lane swizzle used to reach
/// its answer through the frame window, which is on the order of a hundred
/// and twenty-eight memory steps where an insertion and an extraction are one
/// step each.
#[test]
fn the_declared_vector_rows_this_backend_performs_none_of_are_these() {
    let declared = declared();
    let mut walked = Vec::new();
    let mut unwalked = Vec::new();
    for opcode in declared.iter().copied() {
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &example(opcode)).expect("a vector row");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        if refused_against(body, width_of_step(opcode)) {
            unwalked.push(opcode);
        } else {
            walked.push(opcode);
        }
    }
    assert_eq!(
        walked.len(),
        SETTLED
            .len()
            .saturating_sub(WIDER_THAN_ONE_REGISTER_OF_LANES),
        "the rows this walk sees run are not the settled set less the lane \
         orders nothing writes down, so this walk is refusing rows for its \
         own reasons and its count of the rest says nothing: {} declared, {} \
         walked, {} unwalked",
        declared.len(),
        walked.len(),
        unwalked.len(),
    );
    assert_eq!(
        unwalked,
        [
            Opcode::VLoad128O32,
            Opcode::Vstore128LeO32,
            Opcode::VLoad128Z,
            Opcode::Vstore128LeZ,
            Opcode::VLoad128G32,
            Opcode::Vstore128LeG32,
            Opcode::Vconst128,
            Opcode::VLoad8x8SZ,
            Opcode::VLoad8x8UZ,
            Opcode::VLoad16x4LeSZ,
            Opcode::VLoad16x4LeUZ,
            Opcode::VLoad32x2LeSZ,
            Opcode::VLoad32x2LeUZ,
            Opcode::VShuffle,
            Opcode::VectorSwizzle8X256,
            Opcode::VectorShuffle8X256,
            Opcode::VectorSwizzle8X512,
            Opcode::VectorShuffle8X512,
        ],
        "the declared vector rows this backend performs none of are not the \
         ones written down",
    );
    for opcode in THE_LANE_ROWS {
        assert!(
            walked.contains(&opcode),
            "{opcode:?} is one of the thirteen this census exists to find and \
             it is not in what the census answered, so the counting is wrong \
             before its list means anything",
        );
    }
    for opcode in THE_BYTE_ORDERS_AND_THE_EXCLUSIVE_OR {
        assert!(
            walked.contains(&opcode),
            "{opcode:?} is one of the five the registry declared and this \
             backend answered nothing for, and it is not in what the census \
             answered",
        );
    }
}

/// An environment carrying no vector file refuses every vector step by name.
///
/// The control, and it has to stand before any answer below means anything.
/// A file of no registers and no file at all are different states, and this
/// is the second: every one of these is refused for naming a file that is not
/// there, and none of them reads the integer register at the same number.
#[test]
fn a_vector_step_is_refused_by_name_where_no_vector_file_stands() {
    for opcode in SETTLED {
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &example(opcode)).expect("a vector row");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::scalar();
        assert!(
            ran(body, &mut lent).is_err(),
            "{opcode:?} ran against an environment carrying no vector file",
        );
    }
}

/// A step naming a register wider than the file carries is refused.
///
/// The file's width is the environment's own property and a step's is the
/// registry's, and the two are separate statements. A run that read a
/// two-hundred-and-fifty-six bit step out of a hundred-and-twenty-eight bit
/// file would answer half a register and call it whole.
#[test]
fn a_step_wider_than_the_file_it_names_is_refused() {
    let narrow = width_of(Opcode::VectorLoadX128);
    for opcode in SETTLED {
        if width_of_step(opcode) <= narrow {
            continue;
        }
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &example(opcode)).expect("a vector row");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::wide(narrow);
        assert!(
            ran(body, &mut lent).is_err(),
            "{opcode:?} ran against a file narrower than the register it \
             names",
        );
    }
}

/// Answers how wide the register one settled vector step names.
///
/// Read off the load of the same width, which is the row that declares it,
/// so nothing here restates a number the registry carries. Which family a
/// row is in is its tag: the registry states no width on a whole-vector
/// combination at all — `packed` declares no lane for one and `access`
/// no memory — so the family is the only statement there is, and the three
/// families are three runs of tags.
///
/// The widest run *ends*, and reading only its lower bound is what this
/// answered before: `VectorXorX128` is numbered above every named row,
/// because the narrow family's own span was full, and a rule that asked only
/// whether a tag was above the five-hundred-and-twelve-bit splat called it
/// the widest row there is. This fixture then asked a hundred-and-twenty-
/// eight-bit row to be refused by a file of exactly its width.
/// `polyasm-format`'s `the_overflowed_bitwise_row_answers_as_the_two_beside_it`
/// is what holds that row to being the narrow family's, and the last row of
/// the widest run is where this reads the boundary from.
fn width_of_step(opcode: Opcode) -> usize {
    let load = match opcode.tag() {
        tag if tag > Opcode::VectorShuffle8X512.tag() => Opcode::VectorLoadX128,
        tag if tag >= Opcode::VectorSplat8X512.tag() => Opcode::VectorLoadX512,
        tag if tag >= Opcode::VectorSplat8X256.tag() => Opcode::VectorLoadX256,
        _ => Opcode::VectorLoadX128,
    };
    width_of(load)
}

fn example(opcode: Opcode) -> OpCode<'static> {
    match opcode {
        Opcode::VLoad128O32 => OpCode::VLoad128O32(operands::VLoad128O32 {
            value: VECTOR_INTO,
            base: INTEGER_FIRST,
            displacement: 0,
        }),
        Opcode::Vstore128LeO32 => {
            OpCode::Vstore128LeO32(operands::Vstore128LeO32 {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::VLoad128Z => OpCode::VLoad128Z(operands::VLoad128Z {
            value: VECTOR_INTO,
            base: INTEGER_FIRST,
            displacement: 0,
        }),
        Opcode::Vstore128LeZ => OpCode::Vstore128LeZ(operands::Vstore128LeZ {
            value: VECTOR_INTO,
            base: INTEGER_FIRST,
            displacement: 0,
        }),
        Opcode::VLoad128G32 => OpCode::VLoad128G32(operands::VLoad128G32 {
            value: VECTOR_INTO,
            memory: INTEGER_FIRST,
            bound: INTEGER_SECOND,
            address: INTEGER_THIRD,
            displacement: 0,
        }),
        Opcode::Vstore128LeG32 => {
            OpCode::Vstore128LeG32(operands::Vstore128LeG32 {
                value: VECTOR_INTO,
                memory: INTEGER_FIRST,
                bound: INTEGER_SECOND,
                address: INTEGER_THIRD,
                displacement: 0,
            })
        }
        Opcode::Vmov => OpCode::Vmov(operands::Vmov {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
        }),
        Opcode::Vconst128 => OpCode::Vconst128(operands::Vconst128 {
            into: VECTOR_INTO,
            value: 0,
        }),
        Opcode::VLoad8x8SZ => OpCode::VLoad8x8SZ(operands::VLoad8x8SZ {
            value: VECTOR_INTO,
            base: INTEGER_FIRST,
            displacement: 0,
        }),
        Opcode::VLoad8x8UZ => OpCode::VLoad8x8UZ(operands::VLoad8x8UZ {
            value: VECTOR_INTO,
            base: INTEGER_FIRST,
            displacement: 0,
        }),
        Opcode::VLoad16x4LeSZ => {
            OpCode::VLoad16x4LeSZ(operands::VLoad16x4LeSZ {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::VLoad16x4LeUZ => {
            OpCode::VLoad16x4LeUZ(operands::VLoad16x4LeUZ {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::VLoad32x2LeSZ => {
            OpCode::VLoad32x2LeSZ(operands::VLoad32x2LeSZ {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::VLoad32x2LeUZ => {
            OpCode::VLoad32x2LeUZ(operands::VLoad32x2LeUZ {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::XExtractV8x16 => {
            OpCode::XExtractV8x16(operands::XExtractV8x16 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
                immediate: 0,
            })
        }
        Opcode::XExtractV16x8 => {
            OpCode::XExtractV16x8(operands::XExtractV16x8 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
                immediate: 0,
            })
        }
        Opcode::XExtractV32x4 => {
            OpCode::XExtractV32x4(operands::XExtractV32x4 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
                immediate: 0,
            })
        }
        Opcode::XExtractV64x2 => {
            OpCode::XExtractV64x2(operands::XExtractV64x2 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
                immediate: 0,
            })
        }
        Opcode::FExtractV32x4 => {
            OpCode::FExtractV32x4(operands::FExtractV32x4 {
                into: FLOAT_INTO,
                from: VECTOR_FIRST,
                immediate: 0,
            })
        }
        Opcode::FExtractV64x2 => {
            OpCode::FExtractV64x2(operands::FExtractV64x2 {
                into: FLOAT_INTO,
                from: VECTOR_FIRST,
                immediate: 0,
            })
        }
        Opcode::VInsertX8 => OpCode::VInsertX8(operands::VInsertX8 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: INTEGER_SECOND,
            lane: 0,
        }),
        Opcode::VInsertX16 => OpCode::VInsertX16(operands::VInsertX16 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: INTEGER_SECOND,
            lane: 0,
        }),
        Opcode::VInsertX32 => OpCode::VInsertX32(operands::VInsertX32 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: INTEGER_SECOND,
            lane: 0,
        }),
        Opcode::VInsertX64 => OpCode::VInsertX64(operands::VInsertX64 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: INTEGER_SECOND,
            lane: 0,
        }),
        Opcode::VInsertF32 => OpCode::VInsertF32(operands::VInsertF32 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: FLOAT_SECOND,
            lane: 0,
        }),
        Opcode::VInsertF64 => OpCode::VInsertF64(operands::VInsertF64 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: FLOAT_SECOND,
            lane: 0,
        }),
        Opcode::VShuffle => OpCode::VShuffle(operands::VShuffle {
            into: VECTOR_INTO,
            lhs: VECTOR_FIRST,
            rhs: VECTOR_SECOND,
            mask: 0,
        }),
        Opcode::VectorSplat8X128 => {
            OpCode::VectorSplat8X128(operands::VectorSplat8X128 {
                into: VECTOR_INTO,
                from: INTEGER_FIRST,
            })
        }
        Opcode::VectorLoadX128 => {
            OpCode::VectorLoadX128(operands::VectorLoadX128 {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::VectorStoreX128 => {
            OpCode::VectorStoreX128(operands::VectorStoreX128 {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::VectorCompareEq8X128 => {
            OpCode::VectorCompareEq8X128(operands::VectorCompareEq8X128 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorCompareSlt8X128 => {
            OpCode::VectorCompareSlt8X128(operands::VectorCompareSlt8X128 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorCompareSlteq8X128 => {
            OpCode::VectorCompareSlteq8X128(operands::VectorCompareSlteq8X128 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorCompareUlt8X128 => {
            OpCode::VectorCompareUlt8X128(operands::VectorCompareUlt8X128 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorCompareUlteq8X128 => {
            OpCode::VectorCompareUlteq8X128(operands::VectorCompareUlteq8X128 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorAndX128 => {
            OpCode::VectorAndX128(operands::VectorAndX128 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorOrX128 => OpCode::VectorOrX128(operands::VectorOrX128 {
            into: VECTOR_INTO,
            lhs: VECTOR_FIRST,
            rhs: VECTOR_SECOND,
        }),
        Opcode::VectorXorX128 => {
            OpCode::VectorXorX128(operands::VectorXorX128 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorBitmask8X128 => {
            OpCode::VectorBitmask8X128(operands::VectorBitmask8X128 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
            })
        }
        Opcode::VectorSwizzle8X128 => {
            OpCode::VectorSwizzle8X128(operands::VectorSwizzle8X128 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorShiftLeft8X128 => {
            OpCode::VectorShiftLeft8X128(operands::VectorShiftLeft8X128 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: INTEGER_SECOND,
            })
        }
        Opcode::VectorShiftRightUnsigned8X128 => {
            OpCode::VectorShiftRightUnsigned8X128(
                operands::VectorShiftRightUnsigned8X128 {
                    into: VECTOR_INTO,
                    lhs: VECTOR_FIRST,
                    rhs: INTEGER_SECOND,
                },
            )
        }
        Opcode::VectorShiftRightSigned8X128 => {
            OpCode::VectorShiftRightSigned8X128(
                operands::VectorShiftRightSigned8X128 {
                    into: VECTOR_INTO,
                    lhs: VECTOR_FIRST,
                    rhs: INTEGER_SECOND,
                },
            )
        }
        Opcode::VectorShuffle8X128 => {
            OpCode::VectorShuffle8X128(operands::VectorShuffle8X128 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
                mask: 0,
            })
        }
        Opcode::VectorSplat8X256 => {
            OpCode::VectorSplat8X256(operands::VectorSplat8X256 {
                into: VECTOR_INTO,
                from: INTEGER_FIRST,
            })
        }
        Opcode::VectorLoadX256 => {
            OpCode::VectorLoadX256(operands::VectorLoadX256 {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::VectorStoreX256 => {
            OpCode::VectorStoreX256(operands::VectorStoreX256 {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::VectorCompareEq8X256 => {
            OpCode::VectorCompareEq8X256(operands::VectorCompareEq8X256 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorAndX256 => {
            OpCode::VectorAndX256(operands::VectorAndX256 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorOrX256 => OpCode::VectorOrX256(operands::VectorOrX256 {
            into: VECTOR_INTO,
            lhs: VECTOR_FIRST,
            rhs: VECTOR_SECOND,
        }),
        Opcode::VectorBitmask8X256 => {
            OpCode::VectorBitmask8X256(operands::VectorBitmask8X256 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
            })
        }
        Opcode::VectorSwizzle8X256 => {
            OpCode::VectorSwizzle8X256(operands::VectorSwizzle8X256 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorShiftLeft8X256 => {
            OpCode::VectorShiftLeft8X256(operands::VectorShiftLeft8X256 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: INTEGER_SECOND,
            })
        }
        Opcode::VectorShiftRightUnsigned8X256 => {
            OpCode::VectorShiftRightUnsigned8X256(
                operands::VectorShiftRightUnsigned8X256 {
                    into: VECTOR_INTO,
                    lhs: VECTOR_FIRST,
                    rhs: INTEGER_SECOND,
                },
            )
        }
        Opcode::VectorShiftRightSigned8X256 => {
            OpCode::VectorShiftRightSigned8X256(
                operands::VectorShiftRightSigned8X256 {
                    into: VECTOR_INTO,
                    lhs: VECTOR_FIRST,
                    rhs: INTEGER_SECOND,
                },
            )
        }
        Opcode::VectorShuffle8X256 => {
            OpCode::VectorShuffle8X256(operands::VectorShuffle8X256 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
                mask: 0,
            })
        }
        Opcode::VectorSplat8X512 => {
            OpCode::VectorSplat8X512(operands::VectorSplat8X512 {
                into: VECTOR_INTO,
                from: INTEGER_FIRST,
            })
        }
        Opcode::VectorLoadX512 => {
            OpCode::VectorLoadX512(operands::VectorLoadX512 {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::VectorStoreX512 => {
            OpCode::VectorStoreX512(operands::VectorStoreX512 {
                value: VECTOR_INTO,
                base: INTEGER_FIRST,
                displacement: 0,
            })
        }
        Opcode::VectorCompareEq8X512 => {
            OpCode::VectorCompareEq8X512(operands::VectorCompareEq8X512 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorAndX512 => {
            OpCode::VectorAndX512(operands::VectorAndX512 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorOrX512 => OpCode::VectorOrX512(operands::VectorOrX512 {
            into: VECTOR_INTO,
            lhs: VECTOR_FIRST,
            rhs: VECTOR_SECOND,
        }),
        Opcode::VectorBitmask8X512 => {
            OpCode::VectorBitmask8X512(operands::VectorBitmask8X512 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
            })
        }
        Opcode::VectorSwizzle8X512 => {
            OpCode::VectorSwizzle8X512(operands::VectorSwizzle8X512 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
            })
        }
        Opcode::VectorShiftLeft8X512 => {
            OpCode::VectorShiftLeft8X512(operands::VectorShiftLeft8X512 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: INTEGER_SECOND,
            })
        }
        Opcode::VectorShiftRightUnsigned8X512 => {
            OpCode::VectorShiftRightUnsigned8X512(
                operands::VectorShiftRightUnsigned8X512 {
                    into: VECTOR_INTO,
                    lhs: VECTOR_FIRST,
                    rhs: INTEGER_SECOND,
                },
            )
        }
        Opcode::VectorShiftRightSigned8X512 => {
            OpCode::VectorShiftRightSigned8X512(
                operands::VectorShiftRightSigned8X512 {
                    into: VECTOR_INTO,
                    lhs: VECTOR_FIRST,
                    rhs: INTEGER_SECOND,
                },
            )
        }
        Opcode::VectorShuffle8X512 => {
            OpCode::VectorShuffle8X512(operands::VectorShuffle8X512 {
                into: VECTOR_INTO,
                lhs: VECTOR_FIRST,
                rhs: VECTOR_SECOND,
                mask: 0,
            })
        }
        other => panic!("{other:?} is not a declared vector row"),
    }
}

/// A splat places one byte of an integer register in every lane.
#[test]
fn a_splat_places_one_byte_in_every_lane() {
    for (opcode, load) in [
        (Opcode::VectorSplat8X128, Opcode::VectorLoadX128),
        (Opcode::VectorSplat8X256, Opcode::VectorLoadX256),
        (Opcode::VectorSplat8X512, Opcode::VectorLoadX512),
    ] {
        let width = width_of(load);
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(
            &mut body,
            &OpCode::Xconst64(operands::Xconst64 {
                into: INTEGER_FIRST,
                immediate: 0x1234_5678_9abc_de5a,
            }),
        )
        .expect("a constant");
        Emitter::emit(&mut body, &example(opcode)).expect("a vector splat");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::wide(width);
        finished(body, &mut lent);

        assert_eq!(
            lent.vector(INTO),
            vec![0x5a; width],
            "{opcode:?} names the lowest byte and no other",
        );
    }
}

/// A store writes the register it names and no other.
///
/// This is the fixture the decoder's own schema is judged by. A store names
/// its base and its displacement before the register it reads, and a decoder
/// that read the load's order instead would put the base in the slot the
/// registry declares to be the vector and the vector in the slot it declares
/// to be the address. Both slots hold small numbers, so the swap forms an
/// address and stores something; only the bytes say which.
#[test]
fn a_load_and_a_store_carry_the_whole_register_through_memory() {
    for (load, store) in [
        (Opcode::VectorLoadX128, Opcode::VectorStoreX128),
        (Opcode::VectorLoadX256, Opcode::VectorStoreX256),
        (Opcode::VectorLoadX512, Opcode::VectorStoreX512),
    ] {
        let width = width_of(load);
        let source = 256_usize;
        let target = 512_usize;
        let written: Vec<u8> = (0..width)
            .map(|at| {
                u8::try_from_usize(at).unwrap_or_default().wrapping_add(1)
            })
            .collect();

        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(
            &mut body,
            &OpCode::Xconst64(operands::Xconst64 {
                into: INTEGER_FIRST,
                immediate: i64::from_usize(source),
            }),
        )
        .expect("a source address");
        Emitter::emit(&mut body, &example(load)).expect("a vector load");
        Emitter::emit(
            &mut body,
            &OpCode::Xconst64(operands::Xconst64 {
                into: INTEGER_SECOND,
                immediate: i64::from_usize(target),
            }),
        )
        .expect("a target address");
        let storing = match store {
            Opcode::VectorStoreX128 => {
                OpCode::VectorStoreX128(operands::VectorStoreX128 {
                    value: VECTOR_INTO,
                    base: INTEGER_SECOND,
                    displacement: 0,
                })
            }
            Opcode::VectorStoreX256 => {
                OpCode::VectorStoreX256(operands::VectorStoreX256 {
                    value: VECTOR_INTO,
                    base: INTEGER_SECOND,
                    displacement: 0,
                })
            }
            Opcode::VectorStoreX512 => {
                OpCode::VectorStoreX512(operands::VectorStoreX512 {
                    value: VECTOR_INTO,
                    base: INTEGER_SECOND,
                    displacement: 0,
                })
            }
            other => panic!("{other:?} is not a vector store"),
        };
        Emitter::emit(&mut body, &storing).expect("a vector store");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");

        let mut lent = Lent::wide(width);
        for (cell, byte) in lent
            .linear
            .get_mut(source..source.saturating_add(width))
            .expect("the source fits the memory this test lent")
            .iter_mut()
            .zip(&written)
        {
            *cell = *byte;
        }
        finished(body, &mut lent);

        assert_eq!(
            lent.vector(INTO),
            written,
            "{load:?} read the whole register"
        );
        assert_eq!(
            lent.linear
                .get(target..target.saturating_add(width))
                .expect("the target fits the memory this test lent"),
            written.as_slice(),
            "{store:?} wrote the register it names and not its base",
        );
    }
}

/// A byte comparison answers every bit set where two lanes agree.
#[test]
fn a_byte_comparison_answers_a_whole_lane_or_none_of_it() {
    for (opcode, load) in [
        (Opcode::VectorCompareEq8X128, Opcode::VectorLoadX128),
        (Opcode::VectorCompareEq8X256, Opcode::VectorLoadX256),
        (Opcode::VectorCompareEq8X512, Opcode::VectorLoadX512),
    ] {
        let width = width_of(load);
        let left: Vec<u8> = (0..width)
            .map(|at| u8::try_from_usize(at).unwrap_or_default())
            .collect();
        let right: Vec<u8> = left
            .iter()
            .enumerate()
            .map(|(at, byte)| if at % 2 == 0 { *byte } else { byte ^ 0xff })
            .collect();
        let expected: Vec<u8> = (0..width)
            .map(|at| if at % 2 == 0 { 0xff } else { 0x00 })
            .collect();

        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &example(opcode)).expect("a comparison");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::wide(width);
        lent.place(FIRST, &left);
        lent.place(SECOND, &right);
        finished(body, &mut lent);

        assert_eq!(lent.vector(INTO), expected, "{opcode:?}");
    }
}

/// The bitwise steps combine every bit of the two registers they read.
#[test]
fn a_bitwise_step_combines_every_bit_of_both_registers() {
    for (conjunction, disjunction, load) in [
        (
            Opcode::VectorAndX128,
            Opcode::VectorOrX128,
            Opcode::VectorLoadX128,
        ),
        (
            Opcode::VectorAndX256,
            Opcode::VectorOrX256,
            Opcode::VectorLoadX256,
        ),
        (
            Opcode::VectorAndX512,
            Opcode::VectorOrX512,
            Opcode::VectorLoadX512,
        ),
    ] {
        let width = width_of(load);
        let left: Vec<u8> = (0..width)
            .map(|at| u8::try_from_usize(at).unwrap_or_default())
            .collect();
        let right = vec![0x0f_u8; width];

        for (opcode, expected) in [
            (
                conjunction,
                left.iter()
                    .zip(&right)
                    .map(|(l, r)| l & r)
                    .collect::<Vec<u8>>(),
            ),
            (
                disjunction,
                left.iter()
                    .zip(&right)
                    .map(|(l, r)| l | r)
                    .collect::<Vec<u8>>(),
            ),
        ] {
            let mut body = Body::new(OPERAND_OFFSET);
            Emitter::emit(&mut body, &example(opcode)).expect("a bitwise row");
            Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
                .expect("a return");
            let mut lent = Lent::wide(width);
            lent.place(FIRST, &left);
            lent.place(SECOND, &right);
            finished(body, &mut lent);

            assert_eq!(lent.vector(INTO), expected, "{opcode:?}");
        }
    }
}

/// The exclusive or combines every bit of the two registers it reads.
///
/// Apart from the conjunction and the disjunction above because the registry
/// declares it at one width and those at three, and folded into their table
/// it would have read as a row that exists at all three and is only asked
/// about at one.
///
/// The operands are the ones that tell an exclusive or from the other two:
/// a lane where both bits are set answers nothing here and answers itself
/// under a conjunction and a disjunction alike, which is the reading this
/// backend gave every bitwise row it had no arm for.
#[test]
fn the_exclusive_or_is_declared_at_one_width_and_combines_every_bit() {
    let width = width_of(Opcode::VectorLoadX128);
    let left: Vec<u8> = (0..width)
        .map(|at| u8::try_from_usize(at).unwrap_or_default())
        .collect();
    let right = vec![0x0f_u8; width];
    let expected: Vec<u8> =
        left.iter().zip(&right).map(|(l, r)| l ^ r).collect();

    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(&mut body, &example(Opcode::VectorXorX128))
        .expect("a vector exclusive or");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let mut lent = Lent::wide(width);
    lent.place(FIRST, &left);
    lent.place(SECOND, &right);
    finished(body, &mut lent);

    assert_eq!(lent.vector(INTO), expected, "an exclusive or of byte lanes");
    assert_ne!(
        lent.vector(INTO),
        left.iter()
            .zip(&right)
            .map(|(l, r)| l | r)
            .collect::<Vec<u8>>(),
        "these operands cannot tell an exclusive or from a disjunction, so \
         this fixture would pass for a backend that answered either",
    );
}

/// Each byte-lane order comparison reads its lanes the way its own row names.
///
/// Four rows, one instruction apart in the registry and two readings of the
/// same sixteen bytes. The lanes below are chosen so that every one of the
/// four answers a different register from the other three, and so that the
/// signed rows and the unsigned ones disagree about the first two of them: a
/// lane of `0x80` is the least byte there is read as signed and all but the
/// greatest read as unsigned, so a backend that read one sign for both pairs
/// answers this fixture's opposite.
///
/// The expected registers are written out and not computed from the opcode,
/// because a comparison derived from the row is the row's own claim restated:
/// what is held here is which of `<` and `<=` and which of the two readings
/// each of the four names.
#[test]
fn each_byte_lane_order_comparison_reads_its_lanes_the_way_its_row_names() {
    let width = width_of(Opcode::VectorLoadX128);
    let lanes = [(0x80_u8, 0x01_u8), (0x01, 0x80), (0x7f, 0x7f), (0x00, 0xff)];
    let taken = |at: usize| lanes.get(at % lanes.len()).copied();
    let left: Vec<u8> = (0..width)
        .filter_map(|at| taken(at).map(|(first, _)| first))
        .collect();
    let right: Vec<u8> = (0..width)
        .filter_map(|at| taken(at).map(|(_, second)| second))
        .collect();

    for (opcode, answers) in [
        (Opcode::VectorCompareSlt8X128, [0xff_u8, 0x00, 0x00, 0x00]),
        (Opcode::VectorCompareSlteq8X128, [0xff, 0x00, 0xff, 0x00]),
        (Opcode::VectorCompareUlt8X128, [0x00, 0xff, 0x00, 0xff]),
        (Opcode::VectorCompareUlteq8X128, [0x00, 0xff, 0xff, 0xff]),
    ] {
        let expected: Vec<u8> = (0..width)
            .filter_map(|at| answers.get(at % answers.len()).copied())
            .collect();

        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &example(opcode))
            .expect("an order comparison");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::wide(width);
        lent.place(FIRST, &left);
        lent.place(SECOND, &right);
        finished(body, &mut lent);

        assert_eq!(lent.vector(INTO), expected, "{opcode:?}");
    }
}

/// A bitmask gathers the high bit of every lane, lowest lane in the lowest
/// bit.
#[test]
fn a_bitmask_gathers_the_high_bit_of_every_lane() {
    for (opcode, load) in [
        (Opcode::VectorBitmask8X128, Opcode::VectorLoadX128),
        (Opcode::VectorBitmask8X256, Opcode::VectorLoadX256),
        (Opcode::VectorBitmask8X512, Opcode::VectorLoadX512),
    ] {
        let width = width_of(load);
        let held: Vec<u8> = (0..width)
            .map(|at| if at % 3 == 0 { 0x80 } else { 0x7f })
            .collect();
        let expected =
            held.iter().enumerate().fold(0_u64, |gathered, (at, byte)| {
                if *byte & 0x80 == 0 {
                    gathered
                } else {
                    gathered | (1_u64 << at)
                }
            });

        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &example(opcode)).expect("a vector bitmask");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::wide(width);
        lent.place(FIRST, &held);
        finished(body, &mut lent);

        assert_eq!(
            lent.registers[usize::from(INTO.number())],
            expected,
            "{opcode:?}"
        );
    }
}

/// A swizzle reads the lane its order names and zeroes a lane naming none.
///
/// The order rides in a register and is read lane by lane. A byte with its
/// high bit set names no lane at all and answers zero, which is what the
/// machine that emits this step spells and not a reading invented here.
///
/// The bits between the lane index and that high bit take no part either, and
/// one lane's order byte is above the register's own lane count to say so: a
/// walk that read the whole byte as an index would answer nothing for it, and
/// a walk that read the index alone answers the lane it wraps onto. Nothing
/// else in the fixture separates the two readings.
#[test]
fn a_swizzle_reads_the_lane_its_order_names_and_zeroes_the_rest() {
    let width = width_of(Opcode::VectorLoadX128);
    let source: Vec<u8> = (0..width)
        .map(|at| {
            u8::try_from_usize(at)
                .unwrap_or_default()
                .wrapping_add(0x10)
        })
        .collect();
    let beyond = u8::try_from_usize(width.saturating_mul(3))
        .expect("three registers of lanes fit one byte");
    let mut order = vec![0_u8; width];
    for (at, cell) in order.iter_mut().enumerate() {
        *cell = match at {
            0 => 0x80,
            1 => beyond,
            other => u8::try_from_usize(width.saturating_sub(other))
                .unwrap_or_default()
                .wrapping_sub(1),
        };
    }
    let expected: Vec<u8> = order
        .iter()
        .map(|byte| {
            if byte & 0x80 == 0 {
                usize::from(*byte)
                    .checked_rem(width)
                    .and_then(|named| source.get(named))
                    .copied()
                    .unwrap_or_default()
            } else {
                0
            }
        })
        .collect();

    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(&mut body, &example(Opcode::VectorSwizzle8X128))
        .expect("a vector swizzle");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let mut lent = Lent::wide(width);
    lent.place(FIRST, &source);
    lent.place(SECOND, &order);
    finished(body, &mut lent);

    assert_eq!(lent.vector(INTO), expected);
}

/// A shuffle reads across two sources, and a lane naming neither is zeroed.
#[test]
fn a_shuffle_reads_across_the_two_sources_it_names() {
    let width = width_of(Opcode::VectorLoadX128);
    let left: Vec<u8> = (0..width)
        .map(|at| {
            u8::try_from_usize(at)
                .unwrap_or_default()
                .wrapping_add(0x10)
        })
        .collect();
    let right: Vec<u8> = (0..width)
        .map(|at| {
            u8::try_from_usize(at)
                .unwrap_or_default()
                .wrapping_add(0xa0)
        })
        .collect();

    let mut lanes = [0_u8; 16];
    for (at, cell) in lanes.iter_mut().enumerate() {
        *cell = match at {
            0 => 0xff,
            at if at % 2 == 0 => u8::try_from_usize(at).unwrap_or_default(),
            at => {
                u8::try_from_usize(at.saturating_add(width)).unwrap_or_default()
            }
        };
    }
    let order = u128::from_le_bytes(lanes);
    let expected: Vec<u8> = lanes
        .iter()
        .map(|byte| {
            let named = usize::from(*byte);
            if named < width {
                left.get(named).copied().unwrap_or_default()
            } else if named < width.saturating_mul(2) {
                right
                    .get(named.saturating_sub(width))
                    .copied()
                    .unwrap_or_default()
            } else {
                0
            }
        })
        .collect();

    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::VectorShuffle8X128(operands::VectorShuffle8X128 {
            into: VECTOR_INTO,
            lhs: VECTOR_FIRST,
            rhs: VECTOR_SECOND,
            mask: order,
        }),
    )
    .expect("a vector shuffle");
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {})).expect("a return");
    let mut lent = Lent::wide(width);
    lent.place(FIRST, &left);
    lent.place(SECOND, &right);
    finished(body, &mut lent);

    assert_eq!(lent.vector(INTO), expected);
}

/// A swizzle or a shuffle wider than one register's worth of lanes is refused.
///
/// Nothing in this tree writes down what either means over a wider register.
/// A shuffle's lane order is a hundred and twenty-eight bits whatever the
/// register is, so at the wider two it names a quarter of the lanes and an
/// eighth of them, and a swizzle over a wider file is one function on the
/// silicon that spells it lane by lane and a different one on the silicon
/// that spells it per half. An answer chosen here would be this judge
/// deciding what it exists to check.
#[test]
fn a_lane_order_wider_than_one_register_of_lanes_is_refused_by_name() {
    for opcode in [
        Opcode::VectorSwizzle8X256,
        Opcode::VectorSwizzle8X512,
        Opcode::VectorShuffle8X256,
        Opcode::VectorShuffle8X512,
    ] {
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &example(opcode)).expect("a vector row");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::wide(width_of_step(opcode));
        assert!(
            ran(body, &mut lent).is_err(),
            "{opcode:?} answered a lane order nothing writes down",
        );
    }
}

/// A byte-lane shift moves bits inside its own lane and never across one.
///
/// The count rides in the integer file, which the registry declares and this
/// reads. A shift by the whole width of a lane leaves none of the lane's own
/// bits behind it, so an unsigned shift answers nothing and a signed one
/// answers the lane's sign. Both readings come off the arithmetic the machine
/// emitting these steps writes down, and neither is a rule chosen here.
#[test]
fn a_byte_lane_shift_moves_bits_inside_its_own_lane() {
    for (left, unsigned_right, signed_right, load) in [
        (
            Opcode::VectorShiftLeft8X128,
            Opcode::VectorShiftRightUnsigned8X128,
            Opcode::VectorShiftRightSigned8X128,
            Opcode::VectorLoadX128,
        ),
        (
            Opcode::VectorShiftLeft8X256,
            Opcode::VectorShiftRightUnsigned8X256,
            Opcode::VectorShiftRightSigned8X256,
            Opcode::VectorLoadX256,
        ),
        (
            Opcode::VectorShiftLeft8X512,
            Opcode::VectorShiftRightUnsigned8X512,
            Opcode::VectorShiftRightSigned8X512,
            Opcode::VectorLoadX512,
        ),
    ] {
        let width = width_of(load);
        let held: Vec<u8> = (0..width)
            .map(|at| {
                u8::try_from_usize(at).unwrap_or_default().wrapping_mul(9)
            })
            .collect();

        for count in [0_u8, 1, 3, 7, 8, 200] {
            for (opcode, expected) in [
                (
                    left,
                    shifted(&held, |byte| {
                        byte.checked_shl(u32::from(count)).unwrap_or_default()
                    }),
                ),
                (
                    unsigned_right,
                    shifted(&held, |byte| {
                        byte.checked_shr(u32::from(count)).unwrap_or_default()
                    }),
                ),
                (
                    signed_right,
                    shifted(&held, |byte| {
                        let lane = byte.to_signed();
                        lane.checked_shr(u32::from(count))
                            .unwrap_or(lane >> 7)
                            .to_unsigned()
                    }),
                ),
            ] {
                let mut body = Body::new(OPERAND_OFFSET);
                Emitter::emit(
                    &mut body,
                    &OpCode::Xconst64(operands::Xconst64 {
                        into: INTEGER_SECOND,
                        immediate: i64::from(count),
                    }),
                )
                .expect("a shift count");
                Emitter::emit(&mut body, &example(opcode))
                    .expect("a vector shift");
                Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
                    .expect("a return");
                let mut lent = Lent::wide(width);
                lent.place(FIRST, &held);
                finished(body, &mut lent);

                assert_eq!(
                    lent.vector(INTO),
                    expected,
                    "{opcode:?} shifted by {count}",
                );
            }
        }
    }
}

/// Answers what one lane-wise operation makes of every lane.
fn shifted(held: &[u8], lane: impl Fn(u8) -> u8) -> Vec<u8> {
    held.iter().map(|byte| lane(*byte)).collect()
}

/// Answers the lane geometry the registry declares for one row.
///
/// Read and never restated. How many lanes a register holds and how wide one
/// is are the registry's two numbers, and a fixture carrying its own copy
/// would agree with itself while the walk read something else.
fn lane_shape(opcode: Opcode) -> Lane {
    packed(opcode).expect("a lane row declares the lane it indexes")
}

/// Answers the register file one slot of one row names.
fn filed(opcode: Opcode, slot: usize) -> Option<Bank> {
    opcode.banks().slots().get(slot).copied().flatten()
}

/// Answers the scalar register one slot of one row names, out of the file the
/// registry declares for that slot.
///
/// The file is asked of the registry and never read off the opcode's
/// spelling, for the same reason the walk asks: `FExtractV32x4` writes the
/// floating file and `XExtractV32x4` writes the integer one, and a fixture
/// that read the integer file for both would be green while the walk wrote
/// whichever it liked.
fn scalar(lent: &Lent, opcode: Opcode, slot: usize, register: Register) -> u64 {
    let file = match filed(opcode, slot) {
        Some(Bank::Float) => lent.floats.as_slice(),
        _ => lent.registers.as_slice(),
    };
    *file
        .get(usize::from(register.number()))
        .expect("a register this fixture names is inside the file it lent")
}

/// Answers the register of the *other* scalar file at the same number.
///
/// What a walk reading the integer file for a floating slot would have
/// written, and the thing every fixture below holds to zero. The two files
/// are separate and a run that took one for the other passes every assertion
/// that only ever looks at one of them.
fn beside(lent: &Lent, opcode: Opcode, slot: usize, register: Register) -> u64 {
    let file = match filed(opcode, slot) {
        Some(Bank::Float) => lent.registers.as_slice(),
        _ => lent.floats.as_slice(),
    };
    *file
        .get(usize::from(register.number()))
        .expect("a register this fixture names is inside the file it lent")
}

/// Places one scalar in the file one slot of one row names.
fn lend(
    lent: &mut Lent,
    opcode: Opcode,
    slot: usize,
    register: Register,
    value: u64,
) {
    let file = match filed(opcode, slot) {
        Some(Bank::Float) => lent.floats.as_mut_slice(),
        _ => lent.registers.as_mut_slice(),
    };
    let cell = file
        .get_mut(usize::from(register.number()))
        .expect("a register this fixture names is inside the file it lent");
    *cell = value;
}

/// The bytes every lane fixture below reads or writes around.
///
/// Every byte distinct, so a walk reading the lane beside the one it was
/// asked for answers a different number rather than the same one.
fn distinct(width: usize) -> Vec<u8> {
    (0..width)
        .map(|at| {
            u8::try_from_usize(at)
                .unwrap_or_default()
                .wrapping_mul(17)
                .wrapping_add(3)
        })
        .collect()
}

struct Extracting {
    opcode: Opcode,
    lane: u8,
}

fn extraction(extracting: Extracting) -> OpCode<'static> {
    let Extracting { opcode, lane } = extracting;
    match opcode {
        Opcode::XExtractV8x16 => {
            OpCode::XExtractV8x16(operands::XExtractV8x16 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
                immediate: lane,
            })
        }
        Opcode::XExtractV16x8 => {
            OpCode::XExtractV16x8(operands::XExtractV16x8 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
                immediate: lane,
            })
        }
        Opcode::XExtractV32x4 => {
            OpCode::XExtractV32x4(operands::XExtractV32x4 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
                immediate: lane,
            })
        }
        Opcode::XExtractV64x2 => {
            OpCode::XExtractV64x2(operands::XExtractV64x2 {
                into: INTEGER_INTO,
                from: VECTOR_FIRST,
                immediate: lane,
            })
        }
        Opcode::FExtractV32x4 => {
            OpCode::FExtractV32x4(operands::FExtractV32x4 {
                into: FLOAT_INTO,
                from: VECTOR_FIRST,
                immediate: lane,
            })
        }
        Opcode::FExtractV64x2 => {
            OpCode::FExtractV64x2(operands::FExtractV64x2 {
                into: FLOAT_INTO,
                from: VECTOR_FIRST,
                immediate: lane,
            })
        }
        other => panic!("{other:?} is not an extraction"),
    }
}

struct Inserting {
    opcode: Opcode,
    lane: u8,
}

fn insertion(inserting: Inserting) -> OpCode<'static> {
    let Inserting { opcode, lane } = inserting;
    match opcode {
        Opcode::VInsertX8 => OpCode::VInsertX8(operands::VInsertX8 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: INTEGER_SECOND,
            lane,
        }),
        Opcode::VInsertX16 => OpCode::VInsertX16(operands::VInsertX16 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: INTEGER_SECOND,
            lane,
        }),
        Opcode::VInsertX32 => OpCode::VInsertX32(operands::VInsertX32 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: INTEGER_SECOND,
            lane,
        }),
        Opcode::VInsertX64 => OpCode::VInsertX64(operands::VInsertX64 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: INTEGER_SECOND,
            lane,
        }),
        Opcode::VInsertF32 => OpCode::VInsertF32(operands::VInsertF32 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: FLOAT_SECOND,
            lane,
        }),
        Opcode::VInsertF64 => OpCode::VInsertF64(operands::VInsertF64 {
            into: VECTOR_INTO,
            from: VECTOR_FIRST,
            lane_source: FLOAT_SECOND,
            lane,
        }),
        other => panic!("{other:?} is not an insertion"),
    }
}

/// An extraction reads the lane its index names, out of the file it names.
///
/// Every lane of every one of the six is asked for, because a walk that read
/// lane zero whatever the index said would pass a fixture asking only about
/// lane zero, and this tree has met that shape before. The answer is compared
/// against the bytes the register was lent, assembled little end first, which
/// is the order every PolyASM vector access moves them in.
#[test]
fn an_extraction_reads_the_lane_its_index_names() {
    let width = width_of(Opcode::VectorLoadX128);
    let held = distinct(width);
    for opcode in [
        Opcode::XExtractV8x16,
        Opcode::XExtractV16x8,
        Opcode::XExtractV32x4,
        Opcode::XExtractV64x2,
        Opcode::FExtractV32x4,
        Opcode::FExtractV64x2,
    ] {
        let lane = lane_shape(opcode);
        let bytes = usize::from(lane.bytes);
        for index in 0..usize::from(lane.lanes) {
            let named = u8::try_from_usize(index)
                .expect("a lane index fits the byte that carries it");
            let mut body = Body::new(OPERAND_OFFSET);
            Emitter::emit(
                &mut body,
                &extraction(Extracting {
                    opcode,
                    lane: named,
                }),
            )
            .expect("a lane extraction");
            Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
                .expect("a return");
            let mut lent = Lent::wide(width);
            lent.place(FIRST, &held);
            finished(body, &mut lent);

            let start = index.saturating_mul(bytes);
            let mut whole = [0_u8; size_of::<u64>()];
            let cells = whole
                .get_mut(..bytes)
                .expect("a lane is no wider than the word it lands in");
            cells.copy_from_slice(
                held.get(start..start.saturating_add(bytes))
                    .expect("a lane sits inside the register it is read from"),
            );

            assert_eq!(
                scalar(&lent, opcode, VALUE_SLOT_OF_A_LANE_ROW, INTO),
                u64::from_le_bytes(whole),
                "{opcode:?} read lane {index}",
            );
            assert_eq!(
                beside(&lent, opcode, VALUE_SLOT_OF_A_LANE_ROW, INTO),
                0,
                "{opcode:?} wrote the register of the other file beside the \
                 one the registry names",
            );
        }
    }
}

/// Which slot of a lane row carries the answer.
///
/// The first, which is where every register schema in this format puts it.
/// Named here because three fixtures ask the registry which file that slot
/// belongs to and a bare zero would say nothing about which slot it counts.
const VALUE_SLOT_OF_A_LANE_ROW: usize = 0;

/// Which slot of an insertion carries the scalar it writes.
///
/// The third: the destination, the source vector, then the value.
const VALUE_SLOT_OF_AN_INSERTION: usize = 2;

/// A narrow extraction fills the bits above its lane the way the row says.
///
/// The registry declares `signed` on exactly the two extractions whose lane
/// is narrower than the register it lands in, and it declares both of them
/// unsigned. So a lane whose high bit is set answers a small positive number
/// and never a negative one, and this is the fixture that separates the two:
/// a walk that sign extended would answer the same value with every bit above
/// the lane set, and nothing else here can tell them apart.
#[test]
fn a_narrow_extraction_fills_above_its_lane_the_way_the_row_declares() {
    let width = width_of(Opcode::VectorLoadX128);
    for opcode in [Opcode::XExtractV8x16, Opcode::XExtractV16x8] {
        let lane = lane_shape(opcode);
        let bytes = usize::from(lane.bytes);
        let held = vec![0xff_u8; width];
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &extraction(Extracting { opcode, lane: 0 }))
            .expect("a lane extraction");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::wide(width);
        lent.place(FIRST, &held);
        finished(body, &mut lent);

        let bits = u32::try_from_usize(bytes.saturating_mul(8))
            .expect("a lane is no wider than a word");
        let unsigned = u64::MAX
            .checked_shr(u64::BITS.saturating_sub(bits))
            .unwrap_or_default();

        assert_eq!(lane.signed, Some(false), "{opcode:?} declares its sign");
        assert_eq!(
            scalar(&lent, opcode, VALUE_SLOT_OF_A_LANE_ROW, INTO),
            unsigned,
            "{opcode:?} filled the bits above its lane against its own \
             declaration",
        );
        assert_ne!(
            scalar(&lent, opcode, VALUE_SLOT_OF_A_LANE_ROW, INTO),
            u64::MAX,
            "{opcode:?} answered the sign extension of a lane it declares \
             unsigned",
        );
    }
}

/// An insertion writes the lane its index names and no other byte.
///
/// Both halves are the claim. A walk that wrote the whole register would pass
/// an assertion about the lane alone, and a walk that wrote the wrong lane
/// would pass an assertion about the register's length; the bytes around the
/// lane are what separate them. The source register is checked unchanged for
/// the same reason: the destination and the source are two registers and a
/// walk writing through the source would be green wherever they are one.
#[test]
fn an_insertion_writes_one_lane_and_leaves_every_other_byte() {
    let width = width_of(Opcode::VectorLoadX128);
    let held = distinct(width);
    let value = 0xf0e1_d2c3_b4a5_9687_u64;
    for opcode in [
        Opcode::VInsertX8,
        Opcode::VInsertX16,
        Opcode::VInsertX32,
        Opcode::VInsertX64,
        Opcode::VInsertF32,
        Opcode::VInsertF64,
    ] {
        let lane = lane_shape(opcode);
        let bytes = usize::from(lane.bytes);
        for index in 0..usize::from(lane.lanes) {
            let named = u8::try_from_usize(index)
                .expect("a lane index fits the byte that carries it");
            let mut body = Body::new(OPERAND_OFFSET);
            Emitter::emit(
                &mut body,
                &insertion(Inserting {
                    opcode,
                    lane: named,
                }),
            )
            .expect("a lane insertion");
            Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
                .expect("a return");
            let mut lent = Lent::wide(width);
            lent.place(FIRST, &held);
            lend(&mut lent, opcode, VALUE_SLOT_OF_AN_INSERTION, SECOND, value);
            finished(body, &mut lent);

            let start = index.saturating_mul(bytes);
            let mut expected = held.clone();
            let cells = expected
                .get_mut(start..start.saturating_add(bytes))
                .expect("a lane sits inside the register it is written into");
            cells.copy_from_slice(
                value
                    .to_le_bytes()
                    .get(..bytes)
                    .expect("a lane is no wider than the word it reads"),
            );

            assert_eq!(
                lent.vector(INTO),
                expected,
                "{opcode:?} wrote lane {index}",
            );
            assert_eq!(
                lent.vector(FIRST),
                held,
                "{opcode:?} wrote through the source it reads",
            );
        }
    }
}

/// The vector file's own move copies whatever a register holds.
///
/// At all three widths, which is the whole of what this fixture is for.
/// `Vmov` is the one settled vector row whose spelling carries no width and
/// whose registry row declares no lane, so the number of bytes it moves is
/// the state's fact and not the registry's. A walk that wrote a width of its
/// own would refuse two of these three.
#[test]
fn the_vector_files_own_move_copies_whatever_a_register_holds() {
    for load in [
        Opcode::VectorLoadX128,
        Opcode::VectorLoadX256,
        Opcode::VectorLoadX512,
    ] {
        let width = width_of(load);
        let held = distinct(width);
        let mut body = Body::new(OPERAND_OFFSET);
        Emitter::emit(&mut body, &example(Opcode::Vmov))
            .expect("a vector move");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::wide(width);
        lent.place(FIRST, &held);
        finished(body, &mut lent);

        assert_eq!(
            lent.vector(INTO),
            held,
            "the vector move carried {width} bytes",
        );
    }
}

/// A lane index at or past the count the register holds is refused, and
/// refused for the count.
///
/// The index rides in one byte and a register holds two, four, eight or
/// sixteen lanes, so every one of these rows can name a lane that is not
/// there. A walk that let one through would read or write bytes belonging to
/// the register beside it, and the file this fixture lends has one.
///
/// **The kind is the claim and not only the refusal.** An index past the
/// count also runs off the end of the register's own bytes, so a walk that
/// checked nothing at all is still turned away by the borrow that reads them,
/// and an assertion saying only "this is refused" is green either way: that
/// is what this fixture answered when the bound was widened to twice the
/// count. The image naming a lane its row does not have is `InvalidData` and
/// a register the state lent too few bytes of is `InvalidInput`, so the kind
/// is what separates the two.
#[test]
fn a_lane_index_past_the_count_the_register_holds_is_refused() {
    let width = width_of(Opcode::VectorLoadX128);
    for opcode in THE_LANE_ROWS {
        let Some(lane) = packed(opcode) else {
            continue;
        };
        let beyond = lane.lanes;
        let mut body = Body::new(OPERAND_OFFSET);
        let instruction = match opcode.operand_layout() {
            OperandLayout::TwoRegistersU8 => extraction(Extracting {
                opcode,
                lane: beyond,
            }),
            OperandLayout::ThreeRegistersU8 => insertion(Inserting {
                opcode,
                lane: beyond,
            }),
            other => panic!("{opcode:?} carries the schema {other:?}"),
        };
        Emitter::emit(&mut body, &instruction).expect("a lane row");
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return");
        let mut lent = Lent::wide(width);
        let Err(refusal) = ran(body, &mut lent) else {
            panic!(
                "{opcode:?} named lane {beyond} of a register holding {} and \
                 ran anyway",
                lane.lanes
            )
        };

        assert_eq!(
            *refusal.kind(),
            ErrorKind::InvalidData,
            "{opcode:?} named lane {beyond} of a register holding {} and was \
             turned away for the bytes it reached rather than for the count \
             its own row declares",
            lane.lanes,
        );
    }
}
