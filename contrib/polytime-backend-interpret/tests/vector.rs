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

use ::wasm_direct_core::primitive::{
    BigPrimitive, Primitive, SignedPrimitive, UnsignedPrimitive,
};

use ::polyasm_format::{
    access::access,
    bank::Bank,
    executable::{Opcode, OperandLayout},
};
use ::polytime_backend_interpret::{
    Environment, InterpretBackend, Reach, Vectors,
};
use ::polytime_backend_jit::analysis::Bodies;
use ::polytime_core::{
    Result,
    capability::{Capabilities, Windows},
};

use crate::fixture::{
    Body, Guest, LINEAR_BYTES as LINEAR, MAX_ACCESS_BYTES, STACK_BASE,
    STACK_BYTES,
};

/// The guest integer register file every fixture here runs against.
///
/// The format's own width, for the reason the scalar fixtures state: the
/// stack pointer is a slot of this file and the contract fixes which slot.
const REGISTERS: usize = ::polyasm_format::executable::REGISTER_SET_WIDTH;

/// How many vector registers the file lent below carries.
const VECTORS: usize = 4;

/// Every vector step the registry carries an operand schema for.
///
/// Thirty-six: twelve operations at each of three widths. The rest of the
/// vector registry answers [`OperandLayout::Unsupported`], which is the
/// registry saying its operands are unsettled, and a decoder refuses those
/// before a walk ever sees one.
const SETTLED: [Opcode; 36] = [
    Opcode::VectorSplat8X128,
    Opcode::VectorLoadX128,
    Opcode::VectorStoreX128,
    Opcode::VectorCompareEq8X128,
    Opcode::VectorAndX128,
    Opcode::VectorOrX128,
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
];

/// The state one run is handed, carrying all three register files.
#[derive(Clone, Debug)]
struct Lent {
    linear: Vec<u8>,
    registers: [u64; REGISTERS],
    vectors: Vec<u8>,
    width: Option<NonZeroUsize>,
}

impl Lent {
    /// Answers a state whose vector registers are `width` bytes wide.
    fn wide(width: usize) -> Self {
        Self {
            linear: vec![0; LINEAR],
            registers: [0; REGISTERS],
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
            vectors: Vec::new(),
            width: None,
        }
    }

    /// Answers one vector register's bytes.
    fn vector(&self, register: usize) -> Vec<u8> {
        let width = self.width.map_or(0, NonZeroUsize::get);
        let start = register.saturating_mul(width);
        self.vectors
            .get(start..start.saturating_add(width))
            .unwrap_or_default()
            .to_vec()
    }

    /// Places one vector register's bytes before a run.
    fn place(&mut self, register: usize, bytes: &[u8]) {
        let width = self.width.map_or(0, NonZeroUsize::get);
        let start = register.saturating_mul(width);
        let Some(cells) =
            self.vectors.get_mut(start..start.saturating_add(width))
        else {
            panic!("register {register} is past the file this test lent")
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

    fn vectors(&mut self) -> Option<Vectors<'_>> {
        Vectors::new(&mut self.vectors, self.width?)
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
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
    let mut lent = Lent::wide(width_of(Opcode::VectorLoadX512));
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
        .map(|shape| usize::from(shape.width))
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
    let carried: Vec<Opcode> = (0..=u16::MAX)
        .filter_map(Opcode::from_tag)
        .filter(|opcode| {
            !matches!(opcode.operand_layout(), OperandLayout::Unsupported)
                && opcode
                    .banks()
                    .slots()
                    .iter()
                    .any(|slot| matches!(slot, Some(Bank::Vector)))
        })
        .collect();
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
        let mut body = Body::default();
        placed(&mut body, opcode);
        body.ret();

        assert!(
            refused(body),
            "{opcode:?} carries a schema this backend has no operation for \
             and ran anyway",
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
        let mut body = Body::default();
        placed(&mut body, opcode);
        body.ret();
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
        let mut body = Body::default();
        placed(&mut body, opcode);
        body.ret();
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
/// so nothing here restates a number the registry carries.
fn width_of_step(opcode: Opcode) -> usize {
    let load = match opcode.tag() {
        tag if tag >= Opcode::VectorSplat8X512.tag() => Opcode::VectorLoadX512,
        tag if tag >= Opcode::VectorSplat8X256.tag() => Opcode::VectorLoadX256,
        _ => Opcode::VectorLoadX128,
    };
    width_of(load)
}

/// Names one instance of `opcode` in `body`, whatever its schema.
///
/// Every fixture that iterates the whole set needs one of each, and the
/// operands are chosen so no register is out of range in any file. Which
/// spelling a step takes is read off its schema and never off its name.
fn placed(body: &mut Body, opcode: Opcode) {
    match opcode.operand_layout() {
        OperandLayout::TwoRegisters => body.two_registers(opcode, 1, 2),
        OperandLayout::ThreeRegisters => body.three_registers(opcode, 1, 2, 3),
        OperandLayout::ThreeRegistersU128 => {
            body.three_registers_ordered(opcode, 1, 2, 3, 0);
        }
        OperandLayout::AddressGuarded => body.guarded(opcode, 1, 0),
        OperandLayout::RegisterU128 => body.register_wide(opcode, 1, 0),
        OperandLayout::TwoRegistersU8 => {
            body.two_registers_lane(opcode, 1, 2, 0);
        }
        OperandLayout::ThreeRegistersU8 => {
            body.three_registers_lane(opcode, 1, 2, 3, 0);
        }
        OperandLayout::AddressOffset => {
            match access(opcode).map(|shape| shape.direction) {
                Some(::polyasm_format::access::Direction::Write) => {
                    body.vector_store(opcode, 1, 0, 2);
                }
                _ => body.vector_load(opcode, 1, 2, 0),
            }
        }
        other => panic!("{opcode:?} carries the unexpected schema {other:?}"),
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
        let mut body = Body::default();
        body.constant(2, 0x1234_5678_9abc_de5a);
        body.two_registers(opcode, 1, 2);
        body.ret();
        let mut lent = Lent::wide(width);
        finished(body, &mut lent);

        assert_eq!(
            lent.vector(1),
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

        let mut body = Body::default();
        body.constant(2, i64::from_usize(source));
        body.vector_load(load, 1, 2, 0);
        body.constant(3, i64::from_usize(target));
        body.vector_store(store, 3, 0, 1);
        body.ret();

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

        assert_eq!(lent.vector(1), written, "{load:?} read the whole register");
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

        let mut body = Body::default();
        body.three_registers(opcode, 1, 2, 3);
        body.ret();
        let mut lent = Lent::wide(width);
        lent.place(2, &left);
        lent.place(3, &right);
        finished(body, &mut lent);

        assert_eq!(lent.vector(1), expected, "{opcode:?}");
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
            let mut body = Body::default();
            body.three_registers(opcode, 1, 2, 3);
            body.ret();
            let mut lent = Lent::wide(width);
            lent.place(2, &left);
            lent.place(3, &right);
            finished(body, &mut lent);

            assert_eq!(lent.vector(1), expected, "{opcode:?}");
        }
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

        let mut body = Body::default();
        body.two_registers(opcode, 1, 2);
        body.ret();
        let mut lent = Lent::wide(width);
        lent.place(2, &held);
        finished(body, &mut lent);

        assert_eq!(lent.registers[1], expected, "{opcode:?}");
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

    let mut body = Body::default();
    body.three_registers(Opcode::VectorSwizzle8X128, 1, 2, 3);
    body.ret();
    let mut lent = Lent::wide(width);
    lent.place(2, &source);
    lent.place(3, &order);
    finished(body, &mut lent);

    assert_eq!(lent.vector(1), expected);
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

    let mut body = Body::default();
    body.three_registers_ordered(Opcode::VectorShuffle8X128, 1, 2, 3, order);
    body.ret();
    let mut lent = Lent::wide(width);
    lent.place(2, &left);
    lent.place(3, &right);
    finished(body, &mut lent);

    assert_eq!(lent.vector(1), expected);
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
        let mut body = Body::default();
        placed(&mut body, opcode);
        body.ret();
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
                let mut body = Body::default();
                body.constant(3, i64::from(count));
                body.three_registers(opcode, 1, 2, 3);
                body.ret();
                let mut lent = Lent::wide(width);
                lent.place(2, &held);
                finished(body, &mut lent);

                assert_eq!(
                    lent.vector(1),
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
