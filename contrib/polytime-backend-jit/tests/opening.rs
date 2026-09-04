//! That the two ways into the shaped form answer the same thing.
//!
//! A program arrives here as container bytes or as something that already
//! implements [`Program`], and [`shape`] and [`shape_ir`] are the two doors.
//! They differ in the door and in nothing else: both open, then run the same
//! passes over the same form. That is a claim, and a claim nothing measures
//! is a claim that stops being true.
//!
//! It stopped being true once already. `Bodies::open` took the container's
//! payload and looked for a section table in it, which reads only a container
//! that has no domain records ahead of the table, so every guest a real
//! compilation produced was refused as `InvalidData` here while the emitter
//! opened the same bytes without complaint. Two readers of one format
//! disagreed and the one nothing measured was the one that was wrong.
//!
//! So this reads a real compiled guest, opens it both ways, and holds the two
//! against each other step by step.

use ::polyasm_format::register::Register;
use ::polytime_backend_jit::analysis::{
    Metrics, ShapeOptions, shape, shape_ir, steps::Bodies,
};

mod common;

/// One opening of the guest through the door that takes container bytes.
///
/// A struct and not two arguments, so the bytes and the options this file
/// opens the same guest three ways with cannot swap places on the day one of
/// them stops being what it is today.
struct Opening<'a> {
    /// The container this opening reads.
    bytes: &'a [u8],
    /// What the shaping is asked to do to it.
    options: &'a ShapeOptions,
}

/// Opens the guest through the door that takes container bytes.
fn opened(opening: Opening<'_>) -> Bodies {
    let Opening { bytes, options } = opening;
    let mut metrics = Metrics::default();
    match shape(bytes, options, &mut metrics) {
        Ok(bodies) => bodies,
        Err(error) => panic!("the guest will not open from bytes: {error}"),
    }
}

/// Answers every body of one shaped program, by record and by what its steps
/// are.
///
/// The opcodes and the registers and nothing positional. A step index means
/// something different in two shapes that dropped different steps, and the
/// counter a guest gave a step is what survives either way.
fn shown(
    bodies: &Bodies,
) -> Vec<(u32, Vec<(u32, u16, [Option<Register>; 6])>)> {
    bodies
        .bodies()
        .iter()
        .map(|body| {
            let steps = bodies
                .window(body)
                .iter()
                .filter(|step| step.live)
                .map(|step| (step.pc, step.opcode.tag(), step.regs))
                .collect();
            (body.record, steps)
        })
        .collect()
}

/// The same, with the counter left out.
///
/// [`shown`] is the whole claim and this is the half of it the trait can
/// state. `Program::at` answers a row, and a row states the operands its own
/// schema names — the counter among them for the one row whose schema names
/// `(pc)` and for no other. So a form reopened through that door carries the
/// counters the rows stated and not the ones the image gave, and the two
/// doors part on every step of every body while agreeing on all of it.
///
/// Reading both is what turns "they part" into "they part **here**": this
/// one holds and [`shown`] does not, so what separates them is one field and
/// not a pass reading something the opening left behind.
fn spelled(bodies: &Bodies) -> Vec<(u32, Vec<(u16, [Option<Register>; 6])>)> {
    bodies
        .bodies()
        .iter()
        .map(|body| {
            let steps = bodies
                .window(body)
                .iter()
                .filter(|step| step.live)
                .map(|step| (step.opcode.tag(), step.regs))
                .collect();
            (body.record, steps)
        })
        .collect()
}

/// The two doors answer the same form for one real guest.
///
/// The bytes are opened once, and the form that comes out is itself a
/// [`Program`], so it goes back in through the other door. What comes out the
/// second time has to be what went in: the passes are the same passes and the
/// form is the same form, so anything that differs is one of the two doors
/// reading the image its own way.
#[test]
fn the_two_doors_answer_the_same_form() {
    let bytes = common::guest();
    let inert = ShapeOptions::inert();
    let through_bytes = opened(Opening {
        bytes: &bytes,
        options: &inert,
    });

    let mut metrics = Metrics::default();
    let through_ir = match shape_ir(&through_bytes, &inert, &mut metrics) {
        Ok(bodies) => bodies,
        Err(error) => panic!("the shaped form will not reopen: {error}"),
    };

    let first = shown(&through_bytes);
    let second = shown(&through_ir);
    assert!(
        !first.is_empty(),
        "the guest opened into no bodies at all, so this holds over nothing",
    );
    assert_eq!(
        first.len(),
        second.len(),
        "the two doors answer {} and {} bodies for one image",
        first.len(),
        second.len(),
    );
    let parted: Vec<u32> = first
        .iter()
        .zip(&second)
        .filter(|(one, other)| one != other)
        .map(|(one, _)| one.0)
        .collect();
    assert!(
        parted.is_empty(),
        "{} records come out of the two doors differently, so one of them \
         reads the image its own way and the form is not one form: {parted:?}",
        parted.len(),
    );
}

/// The passes decide the same thing whichever door the image came through.
///
/// The assertion above holds with nothing turned on, which is what isolates
/// the doors from the passes. This one turns everything on: if a pass reads
/// something the opening left behind, the two doors part here and nowhere
/// else.
#[test]
fn the_passes_decide_the_same_thing_through_either_door() {
    let bytes = common::guest();
    let ran = ShapeOptions::default();
    let through_bytes = opened(Opening {
        bytes: &bytes,
        options: &ran,
    });

    let mut metrics = Metrics::default();
    let through_ir = match shape_ir(&through_bytes, &ran, &mut metrics) {
        Ok(bodies) => bodies,
        Err(error) => panic!("the shaped form will not reopen: {error}"),
    };

    let first = shown(&through_bytes);
    let second = shown(&through_ir);
    assert!(!first.is_empty(), "the guest shaped into no bodies at all");
    assert_eq!(
        first, second,
        "the passes answer differently on the two doors, so what one of them \
         decided depends on how the image arrived",
    );
}

/// Every row the two doors answer is the same row, operand for operand.
///
/// The claim [`the_two_doors_answer_the_same_form`] makes, minus the one
/// field the trait states for one row out of five hundred and twenty-eight.
/// A row is what its schema names, and `Program::at` hands over exactly
/// that — so this is the whole of what the door can carry, and it has to
/// hold or the reading of the registry on one side differs from the reading
/// on the other.
///
/// It is not a weaker copy of the assertion above. It is the other half of a
/// pair: while that one fails and this one holds, the counter is the only
/// thing between them, and the moment this one fails as well the difference
/// is an operand and the row is being read two ways.
#[test]
fn every_row_survives_the_second_door_operand_for_operand() {
    let bytes = common::guest();
    let ran = ShapeOptions::default();
    let through_bytes = opened(Opening {
        bytes: &bytes,
        options: &ran,
    });

    let mut metrics = Metrics::default();
    let through_ir = match shape_ir(&through_bytes, &ran, &mut metrics) {
        Ok(bodies) => bodies,
        Err(error) => panic!("the shaped form will not reopen: {error}"),
    };

    let first = spelled(&through_bytes);
    let second = spelled(&through_ir);
    assert!(!first.is_empty(), "the guest shaped into no bodies at all");
    let parted: Vec<u32> = first
        .iter()
        .zip(&second)
        .filter(|(one, other)| one != other)
        .map(|(one, _)| one.0)
        .collect();
    assert_eq!(
        first.len(),
        second.len(),
        "the two doors answer {} and {} bodies for one image",
        first.len(),
        second.len(),
    );
    assert!(
        parted.is_empty(),
        "{} of {} records answer different rows through the two doors, so \
         what a row is depends on which door read it: {parted:?}",
        parted.len(),
        first.len(),
    );
}
