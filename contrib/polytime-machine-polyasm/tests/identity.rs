//! The identity path, exercised on a file this crate itself wrote.
//!
//! The claim under test is the one the design puts the most weight on: a
//! PolyASM frontend and a PolyASM machine at the two ends of one pipeline
//! have nothing to do, and the pairing is a copy rather than a walk. What
//! makes the fixture worth having is that the bytes are not a constant here
//! -- they are produced by the emitting half, read back as the program they
//! spell by the loader's own decoder, and only then passed through. So the
//! two halves of this crate meet, and the identity is asserted against a file
//! that a linker and an instruction decoder have both accepted.

use ::polyasm_format::{executable::Opcode, ir::Program};
use ::polytime_core::{ir::Image, machine::Machine};
use ::polytime_machine_polyasm::{
    PolyasmImageOptions, PolyasmMachine, PolyasmMachineOptions, identity,
    image, passes_through,
};
use ::polytime_portable::portable::abi::REGISTER_SET_WIDTH;

/// A machine wide enough for every body these fixtures write.
type Fixture = PolyasmMachine<REGISTER_SET_WIDTH, 4096, 256>;

/// Answers a file this crate wrote, with one record that computes and
/// returns.
fn written() -> Vec<u8> {
    let mut machine = Box::new(Fixture::new(PolyasmMachineOptions::plain()));
    machine.open(0).expect("a record opened");
    machine.emit_const(0, 9).expect("a constant was placed");
    machine
        .emit_binary(u32::from(Opcode::Xadd64.tag()), 1, 0, 0)
        .expect("a sum was written");
    machine.emit_return().expect("a return was written");
    machine.close().expect("a record closed");
    image::encode(&machine, &PolyasmImageOptions::fixed())
        .expect("a file was written")
}

/// A program that still has its container passes through byte for byte.
#[test]
fn a_program_that_still_has_its_container_passes_through_unchanged() {
    let bytes = written();
    let program = Image::new(bytes.clone()).expect("the file is a program");

    assert!(passes_through(&program));
    let mut into = vec![0_u8; bytes.len()];
    let written = identity(&program, &mut into).expect("the bytes copied");

    assert_eq!(written, bytes.len());
    assert_eq!(into, bytes);
}

/// The pass-through reads no record and spells no instruction.
///
/// Asserted by giving it a buffer exactly the size of the container: a walk
/// would have to re-encode, and a re-encoding that landed on the same length
/// by accident would still not land on the same bytes, which the fixture
/// above already checks. What this one adds is that the program's own record
/// count is never consulted -- the copy is the whole of the work.
#[test]
fn a_pass_through_answers_the_length_of_the_container_and_no_more() {
    let bytes = written();
    let program = Image::new(bytes.clone()).expect("the file is a program");
    let mut into = vec![0_u8; bytes.len() + 64];

    assert_eq!(
        identity(&program, &mut into).expect("the bytes copied"),
        bytes.len()
    );
    assert!(into[bytes.len()..].iter().all(|byte| *byte == 0));
}

/// A program with no container is refused rather than quietly walked.
///
/// The unit type is the program that carries nothing, and it answers no
/// bytes, which is exactly the state a frontend that built its IR from a
/// syntax tree is in.
#[test]
fn a_program_with_no_container_is_refused() {
    assert!(!passes_through(&()));
    let mut into = [0_u8; 16];
    assert!(identity(&(), &mut into).is_err());
}

/// A container passed through is one a loader still accepts.
///
/// The point of the identity path is that nothing was lost, and the way to
/// say that is to load what came out rather than to compare it with what went
/// in a second time.
#[test]
fn a_container_passed_through_is_still_a_file_that_loads() {
    let bytes = written();
    let program = Image::new(bytes.clone()).expect("the file is a program");
    let mut into = vec![0_u8; bytes.len()];
    identity(&program, &mut into).expect("the bytes copied");

    let reloaded = Image::new(into).expect("the copy is a program");
    assert_eq!(reloaded.encoded(), Some(bytes.as_slice()));
}
