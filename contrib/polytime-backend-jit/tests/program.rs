//! That a program which is never encoded is directed exactly like one that
//! is.
//!
//! The pipeline claims `source -> Program -> target`, and the test of that
//! claim is whether the two beginnings meet. One fixture walks container
//! bytes, the other walks an [`::polyasm_format::ir::Program`] that answers
//! `None` when asked for bytes, and the directives that come out have to be
//! the same. If they are not, a frontend holding its own representation
//! would have to encode a `.poly` before anything downstream would look at
//! it, which is the round trip the trait exists to remove.

use ::polyasm_format::ir::Program;
use ::polytime_backend_jit::analysis::{
    Bodies,
    scenarios::{Body, Guest},
};
use ::polytime_backend_jit::{Backend, Counting, JitBackend, Reach, Reacher};
use ::polytime_core::capability::Capabilities;

/// How many jump-table arms one read of a step holds.
///
/// Wide enough for every table these fixtures build, so a comparison that
/// came up equal did so because the arms matched and not because both reads
/// are truncated at the same place.
const ARMS: usize = 32;

/// The guest register file every fixture directs against.
/// Answers one guest of a shape with a call, a loop and an access.
fn guest() -> Vec<u8> {
    let mut guest = Guest::default();
    let mut leaf = Body::default();
    leaf.constant(1, 5);
    leaf.ret();
    let leaf = guest.record("program/leaf", leaf);

    let mut root = Body::default();
    root.constant(1, 0);
    let top = root.here();
    root.add(1, 1, 1);
    root.store(2, 8, 1);
    root.call(leaf);
    root.branch_if_below_constant(
        1,
        4,
        ::polytime_backend_jit::analysis::scenarios::Reach::Step(top),
    );
    root.ret();
    let root = guest.record("program/root", root);
    guest.enter(root);
    guest.build().expect("a guest that will not be written")
}

/// Answers what one walk asked a machine for.
fn counted(bytes: Option<&[u8]>, ir: Option<&Bodies>) -> (u32, u32, u32) {
    let backend: JitBackend = JitBackend::default();
    let mut counting = Counting::new(Capabilities::NATIVE);
    let plugin = &();
    match (bytes, ir) {
        (Some(bytes), None) => {
            Reacher::reach::<_, _>(
                &backend,
                bytes,
                Reach::Loaded,
                plugin,
                &mut counting,
            )
            .expect("a walk that will not fail");
        }
        (None, Some(bodies)) => {
            Backend::<Bodies>::reach_ir(
                &backend,
                bodies,
                Reach::Loaded,
                plugin,
                &mut counting,
            )
            .expect("a walk that will not fail");
        }
        _ => unreachable!("one beginning at a time"),
    }
    (counting.records(), counting.directives(), counting.widest())
}

/// A program that is never encoded is directed like one that is.
#[test]
fn a_program_that_was_never_encoded_is_directed_the_same() {
    let program = guest();
    let bodies = Bodies::open(&program).expect("a program that will open");
    assert!(
        Program::encoded(&bodies).is_none(),
        "an opened program is no longer bytes, and says so"
    );
    assert_eq!(counted(Some(&program), None), counted(None, Some(&bodies)));
}

/// Everything the trait answers about a program survives being read back.
#[test]
fn what_the_trait_answers_survives_being_read_back() {
    let program = guest();
    let bodies = Bodies::open(&program).expect("a program that will open");
    let again = Bodies::from_ir(&bodies).expect("an IR that will be read");
    assert_eq!(Program::records(&again), Program::records(&bodies));
    assert_eq!(Program::entry(&again), Program::entry(&bodies));
    for ordinal in 0..Program::records(&bodies) {
        let Some(record) = Program::record(&bodies, ordinal) else {
            continue;
        };
        assert_eq!(Program::record(&again, ordinal), Some(record));
        assert_eq!(
            Program::record_name(&again, ordinal),
            Program::record_name(&bodies, ordinal)
        );
        for index in 0..Program::steps(&bodies, ordinal) {
            assert_eq!(
                Program::step(&again, ordinal, index),
                Program::step(&bodies, ordinal, index),
                "step {index} of record {ordinal} did not survive"
            );
            assert_eq!(
                Program::callee(&again, ordinal, index),
                Program::callee(&bodies, ordinal, index),
                "the callee of step {index} of record {ordinal} did not \
                 survive"
            );
            assert_eq!(
                Program::step(&bodies, ordinal, index)
                    .and_then(|step| step.callee),
                Program::callee(&bodies, ordinal, index),
                "the step and the accessor disagreed about what step {index} \
                 of record {ordinal} enters"
            );
            let mut opened = [None; ARMS];
            let mut read = [None; ARMS];
            assert_eq!(
                Program::table(&again, ordinal, index, &mut read),
                Program::table(&bodies, ordinal, index, &mut opened),
                "the table of step {index} of record {ordinal} changed length"
            );
            assert_eq!(
                read, opened,
                "the table arms of step {index} of record {ordinal} did not \
                 survive"
            );
        }
    }
}
