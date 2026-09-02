//! What the passes are supposed to have decided, asserted on the steps.
//!
//! Nothing here times anything and nothing here names a machine. Every
//! assertion reads the step array after the passes ran and names a step that
//! is or is not still in it, so a failure says which decision stopped being
//! made rather than that something got slower.

use ::polyasm_format::executable::Opcode;
use ::polytime_analysis::{
    Metrics, ShapeOptions, passes,
    scenarios::{self, ALLOCATOR, Scenario},
    shape,
    steps::{Bodies, Body, Step},
};

struct Shaped {
    bodies: Bodies,
    metrics: Metrics,
}

impl Shaped {
    fn body(&self, name: &str) -> &Body {
        self.bodies
            .bodies()
            .iter()
            .find(|body| self.bodies.name(body) == name.as_bytes())
            .expect("no body of that name survived")
    }

    fn live(&self, name: &str) -> Vec<(usize, &Step)> {
        let body = self.body(name);
        self.bodies.steps()[Bodies::range(body)]
            .iter()
            .enumerate()
            .map(|(offset, step)| (body.first as usize + offset, step))
            .filter(|(_, step)| step.live)
            .collect()
    }

    fn opcodes(&self, name: &str) -> Vec<Opcode> {
        self.live(name)
            .into_iter()
            .map(|(_, step)| step.opcode)
            .collect()
    }

    fn occurrences(&self, name: &str, opcode: Opcode) -> usize {
        self.opcodes(name)
            .into_iter()
            .filter(|found| *found == opcode)
            .count()
    }

    fn uses_frame(&self, name: &str) -> bool {
        self.live(name)
            .into_iter()
            .any(|(_, step)| step.frames() || step.reads_frame())
    }

    fn unconditional_jumps(&self, name: &str) -> usize {
        self.occurrences(name, Opcode::Jump)
    }

    fn backedges(&self, name: &str) -> usize {
        self.live(name)
            .into_iter()
            .filter(|(index, step)| {
                step.target.is_some()
                    && step.reads_target()
                    && self
                        .bodies
                        .live_at(step.target)
                        .is_some_and(|at| (at as usize) <= *index)
            })
            .count()
    }

    fn unconditional_backedges(&self, name: &str) -> usize {
        self.live(name)
            .into_iter()
            .filter(|(index, step)| {
                step.opcode == Opcode::Jump
                    && step.target.is_some()
                    && self
                        .bodies
                        .live_at(step.target)
                        .is_some_and(|at| (at as usize) <= *index)
            })
            .count()
    }

    fn loads(&self, name: &str) -> usize {
        self.live(name)
            .into_iter()
            .filter(|(_, step)| {
                passes::access(step.opcode).is_some_and(|access| access.load)
            })
            .count()
    }

    fn stores(&self, name: &str) -> usize {
        self.live(name)
            .into_iter()
            .filter(|(_, step)| {
                passes::access(step.opcode).is_some_and(|access| !access.load)
            })
            .count()
    }

    fn calls(&self, name: &str) -> usize {
        self.live(name)
            .into_iter()
            .filter(|(_, step)| {
                step.calls() && step.opcode != Opcode::CallIndirectHost
            })
            .count()
    }

    fn host_calls(&self, name: &str) -> usize {
        self.occurrences(name, Opcode::CallIndirectHost)
    }

    /// Answers the records the calls of one body enter.
    fn entered(&self, name: &str) -> Vec<&[u8]> {
        self.live(name)
            .into_iter()
            .filter(|(_, step)| {
                step.calls() && step.opcode != Opcode::CallIndirectHost
            })
            .map(|(_, step)| {
                let target = self.bodies.live_at(step.target);
                let body = self
                    .bodies
                    .bodies()
                    .iter()
                    .find(|body| {
                        self.bodies.live_at(Some(body.first)) == target
                    })
                    .expect("a call reaching no body's first step");
                self.bodies.name(body)
            })
            .collect()
    }
}

fn shaped(name: &str) -> Shaped {
    shaped_with(name, ShapeOptions::default())
}

fn shaped_with(name: &str, options: ShapeOptions) -> Shaped {
    let scenario = scenario(name);
    let mut metrics = Metrics::default();
    let bodies = shape(&scenario.program, &options, &mut metrics)
        .expect("the passes refused a scenario they should shape");
    Shaped { bodies, metrics }
}

fn scenario(name: &str) -> Scenario {
    scenarios::named(name).expect("no scenario mirrors that guest body")
}

fn every() -> Vec<Scenario> {
    scenarios::all().expect("a scenario that will not be written")
}

#[test]
fn every_scenario_opens_and_shapes() {
    for scenario in every() {
        let mut metrics = Metrics::default();
        let bodies =
            shape(&scenario.program, &ShapeOptions::default(), &mut metrics)
                .expect("the passes refused a scenario");
        assert!(metrics.records >= 5, "{}", scenario.name);
        assert!(metrics.steps_out <= metrics.steps_in, "{}", scenario.name);
        for body in bodies.bodies() {
            let survived = bodies.steps()[Bodies::range(body)]
                .iter()
                .filter(|step| step.live)
                .count();
            assert!(survived > 0, "{} emptied a body", scenario.name);
        }
    }
}

#[test]
fn every_surviving_transfer_names_a_step_that_survived() {
    for scenario in every() {
        let mut metrics = Metrics::default();
        let bodies =
            shape(&scenario.program, &ShapeOptions::default(), &mut metrics)
                .expect("the passes refused a scenario");
        for step in bodies.steps().iter().filter(|step| step.live) {
            if step.target.is_none() || !step.reads_target() {
                continue;
            }
            let resolved = bodies
                .live_at(step.target)
                .unwrap_or_else(|| panic!("{}", scenario.name));
            assert!(
                bodies.steps()[resolved as usize].live,
                "{}",
                scenario.name,
            );
        }
    }
}

#[test]
fn noop_keeps_one_return() {
    let shaped = shaped("constant-return");
    assert_eq!(shaped.opcodes("constant-return"), [Opcode::Ret]);
}

#[test]
fn a_body_that_only_yields_keeps_nothing_but_its_return() {
    let shaped = shaped("host-call-zero-immediate");

    assert_eq!(shaped.opcodes("host-call-zero-immediate"), [Opcode::Ret]);
    assert!(!shaped.uses_frame("host-call-zero-immediate"));
    assert!(shaped.metrics.frames_elided >= 1);
    assert!(shaped.metrics.moves_removed >= 1);
}

#[test]
fn a_body_that_yields_through_the_host_keeps_the_frame_its_call_needs() {
    let shaped = shaped("host-timed-op-call");

    assert_eq!(shaped.host_calls("host-timed-op-call"), 1);
    assert!(
        shaped.uses_frame("host-timed-op-call"),
        "a body that enters the host keeps the frame it entered with",
    );
}

#[test]
fn copy_8_drops_the_frame_nothing_can_address() {
    let shaped = shaped("copy-one-word");

    assert!(!shaped.uses_frame("copy-one-word"));
    assert_eq!(shaped.occurrences("copy-one-word", Opcode::PushFrame), 0);
    assert_eq!(shaped.occurrences("copy-one-word", Opcode::StackAlloc32), 0);
    assert_eq!(shaped.occurrences("copy-one-word", Opcode::StackFree32), 0);
    assert_eq!(shaped.occurrences("copy-one-word", Opcode::PopFrame), 0);
    assert_eq!(shaped.metrics.frame_steps_removed, 4);
}

#[test]
fn copy_8_answers_its_second_load_out_of_a_register() {
    let shaped = shaped("copy-one-word");

    assert_eq!(shaped.loads("copy-one-word"), 1, "one cell, one load");
    assert_eq!(shaped.occurrences("copy-one-word", Opcode::Xmov), 1);
    assert_eq!(shaped.metrics.loads_forwarded, 1);
}

#[test]
fn copy_8_drops_the_store_its_successor_overwrites() {
    let shaped = shaped("copy-one-word");

    assert_eq!(shaped.stores("copy-one-word"), 1, "one cell, one store");
    assert_eq!(shaped.metrics.stores_removed, 1);
}

#[test]
fn copy_64_answers_every_second_load_out_of_a_register() {
    let shaped = shaped("copy-one-cache-line");

    assert_eq!(shaped.loads("copy-one-cache-line"), 8);
    assert_eq!(shaped.stores("copy-one-cache-line"), 8);
    assert_eq!(shaped.metrics.loads_forwarded, 8);
    assert_eq!(shaped.metrics.stores_removed, 8);
    assert!(!shaped.uses_frame("copy-one-cache-line"));
}

#[test]
fn copy_8_a_thousand_times_tests_its_loop_at_the_bottom() {
    let shaped = shaped("copy-one-word-in-loop");

    assert_eq!(shaped.metrics.loops_rotated, 1);
    assert_eq!(shaped.unconditional_jumps("copy-one-word-in-loop"), 0);
    assert_eq!(shaped.backedges("copy-one-word-in-loop"), 1);
    assert_eq!(shaped.unconditional_backedges("copy-one-word-in-loop"), 0);
    assert!(!shaped.uses_frame("copy-one-word-in-loop"));
}

#[test]
fn copy_64_a_thousand_times_keeps_one_turn_of_one_loop() {
    let shaped = shaped("copy-one-cache-line-in-loop");

    assert_eq!(shaped.metrics.loops_rotated, 1);
    assert_eq!(shaped.unconditional_jumps("copy-one-cache-line-in-loop"), 0);
    assert_eq!(shaped.backedges("copy-one-cache-line-in-loop"), 1);
    assert_eq!(shaped.loads("copy-one-cache-line-in-loop"), 8);
    assert_eq!(shaped.stores("copy-one-cache-line-in-loop"), 8);
}

#[test]
fn copy_4kib_walks_its_stride_with_one_load_a_turn() {
    let shaped = shaped("copy-one-page");

    assert_eq!(shaped.metrics.loops_rotated, 1);
    assert_eq!(shaped.unconditional_jumps("copy-one-page"), 0);
    assert_eq!(shaped.backedges("copy-one-page"), 1);
    assert_eq!(shaped.loads("copy-one-page"), 1);
    assert_eq!(shaped.stores("copy-one-page"), 1);
    assert!(!shaped.uses_frame("copy-one-page"));
}

#[test]
fn copy_4kib_a_thousand_times_rotates_both_of_its_loops() {
    let shaped = shaped("copy-one-page-in-loop");

    assert_eq!(shaped.metrics.loops_rotated, 2);
    assert_eq!(shaped.unconditional_jumps("copy-one-page-in-loop"), 0);
    assert_eq!(shaped.backedges("copy-one-page-in-loop"), 2);
    assert_eq!(shaped.unconditional_backedges("copy-one-page-in-loop"), 0);
}

#[test]
fn malloc_8_keeps_the_frame_it_reads_the_pointer_of() {
    let shaped = shaped("allocate-one-word-uninitialized");

    assert!(shaped.uses_frame("allocate-one-word-uninitialized"));
    assert_eq!(shaped.calls("allocate-one-word-uninitialized"), 1);
}

#[test]
fn malloc_8_reaches_the_allocator_without_the_thunk_between() {
    let shaped = shaped("allocate-one-word-uninitialized");

    assert_eq!(
        shaped.entered("allocate-one-word-uninitialized"),
        [ALLOCATOR.as_bytes()]
    );
    assert!(shaped.metrics.calls_threaded >= 1);
}

#[test]
fn malloc_0_drops_the_call_that_only_returns() {
    let shaped = shaped("allocate-zero-bytes-uninitialized");

    assert_eq!(shaped.calls("allocate-zero-bytes-uninitialized"), 0);
    assert_eq!(shaped.metrics.calls_removed, 1);
}

#[test]
fn every_malloc_scenario_that_loops_tests_its_loop_at_the_bottom() {
    for name in [
        "allocate-zero-bytes-uninitialized-in-loop",
        "allocate-zero-bytes-zeroed-in-loop",
        "allocate-one-word-uninitialized-in-loop",
        "allocate-one-word-zeroed-in-loop",
        "allocate-one-cache-line-uninitialized-in-loop",
        "allocate-one-cache-line-zeroed-in-loop",
        "allocate-one-page-uninitialized-in-loop",
        "allocate-one-page-zeroed-in-loop",
    ] {
        let shaped = shaped(name);
        assert_eq!(shaped.metrics.loops_rotated, 1, "{name}");
        assert_eq!(shaped.unconditional_jumps(name), 0, "{name}");
        assert_eq!(shaped.backedges(name), 1, "{name}");
    }
}

#[test]
fn malloc_0_and_malloc_4kib_do_not_shape_to_the_same_body() {
    assert_eq!(
        shaped("allocate-zero-bytes-uninitialized")
            .calls("allocate-zero-bytes-uninitialized"),
        0
    );
    assert_eq!(
        shaped("allocate-one-page-uninitialized")
            .calls("allocate-one-page-uninitialized"),
        1
    );
}

#[test]
fn regex_stage_1_reaches_past_every_trampoline_in_the_chain() {
    let shaped = shaped("host-call-result-returned");

    assert_eq!(
        shaped.entered("host-call-result-returned"),
        [ALLOCATOR.as_bytes()]
    );
}

#[test]
fn regex_stage_2_rotates_its_scan_and_keeps_the_loads_it_cannot_prove() {
    let shaped = shaped("host-call-then-scan");

    assert_eq!(shaped.metrics.loops_rotated, 1);
    assert_eq!(shaped.unconditional_jumps("host-call-then-scan"), 0);
    assert_eq!(shaped.backedges("host-call-then-scan"), 1);
    assert_eq!(
        shaped.loads("host-call-then-scan"),
        2,
        "a byte load answers less than a register, so neither is forwarded",
    );
    assert_eq!(shaped.occurrences("host-call-then-scan", Opcode::Xmov), 0);
    assert!(shaped.metrics.moves_removed >= 1);
}

#[test]
fn epipe_stage_1_keeps_the_frame_its_host_call_needs() {
    let shaped = shaped("host-call-handle-returned");

    assert_eq!(shaped.host_calls("host-call-handle-returned"), 1);
    assert!(shaped.uses_frame("host-call-handle-returned"));
}

#[test]
fn epipe_stage_2_rotates_the_loop_its_host_calls_sit_in() {
    let shaped = shaped("chained-host-calls");

    assert_eq!(shaped.metrics.loops_rotated, 1);
    assert_eq!(shaped.unconditional_jumps("chained-host-calls"), 0);
    assert_eq!(shaped.backedges("chained-host-calls"), 1);
    assert_eq!(shaped.host_calls("chained-host-calls"), 2);
    assert!(shaped.uses_frame("chained-host-calls"));
}

#[test]
fn turning_every_pass_off_leaves_every_step_where_it_was() {
    for name in [
        "copy-one-word",
        "copy-one-word-in-loop",
        "allocate-one-word-uninitialized",
        "host-call-result-returned",
    ] {
        let shaped = shaped_with(name, ShapeOptions::inert());
        assert_eq!(shaped.metrics.steps_in, shaped.metrics.steps_out, "{name}",);
        assert!(shaped.uses_frame(name), "{name}");
    }
}

#[test]
fn turning_one_pass_off_leaves_only_that_pass_undone() {
    let shaped = shaped_with(
        "copy-one-word-in-loop",
        ShapeOptions {
            rotate_loops: false,
            ..ShapeOptions::default()
        },
    );

    assert_eq!(shaped.metrics.loops_rotated, 0);
    assert_eq!(shaped.unconditional_jumps("copy-one-word-in-loop"), 1);
    assert!(
        !shaped.uses_frame("copy-one-word-in-loop"),
        "the frame still went"
    );
    assert_eq!(shaped.metrics.loads_forwarded, 1, "the load still went");
}

#[test]
fn a_thousandfold_body_removes_what_one_turn_does_and_rotates_as_well() {
    let single = shaped("copy-one-cache-line");
    let repeated = shaped("copy-one-cache-line-in-loop");

    assert_eq!(
        single.metrics.removed(),
        12,
        "four frame steps and eight overwritten stores went; a forwarded
         load stays as the move that answers it",
    );
    assert_eq!(single.metrics.loads_forwarded, 8);
    assert_eq!(single.metrics.loops_rotated, 0, "one turn is no loop");
    assert!(repeated.metrics.removed() >= single.metrics.removed());
    assert_eq!(repeated.metrics.loops_rotated, 1);
}

#[test]
fn a_scenario_names_the_record_it_was_given() {
    let scenario = scenario("copy-one-word");
    let shaped = shaped("copy-one-word");

    assert_eq!(shaped.body("copy-one-word").record, scenario.record);
}

#[test]
fn the_width_and_sign_an_access_answers_are_the_ones_its_opcode_names() {
    for (opcode, load, signed, width) in [
        (Opcode::XLoad8U32O32, true, false, 1_u8),
        (Opcode::XLoad8S32O32, true, true, 1),
        (Opcode::XLoad16LeU32O32, true, false, 2),
        (Opcode::XLoad16LeS32O32, true, true, 2),
        (Opcode::XLoad32LeO32, true, false, 4),
        (Opcode::XLoad64LeO32, true, false, 8),
        (Opcode::XStore8O32, false, false, 1),
        (Opcode::XStore16LeO32, false, false, 2),
        (Opcode::XStore32LeO32, false, false, 4),
        (Opcode::XStore64LeO32, false, false, 8),
        (Opcode::XLoad8U32Z, true, false, 1),
        (Opcode::XLoad64LeZ, true, false, 8),
        (Opcode::XStore64LeZ, false, false, 8),
    ] {
        let access = passes::access(opcode)
            .unwrap_or_else(|| panic!("{opcode:?} answers no access"));
        assert_eq!(access.load, load, "{opcode:?}");
        assert_eq!(access.signed, signed, "{opcode:?}");
        assert_eq!(access.width, width, "{opcode:?}");
    }
}

#[test]
fn an_access_is_answered_only_where_the_address_is_a_register() {
    for opcode in [
        Opcode::XLoad64LeG32,
        Opcode::XStore64LeG32,
        Opcode::XLoad64LeG32Bne,
        Opcode::Xadd64,
        Opcode::Ret,
    ] {
        assert!(
            passes::access(opcode).is_none(),
            "{opcode:?} answered an access whose address is not a register",
        );
    }
}
