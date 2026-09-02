//! What this backend is supposed to have directed, asserted on the stream.
//!
//! A hardware-neutral backend can be tested on one thing: the sequence of
//! directives it issues. Nothing here times anything and nothing here names
//! an instruction, so every assertion holds whatever machine the directives
//! are given to.

use ::polyasm_format::ir::Program;
use ::polytime_analysis::{
    Metrics, ShapeOptions,
    recording::{Directive, RecordingMachine},
    scenarios::{self, ALLOCATOR, Body, Guest, Scenario},
    shape,
};
use ::polytime_backend_jit::{
    Backend, Capabilities, Guard, JitBackend, JitOptions, Plugin, Reach,
};
use ::polytime_core::capability::Instructions;

const REGISTERS: usize = 32;

fn scenario(name: &str) -> Scenario {
    scenarios::named(name).expect("no scenario mirrors that guest body")
}

/// Answers the record one named body of a scenario was given.
fn record_of(scenario: &Scenario, name: &str) -> u32 {
    let mut metrics = Metrics::default();
    let bodies =
        shape(&scenario.program, &ShapeOptions::default(), &mut metrics)
            .expect("the passes refused a scenario");
    bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == name.as_bytes())
        .expect("no body of that name survived")
        .record
}

struct Directed {
    machine: RecordingMachine<REGISTERS>,
    opened: usize,
    record: u32,
}

impl Directed {
    fn body(&self) -> &[Directive] {
        self.machine
            .record(self.record)
            .expect("nothing was directed for that record")
    }

    fn count(&self, wanted: fn(&Directive) -> bool) -> usize {
        self.body()
            .iter()
            .filter(|directive| wanted(directive))
            .count()
    }
}

fn direct(name: &str) -> Directed {
    direct_with(name, JitOptions::default(), &())
}

fn direct_with<G: Plugin<()> + ?Sized>(
    name: &str,
    options: JitOptions,
    plugin: &G,
) -> Directed {
    let scenario = scenario(name);
    let record = record_of(&scenario, name);
    let backend = JitBackend::new(options);
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
    let opened = backend
        .reach::<(), _, _>(
            &scenario.program,
            Reach::Entered(record),
            plugin,
            &mut machine,
        )
        .expect("the backend refused a body it should direct");
    Directed {
        machine,
        opened,
        record,
    }
}

#[test]
fn nothing_is_opened_until_something_is_entered() {
    let scenario = scenario("copy-one-word");
    let backend = JitBackend::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);

    let opened = backend
        .reach::<(), _, _>(&scenario.program, Reach::Loaded, &(), &mut machine)
        .expect("the backend refused a load it should answer");

    assert_eq!(opened, 0, "a lazy backend opened a body at load");
    assert!(machine.directives().is_empty());
}

#[test]
fn asking_for_the_entry_at_load_opens_the_entry_and_nothing_else() {
    let scenario = scenario("copy-one-word");
    let backend = JitBackend::new(JitOptions {
        open_entry_at_load: true,
        ..JitOptions::default()
    });
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);

    let opened = backend
        .reach::<(), _, _>(&scenario.program, Reach::Loaded, &(), &mut machine)
        .expect("the backend refused a load it should answer");

    assert_eq!(opened, 1);
    assert_eq!(machine.opened().len(), 1);
    assert_eq!(machine.opened()[0].record, scenario.record);
}

#[test]
fn entering_one_record_opens_that_one_and_no_other() {
    let directed = direct("allocate-one-word-uninitialized");

    assert_eq!(directed.opened, 1);
    assert_eq!(directed.machine.opened().len(), 1);
}

#[test]
fn what_the_extent_answers_is_what_the_walk_does() {
    for scenario in
        scenarios::all().expect("a scenario that will not be written")
    {
        let record = record_of(&scenario, scenario.name);
        let backend = JitBackend::default();
        let reach = Reach::Entered(record);
        let extent = Backend::<REGISTERS>::extent::<(), _>(
            &backend,
            &scenario.program,
            reach,
            &(),
            &Capabilities::NATIVE,
        )
        .expect("the backend would not measure a body it directs");
        let mut machine =
            RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
        backend
            .reach::<(), _, _>(&scenario.program, reach, &(), &mut machine)
            .expect("the backend refused a body it should direct");

        assert_eq!(extent.records, 1, "{}", scenario.name);
        assert_eq!(
            extent.directives,
            machine.directives().len() as u32,
            "{} measured one thing and did another",
            scenario.name,
        );
        assert_eq!(extent.widest, extent.directives, "{}", scenario.name);
    }
}

#[test]
fn every_transfer_names_a_step_that_was_directed() {
    for scenario in
        scenarios::all().expect("a scenario that will not be written")
    {
        let record = record_of(&scenario, scenario.name);
        let backend = JitBackend::default();
        let mut machine =
            RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
        backend
            .reach::<(), _, _>(
                &scenario.program,
                Reach::Entered(record),
                &(),
                &mut machine,
            )
            .expect("the backend refused a body it should direct");

        let steps = machine.steps_of(record).len();
        for directive in machine.record(record).expect("no such record") {
            if let Some(target) = directive.target() {
                assert!(
                    (target as usize) < steps,
                    "{} named a step it never directed",
                    scenario.name,
                );
            }
        }
    }
}

#[test]
fn copy_8_directs_no_frame_at_all() {
    let directed = direct("copy-one-word");

    assert_eq!(
        directed.count(|directive| matches!(
            directive,
            Directive::FrameOpen { .. } | Directive::FrameClose { .. }
        )),
        0,
        "a body nothing can address the frame of opened one",
    );
    assert_eq!(
        directed.count(|directive| matches!(directive, Directive::Load { .. })),
        1,
    );
    assert_eq!(
        directed
            .count(|directive| matches!(directive, Directive::Store { .. })),
        1,
    );
    assert_eq!(
        directed.count(|directive| matches!(directive, Directive::Move { .. })),
        1,
        "the forwarded load is the move that answers it",
    );
}

#[test]
fn copy_8_a_thousand_times_reaches_back_once_and_never_jumps() {
    let directed = direct("copy-one-word-in-loop");

    assert_eq!(
        directed.count(|directive| matches!(directive, Directive::Jump { .. })),
        0,
        "no jump inside a turn",
    );
    assert_eq!(
        directed.machine.backedges(directed.record),
        1,
        "exactly one way back",
    );
    assert_eq!(
        directed.machine.unconditional_backedges(directed.record),
        0,
        "the way back tests",
    );
    assert!(
        directed
            .count(|directive| matches!(directive, Directive::Label { .. }))
            >= 1,
        "the loop head was not named, so a machine cannot hold a register",
    );
}

#[test]
fn a_landing_is_named_before_the_step_a_transfer_reaches() {
    let directed = direct("copy-one-word-in-loop");
    let body = directed.body();

    let landings: Vec<u32> = body
        .iter()
        .filter_map(|directive| match directive {
            Directive::Label { step } => Some(*step),
            _ => None,
        })
        .collect();
    let targets: Vec<u32> = body.iter().filter_map(Directive::target).collect();
    for target in targets {
        assert!(
            landings.contains(&target),
            "a transfer reached a step nothing named a landing for",
        );
    }
}

#[test]
fn copy_4kib_a_thousand_times_reaches_back_twice() {
    let directed = direct("copy-one-page-in-loop");

    assert_eq!(directed.machine.backedges(directed.record), 2);
    assert_eq!(
        directed.count(|directive| matches!(directive, Directive::Jump { .. })),
        0,
    );
}

#[test]
fn malloc_8_opens_a_frame_and_enters_the_allocator_itself() {
    let scenario = scenario("allocate-one-word-uninitialized");
    let allocator = record_of(&scenario, ALLOCATOR);
    let directed = direct("allocate-one-word-uninitialized");

    assert_eq!(
        directed.count(|directive| matches!(
            directive,
            Directive::FrameOpen { .. }
        )),
        1,
        "a push and the reservation after it are one opening",
    );
    assert_eq!(
        directed.count(|directive| matches!(
            directive,
            Directive::FrameClose { .. }
        )),
        1,
    );
    assert_eq!(
        directed.count(|directive| matches!(
            directive,
            Directive::FramePointer { .. }
        )),
        1,
    );
    let entered: Vec<u32> = directed
        .body()
        .iter()
        .filter_map(|directive| match directive {
            Directive::Call { record } => Some(*record),
            _ => None,
        })
        .collect();
    assert_eq!(
        entered,
        [allocator],
        "the call still walks a thunk instead of entering the allocator",
    );
}

#[test]
fn malloc_0_enters_nothing_at_all() {
    let directed = direct("allocate-zero-bytes-uninitialized");

    assert_eq!(
        directed.count(|directive| matches!(directive, Directive::Call { .. })),
        0,
    );
}

#[test]
fn epipe_stage_1_enters_the_host_by_the_ordinal_the_guest_named() {
    let directed = direct("host-call-handle-returned");

    let ordinals: Vec<u32> = directed
        .body()
        .iter()
        .filter_map(|directive| match directive {
            Directive::HostCall { ordinal } => Some(*ordinal),
            _ => None,
        })
        .collect();
    assert_eq!(ordinals, [3]);
}

#[test]
fn an_immediate_is_folded_into_the_step_that_combines_it() {
    let directed = direct("copy-one-word-in-loop");

    assert_eq!(
        directed.count(|directive| matches!(
            directive,
            Directive::BinaryConstant { .. }
        )),
        1,
        "the stride is one directive, not a constant and a step",
    );
    assert_eq!(
        directed
            .count(|directive| matches!(directive, Directive::Binary { .. })),
        0,
        "an immediate was materialised into a register nothing reserved",
    );
    let folded = directed.body().iter().any(|directive| {
        matches!(directive, Directive::BinaryConstant { immediate: 1, .. })
    });
    assert!(
        folded,
        "the immediate the guest named was not the one folded"
    );
}

/// A machine that spells no immediate in a step.
fn unfolding() -> Capabilities {
    Capabilities {
        instructions: Instructions {
            fold_immediate: false,
            ..Capabilities::NATIVE.instructions
        },
        ..Capabilities::NATIVE
    }
}

/// Builds a guest whose one body adds a constant into a register it does not
/// read, which is the only shape a walk can materialise a constant for.
fn separate() -> (Vec<u8>, u32) {
    let mut guest = Guest::default();
    let mut body = Body::default();
    body.constant(1, 7);
    body.add(2, 1, 5);
    body.ret();
    let entry = guest.record("separate", body);
    guest.enter(entry);
    let program = guest.build().expect("a guest that will not be written");
    (program, 0)
}

#[test]
fn a_machine_that_folds_no_immediate_is_given_two_directives() {
    let (program, record) = separate();
    let backend = JitBackend::default();
    let mut machine = RecordingMachine::<REGISTERS>::new(unfolding(), 0);
    backend
        .reach::<(), _, _>(&program, Reach::Entered(record), &(), &mut machine)
        .expect("the backend refused a body it can materialise for");

    let body = machine.record(record).expect("no such record");
    assert_eq!(
        body.iter()
            .filter(|directive| matches!(
                directive,
                Directive::BinaryConstant { .. }
            ))
            .count(),
        0,
        "a machine that folds nothing was asked to fold one",
    );
    let at = body
        .iter()
        .position(|directive| matches!(directive, Directive::Binary { .. }))
        .expect("the body combines nothing");
    assert!(
        matches!(body[at - 1], Directive::Const { value: 5, .. }),
        "the constant was not placed before the step that combines it",
    );
}

#[test]
fn the_extent_counts_both_directives_a_materialised_constant_takes() {
    let (program, record) = separate();
    let backend = JitBackend::default();
    let reach = Reach::Entered(record);

    let folding = Backend::<REGISTERS>::extent::<(), _>(
        &backend,
        &program,
        reach,
        &(),
        &Capabilities::NATIVE,
    )
    .expect("the backend would not measure a folding machine");
    let materialising = Backend::<REGISTERS>::extent::<(), _>(
        &backend,
        &program,
        reach,
        &(),
        &unfolding(),
    )
    .expect("the backend would not measure a materialising machine");

    assert_eq!(
        materialising.directives,
        folding.directives + 1,
        "not folding cost nothing, so one of the two counts is wrong",
    );

    let mut machine = RecordingMachine::<REGISTERS>::new(unfolding(), 0);
    backend
        .reach::<(), _, _>(&program, reach, &(), &mut machine)
        .expect("the backend refused a body it can materialise for");
    assert_eq!(materialising.directives, machine.directives().len() as u32,);
}

#[test]
fn a_counter_cannot_be_spelled_by_a_machine_that_folds_no_immediate() {
    let scenario = scenario("copy-one-word-in-loop");
    let record = record_of(&scenario, "copy-one-word-in-loop");
    let backend = JitBackend::default();
    let mut machine = RecordingMachine::<REGISTERS>::new(unfolding(), 0);

    assert!(
        backend
            .reach::<(), _, _>(
                &scenario.program,
                Reach::Entered(record),
                &(),
                &mut machine,
            )
            .is_err(),
        "a turn whose counter reads the register it writes was directed \
         onto a machine with nowhere to put the constant",
    );
}

#[test]
fn a_check_that_admits_no_record_opens_none() {
    struct Closed;

    impl Guard for Closed {
        fn name(&self) -> &str {
            "closed"
        }

        fn admits_record(&self, _record: u32) -> bool {
            false
        }
    }

    impl<P: Program + ?Sized> Plugin<P> for Closed {}

    let scenario = scenario("copy-one-word");
    let record = record_of(&scenario, "copy-one-word");
    let backend = JitBackend::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
    let opened = backend
        .reach::<(), _, _>(
            &scenario.program,
            Reach::Entered(record),
            &Closed,
            &mut machine,
        )
        .expect("the backend refused where the check only declined");

    assert_eq!(opened, 0);
    assert!(machine.directives().is_empty());
}

#[test]
fn a_check_that_admits_no_access_directs_a_refusal_in_its_place() {
    struct Guarded;

    impl Guard for Guarded {
        fn name(&self) -> &str {
            "guarded"
        }

        fn admits_access(&self, _offset: i64, _width: u32) -> bool {
            false
        }
    }

    impl<P: Program + ?Sized> Plugin<P> for Guarded {}

    let directed =
        direct_with("copy-one-word", JitOptions::default(), &Guarded);

    assert_eq!(
        directed.count(|directive| matches!(directive, Directive::Load { .. })),
        0,
        "an access the check would not admit was directed anyway",
    );
    assert_eq!(
        directed.count(|directive| matches!(directive, Directive::Trap { .. })),
        1,
    );
}

#[test]
fn a_refusal_still_costs_what_the_extent_said_it_would() {
    struct Guarded;

    impl Guard for Guarded {
        fn name(&self) -> &str {
            "guarded"
        }

        fn admits_access(&self, _offset: i64, _width: u32) -> bool {
            false
        }
    }

    impl<P: Program + ?Sized> Plugin<P> for Guarded {}

    let scenario = scenario("copy-one-word");
    let record = record_of(&scenario, "copy-one-word");
    let backend = JitBackend::default();
    let reach = Reach::Entered(record);
    let extent = Backend::<REGISTERS>::extent::<(), _>(
        &backend,
        &scenario.program,
        reach,
        &Guarded,
        &Capabilities::NATIVE,
    )
    .expect("the backend would not measure a guarded body");
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
    backend
        .reach::<(), _, _>(&scenario.program, reach, &Guarded, &mut machine)
        .expect("the backend refused a guarded body");

    assert_eq!(extent.directives, machine.directives().len() as u32);
}

#[test]
fn the_backend_names_how_it_reaches_a_body_and_not_what_it_reaches_it_on() {
    assert_eq!(Backend::<REGISTERS>::name(&JitBackend::default()), "lazy",);
}

/// Builds a one-record guest out of the steps a test names.
fn alone(build: impl FnOnce(&mut Body)) -> Vec<u8> {
    let mut guest = Guest::default();
    let mut body = Body::default();
    build(&mut body);
    let entry = guest.record("alone", body);
    guest.enter(entry);
    guest.build().expect("a guest that will not be written")
}

fn directives_of(program: &[u8]) -> Vec<Directive> {
    let backend = JitBackend::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
    backend
        .reach::<(), _, _>(program, Reach::Entered(0), &(), &mut machine)
        .expect("the backend refused a body it should direct");
    machine.record(0).expect("no such record").to_vec()
}

#[test]
fn a_constant_that_lives_in_its_opcode_is_the_value_it_names() {
    let program = alone(|body| {
        body.one(1);
        body.constant(2, 7);
        body.ret();
    });

    let placed: Vec<u64> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::Const { value, .. } => Some(value),
            _ => None,
        })
        .collect();
    assert_eq!(
        placed,
        [1, 7],
        "a constant whose value is only in its opcode was read out of the \
         immediate field, which is zero for it",
    );
}

#[test]
fn a_signed_constant_in_an_unsigned_field_keeps_its_sign() {
    let program = alone(|body| {
        body.constant(1, 0);
        body.and_constant(2, 1, -1);
        body.ret();
    });

    let combined: Vec<i64> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::BinaryConstant { immediate, .. } => Some(immediate),
            _ => None,
        })
        .collect();
    assert_eq!(
        combined,
        [-1],
        "a mask that may be negative was read as the unsigned number its \
         schema stores it in",
    );
}

#[test]
fn an_unsigned_constant_in_the_same_field_keeps_its_width() {
    let program = alone(|body| {
        body.constant(1, 0);
        body.add(2, 1, u32::MAX);
        body.ret();
    });

    let combined: Vec<i64> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::BinaryConstant { immediate, .. } => Some(immediate),
            _ => None,
        })
        .collect();
    assert_eq!(
        combined,
        [i64::from(u32::MAX)],
        "an addend the schema stores unsigned was read as a negative number",
    );
}

#[test]
fn a_refusal_names_the_site_the_guest_would_be_shown() {
    let program = alone(|body| {
        body.constant(1, 7);
        body.trap();
    });

    let refused: Vec<u32> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::Trap { pc, .. } => Some(pc),
            _ => None,
        })
        .collect();
    assert_eq!(
        refused,
        [11],
        "a refusal named the counter nothing assigns rather than the one \
         the guest was written against",
    );
}

#[test]
fn every_call_reaches_a_record_the_program_names() {
    for scenario in
        scenarios::all().expect("a scenario that will not be written")
    {
        let record = record_of(&scenario, scenario.name);
        let mut metrics = Metrics::default();
        let bodies =
            shape(&scenario.program, &ShapeOptions::default(), &mut metrics)
                .expect("the passes refused a scenario");
        let known: Vec<u32> =
            bodies.bodies().iter().map(|body| body.record).collect();

        let backend = JitBackend::default();
        let mut machine =
            RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
        backend
            .reach::<(), _, _>(
                &scenario.program,
                Reach::Entered(record),
                &(),
                &mut machine,
            )
            .expect("the backend refused a body it should direct");
        for directive in machine.record(record).expect("no such record") {
            if let Directive::Call { record } = directive {
                assert!(
                    known.contains(record),
                    "{} entered a record the program never named",
                    scenario.name,
                );
            }
        }
    }
}

#[test]
fn a_branch_against_a_signed_constant_keeps_its_sign() {
    let program = alone(|body| {
        body.constant(1, 0);
        let branch =
            body.branch_if_below_constant(1, -1, scenarios::Reach::Nowhere);
        let landing = body.here();
        body.patch(branch, landing);
        body.ret();
    });

    let compared: Vec<i64> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::Branch { immediate, .. } => Some(immediate),
            _ => None,
        })
        .collect();
    assert_eq!(
        compared,
        [-1],
        "a comparison against a negative number was read as the unsigned \
         number its schema stores it in",
    );
}

#[test]
fn a_register_past_the_end_of_the_file_is_refused() {
    let program = alone(|body| {
        body.constant(9, 7);
        body.ret();
    });
    let backend = JitBackend::default();

    let mut wide = RecordingMachine::<32>::new(Capabilities::NATIVE, 0);
    backend
        .reach::<(), _, _>(&program, Reach::Entered(0), &(), &mut wide)
        .expect("a file of thirty-two holds register nine");

    let mut narrow = RecordingMachine::<8>::new(Capabilities::NATIVE, 0);
    assert!(
        Backend::<8>::reach::<(), _, _>(
            &backend,
            &program,
            Reach::Entered(0),
            &(),
            &mut narrow,
        )
        .is_err(),
        "a step naming register nine was directed onto a file of eight",
    );
}

#[test]
fn the_file_a_machine_carries_is_checked_before_anything_is_directed() {
    let program = alone(|body| {
        body.constant(9, 7);
        body.ret();
    });
    let backend = JitBackend::default();
    let mut narrow = RecordingMachine::<8>::new(Capabilities::NATIVE, 0);
    let refused = Backend::<8>::reach::<(), _, _>(
        &backend,
        &program,
        Reach::Entered(0),
        &(),
        &mut narrow,
    );

    assert!(refused.is_err());
    assert!(
        narrow.record(0).is_none_or(<[Directive]>::is_empty),
        "a body was half-directed before the file was found too narrow",
    );
}
