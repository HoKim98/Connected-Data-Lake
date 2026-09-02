//! What this backend is supposed to have directed, asserted on the stream.
//!
//! A hardware-neutral backend can be tested on one thing: the sequence of
//! directives it issues. Nothing here times anything and nothing here names
//! an instruction, so every assertion holds whatever machine the directives
//! are given to.

use ::polyasm_format::ir::Program;
use ::polytime_backend_jit::analysis::{
    Metrics, ShapeOptions,
    recording::{Directive, RecordingMachine},
    scenarios::{self, ALLOCATOR, Body, Guest, Scenario},
    shape,
};
use ::polytime_backend_jit::{
    Capabilities, Guard, JitBackend, JitOptions, Reach, Reacher,
};
use ::polytime_core::{capability::Instructions, plugin::Plugin};
use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive};

const REGISTERS: usize = 32;

fn scenario(name: &str) -> Scenario {
    scenarios::named(name).expect("no scenario mirrors that guest body")
}

/// Answers the record one named body of a scenario is given.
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
            .expect("nothing is directed for that record")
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
    let backend: JitBackend = JitBackend::new(options);
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
    let opened = Reacher::reach(
        &backend,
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
    let backend: JitBackend = JitBackend::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);

    let opened = backend
        .reach(&scenario.program, Reach::Loaded, &(), &mut machine)
        .expect("the backend refused a load it should answer");

    assert_eq!(opened, 0, "a lazy backend opened a body at load");
    assert!(machine.directives().is_empty());
}

#[test]
fn asking_for_the_entry_at_load_opens_the_entry_and_nothing_else() {
    let scenario = scenario("copy-one-word");
    let backend: JitBackend = JitBackend::new(JitOptions {
        open_entry_at_load: true,
        ..JitOptions::default()
    });
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);

    let opened = backend
        .reach(&scenario.program, Reach::Loaded, &(), &mut machine)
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
        let backend: JitBackend = JitBackend::default();
        let reach = Reach::Entered(record);
        let extent = Reacher::extent::<_>(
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
            .reach(&scenario.program, reach, &(), &mut machine)
            .expect("the backend refused a body it should direct");

        assert_eq!(extent.records, 1, "{}", scenario.name);
        assert_eq!(
            extent.directives,
            u32::try_from_usize(machine.directives().len())
                .expect("the directive count fits"),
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
        let backend: JitBackend = JitBackend::default();
        let mut machine =
            RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
        Reacher::reach(
            &backend,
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
                    target.to_usize() < steps,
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
        "the loop head is not named, so a machine cannot hold a register",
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
        "an immediate is materialised into a register nothing reserved",
    );
    let folded = directed.body().iter().any(|directive| {
        matches!(directive, Directive::BinaryConstant { immediate: 1, .. })
    });
    assert!(
        folded,
        "the immediate the guest named is not the one folded"
    );
}

/// A machine that spells no immediate in a step.
fn unfolding() -> Capabilities {
    Capabilities {
        instructions: Capabilities::NATIVE
            .instructions
            .difference(Instructions::FOLD_IMMEDIATE),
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
    let backend: JitBackend = JitBackend::default();
    let mut machine = RecordingMachine::<REGISTERS>::new(unfolding(), 0);
    backend
        .reach(&program, Reach::Entered(record), &(), &mut machine)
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
        "a machine that folds nothing is asked to fold one",
    );
    let at = body
        .iter()
        .position(|directive| matches!(directive, Directive::Binary { .. }))
        .expect("the body combines nothing");
    assert!(
        matches!(body[at - 1], Directive::Const { value: 5, .. }),
        "the constant is not placed before the step that combines it",
    );
}

#[test]
fn the_extent_counts_both_directives_a_materialised_constant_takes() {
    let (program, record) = separate();
    let backend: JitBackend = JitBackend::default();
    let reach = Reach::Entered(record);

    let folding = Reacher::extent::<_>(
        &backend,
        &program,
        reach,
        &(),
        &Capabilities::NATIVE,
    )
    .expect("the backend would not measure a folding machine");
    let materialising = backend
        .extent(&program, reach, &(), &unfolding())
        .expect("the backend would not measure a materialising machine");

    assert_eq!(
        materialising.directives,
        folding.directives + 1,
        "not folding cost nothing, so one of the two counts is wrong",
    );

    let mut machine = RecordingMachine::<REGISTERS>::new(unfolding(), 0);
    backend
        .reach(&program, reach, &(), &mut machine)
        .expect("the backend refused a body it can materialise for");
    assert_eq!(
        materialising.directives,
        u32::try_from_usize(machine.directives().len())
            .expect("the directive count fits"),
    );
}

#[test]
fn a_counter_cannot_be_spelled_by_a_machine_that_folds_no_immediate() {
    let scenario = scenario("copy-one-word-in-loop");
    let record = record_of(&scenario, "copy-one-word-in-loop");
    let backend: JitBackend = JitBackend::default();
    let mut machine = RecordingMachine::<REGISTERS>::new(unfolding(), 0);

    assert!(
        Reacher::reach(
            &backend,
            &scenario.program,
            Reach::Entered(record),
            &(),
            &mut machine,
        )
        .is_err(),
        "a turn whose counter reads the register it writes is directed \
         onto a machine with nowhere to put the constant",
    );
}

#[test]
fn a_check_that_admits_no_record_opens_none() {
    struct Closed;

    impl Guard for Closed {
        fn name(&self) -> ::polyasm_format::plugin::Role {
            ::polyasm_format::plugin::Role::Noop
        }

        fn admits_record(&self, _record: u32) -> bool {
            false
        }
    }

    impl<P: Program + ?Sized> Plugin<P> for Closed {}

    let scenario = scenario("copy-one-word");
    let record = record_of(&scenario, "copy-one-word");
    let backend: JitBackend = JitBackend::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
    let opened = Reacher::reach(
        &backend,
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
        fn name(&self) -> ::polyasm_format::plugin::Role {
            ::polyasm_format::plugin::Role::Noop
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
        "an access the check would not admit is directed anyway",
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
        fn name(&self) -> ::polyasm_format::plugin::Role {
            ::polyasm_format::plugin::Role::Noop
        }

        fn admits_access(&self, _offset: i64, _width: u32) -> bool {
            false
        }
    }

    impl<P: Program + ?Sized> Plugin<P> for Guarded {}

    let scenario = scenario("copy-one-word");
    let record = record_of(&scenario, "copy-one-word");
    let backend: JitBackend = JitBackend::default();
    let reach = Reach::Entered(record);
    let extent = Reacher::extent::<_>(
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
        .reach(&scenario.program, reach, &Guarded, &mut machine)
        .expect("the backend refused a guarded body");

    assert_eq!(
        extent.directives,
        u32::try_from_usize(machine.directives().len())
            .expect("the directive count fits")
    );
}

#[test]
fn the_backend_names_how_it_reaches_a_body_and_not_what_it_reaches_it_on() {
    let backend: JitBackend = JitBackend::default();
    assert_eq!(backend.name(), "lazy");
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
    let backend: JitBackend = JitBackend::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
    backend
        .reach(program, Reach::Entered(0), &(), &mut machine)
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

    let placed: Vec<u128> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::Const { value, .. } => Some(value),
            _ => None,
        })
        .collect();
    assert_eq!(
        placed,
        [1, 7],
        "a constant whose value is only in its opcode is read out of the \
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
        "a mask that can be negative is read as the unsigned number its \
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
        "an addend the schema stores unsigned is read as a negative number",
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
         the guest is written against",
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

        let backend: JitBackend = JitBackend::default();
        let mut machine =
            RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
        Reacher::reach(
            &backend,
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
        body.patch(branch, landing)
            .expect("the branch is there to aim");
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
        "a comparison against a negative number is read as the unsigned \
         number its schema stores it in",
    );
}

#[test]
fn a_register_past_the_end_of_the_file_is_refused() {
    let program = alone(|body| {
        body.constant(9, 7);
        body.ret();
    });
    let backend: JitBackend = JitBackend::default();

    let mut wide = RecordingMachine::<32>::new(Capabilities::NATIVE, 0);
    backend
        .reach(&program, Reach::Entered(0), &(), &mut wide)
        .expect("a file of thirty-two holds register nine");

    let mut narrow = RecordingMachine::<8>::new(Capabilities::NATIVE, 0);
    assert!(
        Reacher::reach::<_, _>(
            &backend,
            &program,
            Reach::Entered(0),
            &(),
            &mut narrow,
        )
        .is_err(),
        "a step naming register nine is directed onto a file of eight",
    );
}

#[test]
fn the_file_a_machine_carries_is_checked_before_anything_is_directed() {
    let program = alone(|body| {
        body.constant(9, 7);
        body.ret();
    });
    let backend: JitBackend = JitBackend::default();
    let mut narrow = RecordingMachine::<8>::new(Capabilities::NATIVE, 0);
    let refused = Reacher::reach::<_, _>(
        &backend,
        &program,
        Reach::Entered(0),
        &(),
        &mut narrow,
    );

    assert!(refused.is_err());
    assert!(
        narrow.record(0).is_none_or(<[Directive]>::is_empty),
        "a body is half-directed before the file is found too narrow",
    );
}

#[test]
fn a_select_is_one_directive_carrying_its_four_registers_in_schema_order() {
    let program = alone(|body| {
        body.constant(1, 7);
        body.constant(2, 9);
        body.constant(3, 1);
        body.select(4, 3, 1, 2);
        body.ret();
    });

    let chosen: Vec<(u8, u8, u8, u8)> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::Select {
                into,
                condition,
                when_true,
                when_false,
                ..
            } => Some((into, condition, when_true, when_false)),
            _ => None,
        })
        .collect();
    assert_eq!(
        chosen,
        [(4, 3, 1, 2)],
        "a select is expanded, dropped, or handed its registers in an \
         order the schema does not name",
    );
}

#[test]
fn a_select_is_not_expanded_into_a_transfer_and_a_landing() {
    let chose = alone(|body| {
        body.constant(1, 7);
        body.constant(2, 9);
        body.constant(3, 1);
        body.select(4, 3, 1, 2);
        body.ret();
    });
    let plain = alone(|body| {
        body.constant(1, 7);
        body.constant(2, 9);
        body.constant(3, 1);
        body.ret();
    });
    let landings = |directed: &[Directive]| -> usize {
        directed
            .iter()
            .filter(|directive| !directive.steps())
            .count()
    };

    let directed = directives_of(&chose);
    assert!(
        !directed.iter().any(Directive::transfers),
        "a select is spelled as a branch, and a branch needs a landing \
         inside one step that no label can name",
    );
    assert_eq!(
        landings(&directed),
        landings(&directives_of(&plain)),
        "a select named a landing of its own, and a landing names a directed \
         step, and never a point inside one",
    );
}

#[test]
fn what_a_select_costs_is_counted_before_it_is_directed() {
    let program = alone(|body| {
        body.constant(1, 7);
        body.constant(2, 9);
        body.constant(3, 1);
        body.select(4, 3, 1, 2);
        body.select_narrow(5, 3, 1, 2);
        body.ret();
    });
    let backend: JitBackend = JitBackend::default();

    let mut counting =
        ::polytime_backend_jit::Counting::new(Capabilities::NATIVE);
    Reacher::reach::<_, _>(
        &backend,
        &program,
        Reach::Entered(0),
        &(),
        &mut counting,
    )
    .expect("a counter refused a body the walk directs");

    assert_eq!(
        counting.directives().to_usize(),
        directives_of(&program).len(),
        "the extent a select is reserved room for is not what directing \
         one asked the machine for",
    );
}

#[test]
fn a_fused_multiply_add_that_writes_another_register_is_the_pair() {
    let program = alone(|body| {
        body.constant(1, 3);
        body.constant(2, 5);
        body.constant(3, 7);
        body.multiply_add(4, 1, 2, 3);
        body.ret();
    });

    let directed = directives_of(&program);
    assert_eq!(
        directed
            .iter()
            .filter(|directive| matches!(directive, Directive::Binary { .. }))
            .count(),
        2,
        "a step that writes neither operand it accumulates is not handed \
         over as the multiply and the add every machine already answers",
    );
    assert!(
        !directed.iter().any(|directive| matches!(
            directive,
            Directive::MultiplyAdd { .. }
        )),
        "a machine is asked for a fused step where the pair spells it",
    );
}

#[test]
fn a_fused_multiply_add_into_its_own_addend_is_one_directive() {
    let program = alone(|body| {
        body.constant(1, 3);
        body.constant(2, 5);
        body.multiply_add(3, 1, 2, 3);
        body.ret();
    });

    let fused: Vec<(u8, u8, u8, u8)> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::MultiplyAdd {
                into,
                left,
                right,
                addend,
                ..
            } => Some((into, left, right, addend)),
            _ => None,
        })
        .collect();
    assert_eq!(
        fused,
        [(3, 1, 2, 3)],
        "a step accumulating into the register it writes is expanded into a \
         multiply that lands on the addend before the add reads it",
    );
}

#[test]
fn what_a_fused_multiply_add_costs_is_counted_before_it_is_directed() {
    let program = alone(|body| {
        body.constant(1, 3);
        body.constant(2, 5);
        body.multiply_add(3, 1, 2, 3);
        body.multiply_add(4, 1, 2, 3);
        body.ret();
    });
    let backend: JitBackend = JitBackend::default();

    let mut counting =
        ::polytime_backend_jit::Counting::new(Capabilities::NATIVE);
    Reacher::reach::<_, _>(
        &backend,
        &program,
        Reach::Entered(0),
        &(),
        &mut counting,
    )
    .expect("a counter refused a body the walk directs");

    assert_eq!(
        counting.directives().to_usize(),
        directives_of(&program).len(),
        "the extent a fused multiply-add is reserved room for is not what \
         directing one asked the machine for",
    );
}

#[test]
fn a_shift_amount_is_not_read_as_a_register_the_file_lacks() {
    let program = alone(|body| {
        body.constant(1, 7);
        body.shift_left(2, 1, 63);
        body.ret();
    });
    let backend: JitBackend = JitBackend::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);

    Reacher::reach::<_, _>(
        &backend,
        &program,
        Reach::Entered(0),
        &(),
        &mut machine,
    )
    .expect(
        "a shift by sixty-three is refused as a step naming register \
         sixty-three, which the registry says that slot is not",
    );

    let shifted: Vec<i64> = machine
        .record(0)
        .expect("no such record")
        .iter()
        .filter_map(|directive| match directive {
            Directive::BinaryConstant { immediate, .. } => Some(*immediate),
            _ => None,
        })
        .collect();
    assert_eq!(
        shifted,
        [63],
        "the amount a packed shift carries did not reach the machine as the \
         number the format keeps it as",
    );
}

#[test]
fn a_value_stored_from_one_file_is_not_answered_out_of_another() {
    let program = alone(|body| {
        body.constant(1, 4096);
        body.constant(2, 7);
        body.float_store(1, 0, 2);
        body.load(3, 1, 0);
        body.ret();
    });

    let directed = directives_of(&program);
    assert_eq!(
        directed
            .iter()
            .filter(|directive| matches!(directive, Directive::Load { .. }))
            .count(),
        1,
        "an integer load of the bytes a floating store wrote is answered \
         out of the floating register that stored them, which the copy it \
         becomes reads from the integer file",
    );
}

#[test]
fn a_value_stored_and_loaded_in_one_file_is_still_answered_from_it() {
    let program = alone(|body| {
        body.constant(1, 4096);
        body.constant(2, 7);
        body.store(1, 0, 2);
        body.load(3, 1, 0);
        body.ret();
    });

    let directed = directives_of(&program);
    assert_eq!(
        directed
            .iter()
            .filter(|directive| matches!(directive, Directive::Load { .. }))
            .count(),
        0,
        "a load of the bytes a store of its own file just wrote is left as \
         a load, so carrying the file cost the forwarding it is supposed to \
         keep",
    );
    assert_eq!(
        directed
            .iter()
            .filter(|directive| matches!(directive, Directive::Move { .. }))
            .count(),
        1,
        "the forwarded load did not become the copy that answers it",
    );
}

#[test]
fn a_floating_load_is_answered_from_the_file_it_belongs_to() {
    let program = alone(|body| {
        body.constant(1, 4096);
        body.float_store(1, 0, 2);
        body.float_load(3, 1, 0);
        body.ret();
    });

    let moved: Vec<(u32, u8, u8)> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::Unary {
                operation,
                into,
                from,
            } => Some((operation, into, from)),
            _ => None,
        })
        .collect();
    assert_eq!(
        moved,
        [(
            u32::from(::polyasm_format::executable::Opcode::Fmov.tag()),
            3,
            2
        )],
        "a floating load of the bytes a floating store wrote is not \
         answered from the register that holds them, by the copy that reads \
         the file they are in",
    );
}

#[test]
fn a_write_to_one_file_leaves_a_cell_of_another_alone() {
    let program = alone(|body| {
        body.constant(1, 4096);
        body.constant(2, 7);
        body.store(1, 0, 2);
        body.float_move(2, 3);
        body.load(4, 1, 0);
        body.ret();
    });

    let directed = directives_of(&program);
    assert_eq!(
        directed
            .iter()
            .filter(|directive| matches!(directive, Directive::Load { .. }))
            .count(),
        0,
        "a copy into floating register two threw away what integer register \
         two is holding, which is a register it cannot reach",
    );
    assert!(
        directed
            .iter()
            .any(|directive| matches!(directive, Directive::Move { .. })),
        "the load is neither forwarded nor left as a load",
    );
}

/// A check that writes down every refusal it is told of.
#[derive(Debug, Default)]
struct Recording {
    seen: ::core::cell::RefCell<
        Vec<(u32, u32, ::polytime_core::plugin::Refusal)>,
    >,
}

impl ::polytime_core::plugin::Guard for Recording {
    /// Answers the identity, because this check establishes nothing.
    ///
    /// It admits everything and only writes down what it is told, so the
    /// role it fills is the one a chain has when it is assembled from
    /// nothing.
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Noop
    }

    fn refuse(
        &self,
        record: u32,
        pc: u32,
        refusal: ::polytime_core::plugin::Refusal,
    ) -> ::polytime_core::Result<()> {
        if let Ok(mut seen) = self.seen.try_borrow_mut() {
            seen.push((record, pc, refusal));
        }
        Ok(())
    }
}

impl ::polytime_core::plugin::Plugin<()> for Recording {}

#[test]
fn a_refused_record_names_the_step_it_stopped_at_and_no_neighbour() {
    let program = alone(|body| {
        body.constant(1, 4096);
        body.vector_load(2, 1, 0);
        body.vector_shift(5, 2, 1);
        body.ret();
    });
    let backend: JitBackend = JitBackend::default();
    let recording = Recording::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);

    let refused = Reacher::reach::<_, _>(
        &backend,
        &program,
        Reach::Entered(0),
        &recording,
        &mut machine,
    );
    assert!(
        refused.is_err(),
        "a body this backend shapes no step of walked"
    );

    let seen = recording.seen.borrow().clone();
    assert_eq!(
        seen.len(),
        1,
        "a refused body reported other than one cause, so a tally built from \
         these would count a record more than once",
    );
    let (_, pc, refusal) = seen[0];
    assert_eq!(refusal, ::polytime_core::plugin::Refusal::Shape);

    let mut metrics = Metrics::default();
    let bodies = shape(&program, &ShapeOptions::default(), &mut metrics)
        .expect("the passes refused a body");
    let named = bodies
        .steps()
        .iter()
        .find(|step| step.pc == pc)
        .map(|step| step.opcode)
        .expect("a refusal named a program counter no step sits at");
    assert_eq!(
        named,
        ::polyasm_format::executable::Opcode::VectorShiftLeft8X128,
        "the refusal named a neighbour of the step the walk stopped at, \
         which is what a tally over every opcode in the body already did",
    );
}

#[test]
fn a_register_past_the_file_is_the_cause_named_at_its_own_step() {
    let program = alone(|body| {
        body.constant(1, 7);
        body.constant(9, 7);
        body.ret();
    });
    let backend: JitBackend = JitBackend::default();
    let recording = Recording::default();
    let mut narrow = RecordingMachine::<8>::new(Capabilities::NATIVE, 0);

    let refused = Reacher::reach::<_, _>(
        &backend,
        &program,
        Reach::Entered(0),
        &recording,
        &mut narrow,
    );
    assert!(refused.is_err(), "a file of eight held register nine");

    let seen = recording.seen.borrow().clone();
    assert_eq!(
        seen.len(),
        1,
        "a body refused for one register reported other than one cause",
    );
    let (_, pc, refusal) = seen[0];
    assert_eq!(refusal, ::polytime_core::plugin::Refusal::File);

    let mut metrics = Metrics::default();
    let bodies = shape(&program, &ShapeOptions::default(), &mut metrics)
        .expect("the passes refused a body");
    let named = bodies
        .steps()
        .iter()
        .find(|step| step.pc == pc)
        .map(|step| step.regs[0])
        .expect("a refusal named a program counter no step sits at");
    assert_eq!(
        named, 9,
        "the refusal named a step that fits the file rather than the one \
         that does not",
    );
}

#[test]
fn a_vector_access_is_directed_as_a_load_and_a_store() {
    let program = alone(|body| {
        body.constant(1, 4096);
        body.vector_load(2, 1, 0);
        body.vector_store(1, 64, 2);
        body.ret();
    });

    let directed = directives_of(&program);
    assert_eq!(
        directed
            .iter()
            .filter(|directive| matches!(directive, Directive::Load { .. }))
            .count(),
        1,
        "a vector load is not directed",
    );
    assert_eq!(
        directed
            .iter()
            .filter(|directive| matches!(directive, Directive::Store { .. }))
            .count(),
        1,
        "a vector store is not directed",
    );
}

#[test]
fn a_vector_load_builds_no_cell_a_narrower_load_can_be_answered_from() {
    let program = alone(|body| {
        body.constant(1, 4096);
        body.vector_load(2, 1, 0);
        body.load(3, 1, 0);
        body.ret();
    });

    let directed = directives_of(&program);
    assert_eq!(
        directed
            .iter()
            .filter(|directive| matches!(directive, Directive::Load { .. }))
            .count(),
        2,
        "an eight-byte load of the bytes a sixteen-byte load read is \
         answered out of the vector register that read them",
    );
}

#[test]
fn a_whole_vector_step_is_directed_from_what_the_registry_says_of_its_slots() {
    let program = alone(|body| {
        body.constant(1, 4096);
        body.vector_load(2, 1, 0);
        body.vector_load(3, 1, 16);
        body.vector_compare(4, 2, 3);
        body.ret();
    });

    let vectors: Vec<(u8, u8, u8)> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::Vector {
                into, left, right, ..
            } => Some((into, left, right)),
            _ => None,
        })
        .collect();
    assert_eq!(
        vectors,
        [(4, 2, 3)],
        "a step whose three slots the registry calls the vector file is \
         directed as something else, or its registers arrived out of order",
    );
}

#[test]
fn a_vector_step_that_mixes_files_is_not_swept_in_as_a_whole_vector_one() {
    let program = alone(|body| {
        body.constant(1, 4096);
        body.vector_load(2, 1, 0);
        body.vector_shift(5, 2, 1);
        body.ret();
    });
    let backend: JitBackend = JitBackend::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);

    assert!(
        Reacher::reach::<_, _>(
            &backend,
            &program,
            Reach::Entered(0),
            &(),
            &mut machine,
        )
        .is_err(),
        "a packed shift takes its amount from the integer file, so a shape \
         that hands a machine three vectors is given one that is not",
    );
}

#[test]
fn a_vector_step_carrying_a_mask_is_not_directed_without_it() {
    let program = alone(|body| {
        body.constant(1, 4096);
        body.vector_load(2, 1, 0);
        body.vector_load(3, 1, 16);
        body.vector_shuffle(4, 2, 3, u128::MAX);
        body.ret();
    });
    let backend: JitBackend = JitBackend::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);

    assert!(
        Reacher::reach::<_, _>(
            &backend,
            &program,
            Reach::Entered(0),
            &(),
            &mut machine,
        )
        .is_err(),
        "a byte shuffle is directed as a step of three registers, which \
         leaves the mask it shuffles by nowhere to travel",
    );
}

#[test]
fn each_float_constant_is_read_from_the_field_its_own_schema_uses() {
    let program = alone(|body| {
        body.float_constant_narrow(1, 0x4048_f5c3);
        body.float_constant(2, 0x4009_21fb_5444_2d18);
        body.ret();
    });

    let placed: Vec<u128> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::Const { value, .. } => Some(value),
            _ => None,
        })
        .collect();
    assert_eq!(
        placed,
        [0x4048_f5c3, 0x4009_21fb_5444_2d18],
        "a float constant is read out of the field the other one uses, so \
         its value reached the machine as a number the guest never wrote",
    );
}

#[test]
fn a_widening_multiply_names_both_registers_it_fills() {
    let program = alone(|body| {
        body.constant(1, 3);
        body.constant(2, 5);
        body.wide_multiply_unsigned(3, 4, 1, 2);
        body.ret();
    });

    let widened: Vec<(u8, u8, u8, u8)> = directives_of(&program)
        .into_iter()
        .filter_map(|directive| match directive {
            Directive::MultiplyWide {
                low,
                high,
                left,
                right,
                ..
            } => Some((low, high, left, right)),
            _ => None,
        })
        .collect();
    assert_eq!(
        widened,
        [(3, 4, 1, 2)],
        "a product that fills two registers is directed as one that fills \
         one, or its registers arrived out of order",
    );
}

#[test]
fn a_fence_is_the_one_atomic_step_a_walk_directs() {
    let fenced = alone(|body| {
        body.fence();
        body.ret();
    });

    assert_eq!(
        directives_of(&fenced)
            .iter()
            .filter(|directive| matches!(directive, Directive::Atomic { .. }))
            .count(),
        1,
        "the one atomic step that names no address is not directed",
    );
}
