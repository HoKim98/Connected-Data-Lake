//! What the frontend emitted, asserted on rather than timed.
//!
//! Every test here reads the PolyASM this crate produced. None of them times
//! anything: a wall clock would measure the machine the test ran on, while an
//! opcode histogram measures the compiler, which is what is under test.

use ::polyasm_format::ir::Program;
use ::polytime_core::frontend::Frontend;
use ::polytime_frontend_cranelift::{
    CraneliftFrontend, Options, Shape, scenario::SCENARIOS, shape,
};

mod fixtures;

use self::fixtures::{REDUNDANT_LOAD, expect, find};

/// The fixture the container and language tests reach for.
///
/// They want the smallest unit the frontend accepts and nothing else about
/// it, so they name that one shape rather than taking whichever entry sits
/// first in [`SCENARIOS`].
const SMALLEST_FIXTURE: &str = "constant-return";

const SHAPE_CAPACITY: usize = 8;

fn frontend() -> CraneliftFrontend {
    CraneliftFrontend::default()
}

fn shape_of(source: &str) -> Shape {
    frontend()
        .shape(source.as_bytes())
        .expect("the frontend refused a scenario")
}

fn record_shape(source: &str, record: &str) -> Shape {
    let frontend = frontend();
    let image = frontend
        .compile(source.as_bytes())
        .expect("the frontend refused a scenario");
    let mut shapes = [Shape::default(); SHAPE_CAPACITY];
    let count =
        shape::read(&image, &mut shapes).expect("a record had no shape");
    let index = image.functions()[..count]
        .iter()
        .position(|function| function.name() == record)
        .expect("the unit never declared the record the scenario names");
    shapes[index]
}

fn repeated(count: u64) -> String {
    format!(
        "record repeated\n  repeat {count}\n    load word base 0\n    store base 4096 word\n  end\n  const status 0\n  ret status\nend\n"
    )
}

/// Every fixture must translate into a program that links, not merely into
/// bytes that encode.
///
/// The answer is read back through [`Program`] rather than by decoding a
/// section here, because that is what the rest of the pipeline does: a plugin
/// reads steps and a placement reads records. An image that encoded but did
/// not link would pass a section decode and fail at the loader instead.
#[test]
fn every_scenario_translates_into_a_program_that_links() {
    let frontend = frontend();
    for scenario in SCENARIOS {
        let program = frontend
            .translate(scenario.source.as_bytes())
            .unwrap_or_else(|error| {
                panic!("{} is refused: {error}", scenario.name)
            });
        assert!(
            program.records() > 0,
            "{} answered a program with no records",
            scenario.name
        );
        assert!(
            (0..program.records())
                .any(|ordinal| program.record_name(ordinal) == scenario.record),
            "{} never emitted the record it names",
            scenario.name
        );
    }
}

/// The answered program carries its own container bytes.
///
/// This is the identity path the whole trait is tested by: a PolyASM machine
/// takes these bytes without walking a single step, so a frontend that
/// answered `None` here would force every consumer to re-encode what it
/// holds.
#[test]
fn the_answered_program_still_carries_its_container() {
    let program = frontend()
        .translate(expect(SMALLEST_FIXTURE).source.as_bytes())
        .expect("the frontend refused the smallest fixture");
    let bytes = program.encoded().expect("the image kept no container");
    assert!(!bytes.is_empty(), "the container is empty");
}

/// The frontend that reads nothing is `()`, and it must be distinguishable
/// from this one by both of the trait's answers.
///
/// A caller dispatching on the language must not route a unit to the frontend
/// that would discard it, and a caller reading the program must see that one
/// of them produced records and the other did not.
#[test]
fn the_frontend_that_reads_nothing_answers_a_program_with_no_records() {
    let source = expect(SMALLEST_FIXTURE).source.as_bytes();
    let nothing = ();
    let empty = nothing
        .translate(source)
        .expect("the frontend that reads nothing refused");
    assert_eq!(empty.records(), 0);

    let program = frontend()
        .translate(source)
        .expect("the frontend refused the smallest fixture");
    assert!(program.records() > 0);
    assert_ne!(frontend().language(), nothing.language());
}

#[test]
fn no_scenario_ever_names_the_stack_pointer() {
    for scenario in SCENARIOS {
        let shape = shape_of(scenario.source);
        assert_eq!(
            shape.frame_instructions, 0,
            "{} took a frame",
            scenario.name
        );
        assert!(!shape.takes_a_frame(), "{} took a frame", scenario.name);
    }
}

#[test]
fn no_scenario_ever_calls_through_a_register() {
    for scenario in SCENARIOS {
        let shape = shape_of(scenario.source);
        assert_eq!(
            shape.calls_indirect, 0,
            "{} reached a record through a trampoline",
            scenario.name
        );
        assert!(shape.calls_are_direct(), "{} is not direct", scenario.name);
    }
}

#[test]
fn a_call_is_one_instruction_and_one_relocation() {
    let names = [
        "allocate-zero-bytes-uninitialized",
        "allocate-one-word-uninitialized",
        "allocate-one-cache-line-zeroed",
        "allocate-one-page-zeroed",
        "host-call-handle-returned",
        "host-call-result-returned",
        "host-call-zero-immediate",
    ];
    for name in names {
        let scenario = find(name).expect("a named scenario is missing");
        let shape = record_shape(scenario.source, scenario.record);
        assert_eq!(shape.calls_direct, 1, "{name} did not call once");
        assert_eq!(shape.calls_indirect, 0, "{name} called through a register");
        assert_eq!(
            shape.relocations, 1,
            "{name} did not resolve its callee by name"
        );
    }
}

#[test]
fn a_call_pair_stays_two_direct_calls() {
    let scenario =
        find("chained-host-calls").expect("chained-host-calls is missing");
    let shape = record_shape(scenario.source, scenario.record);
    assert_eq!(shape.calls_direct, 2);
    assert_eq!(shape.calls_indirect, 0);
    assert_eq!(shape.relocations, 2);
}

#[test]
fn a_store_the_load_beneath_it_reaches_leaves_no_load() {
    let scenario = find("forwarded-load").expect("forwarded-load is missing");
    let shape = record_shape(scenario.source, scenario.record);
    assert_eq!(shape.loads, 0, "a forwarded load is still emitted");
    assert_eq!(shape.stores, 1, "the store that fed it is dropped");
}

#[test]
fn one_cell_read_twice_is_read_once() {
    let shape = record_shape(REDUNDANT_LOAD, "redundant-load");
    assert_eq!(shape.loads, 1, "a redundant load is still emitted");
}

#[test]
fn a_read_that_never_changes_leaves_its_loop() {
    let scenario = find("invariant-load").expect("invariant-load is missing");
    let shape = record_shape(scenario.source, scenario.record);
    assert_eq!(shape.back_edges, 1, "the repeat stopped being a loop");
    assert_eq!(shape.loads, 1, "an invariant read stayed inside its loop");
    assert_eq!(shape.stores, 1, "the write left the loop with the read");
}

#[test]
fn a_repeat_above_the_limit_stays_one_loop() {
    for name in [
        "copy-one-word-in-loop",
        "copy-one-cache-line-in-loop",
        "copy-one-page-in-loop",
    ] {
        let scenario = find(name).expect("a named scenario is missing");
        let shape = record_shape(scenario.source, scenario.record);
        assert_eq!(shape.back_edges, 1, "{name} did not stay one loop");
    }
}

#[test]
fn a_repeat_is_not_paid_for_by_its_trip_count() {
    let small = shape_of(&repeated(1_000));
    let large = shape_of(&repeated(1_000_000));
    assert_eq!(
        small.instructions, large.instructions,
        "a thousandfold longer repeat emitted different code"
    );
    assert_eq!(small.back_edges, large.back_edges);
    assert_eq!(small.loads, large.loads);
    assert_eq!(small.stores, large.stores);
}

#[test]
fn a_repeat_below_the_limit_is_straight_line() {
    let frontend = CraneliftFrontend::<32>::new(Options {
        unroll_limit: 8,
        ..Options::default()
    });
    let source = repeated(4);
    let shape = frontend
        .shape(source.as_bytes())
        .expect("the frontend refused a short repeat");
    assert_eq!(shape.back_edges, 0, "a short repeat becomes a loop");

    let frontend = CraneliftFrontend::<32>::new(Options {
        unroll_limit: 2,
        ..Options::default()
    });
    let shape = frontend
        .shape(source.as_bytes())
        .expect("the frontend refused a short repeat");
    assert_eq!(shape.back_edges, 1, "the named limit is not honoured");
}

#[test]
fn a_straight_line_copy_is_paid_for_once_per_word() {
    let eight = record_shape(
        find("copy-one-word")
            .expect("copy-one-word is missing")
            .source,
        "copy-one-word",
    );
    let sixty_four = record_shape(
        find("copy-one-cache-line")
            .expect("copy-one-cache-line is missing")
            .source,
        "copy-one-cache-line",
    );
    let four_kib = record_shape(
        find("copy-one-page")
            .expect("copy-one-page is missing")
            .source,
        "copy-one-page",
    );
    assert_eq!(eight.stores, 1);
    assert_eq!(sixty_four.stores, 8);
    assert_eq!(four_kib.stores, 512);
    assert_eq!(eight.back_edges, 0);
    assert_eq!(sixty_four.back_edges, 0);
    assert_eq!(four_kib.back_edges, 0);
}

#[test]
fn a_repeated_copy_costs_one_body_rather_than_a_thousand() {
    let once = record_shape(
        find("copy-one-page")
            .expect("copy-one-page is missing")
            .source,
        "copy-one-page",
    );
    let repeated = record_shape(
        find("copy-one-page-in-loop")
            .expect("copy-one-page-in-loop is missing")
            .source,
        "copy-one-page-in-loop",
    );
    assert!(
        repeated.instructions < once.instructions * 2,
        "a repeated copy grew with its trip count: {} against {}",
        repeated.instructions,
        once.instructions
    );
}

#[test]
fn a_record_that_wants_more_registers_than_the_machine_carries_is_refused() {
    let narrow = CraneliftFrontend::<4>::new(Options::default());
    let scenario = find("copy-one-page").expect("copy-one-page is missing");
    assert!(
        narrow.shape(scenario.source.as_bytes()).is_err(),
        "a four-register machine accepted a record it cannot run"
    );
}

#[test]
fn every_scenario_answers_a_shape_for_every_record_it_declares() {
    let frontend = frontend();
    for scenario in SCENARIOS {
        let image = frontend
            .compile(scenario.source.as_bytes())
            .expect("the frontend refused a scenario");
        let mut shapes = [Shape::default(); SHAPE_CAPACITY];
        let count =
            shape::read(&image, &mut shapes).expect("a record had no shape");
        assert_eq!(count, image.functions().len(), "{}", scenario.name);
        let total: Vec<Shape> = shapes[..count].to_vec();
        let merged = total.iter().copied().fold(Shape::default(), Shape::merge);
        assert_eq!(
            merged,
            shape_of(scenario.source),
            "{} disagreed with itself",
            scenario.name
        );
    }
}

#[test]
fn a_shape_buffer_shorter_than_the_image_is_refused() {
    let frontend = frontend();
    let scenario =
        find("chained-host-calls").expect("chained-host-calls is missing");
    let image = frontend
        .compile(scenario.source.as_bytes())
        .expect("the frontend refused a scenario");
    let mut shapes = [Shape::default(); 1];
    assert!(shape::read(&image, &mut shapes).is_err());
}

#[test]
fn a_source_nothing_reads_is_refused_rather_than_guessed_at() {
    let frontend = frontend();
    for source in [
        "record open\n  const a 0\n",
        "end\n",
        "record a\n  wobble x\nend\n",
        "record a\n  const x\nend\n",
        "record a\n  const x 0\n  ret x\nend\nrecord a\n  ret x\nend\n",
    ] {
        assert!(
            frontend.shape(source.as_bytes()).is_err(),
            "a source nothing reads is accepted: {source:?}"
        );
    }
}

/// Every fixture names a record its own source defines.
///
/// The `record` field is what a test looks the emitted body up by, and the
/// `source` field is what the frontend reads, so the two drifting apart
/// leaves a fixture naming a record nothing emits. Reading the name back out
/// of the source is what costs that drift a failure: a `record` field alone
/// is checked by nothing, because a frontend that emitted some other name
/// would still answer a program that links.
#[test]
fn every_fixture_names_a_record_its_own_source_defines() {
    /// What opens a record declaration in the fixture language.
    const RECORD_KEYWORD: &str = "record ";

    for scenario in SCENARIOS {
        let declared = scenario
            .source
            .lines()
            .filter_map(|line| line.trim().strip_prefix(RECORD_KEYWORD))
            .map(str::trim)
            .any(|name| name == scenario.record);
        assert!(
            declared,
            "{} names the record `{}`, which its own source never declares",
            scenario.name, scenario.record,
        );
    }
}

/// Every fixture is reachable by its own name, and no two share one.
///
/// A position in [`SCENARIOS`] names nothing, so a name is the only handle a
/// caller has. Two entries sharing a name would take that handle away from
/// one of them without any caller noticing which.
#[test]
fn every_fixture_is_reached_by_its_own_name_alone() {
    for scenario in SCENARIOS {
        let found = expect(scenario.name);
        assert_eq!(
            found.source, scenario.source,
            "`{}` reaches a fixture carrying another source",
            scenario.name,
        );
        assert_eq!(
            SCENARIOS
                .iter()
                .filter(|other| other.name == scenario.name)
                .count(),
            1,
            "`{}` names more than one fixture",
            scenario.name,
        );
    }
}

/// No fixture borrows a name the measured guest declares.
///
/// `contrib/polyasm-bench-guest` declares the workload set the benchmarks read
/// (`copy-8`, `malloc-64-uninit-1000x`, `regex-stage-1`), and these fixtures
/// name shapes a frontend has to lower. Holding the two name sets apart is
/// what keeps a reader from pairing a fixture with a guest export nothing
/// here mirrors: the guest declares 29 exports, this slice
/// carries a different count, and the two share no name at all.
#[test]
fn no_fixture_borrows_a_measured_guest_export_name() {
    /// Every name `contrib/polyasm-bench-guest` exports under the `yield`
    /// namespace, as its `#[export]` attributes declare them.
    const GUEST_EXPORTS: &[&str] = &[
        "noop",
        "yield-now-by-guest",
        "yield-now-by-host",
        "copy-8",
        "copy-8-1000x",
        "copy-64",
        "copy-64-1000x",
        "copy-4kib",
        "copy-4kib-1000x",
        "malloc-0-uninit",
        "malloc-0-uninit-1000x",
        "malloc-0-zeroed",
        "malloc-0-zeroed-1000x",
        "malloc-8-uninit",
        "malloc-8-uninit-1000x",
        "malloc-8-zeroed",
        "malloc-8-zeroed-1000x",
        "malloc-64-uninit",
        "malloc-64-uninit-1000x",
        "malloc-64-zeroed",
        "malloc-64-zeroed-1000x",
        "malloc-4kib-uninit",
        "malloc-4kib-uninit-1000x",
        "malloc-4kib-zeroed",
        "malloc-4kib-zeroed-1000x",
        "regex-stage-1",
        "regex-stage-2",
        "epipe-stage-1",
        "epipe-stage-2",
    ];

    for scenario in SCENARIOS {
        assert!(
            !GUEST_EXPORTS.contains(&scenario.name),
            "the fixture `{}` borrows a guest export name, which invites a \
reader to pair the two by position",
            scenario.name,
        );
        assert!(
            !GUEST_EXPORTS.contains(&scenario.record),
            "the fixture `{}` names the guest export `{}` as its record",
            scenario.name,
            scenario.record,
        );
    }
}
