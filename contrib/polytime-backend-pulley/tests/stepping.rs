//! What stepping did, asserted on the run and never on a clock.
//!
//! Nothing here times anything and nothing here may. This environment is not
//! fast and is not meant to be: what it is for is showing that a body can be
//! reached by stepping through the same boundary a body is reached by compiling
//! through. So every assertion below names a register, a cell of memory, a
//! landing, or a count of steps taken, never a duration.

use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive};

use ::polyasm_format::ir::Program;
use ::polytime_backend_jit::analysis::{
    recording::RecordingMachine,
    scenarios::{self, DST, SRC, TURNS},
};
use ::polytime_backend_pulley::{
    Host, Interpreter, PulleyBackend, PulleyOptions, Reacher, SilentHost,
    Status,
};
use ::polytime_core::{
    backend::{Extent, Reach},
    capability::Capabilities,
    plugin::{Guard, Plugin},
};

/// How wide a register file every run below holds.
const FILE: usize = 32;

/// How deep a call may go in every run below.
const DEEP: usize = 16;

/// How much memory every run below is lent.
const MEMORY: usize = 128 * 1024;

type Stepper<'a> = Interpreter<'a, FILE, DEEP>;

/// A host that writes down what it is asked for.
#[derive(Debug, Default)]
struct Heard {
    ordinals: Vec<u32>,
}

impl Host for Heard {
    fn call(
        &mut self,
        ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> ::polytime_core::Result<usize> {
        self.ordinals.push(ordinal);
        Ok(0)
    }
}

/// A check that refuses whatever it is built to refuse.
#[derive(Debug, Default)]
struct Refuses {
    record: Option<u32>,
    opcode: Option<u32>,
}

impl Guard for Refuses {
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Bounds
    }

    fn admits_record(&self, record: u32) -> bool {
        self.record != Some(record)
    }

    fn admits_opcode(&self, opcode: u32) -> bool {
        self.opcode != Some(opcode)
    }
}

impl<P: Program + ?Sized> Plugin<P> for Refuses {}

fn program(name: &str) -> (Vec<u8>, u32) {
    let scenario =
        scenarios::named(name).expect("no scenario mirrors that guest body");
    (scenario.program, scenario.record)
}

fn run(
    name: &str,
    options: PulleyOptions,
    linear: &mut [u8],
    host: &mut impl Host,
) -> (Status, u64, [u64; FILE]) {
    let (bytes, record) = program(name);
    let backend = PulleyBackend::new(options);
    let (bodies, _metrics) =
        backend.open(&bytes).expect("a program refused to open");
    let mut stepper = Stepper::new(&bodies, linear, backend.options());
    let status = stepper.enter(record, host).expect("a body refused to step");
    (status, stepper.taken(), *stepper.registers())
}

fn memory() -> Vec<u8> {
    vec![0; MEMORY]
}

#[test]
fn names_how_a_body_is_reached_and_not_what_it_is_reached_on() {
    let backend = PulleyBackend::default();
    assert_eq!(backend.name(), "stepping");
}

#[test]
fn asks_a_machine_for_nothing_at_all() {
    let (bytes, record) = program("copy-one-cache-line-in-loop");
    let backend = PulleyBackend::default();
    for moment in [Reach::Loaded, Reach::Entered(record)] {
        let extent = Reacher::extent::<_>(
            &backend,
            &bytes,
            moment,
            &(),
            &Capabilities::NATIVE,
        )
        .expect("an extent is refused");
        assert_eq!(
            extent,
            Extent::default(),
            "an interpreter claimed it would open something",
        );
    }
}

#[test]
fn never_touches_the_machine_it_is_handed() {
    let (bytes, _record) = program("copy-one-cache-line-in-loop");
    let backend = PulleyBackend::default();
    let mut machine: RecordingMachine<FILE> = RecordingMachine::default();
    let opened = Reacher::reach::<_, _>(
        &backend,
        &bytes,
        Reach::Loaded,
        &(),
        &mut machine,
    )
    .expect("a program is refused");
    assert_eq!(opened, 0, "an interpreter opened a record");
    assert!(
        machine.directives().is_empty(),
        "an interpreter directed a machine",
    );
    assert!(
        machine.opened().is_empty(),
        "an interpreter opened a record on a machine",
    );
}

#[test]
fn refuses_a_body_the_check_refuses() {
    let (bytes, record) = program("constant-return");
    let backend = PulleyBackend::default();
    let mut machine: RecordingMachine<FILE> = RecordingMachine::default();
    let refuses = Refuses {
        record: Some(record),
        opcode: None,
    };
    assert!(
        Reacher::reach::<_, _>(
            &backend,
            &bytes,
            Reach::Loaded,
            &refuses,
            &mut machine,
        )
        .is_err(),
        "a refused record is admitted",
    );
}

#[test]
fn refuses_an_opcode_the_check_refuses() {
    let (bytes, _record) = program("host-timed-op-call");
    let backend = PulleyBackend::default();
    let mut machine: RecordingMachine<FILE> = RecordingMachine::default();
    let refuses = Refuses {
        record: None,
        opcode: Some(u32::from(
            ::polyasm_format::executable::Opcode::CallIndirectHost.tag(),
        )),
    };
    assert!(
        Reacher::reach::<_, _>(
            &backend,
            &bytes,
            Reach::Loaded,
            &refuses,
            &mut machine,
        )
        .is_err(),
        "a refused opcode is admitted",
    );
}

#[test]
fn steps_a_body_that_only_returns() {
    let mut linear = memory();
    let (status, taken, _registers) = run(
        "constant-return",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(taken, 1, "a body of one step took another number of them");
}

#[test]
fn steps_the_frame_a_body_opens_and_closes() {
    let mut linear = memory();
    let (status, taken, _registers) = run(
        "host-call-zero-immediate",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(taken, 4, "a push, a nop, a pop and a return is four steps");
}

#[test]
fn steps_fewer_steps_once_the_passes_have_had_the_body() {
    let mut plain = memory();
    let (_status, unshaped, _registers) = run(
        "host-call-zero-immediate",
        PulleyOptions::unshaped(),
        &mut plain,
        &mut SilentHost,
    );
    let mut shaped_memory = memory();
    let (status, shaped, _registers) = run(
        "host-call-zero-immediate",
        PulleyOptions::default(),
        &mut shaped_memory,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert!(
        shaped < unshaped,
        "shaping left {shaped} steps against {unshaped} unshaped",
    );
}

#[test]
fn reaches_the_host_call_a_body_names() {
    let mut linear = memory();
    let mut heard = Heard::default();
    let (status, _taken, _registers) = run(
        "host-timed-op-call",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut heard,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(heard.ordinals, [17]);
}

#[test]
fn copies_the_bytes_a_copy_body_names() {
    let mut linear = memory();
    let source = SRC.to_usize();
    for (offset, cell) in linear[source..source + 8].iter_mut().enumerate() {
        *cell = offset.try_to_u8().expect("the offset fits a byte") + 1;
    }
    let (bytes, record) = program("copy-one-word");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) =
        backend.open(&bytes).expect("a program refused to open");
    let mut stepper = Stepper::new(&bodies, &mut linear, backend.options());
    let status = stepper
        .enter(record, &mut SilentHost)
        .expect("a body refused to step");
    assert_eq!(status, Status::Returned);
    let destination = DST.to_usize();
    assert_eq!(
        &stepper.linear()[destination..destination + 8],
        [1, 2, 3, 4, 5, 6, 7, 8],
    );
}

#[test]
fn steps_a_loop_until_its_counter_reaches_the_bound() {
    let mut linear = memory();
    let (status, taken, registers) = run(
        "copy-one-word-in-loop",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(
        registers[5],
        u64::from(TURNS),
        "a loop left its counter somewhere other than its bound",
    );
    assert!(
        taken > u64::from(TURNS),
        "a thousandfold loop took {taken} steps",
    );
}

#[test]
fn stops_a_run_that_reaches_the_step_limit_it_was_given() {
    let mut linear = memory();
    let options = PulleyOptions {
        step_limit: Some(64),
        ..PulleyOptions::unshaped()
    };
    let (status, taken, _registers) = run(
        "copy-one-word-in-loop",
        options,
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Exhausted);
    assert_eq!(taken, 64);
}

#[test]
fn enters_and_leaves_a_call_three_bodies_deep() {
    let mut linear = memory();
    let (status, _taken, registers) = run(
        "allocate-one-word-uninitialized",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(
        registers[2], 64,
        "a call through two trampolines lost what the allocator answered",
    );
}

#[test]
fn leaves_the_stack_where_it_found_it() {
    let (bytes, record) = program("allocate-one-word-uninitialized");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) =
        backend.open(&bytes).expect("a program refused to open");
    let mut linear = memory();
    let mut stepper = Stepper::new(&bodies, &mut linear, backend.options());
    let before = stepper.stack();
    stepper
        .enter(record, &mut SilentHost)
        .expect("a body refused to step");
    assert_eq!(stepper.stack(), before, "a run left the stack moved");
    assert_eq!(stepper.depth(), 0, "a run left a call open");
}

#[test]
fn writes_through_the_frame_pointer_a_body_reads() {
    let (bytes, record) = program("allocate-one-word-uninitialized");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) =
        backend.open(&bytes).expect("a program refused to open");
    let mut linear = memory();
    let mut stepper = Stepper::new(&bodies, &mut linear, backend.options());
    stepper
        .enter(record, &mut SilentHost)
        .expect("a body refused to step");
    let at = MEMORY - 16;
    assert_eq!(
        u64::from_le_bytes(
            stepper.linear()[at..at + 8]
                .try_into()
                .expect("a frame slot is eight bytes"),
        ),
        64,
        "a store through the frame pointer reached nowhere",
    );
}

#[test]
fn counts_what_a_byte_loop_found_in_the_memory_it_was_lent() {
    let mut linear = memory();
    let source = SRC.to_usize();
    for (offset, cell) in linear[source..source + 4096].iter_mut().enumerate() {
        *cell = u8::from(offset % 4 == 0);
    }
    let (bytes, record) = program("host-call-then-scan");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) =
        backend.open(&bytes).expect("a program refused to open");
    let mut stepper = Stepper::new(&bodies, &mut linear, backend.options());
    let status = stepper
        .enter(record, &mut SilentHost)
        .expect("a body refused to step");
    assert_eq!(status, Status::Returned);
    assert_eq!(
        stepper.registers()[7],
        1024,
        "a byte loop counted the wrong number of set bytes",
    );
}

#[test]
fn steps_every_scenario_to_a_finish() {
    let options = PulleyOptions {
        step_limit: Some(20_000_000),
        ..PulleyOptions::default()
    };
    for scenario in scenarios::all().expect("the scenarios refused to build") {
        let backend = PulleyBackend::new(options.clone());
        let (bodies, _metrics) = backend
            .open(&scenario.program)
            .expect("a program refused to open");
        let mut linear = memory();
        let mut stepper = Stepper::new(&bodies, &mut linear, backend.options());
        let status = stepper
            .enter(scenario.record, &mut SilentHost)
            .unwrap_or_else(|error| {
                panic!("{} refused to step: {error}", scenario.name)
            });
        assert_eq!(
            status,
            Status::Returned,
            "{} did not run to a return",
            scenario.name,
        );
    }
}
