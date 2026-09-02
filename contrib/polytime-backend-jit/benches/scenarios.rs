//! What every scenario costs this backend, measured in directives.
//!
//! A wall clock says a machine was busy; it does not say what was directed.
//! This measures the one thing a hardware-neutral backend decides -- how many
//! directives a body becomes -- and refuses a run where a scenario came out
//! costing more than the shaping that decided nothing. Nothing here prints: a
//! regression is a refusal, and the numbers travel through `tracing` behind
//! the `tracing` feature.

use ::polytime_analysis::{
    Metrics, ShapeOptions,
    recording::{Directive, RecordingMachine},
    scenarios::{self, Scenario},
    shape,
};
use ::polytime_backend_jit::{
    Backend, Capabilities, JitBackend, JitOptions, Reach,
};

const REGISTERS: usize = 32;

struct Measured {
    name: &'static str,
    directives: u32,
    inert: u32,
    frames: usize,
    jumps: usize,
    backedges: usize,
}

fn record_of(scenario: &Scenario) -> u32 {
    let mut metrics = Metrics::default();
    let bodies =
        shape(&scenario.program, &ShapeOptions::default(), &mut metrics)
            .expect("the passes refused a scenario");
    bodies
        .bodies()
        .iter()
        .find(|body| bodies.name(body) == scenario.name.as_bytes())
        .expect("no body of that name survived")
        .record
}

fn measure(scenario: &Scenario) -> Measured {
    let record = record_of(scenario);
    let reach = Reach::Entered(record);
    let asked = JitBackend::default();
    let mut machine =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
    asked
        .reach::<(), _, _>(&scenario.program, reach, &(), &mut machine)
        .expect("the backend refused a body it should direct");
    let directives = machine.directives().len() as u32;

    let inert = JitBackend::new(JitOptions {
        shape: ShapeOptions::inert(),
        ..JitOptions::default()
    });
    let mut plain =
        RecordingMachine::<REGISTERS>::new(Capabilities::NATIVE, 0);
    inert
        .reach::<(), _, _>(&scenario.program, reach, &(), &mut plain)
        .expect("the backend refused a body it should direct");

    let body = machine.record(record).expect("no such record");
    Measured {
        name: scenario.name,
        directives,
        inert: plain.directives().len() as u32,
        frames: body
            .iter()
            .filter(|directive| {
                matches!(directive, Directive::FrameOpen { .. })
            })
            .count(),
        jumps: body
            .iter()
            .filter(|directive| matches!(directive, Directive::Jump { .. }))
            .count(),
        backedges: machine.backedges(record),
    }
}

fn main() {
    let mut saved = 0_u32;
    let mut directives = 0_u32;
    for scenario in
        scenarios::all().expect("a scenario that will not be written")
    {
        let measured = measure(&scenario);
        assert!(
            measured.directives <= measured.inert,
            "{} came out costing more than deciding nothing did",
            measured.name,
        );
        assert!(
            measured.directives > 0,
            "{} directed nothing at all",
            measured.name,
        );
        if measured.name.starts_with("copy-") {
            assert_eq!(
                measured.frames, 0,
                "{} opened a frame nothing can address",
                measured.name,
            );
        }
        if measured.name.ends_with("1000x")
            || measured.name.starts_with("copy-one-page")
            || measured.name == "host-call-then-scan"
            || measured.name == "chained-host-calls"
        {
            assert_eq!(
                measured.jumps, 0,
                "{} kept a jump inside a turn",
                measured.name,
            );
            assert!(
                measured.backedges >= 1,
                "{} lost the way back",
                measured.name,
            );
        }
        saved += measured.inert - measured.directives;
        directives += measured.directives;
        #[cfg(feature = "tracing")]
        ::tracing::info!(
            name = measured.name,
            directives = measured.directives,
            inert = measured.inert,
            frames = measured.frames,
            jumps = measured.jumps,
            backedges = measured.backedges,
            "measured one scenario",
        );
    }
    assert!(directives > 0, "the scenario set directed nothing");
    assert!(
        saved >= 40,
        "the scenario set saved {saved} directives, fewer than it used to",
    );
    #[cfg(feature = "tracing")]
    ::tracing::info!(directives, saved, "measured every scenario");
}
