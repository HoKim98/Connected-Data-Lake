//! What every scenario costs the passes, measured in steps.
//!
//! A wall clock says a machine was busy; it does not say what was decided.
//! This measures the one thing these passes decide -- how many steps a body
//! leaves as, against how many it arrived as -- and refuses a run where a
//! scenario came out no smaller than the shaping that decided nothing.
//! Nothing here prints: a regression is a refusal, and the numbers travel
//! through `tracing` behind the `tracing` feature.

use ::polytime_analysis::{Metrics, ShapeOptions, scenarios, shape};

struct Measured {
    name: &'static str,
    steps_in: u32,
    steps_out: u32,
    inert: u32,
    rotated: u32,
}

fn measure(scenario: &scenarios::Scenario) -> Measured {
    let mut asked = Metrics::default();
    shape(&scenario.program, &ShapeOptions::default(), &mut asked)
        .expect("the passes refused a scenario they should shape");
    let mut inert = Metrics::default();
    shape(&scenario.program, &ShapeOptions::inert(), &mut inert)
        .expect("the passes refused a scenario they should shape");
    Measured {
        name: scenario.name,
        steps_in: asked.steps_in,
        steps_out: asked.steps_out,
        inert: inert.steps_out,
        rotated: asked.loops_rotated,
    }
}

fn main() {
    let mut removed = 0_u32;
    let mut rotated = 0_u32;
    for scenario in scenarios::all()
        .expect("a scenario that will not be written")
    {
        let measured = measure(&scenario);
        assert!(
            measured.steps_out <= measured.inert,
            "{} came out no smaller than the shaping that decided nothing",
            measured.name,
        );
        assert_eq!(
            measured.inert, measured.steps_in,
            "{} lost a step with every pass turned off",
            measured.name,
        );
        if measured.name.ends_with("1000x")
            || measured.name.starts_with("copy-one-page")
            || measured.name == "host-call-then-scan"
            || measured.name == "chained-host-calls"
        {
            assert!(
                measured.rotated >= 1,
                "{} kept a loop tested at its top",
                measured.name,
            );
        }
        removed += measured.steps_in - measured.steps_out;
        rotated += measured.rotated;
        #[cfg(feature = "tracing")]
        ::tracing::info!(
            name = measured.name,
            steps_in = measured.steps_in,
            steps_out = measured.steps_out,
            inert = measured.inert,
            rotated = measured.rotated,
            "measured one scenario",
        );
    }
    assert!(
        removed >= 50,
        "the scenario set removed {removed} steps, fewer than it used to",
    );
    assert!(
        rotated >= 14,
        "the scenario set rotated {rotated} loops, fewer than it used to",
    );
    #[cfg(feature = "tracing")]
    ::tracing::info!(removed, rotated, "measured every scenario");
}
