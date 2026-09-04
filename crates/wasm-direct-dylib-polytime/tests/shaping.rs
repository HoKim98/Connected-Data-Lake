//! Whether the shape policy a command line states reaches the engine.
//!
//! The flags existed and reached nothing. Both lanes assembled their backend
//! from its own [`Default`], so every `--polytime-shape-*` a caller wrote was
//! read by clap into a struct nobody carried: an emitted object came out byte
//! identical whatever was asked, and a stepped run shaped its bodies the way
//! this crate prefers. A measurement taken that way names a policy it never
//! ran under.
//!
//! So these are about the carrying and not about what a pass decides. Two
//! questions the earlier absence could not answer either way: does a stated
//! decision arrive at [`PolytimeEngine::shape`] as the value that was stated,
//! and is a value nobody reads rejected? The second is the control. A flag
//! that is parsed and dropped accepts anything, so a refused value is what
//! separates a knob from a name.
#![cfg(feature = "clap")]

use ::clap::Parser;
use ::polytime_backend_jit::analysis::ShapeOptions;
use ::wasm_direct_dylib_polytime::{PolytimeEngine, PolytimeEngineBuilder};

/// How many cells the stated policy below remembers.
///
/// Zero, which is the table that remembers nothing and is not the default, so
/// a policy that arrived and a policy that was defaulted answer differently.
const CELLS: usize = 0;

/// How many sweeps the stated policy below asks for.
///
/// One, for the same reason: it is the fewest a shaping can run and it is not
/// what this crate prefers.
const SWEEPS: usize = 1;

/// Answers the engine one command line builds, or the refusal it earned.
fn engined(arguments: &[&str]) -> Option<PolytimeEngine> {
    PolytimeEngineBuilder::try_parse_from(arguments)
        .ok()
        .and_then(|builder| builder.build().ok())
}

#[test]
fn a_bare_command_line_asks_for_the_crates_own_policy() {
    let Some(engine) = self::engined(&["shaping"]) else {
        assert!(false, "a bare command line builds an engine");
        return;
    };
    let asked = engine.shape();
    let preferred = ShapeOptions::default();

    assert_eq!(asked.drop_dead_stores, preferred.drop_dead_stores);
    assert_eq!(asked.forward_loads, preferred.forward_loads);
    assert_eq!(asked.forward_cells, preferred.forward_cells);
    assert_eq!(asked.sweeps, preferred.sweeps);
}

#[test]
fn a_stated_policy_reaches_the_engine_as_stated() {
    let Some(engine) = self::engined(&[
        "shaping",
        "--polytime-shape-drop-dead-stores",
        "false",
        "--polytime-shape-forward-loads",
        "false",
        "--polytime-shape-forward-cells",
        "0",
        "--polytime-shape-sweeps",
        "1",
    ]) else {
        assert!(false, "a stated policy builds an engine");
        return;
    };
    let asked = engine.shape();

    assert!(!asked.drop_dead_stores);
    assert!(!asked.forward_loads);
    assert_eq!(asked.forward_cells, CELLS);
    assert_eq!(asked.sweeps, SWEEPS);

    let preferred = ShapeOptions::default();
    assert_ne!(asked.drop_dead_stores, preferred.drop_dead_stores);
    assert_ne!(asked.forward_loads, preferred.forward_loads);
    assert_ne!(asked.forward_cells, preferred.forward_cells);
    assert_ne!(asked.sweeps, preferred.sweeps);
}

#[test]
fn a_count_no_number_names_is_refused() {
    let refused = PolytimeEngineBuilder::try_parse_from([
        "shaping",
        "--polytime-shape-sweeps",
        "not-a-number",
    ]);

    assert!(refused.is_err());
}

#[test]
fn a_decision_stated_without_its_answer_is_refused() {
    let refused = PolytimeEngineBuilder::try_parse_from([
        "shaping",
        "--polytime-shape-drop-dead-stores",
    ]);

    assert!(refused.is_err());
}
