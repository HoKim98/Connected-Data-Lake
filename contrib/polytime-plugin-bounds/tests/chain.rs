//! What a runtime gets when it names the two checks as one pair.
//!
//! Every check is read through `Plugin::<()>::`. A check is generic over the
//! IR because it never looks at one, so no call site here fixes `Ir`, and
//! with more than one type implementing `Program` method resolution cannot
//! fix it either. Naming the empty program says the answer does not depend on
//! the program, which is exactly what each of these tests is asserting.

use ::polytime_core::plugin::{ChainPlugin, Plugin, Refusal};
use ::polytime_plugin_bounds::BoundsPlugin;
use ::polytime_plugin_fuel::FuelPlugin;
use ::wasm_direct_core::error::ErrorKind;

/// A charged turn.
fn charged() -> FuelPlugin {
    FuelPlugin {
        metered: true,
        turn_depth_limit: 4,
        ..FuelPlugin::default()
    }
}

/// A geometry small enough that both edges are reachable in a test.
fn narrow() -> BoundsPlugin {
    BoundsPlugin {
        linear_bytes: 4096,
        stack_base: 1 << 20,
        stack_bytes: 256,
        read_only_bytes: 1024,
        ..BoundsPlugin::default()
    }
}

/// Both checks are on at once and each still answers its own question.
#[test]
fn a_pair_answers_each_question_from_the_check_that_owns_it() {
    let pair = ChainPlugin::new(charged(), narrow());

    assert!(!Plugin::<()>::admits_unmetered(&pair, 0));
    assert!(!Plugin::<()>::admits_depth(&pair, 4));
    assert!(Plugin::<()>::admits_depth(&pair, 3));

    assert!(Plugin::<()>::admits_access(&pair, 0, 8));
    assert!(!Plugin::<()>::admits_access(&pair, 4096, 8));
    assert!(!Plugin::<()>::admits_write(&pair, 0, 8));
    assert!(Plugin::<()>::admits_write(&pair, 1024, 8));
}

/// Neither check claims what the other owns, so the order does not matter.
#[test]
fn the_order_of_a_pair_does_not_change_what_it_admits() {
    let forward = ChainPlugin::new(charged(), narrow());
    let backward = ChainPlugin::new(narrow(), charged());

    assert_eq!(
        Plugin::<()>::admits_unmetered(&forward, 0),
        Plugin::<()>::admits_unmetered(&backward, 0)
    );
    assert_eq!(
        Plugin::<()>::admits_depth(&forward, 4),
        Plugin::<()>::admits_depth(&backward, 4)
    );
    assert_eq!(
        Plugin::<()>::admits_access(&forward, 0, 8),
        Plugin::<()>::admits_access(&backward, 0, 8)
    );
    assert_eq!(
        Plugin::<()>::admits_write(&forward, 0, 8),
        Plugin::<()>::admits_write(&backward, 0, 8)
    );
}

/// The pair's name is the first check's, whichever one did the refusing.
#[test]
fn a_pair_is_named_by_the_check_consulted_first() {
    assert_eq!(
        Plugin::<()>::name(&ChainPlugin::new(charged(), narrow())),
        "fuel"
    );
    assert_eq!(
        Plugin::<()>::name(&ChainPlugin::new(narrow(), charged())),
        "bounds"
    );
}

/// A pair with the no-op decides exactly what the real check decides.
#[test]
fn pairing_with_the_no_op_changes_nothing() {
    let alone = narrow();
    let paired = ChainPlugin::new((), narrow());
    for offset in [-1_i64, 0, 1023, 1024, 4088, 4096] {
        assert_eq!(
            Plugin::<()>::admits_access(&paired, offset, 8),
            Plugin::<()>::admits_access(&alone, offset, 8),
        );
        assert_eq!(
            Plugin::<()>::admits_write(&paired, offset, 8),
            Plugin::<()>::admits_write(&alone, offset, 8),
        );
    }
    let neither = ChainPlugin::new((), ());
    assert!(Plugin::<()>::admits_unmetered(&neither, 0));
}

/// A pair of pairs is still one check, and every question still lands.
#[test]
fn a_pair_nests_into_another_pair() {
    let nested = ChainPlugin::new(charged(), ChainPlugin::new(narrow(), ()));
    assert!(!Plugin::<()>::admits_unmetered(&nested, 0));
    assert!(!Plugin::<()>::admits_depth(&nested, 9));
    assert!(Plugin::<()>::admits_access(&nested, 0, 8));
    assert!(!Plugin::<()>::admits_access(&nested, -1, 8));
    assert_eq!(Plugin::<()>::name(&nested), "fuel");
}

/// A pair admits only what both admit, on every question the trait carries.
#[test]
fn a_pair_admits_only_what_both_admit() {
    let pair = ChainPlugin::new(charged(), narrow());
    let cases = [(0_i64, 8_u32), (1024, 8), (4096, 8), (-1, 8), (0, 3)];
    for (offset, width) in cases {
        let both = Plugin::<()>::admits_access(&charged(), offset, width)
            && Plugin::<()>::admits_access(&narrow(), offset, width);
        assert_eq!(Plugin::<()>::admits_access(&pair, offset, width), both);

        let writable = Plugin::<()>::admits_write(&charged(), offset, width)
            && Plugin::<()>::admits_write(&narrow(), offset, width);
        assert_eq!(Plugin::<()>::admits_write(&pair, offset, width), writable);
    }
}

/// Whichever half owns the question, the pair answers the refusal.
#[test]
fn a_pair_answers_the_refusal_of_either_half() {
    let pair = ChainPlugin::new(charged(), narrow());
    for refusal in [
        Refusal::Unmetered,
        Refusal::Depth,
        Refusal::Access,
        Refusal::Write,
    ] {
        let answered = Plugin::<()>::refuse(&pair, 1, 2, refusal);
        let error = answered.expect_err("a refusal must not admit");
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
    }
}

/// A question neither half owns is not turned into a refusal by the pair.
#[test]
fn a_pair_answers_nothing_for_a_question_neither_half_owns() {
    let pair = ChainPlugin::new(charged(), narrow());
    for refusal in [
        Refusal::Record,
        Refusal::Opcode,
        Refusal::Division,
        Refusal::Settled,
    ] {
        assert!(Plugin::<()>::refuse(&pair, 1, 2, refusal).is_ok());
    }
}

/// A pair that accumulates nothing settles whatever it was given.
#[test]
fn a_pair_settles_when_neither_half_added_anything_up() {
    let pair = ChainPlugin::new(charged(), narrow());
    assert!(Plugin::<()>::settled(&pair, 0).is_ok());
    assert!(Plugin::<()>::settled(&pair, u32::MAX).is_ok());
}
