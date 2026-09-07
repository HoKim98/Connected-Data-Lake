//! What a runtime gets when it names the two checks as one pair.
//!
//! Every check is read through `Guard::`, which names no IR at all. That is
//! the point these tests stand on: not one of the answers below depends on
//! the program, so not one of them should have had to name a program type to
//! be asked. Before the read half is its own trait each of these calls
//! spelled `Plugin::<()>::`, naming the empty program as the IR of a check
//! that never looks at one.

use ::polyasm_format::access::Span;
use ::polytime_core::{
    plugin::{ChainPlugin, Guard, Refusal, Refused, Stretch, Touched},
    portable::site::Site,
};
use ::polytime_plugin_bounds::BoundsPlugin;
use ::polytime_plugin_fuel::FuelPlugin;
use ::wasm_direct_core::error::ErrorKind;

/// A charged turn.
fn charged() -> FuelPlugin {
    FuelPlugin {
        metered: true,
        turn_depth_limit: Some(4),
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
        ..BoundsPlugin::over(4096)
    }
}

/// One fixed-width touch, named the same way the lowering hands it over.
fn fixed(offset: i64, span: Span) -> Touched {
    Touched {
        offset,
        stretch: Stretch::Fixed(span),
        atomic: None,
    }
}

/// Both checks are on at once and each still answers its own question.
#[test]
fn a_pair_answers_each_question_from_the_check_that_owns_it() {
    let pair = ChainPlugin {
        first: charged(),
        second: narrow(),
    };

    assert!(!Guard::admits_unmetered(&pair, 0));
    assert!(!Guard::admits_depth(&pair, 4));
    assert!(Guard::admits_depth(&pair, 3));

    assert!(Guard::admits_access(&pair, fixed(0, Span::Eight)));
    assert!(!Guard::admits_access(&pair, fixed(4096, Span::Eight)));
    assert!(!Guard::admits_write(&pair, fixed(0, Span::Eight)));
    assert!(Guard::admits_write(&pair, fixed(1024, Span::Eight)));
}

/// Neither check claims what the other owns, so the order does not matter.
#[test]
fn the_order_of_a_pair_does_not_change_what_it_admits() {
    let forward = ChainPlugin {
        first: charged(),
        second: narrow(),
    };
    let backward = ChainPlugin {
        first: narrow(),
        second: charged(),
    };

    assert_eq!(
        Guard::admits_unmetered(&forward, 0),
        Guard::admits_unmetered(&backward, 0)
    );
    assert_eq!(
        Guard::admits_depth(&forward, 4),
        Guard::admits_depth(&backward, 4)
    );
    assert_eq!(
        Guard::admits_access(&forward, fixed(0, Span::Eight)),
        Guard::admits_access(&backward, fixed(0, Span::Eight))
    );
    assert_eq!(
        Guard::admits_write(&forward, fixed(0, Span::Eight)),
        Guard::admits_write(&backward, fixed(0, Span::Eight))
    );
}

/// The pair's name is the first check's, whichever one did the refusing.
#[test]
fn a_pair_is_named_by_the_check_consulted_first() {
    assert_eq!(
        Guard::name(&ChainPlugin {
            first: charged(),
            second: narrow(),
        }),
        ::polyasm_format::plugin::Role::Fuel
    );
    assert_eq!(
        Guard::name(&ChainPlugin {
            first: narrow(),
            second: charged(),
        }),
        ::polyasm_format::plugin::Role::Bounds
    );
}

/// A pair with the no-op decides exactly what the real check decides.
#[test]
fn pairing_with_the_no_op_changes_nothing() {
    let alone = narrow();
    let paired = ChainPlugin {
        first: (),
        second: narrow(),
    };
    for offset in [-1_i64, 0, 1023, 1024, 4088, 4096] {
        assert_eq!(
            Guard::admits_access(&paired, fixed(offset, Span::Eight)),
            Guard::admits_access(&alone, fixed(offset, Span::Eight)),
        );
        assert_eq!(
            Guard::admits_write(&paired, fixed(offset, Span::Eight)),
            Guard::admits_write(&alone, fixed(offset, Span::Eight)),
        );
    }
    let neither = ChainPlugin {
        first: (),
        second: (),
    };
    assert!(Guard::admits_unmetered(&neither, 0));
}

/// A pair of pairs is still one check, and every question still lands.
#[test]
fn a_pair_nests_into_another_pair() {
    let nested = ChainPlugin {
        first: charged(),
        second: ChainPlugin {
            first: narrow(),
            second: (),
        },
    };
    assert!(!Guard::admits_unmetered(&nested, 0));
    assert!(!Guard::admits_depth(&nested, 9));
    assert!(Guard::admits_access(&nested, fixed(0, Span::Eight)));
    assert!(!Guard::admits_access(&nested, fixed(-1, Span::Eight)));
    assert_eq!(Guard::name(&nested), ::polyasm_format::plugin::Role::Fuel);
}

/// A pair admits only what both admit, on every question the trait carries.
#[test]
fn a_pair_admits_only_what_both_admit() {
    let pair = ChainPlugin {
        first: charged(),
        second: narrow(),
    };
    let cases = [
        fixed(0, Span::Eight),
        fixed(1024, Span::Eight),
        fixed(4096, Span::Eight),
        fixed(-1, Span::Eight),
        fixed(0, Span::Four),
    ];
    for touched in cases {
        let both = Guard::admits_access(&charged(), touched)
            && Guard::admits_access(&narrow(), touched);
        assert_eq!(Guard::admits_access(&pair, touched), both);

        let writable = Guard::admits_write(&charged(), touched)
            && Guard::admits_write(&narrow(), touched);
        assert_eq!(Guard::admits_write(&pair, touched), writable);
    }
}

/// Whichever half owns the question, the pair answers the refusal.
#[test]
fn a_pair_answers_the_refusal_of_either_half() {
    let pair = ChainPlugin {
        first: charged(),
        second: narrow(),
    };
    for refusal in [
        Refusal::Unmetered,
        Refusal::Depth,
        Refusal::Access,
        Refusal::Write,
    ] {
        let answered = Guard::refuse(
            &pair,
            Refused {
                site: Site { function: 1, pc: 2 },
                refusal,
            },
        );
        let error = answered.expect_err("a refusal must not admit");
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
    }
}

/// A question neither half owns is not turned into a refusal by the pair.
#[test]
fn a_pair_answers_nothing_for_a_question_neither_half_owns() {
    let pair = ChainPlugin {
        first: charged(),
        second: narrow(),
    };
    for refusal in [
        Refusal::Record,
        Refusal::Opcode,
        Refusal::Division,
        Refusal::Settled,
    ] {
        assert!(
            Guard::refuse(
                &pair,
                Refused {
                    site: Site { function: 1, pc: 2 },
                    refusal,
                },
            )
            .is_ok()
        );
    }
}

/// A pair that accumulates nothing settles whatever it is given.
#[test]
fn a_pair_settles_when_neither_half_added_anything_up() {
    let pair = ChainPlugin {
        first: charged(),
        second: narrow(),
    };
    assert!(Guard::settled(&pair, 0).is_ok());
    assert!(Guard::settled(&pair, u32::MAX).is_ok());
}
