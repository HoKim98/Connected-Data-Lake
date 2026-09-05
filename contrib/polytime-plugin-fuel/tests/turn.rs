//! What the fuel check admits and what it refuses.
//!
//! Every check is read through `Guard::`. A check is generic over the
//! IR because it never looks at one, so no call site here fixes `Ir`, and
//! with more than one type implementing `Program` method resolution cannot
//! fix it either. Naming the empty program says the answer does not depend on
//! the program, which is exactly what each of these tests is asserting.

use ::clap::Parser;
use ::polyasm_format::{access::Span, executable::Opcode};
use ::polytime_core::{
    plugin::{ChainPlugin, Guard, Refusal, Refused, Stretch, Touched},
    portable::site::Site,
};
use ::polytime_plugin_fuel::FuelPlugin;
use ::wasm_direct_core::error::ErrorKind;

/// The turn a build asks for when it names nothing.
fn unnamed() -> FuelPlugin {
    FuelPlugin::default()
}

/// The turn a build asks for when it wants a body charged.
fn charged() -> FuelPlugin {
    FuelPlugin {
        metered: true,
        ..FuelPlugin::default()
    }
}

/// The declared defaults and the hand-written ones cannot drift apart.
#[test]
fn the_default_turn_is_the_declared_one() {
    let declared = FuelPlugin::parse_from(["polytime-plugin-fuel"]);
    assert_eq!(FuelPlugin::default(), declared);
}

/// A build that named no charge lets every body run unmetered.
#[test]
fn an_unnamed_turn_admits_an_unmetered_body() {
    assert!(Guard::admits_unmetered(&unnamed(), 0));
}

/// A build that named a charge refuses to let a body run without one.
#[test]
fn a_charged_turn_refuses_an_unmetered_body() {
    assert!(!Guard::admits_unmetered(&charged(), 0));
}

/// Nothing about the charge reads an opcode, an address or a width.
#[test]
fn the_charge_decides_nothing_else() {
    let fuel = charged();
    assert!(Guard::admits_record(&fuel, 0));
    assert!(Guard::admits_record(&fuel, u32::MAX));
    assert!(Guard::admits_opcode(&fuel, Opcode::Nop));
    assert!(Guard::admits_opcode(&fuel, Opcode::MemoryCopy64));
    assert!(Guard::admits_access(
        &fuel,
        Touched {
            offset: -1,
            stretch: Stretch::Fixed(Span::One),
            atomic: None,
        }
    ));
    assert!(Guard::admits_access(
        &fuel,
        Touched {
            offset: 0,
            stretch: Stretch::Fixed(Span::SixtyFour),
            atomic: None,
        }
    ));
    assert!(Guard::admits_write(
        &fuel,
        Touched {
            offset: -1,
            stretch: Stretch::Fixed(Span::One),
            atomic: None,
        }
    ));
    assert!(Guard::admits_division(&fuel));
}

/// A turn accumulates nothing, so a body that ends settles admitted.
#[test]
fn a_body_settles_because_nothing_was_added_up() {
    assert!(Guard::settled(&charged(), 0).is_ok());
    assert!(Guard::settled(&charged(), u32::MAX).is_ok());
}

/// The charge is a decision about the image, so no record narrows it.
#[test]
fn the_charge_names_no_record() {
    assert!(!Guard::admits_unmetered(&charged(), 0));
    assert!(Guard::settled(&charged(), 0).is_ok());
    assert!(Guard::admits_record(&charged(), 0));
    assert!(Guard::admits_record(&charged(), u32::MAX));
}

/// Every depth below the limit is the same turn, and the limit is not.
#[test]
fn a_turn_ends_at_its_depth_limit() {
    let fuel = FuelPlugin {
        turn_depth_limit: Some(4),
        ..unnamed()
    };
    assert!(Guard::admits_depth(&fuel, 0));
    assert!(Guard::admits_depth(&fuel, 3));
    assert!(!Guard::admits_depth(&fuel, 4));
    assert!(!Guard::admits_depth(&fuel, u32::MAX));
}

/// No limit named admits every depth, the widest one included.
#[test]
fn an_unnamed_depth_limit_admits_every_reachable_depth() {
    let fuel = unnamed();
    assert!(Guard::admits_depth(&fuel, 0));
    assert!(Guard::admits_depth(&fuel, u32::MAX - 1));
    assert!(Guard::admits_depth(&fuel, u32::MAX));
}

/// A body asks once and reads the refusals out of its own slice.
#[test]
fn refused_depths_answers_the_indices_it_wrote() {
    let fuel = FuelPlugin {
        turn_depth_limit: Some(2),
        ..unnamed()
    };
    let depths = [0_u32, 5, 1, 2, 9];
    let mut refused = [0_usize; 8];
    let written = fuel.refused_depths(&depths, &mut refused);
    assert_eq!(written, 3);
    assert_eq!(&refused[..written], &[1, 3, 4]);
}

/// The caller's slice is the bound on the answer, so nothing overruns it.
#[test]
fn refused_depths_stops_at_the_end_of_the_answer() {
    let fuel = FuelPlugin {
        turn_depth_limit: Some(1),
        ..unnamed()
    };
    let depths = [7_u32, 8, 9, 10];
    let mut refused = [0_usize; 2];
    let written = fuel.refused_depths(&depths, &mut refused);
    assert_eq!(written, 2);
    assert_eq!(refused, [0, 1]);
}

/// Nothing is refused when every depth is inside the turn.
#[test]
fn refused_depths_answers_nothing_when_the_turn_holds() {
    let depths = [0_u32, 1, 2];
    let mut refused = [0_usize; 4];
    assert_eq!(unnamed().refused_depths(&depths, &mut refused), 0);
}

/// An opened body never reaches a charge of its own, so metering refuses it.
#[test]
fn a_charged_body_is_not_opened_into_its_caller() {
    assert!(unnamed().admits_inline());
    assert!(!charged().admits_inline());
    assert!(
        FuelPlugin {
            metered: true,
            inline_metered: true,
            ..unnamed()
        }
        .admits_inline()
    );
}

/// A refusal of one of this check's own questions is an error.
#[test]
fn a_refusal_of_this_checks_own_question_is_an_error() {
    for refusal in [Refusal::Unmetered, Refusal::Depth, Refusal::Steps] {
        let answered = Guard::refuse(
            &charged(),
            Refused {
                site: Site {
                    function: 3,
                    pc: 17,
                },
                refusal,
            },
        );
        let error = answered.expect_err("a refusal must not admit");
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
    }
}

/// A refusal some other check made is not answered here.
#[test]
fn a_refusal_of_another_checks_question_is_not_answered_here() {
    for refusal in [
        Refusal::Record,
        Refusal::Opcode,
        Refusal::Access,
        Refusal::Write,
        Refusal::Division,
        Refusal::Settled,
    ] {
        assert!(
            Guard::refuse(
                &charged(),
                Refused {
                    site: Site {
                        function: 3,
                        pc: 17,
                    },
                    refusal,
                },
            )
            .is_ok()
        );
    }
}

/// The check says its own name so a refusal can say which one refused.
#[test]
fn the_check_names_itself() {
    assert_eq!(
        Guard::name(&unnamed()),
        ::polyasm_format::plugin::Role::Fuel
    );
}

/// A pair reads as one check and the charge still decides the charge.
#[test]
fn a_pair_carries_the_charge_through() {
    let chained = ChainPlugin {
        first: charged(),
        second: (),
    };
    assert!(!Guard::admits_unmetered(&chained, 0));
    assert_eq!(Guard::name(&chained), ::polyasm_format::plugin::Role::Fuel);

    let other_way = ChainPlugin {
        first: (),
        second: charged(),
    };
    assert!(!Guard::admits_unmetered(&other_way, 0));
    assert_eq!(
        Guard::name(&other_way),
        ::polyasm_format::plugin::Role::Noop
    );
}

/// Two turns in a pair admit only what both admit.
#[test]
fn a_pair_of_turns_admits_the_narrower_depth() {
    let wide = FuelPlugin {
        turn_depth_limit: Some(9),
        ..unnamed()
    };
    let narrow = FuelPlugin {
        turn_depth_limit: Some(3),
        ..unnamed()
    };
    let chained = ChainPlugin {
        first: wide,
        second: narrow,
    };
    assert!(Guard::admits_depth(&chained, 2));
    assert!(!Guard::admits_depth(&chained, 3));
    assert!(!Guard::admits_depth(&chained, 8));
}
