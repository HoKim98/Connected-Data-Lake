//! Which accesses the bounds check lets through without a test.
//!
//! Every check is read through `Guard::`. A check is generic over the
//! IR because it never looks at one, so no call site here fixes `Ir`, and
//! with more than one type implementing `Program` method resolution cannot
//! fix it either. Naming the empty program says the answer does not depend on
//! the program, which is exactly what each of these tests is asserting.

use ::clap::Parser;
use ::polyasm_format::{access::Span, executable::Opcode, register::Register};
use ::polytime_core::{
    geometry::{guest_address_bytes, stack_base, stack_bytes},
    plugin::{ChainPlugin, Counted, Guard, Refusal, Refused, Stretch, Touched},
    portable::site::Site,
};
use ::polytime_plugin_bounds::BoundsPlugin;
use ::wasm_direct_core::{error::ErrorKind, primitive::BigPrimitive};

/// A geometry small enough that both edges are reachable in a test.
fn narrow() -> BoundsPlugin {
    BoundsPlugin {
        linear_bytes: 4096,
        stack_base: 1 << 20,
        stack_bytes: 256,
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

/// One run whose width arrives in a register and is therefore not static.
fn run(offset: i64) -> Touched {
    Touched {
        offset,
        stretch: Stretch::Run(Counted {
            base: Register::R1,
            count: Register::R2,
        }),
        atomic: None,
    }
}

/// The declared defaults and the hand-written ones cannot drift apart.
///
/// There is no `Default`: a window's length is the one figure this guard
/// cannot pick for a caller, so the hand-written geometry is the one `over`
/// builds and the declared one is what the parser fills the rest of it in
/// with.
#[test]
fn the_default_geometry_is_the_declared_one() {
    let declared = BoundsPlugin::parse_from([
        "polytime-plugin-bounds",
        "--bounds-linear-bytes",
        "4096",
    ]);
    assert_eq!(BoundsPlugin::over(4096), declared);
}

/// The default geometry is the one the rest of the project already agreed on.
#[test]
fn the_default_geometry_is_the_projects_own() {
    let bounds = BoundsPlugin::over(4096);
    assert_eq!(
        bounds.stack_base,
        stack_base().unwrap_or_else(guest_address_bytes)
    );
    assert_eq!(bounds.stack_bytes, stack_bytes().map_or(0, u64::from_usize));
    assert!(bounds.tested);
}

/// A cell wholly inside the linear window needs no test.
#[test]
fn a_cell_inside_the_linear_window_is_admitted() {
    let bounds = narrow();
    assert!(Guard::admits_access(&bounds, fixed(0, Span::One)));
    assert!(Guard::admits_access(&bounds, fixed(0, Span::Eight)));
    assert!(Guard::admits_access(&bounds, fixed(4088, Span::Eight)));
}

/// A cell whose last byte is past the window's end must carry a test.
#[test]
fn a_cell_straddling_the_linear_end_is_refused() {
    let bounds = narrow();
    assert!(!Guard::admits_access(&bounds, fixed(4092, Span::Eight)));
    assert!(!Guard::admits_access(&bounds, fixed(4096, Span::One)));
    assert!(!Guard::admits_access(&bounds, fixed(i64::MAX, Span::Eight)));
}

/// An address the check cannot place is never admitted bare.
#[test]
fn a_negative_offset_is_refused() {
    let bounds = narrow();
    assert!(!Guard::admits_access(&bounds, fixed(-1, Span::One)));
    assert!(!Guard::admits_access(&bounds, fixed(i64::MIN, Span::Eight)));
}

/// The private stack is the second window, with the same two edges.
#[test]
fn a_cell_inside_the_stack_window_is_admitted() {
    let bounds = narrow();
    let base = 1_i64 << 20;
    assert!(Guard::admits_access(&bounds, fixed(base, Span::Eight)));
    assert!(Guard::admits_access(
        &bounds,
        fixed(base + 248, Span::Eight)
    ));
    assert!(!Guard::admits_access(
        &bounds,
        fixed(base + 252, Span::Eight)
    ));
    assert!(!Guard::admits_access(&bounds, fixed(base + 256, Span::One)));
    assert!(!Guard::admits_access(&bounds, fixed(base - 1, Span::One)));
}

/// The space between the two windows belongs to neither.
#[test]
fn a_cell_between_the_windows_is_refused() {
    let bounds = narrow();
    assert!(!Guard::admits_access(&bounds, fixed(4096, Span::Eight)));
    assert!(!Guard::admits_access(
        &bounds,
        fixed((1 << 20) - 8, Span::Eight)
    ));
}

/// A test can only be built at a width a ceiling exists for.
#[test]
fn only_a_testable_width_is_admitted() {
    let bounds = narrow();
    for span in [
        Span::One,
        Span::Two,
        Span::Four,
        Span::Eight,
        Span::Sixteen,
        Span::ThirtyTwo,
        Span::SixtyFour,
    ] {
        assert!(bounds.testable(u32::from(span.bytes())));
        assert!(Guard::admits_access(&bounds, fixed(0, span)));
    }
    for width in [0_u32, 3, 5, 7, 12, 128, u32::MAX] {
        assert!(!bounds.testable(width));
    }
}

/// A narrower ceiling refuses the widths above it.
#[test]
fn the_widest_testable_access_is_a_named_choice() {
    let bounds = BoundsPlugin {
        max_access_bytes: 8,
        ..narrow()
    };
    assert!(Guard::admits_access(&bounds, fixed(0, Span::Eight)));
    assert!(!Guard::admits_access(&bounds, fixed(0, Span::Sixteen)));
}

/// A build that emits no test has nothing left to refuse.
#[test]
fn an_untested_geometry_admits_everything() {
    let bounds = BoundsPlugin {
        tested: false,
        ..narrow()
    };
    assert!(Guard::admits_access(&bounds, fixed(-1, Span::One)));
    assert!(Guard::admits_access(&bounds, run(i64::MAX)));
    assert!(Guard::admits_write(&bounds, fixed(0, Span::Eight)));
}

/// With no read-only span named, every placeable store may write.
#[test]
fn a_store_is_admitted_where_nothing_is_read_only() {
    let bounds = narrow();
    assert_eq!(bounds.read_only_bytes, 0);
    assert!(Guard::admits_write(&bounds, fixed(0, Span::Eight)));
    assert!(Guard::admits_write(&bounds, fixed(4088, Span::Eight)));
}

/// A store reaching the read-only span is refused; a load there is not.
#[test]
fn a_store_into_the_read_only_span_is_refused() {
    let bounds = BoundsPlugin {
        read_only_bytes: 1024,
        ..narrow()
    };
    assert!(!Guard::admits_write(&bounds, fixed(0, Span::One)));
    assert!(!Guard::admits_write(&bounds, fixed(1023, Span::One)));
    assert!(Guard::admits_write(&bounds, fixed(1024, Span::Eight)));
    assert!(Guard::admits_access(&bounds, fixed(0, Span::One)));
    assert!(Guard::admits_access(&bounds, fixed(1023, Span::One)));
}

/// A store at an address the check cannot place is refused as well.
#[test]
fn an_unplaceable_store_is_refused() {
    let bounds = BoundsPlugin {
        read_only_bytes: 1024,
        ..narrow()
    };
    assert!(!Guard::admits_write(&bounds, fixed(-1, Span::One)));
    assert!(!Guard::admits_write(&bounds, run(0)));
}

/// The addressing suites are read out of the PolyASM registry, not restated.
#[test]
fn only_the_addressing_suites_carry_an_address() {
    let bounds = narrow();
    for opcode in [
        Opcode::XLoad32LeO32,
        Opcode::XStore64LeO32,
        Opcode::XLoad8U32Z,
        Opcode::XStore8Z,
        Opcode::XLoad64LeG32,
        Opcode::XStore32LeG32Bne,
        Opcode::VectorLoadX128,
    ] {
        assert!(bounds.addresses(opcode));
    }
    for opcode in [Opcode::Nop, Opcode::Ret, Opcode::Call, Opcode::Jump] {
        assert!(!bounds.addresses(opcode));
    }
}

/// A body asks once and reads the refusals out of its own slice.
#[test]
fn refused_accesses_answers_the_indices_it_wrote() {
    let bounds = narrow();
    let accesses = [
        fixed(0, Span::Eight),
        fixed(4096, Span::Eight),
        fixed(16, Span::Four),
        fixed(-1, Span::One),
        run(0),
    ];
    let mut refused = [0_usize; 8];
    let written = bounds.refused_accesses(&accesses, &mut refused);
    assert_eq!(written, 3);
    assert_eq!(&refused[..written], &[1, 3, 4]);
}

/// The caller's slice is the bound on the answer, so nothing overruns it.
#[test]
fn refused_accesses_stops_at_the_end_of_the_answer() {
    let bounds = narrow();
    let accesses = [
        fixed(-1, Span::One),
        fixed(-2, Span::One),
        fixed(-3, Span::One),
    ];
    let mut refused = [0_usize; 1];
    assert_eq!(bounds.refused_accesses(&accesses, &mut refused), 1);
    assert_eq!(refused, [0]);
}

/// Nothing is refused when every cell is already inside a window.
#[test]
fn refused_accesses_answers_nothing_when_the_windows_hold() {
    let accesses = [
        fixed(0, Span::One),
        fixed(8, Span::Eight),
        fixed(4088, Span::Eight),
    ];
    let mut refused = [0_usize; 4];
    assert_eq!(narrow().refused_accesses(&accesses, &mut refused), 0);
}

/// Nothing about a window reads a charge, an opcode or a record.
#[test]
fn the_windows_decide_nothing_else() {
    let bounds = narrow();
    assert!(Guard::admits_record(&bounds, 0));
    assert!(Guard::admits_record(&bounds, u32::MAX));
    assert!(Guard::admits_opcode(&bounds, Opcode::Nop));
    assert!(Guard::admits_opcode(&bounds, Opcode::MemoryCopy64));
    assert!(Guard::admits_unmetered(&bounds, 0));
    assert!(Guard::admits_depth(&bounds, u32::MAX));
    assert!(Guard::admits_division(&bounds));
}

/// Nothing here accumulates, so a body that ends settles admitted.
#[test]
fn a_body_settles_because_nothing_was_added_up() {
    assert!(Guard::settled(&narrow(), 0).is_ok());
    assert!(Guard::settled(&narrow(), u32::MAX).is_ok());
}

/// A counted run has no static width and therefore carries a runtime test.
#[test]
fn the_unnamable_access_is_refused() {
    let bounds = narrow();
    assert!(!Guard::admits_access(&bounds, run(0)));
    assert!(!Guard::admits_write(&bounds, run(0)));
}

/// A refusal of one of this check's own questions is an error.
#[test]
fn a_refusal_of_this_checks_own_question_is_an_error() {
    for refusal in [Refusal::Access, Refusal::Write] {
        let answered = Guard::refuse(
            &narrow(),
            Refused {
                site: Site {
                    function: 2,
                    pc: 11,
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
        Refusal::Unmetered,
        Refusal::Depth,
        Refusal::Division,
        Refusal::Settled,
    ] {
        assert!(
            Guard::refuse(
                &narrow(),
                Refused {
                    site: Site {
                        function: 2,
                        pc: 11,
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
        Guard::name(&narrow()),
        ::polyasm_format::plugin::Role::Bounds
    );
}

/// A pair reads as one check and the windows still decide the windows.
#[test]
fn a_pair_carries_the_windows_through() {
    let chained = ChainPlugin {
        first: narrow(),
        second: (),
    };
    assert!(Guard::admits_access(&chained, fixed(0, Span::Eight)));
    assert!(!Guard::admits_access(&chained, fixed(-1, Span::Eight)));
    assert_eq!(
        Guard::name(&chained),
        ::polyasm_format::plugin::Role::Bounds
    );

    let other_way = ChainPlugin {
        first: (),
        second: narrow(),
    };
    assert!(Guard::admits_access(&other_way, fixed(0, Span::Eight)));
    assert!(!Guard::admits_access(&other_way, fixed(-1, Span::Eight)));
    assert_eq!(
        Guard::name(&other_way),
        ::polyasm_format::plugin::Role::Noop
    );
}

/// Two geometries in a pair admit only what both windows hold.
#[test]
fn a_pair_of_geometries_admits_the_narrower_window() {
    let wide = narrow();
    let narrower = BoundsPlugin {
        linear_bytes: 64,
        ..narrow()
    };
    let chained = ChainPlugin {
        first: wide,
        second: narrower,
    };
    assert!(Guard::admits_access(&chained, fixed(0, Span::Eight)));
    assert!(!Guard::admits_access(&chained, fixed(128, Span::Eight)));
}
