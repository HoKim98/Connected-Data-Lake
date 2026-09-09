//! What the price of a body is asserted to be.
//!
//! These read the crate the way a compilation would: through the
//! [`Guard`] trait and through the options a caller names, never through
//! anything private. They price bodies; they never time one.

use ::clap::Parser;
use ::polyasm_format::{
    access::Span, executable::Opcode, limits::MAX_EXECUTABLE_FUNCTIONS,
};
use ::polytime_core::portable::site::Site;
use ::polytime_plugin_cost::{
    ChainPlugin, CostClass, CostOptions, CostPlugin, CostRefusal, Guard,
    Refusal, Refused, Stretch, Touched,
    options::{
        DEFAULT_ATOMIC_PRICE, DEFAULT_CALL_PRICE, DEFAULT_CONTROL_PRICE,
        DEFAULT_DIVISION_PRICE, DEFAULT_ENTRY_PRICE, DEFAULT_FLOAT_PRICE,
        DEFAULT_MEMORY_PRICE, DEFAULT_SCALAR_PRICE, DEFAULT_UNMETERED,
        DEFAULT_VECTOR_PRICE,
    },
};
use ::wasm_direct_core::primitive::Primitive;

fn tag(opcode: Opcode) -> u32 {
    u32::from(opcode.tag())
}

#[test]
fn every_class_is_priced_by_its_own_option() {
    let options = CostOptions::default();

    assert_eq!(options.price(CostClass::Scalar), DEFAULT_SCALAR_PRICE);
    assert_eq!(options.price(CostClass::Memory), DEFAULT_MEMORY_PRICE);
    assert_eq!(options.price(CostClass::Float), DEFAULT_FLOAT_PRICE);
    assert_eq!(options.price(CostClass::Division), DEFAULT_DIVISION_PRICE);
    assert_eq!(options.price(CostClass::Atomic), DEFAULT_ATOMIC_PRICE);
    assert_eq!(options.price(CostClass::Vector), DEFAULT_VECTOR_PRICE);
    assert_eq!(options.price(CostClass::Call), DEFAULT_CALL_PRICE);
    assert_eq!(options.price(CostClass::Control), DEFAULT_CONTROL_PRICE);
    assert_eq!(
        options.budget, None,
        "assembling this plugin prices a body and states no ceiling for it, \
         which is not the same claim as a ceiling nothing reaches",
    );
    assert_eq!(options.unmetered, DEFAULT_UNMETERED);
}

#[test]
fn an_opcode_is_priced_under_the_class_it_belongs_to() {
    assert_eq!(CostClass::of_opcode(Opcode::Xadd64), CostClass::Scalar);
    assert_eq!(CostClass::of_opcode(Opcode::Nop), CostClass::Scalar);
    assert_eq!(
        CostClass::of_opcode(Opcode::XLoad64LeO32),
        CostClass::Memory
    );
    assert_eq!(CostClass::of_opcode(Opcode::XStore8G32), CostClass::Memory);
    assert_eq!(
        CostClass::of_opcode(Opcode::PushFrameSave),
        CostClass::Memory
    );
    assert_eq!(
        CostClass::of_opcode(Opcode::PopFrameRestore),
        CostClass::Memory,
    );
    assert_eq!(CostClass::of_opcode(Opcode::Fadd64), CostClass::Float);
    assert_eq!(CostClass::of_opcode(Opcode::X64FromF64S), CostClass::Float);
    assert_eq!(CostClass::of_opcode(Opcode::XDiv32S), CostClass::Division);
    assert_eq!(CostClass::of_opcode(Opcode::XRem64U), CostClass::Division);
    assert_eq!(CostClass::of_opcode(Opcode::Fdiv64), CostClass::Division);
    assert_eq!(CostClass::of_opcode(Opcode::AtomicFence), CostClass::Atomic);
    assert_eq!(
        CostClass::of_opcode(Opcode::VectorAndX256),
        CostClass::Vector
    );
    assert_eq!(
        CostClass::of_opcode(Opcode::XExtractV32x4),
        CostClass::Vector,
    );
    assert_eq!(CostClass::of_opcode(Opcode::Call2), CostClass::Call);
    assert_eq!(
        CostClass::of_opcode(Opcode::CallIndirectHost),
        CostClass::Call,
    );
    assert_eq!(CostClass::of_opcode(Opcode::BrIf), CostClass::Control);
    assert_eq!(CostClass::of_opcode(Opcode::Trap), CostClass::Control);
}

#[test]
fn every_dedicated_runtime_opcode_is_priced_as_its_own_call() {
    assert_eq!(CostClass::of_opcode(Opcode::EpipeRunHost), CostClass::Call,);
    assert_eq!(
        CostClass::of_opcode(Opcode::RuntimeWorkRead),
        CostClass::Call,
    );
    assert_eq!(
        CostClass::of_opcode(Opcode::RuntimeWorkAbort),
        CostClass::Call,
    );
    assert_eq!(
        CostClass::of_opcode(Opcode::RuntimeWorkWake),
        CostClass::Call,
    );
    assert_eq!(
        CostClass::of_opcode(Opcode::RuntimeWorkWakeCurrent),
        CostClass::Call,
    );
}

#[test]
fn a_vector_memory_touch_is_priced_as_memory() {
    assert_eq!(
        CostClass::of_opcode(Opcode::VectorLoadX512),
        CostClass::Memory,
    );
    assert_eq!(CostClass::of_opcode(Opcode::VLoad128Z), CostClass::Memory);
}

#[test]
fn a_tag_the_spec_does_not_name_has_no_price() {
    assert_eq!(CostClass::of_tag(0), None);
    assert_eq!(CostClass::of_tag(u32::MAX), None);
    assert_eq!(
        CostClass::of_tag(tag(Opcode::Xadd64)),
        Some(CostClass::Scalar),
    );
}

#[test]
fn entering_a_record_charges_the_entry_price_and_clears_the_ledger() {
    let plugin = CostPlugin::default();

    assert!(plugin.admits_record(0));
    assert_eq!(plugin.spent(), DEFAULT_ENTRY_PRICE);
    assert!(plugin.admits_opcode(Opcode::XDiv64S));
    assert_eq!(plugin.spent(), DEFAULT_ENTRY_PRICE + DEFAULT_DIVISION_PRICE);

    assert!(plugin.admits_record(1));
    assert_eq!(plugin.record(), 1);
    assert_eq!(plugin.spent(), DEFAULT_ENTRY_PRICE);
}

#[test]
fn a_record_the_spec_cannot_name_is_refused_rather_than_priced() {
    let plugin = CostPlugin::default();
    let record = u32::try_from_usize(MAX_EXECUTABLE_FUNCTIONS)
        .expect("the spec's record ceiling has to be nameable as an ordinal");

    assert!(!plugin.admits_record(record));
    assert_eq!(plugin.spent(), 0);
    assert!(plugin.within_budget());
    assert_eq!(plugin.refusal(), Some(CostRefusal::Record(record)));
    assert!(
        plugin
            .refuse(Refused {
                site: Site {
                    function: record,
                    pc: 0,
                },
                refusal: Refusal::Record,
            })
            .is_err()
    );
}

#[test]
fn a_body_is_refused_once_it_has_spent_its_budget() {
    let options = CostOptions {
        budget: Some(DEFAULT_ENTRY_PRICE + DEFAULT_CALL_PRICE),
        ..Default::default()
    };
    let plugin = CostPlugin::new(options);

    assert!(plugin.admits_record(7));
    assert!(plugin.admits_opcode(Opcode::Call));
    assert!(plugin.within_budget());
    assert_eq!(plugin.refusal(), None);
    assert!(
        plugin
            .refuse(Refused {
                site: Site { function: 7, pc: 0 },
                refusal: Refusal::Opcode,
            })
            .is_ok()
    );

    assert!(!plugin.admits_opcode(Opcode::Nop));
    assert!(!plugin.within_budget());
    assert_eq!(
        plugin.refusal(),
        Some(CostRefusal::Budget(
            DEFAULT_ENTRY_PRICE + DEFAULT_CALL_PRICE + DEFAULT_SCALAR_PRICE,
        )),
    );
    assert!(
        plugin
            .refuse(Refused {
                site: Site { function: 7, pc: 4 },
                refusal: Refusal::Opcode,
            })
            .is_err()
    );
}

#[test]
fn an_access_is_priced_by_the_bytes_it_names() {
    let plugin = CostPlugin::default();
    let options = *plugin.options();

    plugin.reset();
    assert!(plugin.admits_access(Touched {
        offset: -64,
        stretch: Stretch::Fixed(Span::Eight),
        atomic: None,
    }));
    assert_eq!(plugin.spent(), options.access_byte_price * 8);

    plugin.reset();
    assert!(plugin.admits_access(Touched {
        offset: 1 << 20,
        stretch: Stretch::Fixed(Span::Eight),
        atomic: None,
    }));
    assert_eq!(
        plugin.spent(),
        options.access_byte_price * 8,
        "where a body reads is not what it pays for",
    );

    plugin.reset();
    assert!(plugin.admits_write(Touched {
        offset: 0,
        stretch: Stretch::Fixed(Span::Eight),
        atomic: None,
    }));
    assert_eq!(
        plugin.spent(),
        options.write_price + options.access_byte_price * 8,
    );
}

#[test]
fn a_call_is_priced_by_the_depth_it_would_reach() {
    let plugin = CostPlugin::default();
    let options = *plugin.options();

    plugin.reset();
    assert!(plugin.admits_depth(0));
    assert_eq!(plugin.spent(), 0);

    plugin.reset();
    assert!(plugin.admits_depth(3));
    assert_eq!(plugin.spent(), options.depth_price * 3);
}

#[test]
fn a_division_is_charged_whether_it_is_read_as_an_opcode_or_a_check() {
    let plugin = CostPlugin::default();

    plugin.reset();
    assert!(plugin.admits_division());
    let checked = plugin.spent();

    plugin.reset();
    assert!(plugin.admits_opcode(Opcode::XDiv32U));
    assert_eq!(plugin.spent(), checked);
    assert_eq!(checked, DEFAULT_DIVISION_PRICE);
}

#[test]
fn an_unmetered_turn_is_admitted_only_where_the_options_say_so() {
    let refusing = CostPlugin::default();
    assert!(!refusing.admits_unmetered(0));

    let admitting = CostPlugin::new(CostOptions {
        unmetered: true,
        ..Default::default()
    });
    assert!(admitting.admits_unmetered(0));
}

#[test]
fn a_body_is_priced_into_a_caller_owned_buffer() {
    let plugin = CostPlugin::default();
    let tags = [
        tag(Opcode::Xadd64),
        tag(Opcode::XLoad64LeO32),
        tag(Opcode::Fadd32),
        tag(Opcode::AtomicFence),
        tag(Opcode::Call1),
    ];
    let mut charges = [0; 8];

    let written = plugin
        .price_body(&tags, &mut charges)
        .expect("a body of named opcodes prices");

    assert_eq!(written, tags.len());
    assert_eq!(
        charges[..written],
        [
            DEFAULT_SCALAR_PRICE,
            DEFAULT_MEMORY_PRICE,
            DEFAULT_FLOAT_PRICE,
            DEFAULT_ATOMIC_PRICE,
            DEFAULT_CALL_PRICE,
        ],
    );
    assert_eq!(charges[written..], [0, 0, 0]);
    assert_eq!(plugin.spent(), charges[..written].iter().sum::<u64>());
}

#[test]
fn a_body_priced_into_too_small_a_buffer_is_an_error() {
    let plugin = CostPlugin::default();
    let tags = [tag(Opcode::Xadd64), tag(Opcode::Xadd32)];
    let mut charges = [0; 1];

    assert!(plugin.price_body(&tags, &mut charges).is_err());
    assert_eq!(plugin.spent(), 0);
}

#[test]
fn a_body_naming_an_unpriced_opcode_is_an_error() {
    let plugin = CostPlugin::default();
    let tags = [tag(Opcode::Xadd64), 0];
    let mut charges = [0; 2];

    assert!(plugin.price_body(&tags, &mut charges).is_err());
    assert_eq!(plugin.refusal(), Some(CostRefusal::Opcode(0)));
    assert_eq!(plugin.spent(), DEFAULT_SCALAR_PRICE);
}

#[test]
fn a_price_saturates_rather_than_wrapping_back_under_budget() {
    let plugin = CostPlugin::new(CostOptions {
        access_byte_price: u64::MAX,
        budget: Some(u64::MAX - 1),
        ..Default::default()
    });

    assert!(!plugin.admits_access(Touched {
        offset: 0,
        stretch: Stretch::Fixed(Span::SixtyFour),
        atomic: None,
    }));
    assert_eq!(plugin.spent(), u64::MAX);
    assert!(!plugin.within_budget());
    assert_eq!(plugin.refusal(), Some(CostRefusal::Budget(u64::MAX)));
    assert!(
        plugin
            .refuse(Refused {
                site: Site { function: 0, pc: 0 },
                refusal: Refusal::Access,
            })
            .is_err()
    );
}

#[test]
fn chaining_with_the_core_no_op_decides_what_the_price_alone_decides() {
    let options = CostOptions {
        budget: Some(DEFAULT_ENTRY_PRICE),
        ..Default::default()
    };
    let chain = ChainPlugin {
        first: CostPlugin::new(options),
        second: (),
    };

    assert_eq!(chain.name(), ::polyasm_format::plugin::Role::Cost);
    assert!(chain.admits_record(0));
    assert!(!chain.admits_opcode(Opcode::Nop));
    assert!(
        chain
            .refuse(Refused {
                site: Site { function: 0, pc: 0 },
                refusal: Refusal::Opcode,
            })
            .is_err()
    );
}

#[test]
fn every_price_is_named_by_a_long_flag() {
    let options = CostOptions::try_parse_from([
        "cost",
        "--cost-entry=1",
        "--cost-scalar=2",
        "--cost-memory=3",
        "--cost-float=4",
        "--cost-division=5",
        "--cost-atomic=6",
        "--cost-vector=7",
        "--cost-call=8",
        "--cost-control=9",
        "--cost-access-byte=10",
        "--cost-write=11",
        "--cost-depth=12",
        "--cost-budget=13",
        "--cost-unmetered=true",
    ])
    .expect("every price parses from its own flag");

    assert_eq!(options.entry_price, 1);
    assert_eq!(options.scalar_price, 2);
    assert_eq!(options.memory_price, 3);
    assert_eq!(options.float_price, 4);
    assert_eq!(options.division_price, 5);
    assert_eq!(options.atomic_price, 6);
    assert_eq!(options.vector_price, 7);
    assert_eq!(options.call_price, 8);
    assert_eq!(options.control_price, 9);
    assert_eq!(options.access_byte_price, 10);
    assert_eq!(options.write_price, 11);
    assert_eq!(options.depth_price, 12);
    assert_eq!(options.budget, Some(13));
    assert!(options.unmetered);
}

#[test]
fn a_price_is_named_by_the_environment_or_falls_back_to_its_default() {
    let variable = "POLYTIME_COST_BUDGET";

    unsafe { ::std::env::set_var(variable, "77") };
    let named = CostOptions::try_parse_from(["cost"])
        .expect("a price the environment names parses");
    assert_eq!(named.budget, Some(77));

    unsafe { ::std::env::remove_var(variable) };
    let unnamed = CostOptions::try_parse_from(["cost"])
        .expect("a price nothing names falls back to its default");
    assert_eq!(unnamed, CostOptions::default());
}

#[test]
fn packet_and_private_operations_enforce_the_configured_budget() {
    let plugin = CostPlugin::new(CostOptions {
        entry_price: 0,
        scalar_price: 3,
        memory_price: 7,
        budget: Some(34),
        ..CostOptions::default()
    });
    assert!(plugin.admits_record(0));
    for opcode in [
        Opcode::PacketDataStart,
        Opcode::PacketDataLoad16BeAbs,
        Opcode::Bswap16,
        Opcode::XSpill64,
        Opcode::XRestore64,
        Opcode::PacketDataRange,
    ] {
        assert!(plugin.admits_opcode(opcode));
    }
    assert_eq!(plugin.spent(), 34);
    assert!(!plugin.admits_opcode(Opcode::PacketDataEnd));
    assert_eq!(plugin.spent(), 41);
    assert_eq!(plugin.refusal(), Some(CostRefusal::Budget(41)));
}
