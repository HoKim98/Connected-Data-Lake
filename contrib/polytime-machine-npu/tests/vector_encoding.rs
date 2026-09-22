use polytime_machine_npu::arch::furiosa::rngd::vector::{
    FxpAddMode, FxpClusterSources, FxpLeftShiftMode, FxpMulMode,
    FxpRightShiftMode, FxpRoute, Predicate, PredicateTarget,
};

#[test]
fn vector_route_sources_feed_main_execution_mask() {
    use polytime_machine_npu::arch::furiosa::rngd::{
        tuc,
        vector::{RouteSource, RouteSources},
    };
    let mut map = [0; 0x528];
    let mut sources = RouteSources {
        ve_data_io: RouteSource::FromVau,
        gacc_out: RouteSource::FromDataPath,
        reduce_unit: RouteSource::Null,
        arith_unit: RouteSource::FromDataPath,
    };
    // Original formatter decodes this as VAU, data path, null, data path.
    assert_eq!(sources.encode(), [0x15, 0x10]);
    map[0x160..0x162].copy_from_slice(&sources.encode());
    assert_eq!(tuc::main_subunit_bitmap(&map).unwrap(), 8);
    sources.ve_data_io = RouteSource::Null;
    map[0x160..0x162].copy_from_slice(&sources.encode());
    // The other three inputs do not independently enable the vector path.
    assert_eq!(tuc::main_subunit_bitmap(&map).unwrap(), 0);
}

#[test]
fn fixed_point_shift_modes_preserve_predicates() {
    for (mode, code) in [
        (FxpLeftShiftMode::Wrapping, 2),
        (FxpLeftShiftMode::Saturating, 1),
    ] {
        let mut word = 0xa987654321f3e4ff_u64.to_le_bytes();
        mode.apply(&mut word);
        assert_eq!(u64::from_le_bytes(word), 0xa987654321f3e4f0 | code);
    }
    for (mode, code) in [
        (FxpRightShiftMode::Arithmetic, 2),
        (FxpRightShiftMode::ArithmeticRounded, 1),
        (FxpRightShiftMode::Logical, 3),
    ] {
        let mut word = 0xa987654321f3e4ff_u64.to_le_bytes();
        mode.apply(&mut word);
        assert_eq!(u64::from_le_bytes(word), 0xa987654321f3e4f0 | code);
    }
}

#[test]
fn fixed_point_multiply_modes_preserve_predicates() {
    for (mode, code) in [(FxpMulMode::FixedPoint, 1), (FxpMulMode::Integer, 2)]
    {
        let mut word = 0xa987654321f3e4ff_u64.to_le_bytes();
        mode.apply(&mut word);
        assert_eq!(u64::from_le_bytes(word), 0xa987654321f3e4f0 | code);
    }
}

#[test]
fn fixed_point_add_modes_preserve_predicates() {
    for (mode, code) in [
        (FxpAddMode::Add, 1),
        (FxpAddMode::SaturatingAdd, 2),
        (FxpAddMode::Subtract, 3),
        (FxpAddMode::SaturatingSubtract, 4),
    ] {
        let mut word = 0xa987654321f3e4ff_u64.to_le_bytes();
        mode.apply(&mut word);
        assert_eq!(u64::from_le_bytes(word), 0xa987654321f3e4f0 | code);
    }
}

#[test]
fn fixed_point_cluster_sources_preserve_reserved_bits() {
    let mut bytes = [0xff; 3];
    FxpClusterSources {
        add: FxpRoute::ToAdd,
        lshift: FxpRoute::ToLshift,
        mul: FxpRoute::ToMul,
        rshift: FxpRoute::ToRshift,
        cluster_io: FxpRoute::ToClusterIo,
    }
    .apply(&mut bytes);
    assert_eq!(bytes, [0xa9, 0xcb, 0xfd]);
    FxpClusterSources {
        add: FxpRoute::Hang,
        lshift: FxpRoute::Hang,
        mul: FxpRoute::Hang,
        rshift: FxpRoute::Hang,
        cluster_io: FxpRoute::Hang,
    }
    .apply(&mut bytes);
    assert_eq!(bytes, [0x88, 0x88, 0xf8]);
}

#[test]
fn vector_predicates_preserve_unrelated_mode_bits() {
    let mut word = [255; 8];
    for (target, comparison, execution_id, execution_id_mask) in [
        (PredicateTarget::Register0, 0, 1, 2),
        (PredicateTarget::Register1, 1, 3, 4),
        (PredicateTarget::Register2, 2, 5, 6),
        (PredicateTarget::RhsOrRegisterFile, 3, 7, 8),
        (PredicateTarget::Accumulator, 0, 9, 10),
    ] {
        Predicate {
            comparison,
            execution_id,
            execution_id_mask,
        }
        .apply(target, &mut word)
        .unwrap();
    }
    // Independent C bitfield oracle: mode bits and reserved gaps stay set.
    assert_eq!(word, [255, 0xe4, 0xf3, 0x21, 0x43, 0x65, 0x87, 0xa9]);
}

#[test]
fn invalid_vector_predicate_leaves_word_unchanged() {
    for predicate in [
        Predicate {
            comparison: 4,
            execution_id: 0,
            execution_id_mask: 0,
        },
        Predicate {
            comparison: 0,
            execution_id: 16,
            execution_id_mask: 0,
        },
        Predicate {
            comparison: 0,
            execution_id: 0,
            execution_id_mask: 16,
        },
    ] {
        let original = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let mut word = original;
        assert!(
            predicate
                .apply(PredicateTarget::Register1, &mut word)
                .is_err()
        );
        assert_eq!(word, original);
    }
}

#[test]
fn arithmetic_defaults_match_independent_initializer_output() {
    use polytime_machine_npu::arch::furiosa::rngd::vector::arithmetic_defaults;
    let hex: String = include_str!("reference/rngd-vector-default.hex")
        .split_whitespace()
        .collect();
    let expected: Vec<u8> = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
        })
        .collect();
    assert_eq!(arithmetic_defaults().as_slice(), expected);
}

#[test]
fn cast_compaction_matches_original_route_builder_fields() {
    use polytime_machine_npu::arch::furiosa::rngd::vector::{
        CastCompaction, CastTarget::*,
    };
    // Independent full-builder fixtures cover these target/count pairs.
    for (target, count, bytes) in [
        (Nop, 0, [0x00, 0]),
        (Int4, 0, [0x01, 0]),
        (Int8, 15, [0xf2, 0]),
        (Int16, 1, [0x13, 0]),
        (Float8e4m3, 0, [0x04, 0]),
        (Float8e5m2, 15, [0xf5, 0]),
        (Bfloat16, 1, [0x16, 0]),
        (Float16, 15, [0xf7, 0]),
    ] {
        assert_eq!(CastCompaction { target, count }.encode().unwrap(), bytes);
    }
    for count in 16..=u8::MAX {
        assert!(
            CastCompaction {
                target: Int8,
                count
            }
            .encode()
            .is_err()
        );
    }
}
