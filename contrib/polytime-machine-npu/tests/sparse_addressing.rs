//! The pinned sparse addressing run must agree with an independent
//! recomputation of the iterator order, the unsigned additive index model and
//! the CSR/CSC structures the same matrix produces in both orientations.
//!
//! The Tensor DMA address adder zero-extends every stride word and every
//! index word into the 40-bit address, so a walk reaches its granules through
//! non-negative deltas and a word that sets bit 31 lands four gibibytes above
//! the uploaded window.
use polytime_machine_npu::arch::furiosa::rngd::addressing::{
    CompressedAxis, IteratorLoop, RESERVED_METADATA_OPCODE, address_delta,
    permutation_indices, reserved_opcode_dma, tensor_dma,
};

const ORDER: usize = 8;
const GRANULE: usize = 32;
/// Granule index where the uploaded vector lanes begin.
const VECTOR_GRANULE: usize = 0x0800 / GRANULE;
/// Granule index where the row-major matrix values begin.
const ROW_VALUE_GRANULE: usize = 0x0a00 / GRANULE;
/// Destination granules every pinned line reports, which is the whole slab
/// the probe compares.
const REPORTED: usize = 128;
/// Cases one complete sweep publishes.
const MODES: usize = 115;
/// Granule the axis 0 replay names on every iteration.
const REPLAY_GRANULE: i64 = 7;
/// Slots the zero-extension cases fill with a word below zero.
const WRAPPED_SLOTS: [usize; 2] = [1, 5];
/// Four gibibytes, the delta a word that sets bit 31 contributes.
const WRAP: u64 = 1 << 32;
/// Granule the descending cases place at the base.
const SUMMIT: i64 = 7;
const PERMUTATION: [u16; 8] = [5, 3, 7, 1, 6, 0, 4, 2];
const BLOCKS: [u16; 4] = [2, 0, 3, 1];
/// Granule order the full 32-slot table walks.
const FULL: [u16; 32] = [
    7, 12, 17, 22, 27, 0, 5, 10, 15, 20, 25, 30, 3, 8, 13, 18, 23, 28, 1, 6,
    11, 16, 21, 26, 31, 4, 9, 14, 19, 24, 29, 2,
];
/// Granule order the dual-opcode cases walk.
const DUAL: [u16; 8] = [0, 2, 4, 6, 1, 3, 5, 7];
/// Granule order a gather whose table names one granule four times walks.
const REPEATED_SOURCE: [u16; 8] = [3, 3, 3, 3, 5, 5, 5, 5];
/// Granule order a scatter whose table names one destination twice walks.
const REPEATED_DESTINATION: [u16; 8] = [0, 1, 0, 1, 2, 3, 2, 3];
/// Fingerprint a destination granule carries once it straddles two tagged
/// granules, which no uploaded granule matches.
const STRADDLED: i64 = -2;
/// Source granules three active indexers reach, fastest axis first.
const TRIPLE: [i64; 8] = [0, 1, 4, 5, 2, 3, 6, 7];
const DENSE: [[f32; ORDER]; ORDER] = [
    [1.0, 0.0, 0.0, 2.0, 0.0, 3.0, 0.0, 0.0],
    [0.0, 4.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 6.0],
    [7.0, 8.0, 9.0, 10.0, 0.0, 0.0, 0.0, 0.0],
    [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    [0.0, 0.0, 0.0, 0.0, 11.0, 0.0, 12.0, 0.0],
    [0.0, 0.0, 13.0, 0.0, 0.0, 14.0, 0.0, 15.0],
    [16.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 17.0],
];
const VALUES: [f32; ORDER] = [
    256.0, 512.0, 1024.0, 2048.0, 4096.0, 8192.0, 16384.0, 32768.0,
];

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-sparse.json"))
        .expect("pinned sparse addressing evidence")
}

/// Whether the pinned run establishes the contract. The placeholder evidence
/// reads false, and the assertions wait for a hardware run.
fn established() -> bool {
    evidence()["sparse_verified"].as_bool().unwrap_or(false)
}

fn recorded(case: &str) -> serde_json::Value {
    evidence()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|row| row["case"] == serde_json::json!(case))
        .unwrap_or_else(|| panic!("the run records {case}"))
        .clone()
}

fn observed(case: &str) -> Vec<i64> {
    recorded(case)["observed_granules"]
        .as_array()
        .expect("observed granules")
        .iter()
        .map(|value| value.as_i64().expect("granule fingerprint"))
        .collect()
}

/// The presence mask the probe compresses.
fn pattern() -> Vec<bool> {
    DENSE
        .iter()
        .flat_map(|row| row.iter().map(|value| *value != 0.0))
        .collect()
}

fn rows() -> CompressedAxis {
    CompressedAxis::compress_rows(ORDER, ORDER, &pattern()).expect("csr")
}

fn columns() -> CompressedAxis {
    CompressedAxis::compress_columns(ORDER, ORDER, &pattern()).expect("csc")
}

/// Storage position of one cell in row-major order, which is the granule the
/// uploaded value block holds and the first match any fingerprint reports.
fn value_granule(row: usize, column: usize) -> i64 {
    let mut position = 0;
    for (index, cells) in DENSE.iter().enumerate() {
        for (cell, value) in cells.iter().enumerate() {
            if *value == 0.0 {
                continue;
            }
            if index == row && cell == column {
                return i64::try_from(ROW_VALUE_GRANULE + position)
                    .expect("value granule");
            }
            position += 1;
        }
    }
    -1
}

/// A destination signature with the named granules filled and the rest left
/// at the zeroed fill the probe uploads.
fn slab(filled: &[(usize, i64)]) -> Vec<i64> {
    let mut signature = vec![-1_i64; REPORTED];
    for (position, granule) in filled {
        signature[*position] = *granule;
    }
    signature
}

/// The sparse matrix-vector product this test recomputes on its own.
fn product() -> [f32; ORDER] {
    let mut result = [0.0; ORDER];
    for (row, cells) in DENSE.iter().enumerate() {
        for (column, value) in cells.iter().enumerate() {
            result[row] += value * VALUES[column];
        }
    }
    result
}

#[test]
fn row_and_column_compression_describe_one_sparse_matrix() {
    let rows = rows();
    let columns = columns();
    assert_eq!(rows.entries(), 17);
    assert_eq!(columns.entries(), rows.entries());
    assert_eq!(rows.slices(), ORDER);
    assert_eq!(rows.slice(0).expect("row 0"), [0, 3, 5]);
    assert_eq!(rows.slice(4).expect("row 4"), [] as [u16; 0]);
    assert_eq!(rows.slice(7).expect("row 7"), [0, 7]);
    assert_eq!(columns.slice(0).expect("column 0"), [0, 3, 7]);
    assert_eq!(columns.slice(7).expect("column 7"), [2, 6, 7]);
    // Both orientations name exactly the same cells.
    let mut from_rows = Vec::new();
    for row in 0..ORDER {
        for column in rows.slice(row).expect("row") {
            from_rows.push((row, usize::from(*column)));
        }
    }
    let mut from_columns = Vec::new();
    for column in 0..ORDER {
        for row in columns.slice(column).expect("column") {
            from_columns.push((usize::from(*row), column));
        }
    }
    from_rows.sort_unstable();
    from_columns.sort_unstable();
    assert_eq!(from_rows, from_columns);
}

#[test]
fn index_words_bend_a_linear_walk_onto_the_granules_they_name() {
    let table = permutation_indices(&PERMUTATION, 32).expect("indices");
    // The table lowers the base by the deepest distance it reaches back, so
    // every index word stays non-negative and the adder sums bytes forward.
    assert_eq!(table.retreat(), 160);
    assert!(table.indices().iter().all(|index| *index >= 0));
    let tensor = 0xc010_9e00_00_u64;
    let base = table.base(tensor).expect("base");
    assert_eq!(base, tensor - 160);
    let walk = IteratorLoop::linear(8).expect("walk");
    for (step, target) in PERMUTATION.iter().enumerate() {
        let iteration = u64::try_from(step).expect("iteration");
        assert_eq!(
            base + walk.reached(iteration, 0, table.indices()).expect("reach"),
            tensor + u64::from(*target) * 32,
            "iteration {step} reaches the granule the index names"
        );
    }
    // A row walk reaches the vector lanes the row's columns name with its
    // base in place, since storage order rises along the row.
    let rows = rows();
    let columns = rows.slice(6).expect("row 6");
    let table = rows.walk_indices(6, 32).expect("row indices");
    assert_eq!(table.retreat(), 0);
    let walk = IteratorLoop::linear(3).expect("walk");
    for (step, column) in columns.iter().enumerate() {
        let iteration = u64::try_from(step).expect("iteration");
        assert_eq!(
            walk.reached(iteration, 0, table.indices()).expect("reach"),
            u64::from(*column) * 32
        );
    }
}

#[test]
fn the_address_adder_zero_extends_every_descriptor_word() {
    assert_eq!(address_delta(32), 32);
    assert_eq!(address_delta(0), 0);
    assert_eq!(address_delta(-32), WRAP - 32);
    // A walk that reaches back therefore retreats its base and carries
    // non-negative words.
    let descending =
        permutation_indices(&[7, 6, 5, 4, 3, 2, 1, 0], 32).expect("reversal");
    assert_eq!(descending.retreat(), 224);
    assert!(descending.indices().iter().all(|index| *index >= 0));
    let walk = IteratorLoop::linear(8).expect("walk");
    let granules: Vec<u64> = (0..8)
        .map(|step| {
            (walk.reached(step, 0, descending.indices()).expect("reach")
                - descending.retreat())
                / 32
        })
        .collect();
    assert_eq!(granules, [7, 6, 5, 4, 3, 2, 1, 0]);
    // A stride word below zero sends every later iteration above the window.
    let backwards = IteratorLoop::on_dimension(0, 8, -32).expect("walk");
    assert_eq!(backwards.offset(0).expect("offset"), 0);
    assert_eq!(backwards.offset(1).expect("offset"), WRAP - 32);
}

#[test]
fn axis_zero_carries_the_transfer_word_stride() {
    // The embedded `run_parallel_dma` writes `TDMA_WORD_SIZE` into both
    // first-axis strides on every transfer, and the encoder answers a value
    // for a descriptor that leaves the first-axis stride at zero.
    assert!(IteratorLoop::on_dimension(0, 8, 0).is_err());
    assert!(IteratorLoop::over_axes(&[(0, 8, 0)]).is_err());
    assert_eq!(
        IteratorLoop::on_dimension(4, 8, 0).expect("replay").strides[0],
        32
    );
    // A replay along axis 0 rides an index table that names one granule on
    // every iteration, which keeps the word stride in place.
    let table = permutation_indices(&[7; 8], 32).expect("replay table");
    assert_eq!(table.retreat(), 0);
    let walk = IteratorLoop::linear(8).expect("walk");
    for step in 0..8 {
        assert_eq!(
            walk.reached(step, 0, table.indices()).expect("reach"),
            u64::try_from(REPLAY_GRANULE * 32).expect("granule")
        );
    }
}

#[test]
fn every_iterator_indexer_dimension_answers_in_the_run() {
    if !established() {
        return;
    }
    for dimension in 0..ORDER {
        let dense = if dimension == 0 {
            slab(
                &(0..8)
                    .map(|n| (n, i64::try_from(n).expect("tag")))
                    .collect::<Vec<_>>(),
            )
        } else {
            slab(
                &(0..8)
                    .map(|n| {
                        (n, i64::try_from(n % 2 + 4 * (n / 2)).expect("tag"))
                    })
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            observed(&format!("dense-indexer-{dimension}")),
            dense,
            "indexer {dimension} keeps axis 0 fastest"
        );
        for family in [
            "gather-address",
            "gather-list",
            "scatter-address",
            "scatter-list",
        ] {
            let case = format!("{family}-{dimension}");
            assert_eq!(
                recorded(&case)["matches_model"].as_bool(),
                Some(true),
                "{case} matches its model"
            );
            assert_eq!(
                recorded(&case)["indirect_dimension"].as_u64(),
                u64::try_from(dimension).ok()
            );
        }
    }
}

#[test]
fn gather_and_scatter_reorder_the_granules_the_indices_name() {
    if !established() {
        return;
    }
    for dimension in 0..ORDER {
        let gather: Vec<(usize, i64)> = PERMUTATION
            .iter()
            .enumerate()
            .map(|(step, target)| (step, i64::from(*target)))
            .collect();
        let scatter: Vec<(usize, i64)> = PERMUTATION
            .iter()
            .enumerate()
            .map(|(step, target)| {
                (usize::from(*target), i64::try_from(step).expect("tag"))
            })
            .collect();
        let identity: Vec<(usize, i64)> = (0..8)
            .map(|step| (step, i64::try_from(step).expect("tag")))
            .collect();
        assert_eq!(
            observed(&format!("gather-address-{dimension}")),
            slab(&gather)
        );
        assert_eq!(
            observed(&format!("scatter-address-{dimension}")),
            slab(&scatter)
        );
        // List entries keep the loop addresses the pinned indirect run records.
        assert_eq!(
            observed(&format!("gather-list-{dimension}")),
            slab(&identity)
        );
        assert_eq!(
            observed(&format!("scatter-list-{dimension}")),
            slab(&identity)
        );
    }
}

#[test]
fn a_nested_walk_selects_its_index_by_the_named_coordinate() {
    if !established() {
        return;
    }
    for dimension in 0..ORDER {
        let filled: Vec<(usize, i64)> = (0..8)
            .map(|step| {
                let granule = if dimension == 0 {
                    i64::from(BLOCKS[step % 4])
                        + 4 * i64::try_from(step / 4).expect("block")
                } else {
                    i64::try_from(step % 2).expect("lane")
                        + 4 * i64::from(BLOCKS[step / 2])
                };
                (step, granule)
            })
            .collect();
        assert_eq!(
            observed(&format!("nested-gather-{dimension}")),
            slab(&filled),
            "dimension {dimension} reuses one index across the outer steps"
        );
    }
}

#[test]
fn csr_row_walks_gather_the_vector_lanes_the_columns_name() {
    if !established() {
        return;
    }
    let rows = rows();
    for row in 0..ORDER {
        let filled: Vec<(usize, i64)> = rows
            .slice(row)
            .expect("row")
            .iter()
            .enumerate()
            .map(|(step, column)| {
                (
                    step,
                    i64::try_from(VECTOR_GRANULE + usize::from(*column))
                        .expect("lane granule"),
                )
            })
            .collect();
        assert_eq!(
            observed(&format!("csr-row-{row}")),
            slab(&filled),
            "row {row} gathers its own lanes"
        );
    }
}

#[test]
fn csc_column_walks_scatter_into_the_row_slots_they_name() {
    if !established() {
        return;
    }
    let columns = columns();
    for column in 0..ORDER {
        let filled: Vec<(usize, i64)> = columns
            .slice(column)
            .expect("column")
            .iter()
            .map(|row| {
                (usize::from(*row), value_granule(usize::from(*row), column))
            })
            .collect();
        assert_eq!(
            observed(&format!("csc-column-{column}")),
            slab(&filled),
            "column {column} reaches the rows it stores"
        );
    }
}

#[test]
fn both_expansions_rebuild_the_same_matrix_in_transposed_order() {
    if !established() {
        return;
    }
    let mut row_major = Vec::new();
    let mut column_major = Vec::new();
    for row in 0..ORDER {
        for column in 0..ORDER {
            if DENSE[row][column] == 0.0 {
                continue;
            }
            let granule = value_granule(row, column);
            row_major.push((row * ORDER + column, granule));
            column_major.push((column * ORDER + row, granule));
        }
    }
    assert_eq!(observed("csr-expansion"), slab(&row_major));
    assert_eq!(observed("csc-expansion"), slab(&column_major));
}

#[test]
fn sparse_products_reproduce_the_recomputed_matrix_vector_result() {
    if !established() {
        return;
    }
    let model = product();
    for row in 0..ORDER {
        let case = recorded(&format!("product-row-{row}"));
        let result: Vec<f64> = case["observed"]
            .as_array()
            .expect("observed")
            .iter()
            .map(|value| value.as_f64().expect("result"))
            .collect();
        for (index, value) in result.iter().enumerate() {
            let expected = if index == row {
                f64::from(model[row])
            } else {
                0.0
            };
            assert_eq!(*value, expected, "row {row} result lane {index}");
        }
    }
    let whole = recorded("product-expanded");
    let result: Vec<f64> = whole["observed"]
        .as_array()
        .expect("observed")
        .iter()
        .map(|value| value.as_f64().expect("result"))
        .collect();
    let expected: Vec<f64> =
        model.iter().map(|value| f64::from(*value)).collect();
    assert_eq!(result, expected, "the expanded matrix reproduces the model");
}

#[test]
fn the_reserved_opcode_keeps_both_descriptor_walks() {
    let loops = tensor_dma(
        0xc010_9e00_00,
        IteratorLoop::linear(8).expect("source walk"),
        0xc010_9e20_00,
        IteratorLoop::on_dimension(0, 8, 64).expect("destination walk"),
    );
    let indices = permutation_indices(&DUAL, 32).expect("indices");
    let bytes = reserved_opcode_dma(
        loops,
        0,
        polytime_machine_npu::arch::furiosa::rngd::tuc::IndirectEntry::Address,
        *indices.indices(),
    )
    .expect("reserved-opcode descriptor");
    // The two-bit metadata opcode field enumerates 0 TensorLoop, 1
    // SourceIndirect and 2 DestinationIndirect, and the encoder places its
    // reserved fourth value over an otherwise complete indirect descriptor.
    assert_eq!(
        u64::from_le_bytes(bytes[..8].try_into().expect("metadata word")),
        RESERVED_METADATA_OPCODE
    );
    assert_eq!(RESERVED_METADATA_OPCODE, 3);
    // The host-side walk model stays the index model an address entry
    // carries: iteration i reaches source granule DUAL[i] and, on a doubled
    // destination stride, destination granule i + DUAL[i].
    let source = IteratorLoop::linear(8).expect("source walk");
    let destination =
        IteratorLoop::on_dimension(0, 8, 64).expect("destination walk");
    for (step, target) in DUAL.iter().enumerate() {
        let iteration = u64::try_from(step).expect("iteration");
        assert_eq!(
            source
                .reached(iteration, 0, indices.indices())
                .expect("source reach"),
            indices.retreat()
                + u64::try_from(i64::from(*target) * 32).expect("granule")
        );
        assert_eq!(
            destination
                .reached(iteration, 0, indices.indices())
                .expect("destination reach"),
            indices.retreat()
                + u64::try_from(
                    (i64::try_from(step).expect("step") + i64::from(*target))
                        * 32
                )
                .expect("granule")
        );
    }
}

#[test]
fn a_negative_stride_leaves_the_window_after_its_first_iteration() {
    if !established() {
        return;
    }
    // The adder zero-extends the stride word, so iteration 0 moves the
    // granule the base names and every later iteration lands four gibibytes
    // above the image and delivers the zeros that surround it.
    let first = slab(&[(0, SUMMIT)]);
    for dimension in 0..ORDER {
        assert_eq!(
            observed(&format!("descending-{dimension}")),
            first,
            "indexer {dimension} carries one iteration inside the window"
        );
    }
    // A reversal keeps the base at the lowest granule and reaches the rest
    // through the index table.
    let reversed: Vec<(usize, i64)> = (0..8)
        .map(|n| (n, SUMMIT - i64::try_from(n).expect("granule")))
        .collect();
    assert_eq!(observed("descending-indexed"), slab(&reversed));
}

#[test]
fn a_zero_stride_replays_one_granule_on_every_outer_indexer() {
    if !established() {
        return;
    }
    for dimension in 1..ORDER {
        let replayed: Vec<(usize, i64)> = (0..8).map(|n| (n, 0)).collect();
        assert_eq!(
            observed(&format!("replay-{dimension}")),
            slab(&replayed),
            "indexer {dimension} keeps one address across the walk"
        );
    }
    // Axis 0 carries the transfer word stride, so its replay rides an index
    // table that names one granule on every iteration.
    let named: Vec<(usize, i64)> =
        (0..8).map(|n| (n, REPLAY_GRANULE)).collect();
    assert_eq!(observed("replay-0"), slab(&named));
}

#[test]
fn three_active_indexers_carry_the_mixed_radix_flat_order() {
    if !established() {
        return;
    }
    let mixed: Vec<(usize, i64)> = TRIPLE
        .iter()
        .enumerate()
        .map(|(position, granule)| (position, *granule))
        .collect();
    for triple in 0..6 {
        assert_eq!(
            observed(&format!("triple-{triple}")),
            slab(&mixed),
            "triple {triple} carries between three indexers in flat order"
        );
    }
}

#[test]
fn the_full_index_table_reorders_every_one_of_its_thirty_two_slots() {
    if !established() {
        return;
    }
    let gather: Vec<(usize, i64)> = FULL
        .iter()
        .enumerate()
        .map(|(step, target)| (step, i64::from(*target)))
        .collect();
    let scatter: Vec<(usize, i64)> = FULL
        .iter()
        .enumerate()
        .map(|(step, target)| {
            (usize::from(*target), i64::try_from(step).expect("tag"))
        })
        .collect();
    assert_eq!(observed("full-gather-32"), slab(&gather));
    assert_eq!(observed("full-scatter-32"), slab(&scatter));
}

#[test]
fn the_reserved_opcode_retires_as_a_tensor_loop() {
    if !established() {
        return;
    }
    // The metadata opcode enumerates three modes, so the reserved fourth
    // value leaves `indirect_indices` unread and both sides walk their own
    // iterators. The doubled destination stride spreads the loop order across
    // every other destination granule under both entry kinds.
    let loops: Vec<(usize, i64)> = (0..8)
        .map(|step| (2 * step, i64::try_from(step).expect("tag")))
        .collect();
    for case in ["dual-address", "dual-list"] {
        assert_eq!(observed(case), slab(&loops));
        assert_eq!(recorded(case)["descriptor_opcode"].as_u64(), Some(3));
    }
}

#[test]
fn an_index_word_below_zero_leaves_the_window() {
    if !established() {
        return;
    }
    // Slots the sweep fills with a word below zero send their iteration four
    // gibibytes above the tensor, so a gather delivers a zero granule and a
    // scatter leaves its destination granule as it stands. Every other
    // iteration keeps the identity walk.
    let identity: Vec<(usize, i64)> = (0..8)
        .filter(|step| !WRAPPED_SLOTS.contains(step))
        .map(|step| (step, i64::try_from(step).expect("tag")))
        .collect();
    for side in ["gather", "scatter"] {
        assert_eq!(
            observed(&format!("wrap-{side}-index")),
            slab(&identity),
            "{side} keeps the iterations whose index words stay in range"
        );
    }
}

#[test]
fn a_nested_scatter_selects_its_index_by_the_named_coordinate() {
    if !established() {
        return;
    }
    for dimension in 0..ORDER {
        let filled: Vec<(usize, i64)> = (0..8)
            .map(|step| {
                let position = if dimension == 0 {
                    usize::from(BLOCKS[step % 4]) + 4 * (step / 4)
                } else {
                    step % 2 + 4 * usize::from(BLOCKS[step / 2])
                };
                (position, i64::try_from(step).expect("tag"))
            })
            .collect();
        assert_eq!(
            observed(&format!("nested-scatter-{dimension}")),
            slab(&filled),
            "dimension {dimension} reuses one index across the outer steps"
        );
    }
}

#[test]
fn repeated_and_unaligned_indices_keep_the_additive_contract() {
    if !established() {
        return;
    }
    // A table that names one source granule several times replays it.
    let replayed: Vec<(usize, i64)> = REPEATED_SOURCE
        .iter()
        .enumerate()
        .map(|(step, target)| (step, i64::from(*target)))
        .collect();
    assert_eq!(observed("duplicate-source"), slab(&replayed));
    // A table that names one destination twice keeps the later write, so
    // slot t holds the last iteration that names it.
    let mut kept = vec![-1_i64; REPORTED];
    for (step, target) in REPEATED_DESTINATION.iter().enumerate() {
        kept[usize::from(*target)] = i64::try_from(step).expect("tag");
    }
    assert_eq!(observed("duplicate-destination"), kept);
    // An index counted off a granule boundary lands a granule that carries
    // halves of two tagged granules, which the byte model names exactly.
    let straddled: Vec<(usize, i64)> =
        (0..8).map(|step| (step, STRADDLED)).collect();
    assert_eq!(observed("unaligned-index"), slab(&straddled));
    assert_eq!(
        recorded("unaligned-index")["matches_model"].as_bool(),
        Some(true),
        "the byte-exact image answers the half-granule index"
    );
}

#[test]
fn the_pinned_rules_name_the_recovered_model() {
    let pinned: Vec<String> = evidence()["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|rule| rule.as_str().expect("rule name").to_owned())
        .collect();
    for rule in [
        "zero-extended-stride-word",
        "zero-extended-index-word",
        "retreating-base-reorders-a-walk",
        "retreating-base-reverses-a-walk",
        "first-axis-carries-the-word-stride",
        "the-reserved-opcode-retires-as-a-tensor-loop",
    ] {
        assert!(
            pinned.iter().any(|name| name == rule),
            "{rule} stays pinned"
        );
    }
    if !established() {
        return;
    }
    // Every case names a rule the pinned model carries, so a run that meets
    // a new rule names it here.
    for row in evidence()["cases"].as_array().expect("cases") {
        let rule = row["rule"].as_str().expect("rule name");
        assert!(
            pinned.iter().any(|name| name == rule),
            "{} names a pinned rule",
            row["case"]
        );
    }
}

#[test]
fn sparse_evidence_declares_its_scope() {
    if !established() {
        return;
    }
    let pinned = evidence();
    assert_eq!(pinned["sparse_verified"].as_bool(), Some(true));
    assert_eq!(
        pinned["cases"].as_array().expect("cases").len(),
        MODES,
        "one line per enumerated mode"
    );
    for row in pinned["cases"].as_array().expect("cases") {
        assert_eq!(
            row["matches_model"].as_bool(),
            Some(true),
            "{} matches its model",
            row["case"]
        );
        assert_eq!(
            row["unmodelled_iterations"].as_u64(),
            Some(0),
            "{} places every iteration the model computes",
            row["case"]
        );
        assert!(
            row["rule"].is_string(),
            "{} names the rule it applies",
            row["case"]
        );
        // A transfer that moves every granule outside the window reproduces
        // a slab by standing still, so every descriptor case carries one
        // iteration that lands an uploaded granule inside it.
        if let Some(placed) = row["placed_iterations"].as_u64() {
            assert!(
                placed > 0,
                "{} moves a granule the window holds",
                row["case"]
            );
        }
    }
    assert_eq!(
        pinned["modes_enumerated"].as_u64(),
        u64::try_from(MODES).ok()
    );
    assert!(pinned["scope"].is_string());
    assert!(pinned["run_sha256"].is_string());
}
