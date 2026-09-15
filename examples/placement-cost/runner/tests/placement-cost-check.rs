//! Independent functional oracle for the COST join/update implementation.
//! This program measures no performance and generates no paper results.
#[path = "../../guest/src/engine.rs"]
mod engine;

use engine::{Change, Delta, Joined, Row, Store};
use std::collections::BTreeMap;

fn oracle(
    left: &BTreeMap<u64, Row>,
    right: &BTreeMap<u64, Row>,
    minimum: i64,
) -> Vec<Joined> {
    let mut result = Vec::new();
    for l in left.values() {
        for r in right.values() {
            if l.value >= minimum && l.key.is_some() && l.key == r.key {
                result.push(Joined {
                    left_id: l.id,
                    right_id: r.id,
                    key: l.key.unwrap(),
                    value: l.value * r.value,
                });
            }
        }
    }
    result.sort();
    result
}

#[test]
fn repeated_mutation_matches_independent_nested_loop() {
    let mut store = Store::new();
    let mut left = BTreeMap::new();
    let mut right = BTreeMap::new();
    let mut minimum = i64::MIN;
    let mut pipeline = 0;
    let mut random = 7u64;
    for sequence in 1..=512 {
        if sequence % 17 == 0 {
            pipeline += 1;
            minimum = (sequence % 13) as i64 - 6;
        }
        let mut changes = Vec::new();
        for _ in 0..11 {
            random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
            let is_right = random & 1 != 0;
            let id = (random >> 8) % 64;
            let table = if is_right { &mut right } else { &mut left };
            if (random >> 20) % 5 == 0 {
                table.remove(&id);
                changes.push(Change::Delete {
                    right: is_right,
                    id,
                });
            } else {
                let row = Row {
                    id,
                    key: if (random >> 24) % 7 == 0 {
                        None
                    } else {
                        Some((random >> 32) % 8)
                    },
                    value: ((random >> 40) % 19) as i64 - 9,
                };
                table.insert(id, row.clone());
                changes.push(Change::Upsert {
                    right: is_right,
                    row,
                });
            }
        }
        let delta = Delta {
            sequence,
            pipeline,
            minimum,
            changes,
        };
        assert_eq!(store.apply(&delta), Ok(true));
        let committed = store.clone();
        assert_eq!(store.apply(&delta), Ok(false));
        assert_eq!(store, committed);
        let expected = oracle(&left, &right, minimum);
        for capacity in [1, 3, 64, 4096] {
            let mut actual = Vec::new();
            let count = store
                .join(capacity, |batch| {
                    assert!(!batch.is_empty() && batch.len() <= capacity);
                    actual.extend_from_slice(batch);
                    Ok::<_, ()>(())
                })
                .unwrap();
            actual.sort();
            assert_eq!(
                actual, expected,
                "request {sequence}, batch {capacity}"
            );
            assert_eq!(count as usize, expected.len());
        }
        let mut groups = BTreeMap::<u64, (u64, i128)>::new();
        for row in &expected {
            let x = groups.entry(row.key).or_default();
            x.0 += 1;
            x.1 += i128::from(row.value);
        }
        assert_eq!(store.grouped(7).unwrap(), groups);
        let restored = Store::from_snapshot(
            &engine::decode(&engine::encode(&store.snapshot())).unwrap(),
        )
        .unwrap();
        assert_eq!(restored.grouped(7).unwrap(), groups);
        assert_eq!(restored.left.rows, left);
        assert_eq!(restored.right.rows, right);
    }
}

#[test]
fn invalid_transition_preserves_committed_state() {
    let mut store = Store::new();
    let first = Delta {
        sequence: 1,
        pipeline: 0,
        minimum: i64::MIN,
        changes: vec![Change::Upsert {
            right: false,
            row: Row {
                id: 1,
                key: Some(2),
                value: 3,
            },
        }],
    };
    store.apply(&first).unwrap();
    let before = store.clone();
    for bad in [
        Delta {
            sequence: 3,
            ..first.clone()
        },
        Delta {
            sequence: 2,
            pipeline: 2,
            ..first.clone()
        },
        Delta {
            sequence: 2,
            minimum: 0,
            ..first.clone()
        },
        Delta {
            changes: vec![],
            ..first.clone()
        },
    ] {
        assert!(store.apply(&bad).is_err());
        assert_eq!(store, before);
    }
    let encoded = engine::encode(&first);
    for length in 0..encoded.len() {
        assert!(engine::decode(&encoded[..length]).is_err());
    }
    assert_eq!(engine::decode(&encoded).unwrap(), first);
}

#[test]
fn output_is_complete_and_consumer_errors_propagate() {
    let mut store = Store::new();
    let mut changes = Vec::new();
    for right in [false, true] {
        for id in 0..9 {
            changes.push(Change::Upsert {
                right,
                row: Row {
                    id,
                    key: Some(0),
                    value: id as i64,
                },
            });
        }
    }
    store
        .apply(&Delta {
            sequence: 1,
            pipeline: 0,
            minimum: i64::MIN,
            changes,
        })
        .unwrap();
    let mut count = 0;
    assert_eq!(
        store.join(4, |batch| {
            let decoded =
                engine::decode_rows(&engine::encode_rows(batch)).unwrap();
            assert_eq!(decoded, batch);
            count += batch.len();
            Ok::<_, ()>(())
        }),
        Ok(81)
    );
    assert_eq!(count, 81);
    assert_eq!(
        store.join(4, |_| Err("disconnected")),
        Err(engine::JoinError::Consumer("disconnected"))
    );
    assert_eq!(
        store.join(0, |_| Ok::<_, ()>(())),
        Err(engine::JoinError::InvalidBatch)
    );
}

#[test]
fn large_duplicate_fanout_streams_every_pair_in_bounded_batches() {
    let mut store = Store::new();
    const LEFT: u64 = 4097;
    const RIGHT: u64 = 1025;
    for id in 0..LEFT {
        store.left.put(Row {
            id,
            key: Some(7),
            value: 2,
        });
    }
    for id in 0..RIGHT {
        store.right.put(Row {
            id,
            key: Some(7),
            value: 3,
        });
    }
    let mut position = 0u64;
    let mut largest_batch = 0;
    let produced = store
        .join(1024, |batch| {
            largest_batch = largest_batch.max(batch.len());
            for row in batch {
                assert_eq!(row.left_id, position / RIGHT);
                assert_eq!(row.right_id, position % RIGHT);
                assert_eq!((row.key, row.value), (7, 6));
                position += 1;
            }
            Ok::<_, ()>(())
        })
        .unwrap();
    assert_eq!(position, LEFT * RIGHT);
    assert_eq!(produced, position);
    assert_eq!(largest_batch, 1024);
}
