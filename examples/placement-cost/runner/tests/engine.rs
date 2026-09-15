#[path = "../../guest/src/engine.rs"]
mod engine;
use engine::*;
fn base() -> Store {
    let mut s = Store::new();
    for r in [
        Row {
            id: 1,
            key: Some(7),
            value: 3,
        },
        Row {
            id: 2,
            key: None,
            value: 5,
        },
    ] {
        s.left.put(r);
    }
    for r in [
        Row {
            id: 8,
            key: Some(7),
            value: 2,
        },
        Row {
            id: 9,
            key: Some(7),
            value: 4,
        },
        Row {
            id: 10,
            key: None,
            value: 9,
        },
    ] {
        s.right.put(r);
    }
    s
}
#[test]
fn duplicate_null_and_bounded_batches() {
    let s = base();
    let mut out = Vec::new();
    assert_eq!(
        s.join(1, |b| {
            assert_eq!(b.len(), 1);
            out.extend_from_slice(b);
            Ok::<_, ()>(())
        }),
        Ok(2)
    );
    assert_eq!(out.iter().map(|r| r.value).collect::<Vec<_>>(), [6, 12]);
    assert_eq!(s.grouped(1).unwrap()[&7], (2, 18));
    assert_eq!(decode_rows(&encode_rows(&out)).unwrap(), out);
}
#[test]
fn updates_deletes_insert_and_pipeline() {
    let mut s = base();
    let d = Delta {
        sequence: 1,
        pipeline: 1,
        minimum: 4,
        changes: vec![
            Change::Upsert {
                right: false,
                row: Row {
                    id: 1,
                    key: Some(8),
                    value: 6,
                },
            },
            Change::Delete { right: true, id: 8 },
            Change::Upsert {
                right: true,
                row: Row {
                    id: 11,
                    key: Some(8),
                    value: 5,
                },
            },
        ],
    };
    assert_eq!(s.apply(&d), Ok(true));
    assert_eq!(s.grouped(8).unwrap()[&8], (1, 30));
    assert_eq!(s.apply(&d), Ok(false));
    let before = s.clone();
    let mut conflict = d.clone();
    conflict.minimum = 0;
    assert!(s.apply(&conflict).is_err());
    assert_eq!(s, before);
    conflict.sequence = 3;
    assert!(s.apply(&conflict).is_err());
    assert_eq!(s, before);
}
#[test]
fn invalid_pipeline_is_atomic() {
    let mut s = base();
    let before = s.clone();
    let d = Delta {
        sequence: 1,
        pipeline: 0,
        minimum: 0,
        changes: vec![Change::Delete {
            right: false,
            id: 1,
        }],
    };
    assert!(s.apply(&d).is_err());
    assert_eq!(s, before);
}
#[test]
fn all_truncations_and_invalid_messages_rejected() {
    let d = base().snapshot();
    let b = encode(&d);
    assert_eq!(decode(&b).unwrap(), d);
    for i in 0..b.len() {
        assert!(decode(&b[..i]).is_err(), "cut {i}");
    }
    let mut bad = b.clone();
    bad.push(0);
    assert!(decode(&bad).is_err());
    bad = b.clone();
    bad[36] = 5;
    assert!(decode(&bad).is_err());
    bad = b.clone();
    bad[45] = 2;
    assert!(decode(&bad).is_err());
}
#[test]
fn overflow_and_sink_failure_propagate() {
    let mut s = base();
    s.left.put(Row {
        id: 1,
        key: Some(7),
        value: i64::MAX,
    });
    assert_eq!(s.join(2, |_| Ok::<_, ()>(())), Err(JoinError::Overflow));
    assert_eq!(
        base().join(1, |_| Err::<(), _>("closed")),
        Err(JoinError::Consumer("closed"))
    );
    assert_eq!(
        base().join(0, |_| Ok::<_, ()>(())),
        Err(JoinError::InvalidBatch)
    );
}
#[test]
fn restore_snapshot_then_next_delta() {
    let mut s = base();
    let d = Delta {
        sequence: 1,
        pipeline: 0,
        minimum: i64::MIN,
        changes: vec![Change::Delete {
            right: false,
            id: 1,
        }],
    };
    s.apply(&d).unwrap();
    let snapshot = decode(&encode(&s.snapshot())).unwrap();
    let mut replica = Store::from_snapshot(&snapshot).unwrap();
    let d2 = Delta {
        sequence: 2,
        changes: vec![Change::Upsert {
            right: false,
            row: Row {
                id: 3,
                key: Some(7),
                value: 8,
            },
        }],
        ..d
    };
    s.apply(&d2).unwrap();
    replica.apply(&d2).unwrap();
    assert_eq!(s.grouped(2).unwrap(), replica.grouped(2).unwrap());
}
#[test]
fn deterministic_mutation_property_against_nested_join() {
    let mut s = Store::new();
    let mut seed = 19u64;
    for sequence in 1..150 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let id = (seed >> 12) % 41;
        let right = seed & 1 == 0;
        let changes = vec![if seed % 7 == 0 {
            Change::Delete { right, id }
        } else {
            Change::Upsert {
                right,
                row: Row {
                    id,
                    key: if seed % 13 == 0 {
                        None
                    } else {
                        Some((seed >> 32) % 9)
                    },
                    value: (seed % 101) as i64 - 50,
                },
            }
        }];
        let d = Delta {
            sequence,
            pipeline: 0,
            minimum: i64::MIN,
            changes,
        };
        s.apply(&decode(&encode(&d)).unwrap()).unwrap();
        let mut expected = Vec::new();
        for l in s.left.rows.values() {
            for r in s.right.rows.values() {
                if l.key.is_some() && l.key == r.key {
                    expected.push(Joined {
                        left_id: l.id,
                        right_id: r.id,
                        key: l.key.unwrap(),
                        value: l.value * r.value,
                    });
                }
            }
        }
        let mut actual = Vec::new();
        s.join(3, |b| {
            actual.extend_from_slice(b);
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(expected, actual, "sequence {sequence}");
    }
}
