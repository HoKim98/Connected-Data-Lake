//! Independent process-death correctness test; not a performance experiment.
#[path = "../../guest/src/durable.rs"]
mod durable;
#[path = "../../guest/src/engine.rs"]
mod engine;
#[allow(dead_code)]
#[path = "../../guest/src/service.rs"]
mod service;

use durable::DurableReplica;
use engine::{Change, Delta, Row, Store};
use std::{
    fs,
    io::{BufRead, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};

fn transaction() -> Delta {
    Delta {
        sequence: 1,
        pipeline: 1,
        minimum: 10,
        changes: vec![
            Change::Upsert {
                right: false,
                row: Row {
                    id: 1,
                    key: Some(4),
                    value: 20,
                },
            },
            Change::Upsert {
                right: true,
                row: Row {
                    id: 2,
                    key: Some(4),
                    value: 3,
                },
            },
        ],
    }
}

#[test]
fn process_actor() {
    let Some(path) =
        wasm_direct_example_base::setting_os("PLACEMENT_PROCESS_ACTOR")
    else {
        return;
    };
    let mut replica =
        DurableReplica::open(&PathBuf::from(path), Some(&Store::new()))
            .unwrap();
    replica.commit(&transaction()).unwrap();
    println!("committed");
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::park();
    }
}

#[test]
fn acknowledged_transaction_survives_killed_writer_and_replay() {
    let path = PathBuf::from(wasm_direct_example_base::temporary_root())
        .join(format!("process-recovery-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let mut child =
        Command::new(wasm_direct_example_base::current_executable().unwrap())
            .args(["--exact", "process_actor", "--nocapture"])
            .env("PLACEMENT_PROCESS_ACTOR", &path)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, receive) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            if line.unwrap() == "committed" {
                let _ = send.send(());
                break;
            }
        }
    });
    let acknowledged = receive.recv_timeout(Duration::from_secs(10));
    let live_lock_held =
        acknowledged.is_ok() && DurableReplica::open(&path, None).is_err();
    child.kill().unwrap();
    let exit = child.wait().unwrap();
    reader.join().unwrap();
    assert!(
        acknowledged.is_ok(),
        "child did not acknowledge the actual commit"
    );
    assert!(live_lock_held, "live writer must retain the lock");
    assert!(!exit.success(), "test must actually terminate the writer");
    let mut restored = DurableReplica::open(&path, None).unwrap();
    assert_eq!(
        (
            restored.state.sequence,
            restored.state.pipeline,
            restored.state.minimum
        ),
        (1, 1, 10)
    );
    let mut rows = Vec::new();
    restored
        .state
        .join(1, |batch| {
            rows.extend_from_slice(batch);
            Ok::<_, ()>(())
        })
        .unwrap();
    assert_eq!(
        rows,
        vec![engine::Joined {
            left_id: 1,
            right_id: 2,
            key: 4,
            value: 60
        }]
    );
    assert!(
        !restored.commit(&transaction()).unwrap(),
        "retry of acknowledged update must be idempotent"
    );
    let deletion = Delta {
        sequence: 2,
        pipeline: 1,
        minimum: 10,
        changes: vec![Change::Delete { right: true, id: 2 }],
    };
    assert!(restored.commit(&deletion).unwrap());
    drop(restored);
    let reopened = DurableReplica::open(&path, None).unwrap();
    assert_eq!(reopened.state.sequence, 2);
    assert!(reopened.state.right.rows.is_empty());
    drop(reopened);
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn replica_beyond_retained_changes_recovers_over_tcp() {
    let root = PathBuf::from(wasm_direct_example_base::temporary_root())
        .join(format!("retention-tcp-check-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let source_path = root.join("source");
    let replica_path = root.join("replica");
    let mut initial = Store::new();
    initial.left.put(Row {
        id: 100,
        key: Some(1),
        value: 1,
    });
    initial.right.put(Row {
        id: 1,
        key: Some(1),
        value: 2,
    });
    drop(DurableReplica::open(&replica_path, Some(&initial)).unwrap());
    let mut source =
        DurableReplica::open(&source_path, Some(&initial)).unwrap();
    let mut pipeline = 0;
    let mut minimum = i64::MIN;
    for sequence in 1..=70 {
        if sequence % 11 == 0 {
            pipeline += 1;
            minimum = sequence as i64 / 2;
        }
        source
            .commit(&Delta {
                sequence,
                pipeline,
                minimum,
                changes: vec![
                    Change::Upsert {
                        right: false,
                        row: Row {
                            id: sequence % 7,
                            key: Some(sequence % 3),
                            value: sequence as i64,
                        },
                    },
                    Change::Delete {
                        right: false,
                        id: (sequence + 1) % 7,
                    },
                    Change::Delete {
                        right: false,
                        id: 100,
                    },
                    Change::Upsert {
                        right: true,
                        row: Row {
                            id: 1,
                            key: Some(sequence % 3),
                            value: (sequence % 5 + 1) as i64,
                        },
                    },
                ],
            })
            .unwrap();
        assert!(source.retained_journal().0 <= 64);
    }
    assert!(
        source.base_sequence > 0,
        "the replica must actually be beyond the retained journal"
    );
    let expected_left = source.state.left.rows.clone();
    let expected_right = source.state.right.rows.clone();
    let expected_groups = source.state.grouped(3).unwrap();
    drop(source);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let worker = std::thread::spawn(move || {
        service::serve(listener, &source_path, Some(1))
    });
    let result = service::synchronize(&address, &replica_path);
    worker.join().unwrap().unwrap();
    let restored = result.unwrap();
    assert_eq!(restored.state.sequence, 70);
    assert_eq!(
        (restored.state.pipeline, restored.state.minimum),
        (pipeline, minimum)
    );
    assert_eq!(restored.state.left.rows, expected_left);
    assert_eq!(restored.state.right.rows, expected_right);
    assert_eq!(restored.state.grouped(3).unwrap(), expected_groups);
    drop(restored);
    let reopened = DurableReplica::open(&replica_path, None).unwrap();
    assert_eq!(reopened.state.sequence, 70);
    assert_eq!(reopened.state.left.rows, expected_left);
    assert_eq!(reopened.state.right.rows, expected_right);
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}
