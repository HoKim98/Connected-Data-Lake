//! Functional regression for the removed whole-snapshot frame limit.
//! No timing measurements are emitted. Generated NULL-heavy input is not a
//! performance workload or a claim about the original lakehouse dataset.
#[path = "../../guest/src/disk_service.rs"]
mod disk_service;
#[path = "../../guest/src/disk_store.rs"]
mod disk_store;
#[path = "../../guest/src/durable.rs"]
mod durable;
#[path = "../../guest/src/engine.rs"]
mod engine;
#[path = "../../guest/src/service.rs"]
mod service;
#[path = "../../guest/src/snapshot_stream.rs"]
mod snapshot_stream;
#[path = "../../guest/src/spill.rs"]
mod spill;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Write},
    net::TcpListener,
    path::PathBuf,
    thread,
};
fn main() -> io::Result<()> {
    let root = PathBuf::from(
        wasm_direct_example_base::arguments()
            .into_iter()
            .nth(1)
            .expect("NEW_OUTPUT_DIRECTORY"),
    );
    fs::create_dir(&root)?;
    let count = 21_000_000u64;
    let input = root.join("over-limit.pcd");
    let mut w = BufWriter::with_capacity(
        65536,
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&input)?,
    );
    w.write_all(b"PCD1")?;
    for n in [0, 0, i64::MIN as u64, count + 1] {
        w.write_all(&n.to_le_bytes())?;
    }
    for id in 0..count {
        w.write_all(&[0])?;
        w.write_all(&id.to_le_bytes())?;
        let valid = id == 0 || id == count - 1;
        w.write_all(&[u8::from(valid)])?;
        w.write_all(&(if valid { 7u64 } else { 0u64 }).to_le_bytes())?;
        w.write_all(&3i64.to_le_bytes())?;
    }
    w.write_all(&[1])?;
    w.write_all(&0u64.to_le_bytes())?;
    w.write_all(&[1])?;
    w.write_all(&7u64.to_le_bytes())?;
    w.write_all(&5i64.to_le_bytes())?;
    w.flush()?;
    w.get_ref().sync_all()?;
    drop(w);
    let bytes = fs::metadata(&input)?.len();
    assert!(bytes > 512 * 1024 * 1024);
    let empty = root.join("empty.pcd");
    fs::write(&empty, engine::encode(&engine::Store::new().snapshot()))?;
    let source = disk_store::DiskStore::open(
        &root.join("source"),
        Some(&input),
        disk_service::limits(),
    )?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    let server =
        thread::spawn(move || disk_service::serve(listener, source, Some(2)));
    let mut replica = disk_store::DiskStore::open(
        &root.join("replica"),
        Some(&empty),
        disk_service::limits(),
    )?;
    disk_service::synchronize(&address, &mut replica, true)?;
    assert_eq!(replica.meta.rows, count + 1);
    assert_eq!(fs::metadata(replica.snapshot())?.len(), bytes);
    let mut local = Vec::new();
    replica.query(1024 * 1024, 1, |r| {
        local.extend_from_slice(r);
        Ok(())
    })?;
    let expected = vec![
        engine::Joined {
            left_id: 0,
            right_id: 0,
            key: 7,
            value: 15,
        },
        engine::Joined {
            left_id: count - 1,
            right_id: 0,
            key: 7,
            value: 15,
        },
    ];
    assert_eq!(local, expected);
    let mut remote = Vec::new();
    disk_service::remote_query(&address, 1024 * 1024, 1, |r| {
        remote.extend_from_slice(r);
        Ok(())
    })?;
    assert_eq!(remote, expected);
    server.join().expect("source thread")?;
    drop(replica);
    let replica = disk_store::DiskStore::open(
        &root.join("replica"),
        None,
        disk_service::limits(),
    )?;
    assert_eq!(replica.meta.rows, count + 1);
    let mut report = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("checks.json"))?;
    writeln!(
        report,
        "{{\"passed\":true,\"scope\":\"functional regression only; generated NULL-heavy input\",\"snapshot_bytes\":{bytes},\"snapshot_rows\":{},\"snapshot_exceeds_previous_512MiB_limit\":true,\"local_exact_rows\":2,\"remote_exact_rows\":2,\"batch_rows\":1,\"operator_budget\":1048576,\"replica_restart_checked\":true,\"timings_published\":false}}",
        count + 1
    )?;
    report.sync_all()?;
    File::open(&root)?.sync_all()?;
    println!(
        "PASS: {bytes}-byte snapshot streams through live TCP; exact local/remote rows and replica restart; no performance timings"
    );
    Ok(())
}
