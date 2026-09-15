//! Functional row-for-row check using preserved independent Parquet SQL output.
use crate::{
    disk_service,
    disk_store::DiskStore,
    engine::{self, Joined, Store},
};
use std::{fs, io, net::TcpListener, path::Path, thread};
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
pub fn run(input: &Path, output: &Path) -> io::Result<Vec<usize>> {
    fs::create_dir(output)?;
    let empty = output.join("empty.pcd");
    fs::write(&empty, engine::encode(&Store::new().snapshot()))?;
    let source = DiskStore::open(
        &output.join("source"),
        Some(&input.join("selected.pcd")),
        disk_service::limits(),
    )?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    let handle =
        thread::spawn(move || disk_service::serve(listener, source, Some(11)));
    let mut replica = DiskStore::open(
        &output.join("replica"),
        Some(&empty),
        disk_service::limits(),
    )?;
    let mut counts = Vec::new();
    for cycle in 0..=3 {
        if cycle > 0 {
            let d = engine::decode(&fs::read(
                input.join(format!("delta-{cycle}.pcd")),
            )?)
            .map_err(invalid)?;
            disk_service::push(&addr, &d)?;
        }
        disk_service::synchronize(&addr, &mut replica, cycle == 0)?;
        let csv =
            fs::read_to_string(input.join(format!("expected-{cycle}.csv")))?;
        let mut expected = Vec::new();
        for line in csv.lines().skip(1) {
            let f: Vec<_> = line.split(',').collect();
            if f.len() != 4 {
                return Err(invalid("bad SQL row"));
            }
            expected.push(Joined {
                left_id: f[0].parse().map_err(invalid)?,
                right_id: f[1].parse().map_err(invalid)?,
                key: f[2].parse().map_err(invalid)?,
                value: f[3].parse().map_err(invalid)?,
            });
        }
        expected.sort();
        let mut local = Vec::new();
        replica.query(196608, 7, |r| {
            local.extend_from_slice(r);
            Ok(())
        })?;
        local.sort();
        if local != expected {
            return Err(invalid(format!(
                "local SQL row mismatch cycle {cycle}"
            )));
        }
        let mut remote = Vec::new();
        disk_service::remote_query(&addr, 196608, 7, |r| {
            remote.extend_from_slice(r);
            Ok(())
        })?;
        remote.sort();
        if remote != expected {
            return Err(invalid(format!(
                "remote SQL row mismatch cycle {cycle}"
            )));
        }
        counts.push(expected.len());
    }
    handle.join().map_err(|_| invalid("source panic"))??;
    drop(replica);
    let r =
        DiskStore::open(&output.join("replica"), None, disk_service::limits())?;
    let s =
        DiskStore::open(&output.join("source"), None, disk_service::limits())?;
    if fs::read(r.snapshot())? != fs::read(s.snapshot())? {
        return Err(invalid("source/replica restart bytes mismatch"));
    }
    Ok(counts)
}
