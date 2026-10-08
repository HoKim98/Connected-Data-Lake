//! Standalone functional client for disk-backed source/replica deployment.
//! Performance measurements must use the registered wasm-direct bench entry.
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
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
};
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s.to_string())
}
fn main() -> io::Result<()> {
    let a: Vec<_> = wasm_direct_example_base::arguments().into_iter().collect();
    match a.get(1).map(String::as_str) {
        Some("bootstrap") if a.len() == 4 => {
            let root = Path::new(&a[3]);
            fs::create_dir(root)?;
            let initial = root.join("bootstrap-empty.pcd");
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&initial)?;
            f.write_all(&engine::encode(&engine::Store::new().snapshot()))?;
            f.sync_all()?;
            drop(f);
            let mut replica = disk_store::DiskStore::open(
                &root.join("store"),
                Some(&initial),
                disk_service::limits(),
            )?;
            disk_service::synchronize(&a[2], &mut replica, true)?;
            println!(
                "committed sequence {}, rows {}; replica in {}/store",
                replica.meta.sequence, replica.meta.rows, a[3]
            );
        }
        Some("refresh") if a.len() == 4 => {
            let mut replica = disk_store::DiskStore::open(
                Path::new(&a[3]),
                None,
                disk_service::limits(),
            )?;
            disk_service::synchronize(&a[2], &mut replica, true)?;
            println!(
                "committed sequence {}, rows {}",
                replica.meta.sequence, replica.meta.rows
            );
        }
        Some("local" | "remote") if a.len() == 6 => {
            let budget = a[3].parse().map_err(invalid)?;
            let batch = a[4].parse().map_err(invalid)?;
            let mut output = io::BufWriter::new(
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&a[5])?,
            );
            let mut emit = |rows: &[engine::Joined]| -> io::Result<()> {
                for r in rows {
                    writeln!(
                        output,
                        "{},{},{},{}",
                        r.left_id, r.right_id, r.key, r.value
                    )?;
                }
                Ok(())
            };
            let rows = if a[1] == "remote" {
                disk_service::remote_query(&a[2], budget, batch, &mut emit)?
            } else {
                let s = disk_store::DiskStore::open(
                    Path::new(&a[2]),
                    None,
                    disk_service::limits(),
                )?;
                s.query(budget, batch, &mut emit)?.result_rows
            };
            output.flush()?;
            output.get_ref().sync_all()?;
            println!("returned {rows} rows");
        }
        _ => {
            return Err(invalid(
                "bootstrap ADDRESS NEW_ROOT; refresh ADDRESS STORE_DIR; local STORE_DIR BUDGET_BYTES BATCH_ROWS NEW_ROWS.csv; remote ADDRESS BUDGET_BYTES BATCH_ROWS NEW_ROWS.csv",
            ));
        }
    }
    Ok(())
}
