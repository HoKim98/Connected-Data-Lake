//! Bounded operator workspace: disk hash partitions and chunked indexed probes.
//! Even a single hot key can exceed memory; probe its left partition once per
//! bounded right chunk. This trades extra I/O for a fixed row-buffer budget.
#[cfg(test)]
use crate::engine;
use crate::engine::Joined;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    mem::size_of,
    path::Path,
};
const PARTS: usize = 16;
const BUFFER: usize = 4096;
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
#[derive(Copy, Clone, Debug)]
struct DiskRow {
    id: u64,
    key: u64,
    value: i64,
}
fn partition(key: u64) -> usize {
    ((key.wrapping_mul(0x9e3779b97f4a7c15)) >> 60) as usize
}
fn write_row(w: &mut impl Write, r: DiskRow) -> io::Result<()> {
    w.write_all(&r.id.to_le_bytes())?;
    w.write_all(&r.key.to_le_bytes())?;
    w.write_all(&r.value.to_le_bytes())
}
fn read_row(r: &mut impl Read) -> io::Result<Option<DiskRow>> {
    let mut b = [0u8; 24];
    if r.read(&mut b[..1])? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut b[1..])?;
    Ok(Some(DiskRow {
        id: u64::from_le_bytes(b[..8].try_into().unwrap()),
        key: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        value: i64::from_le_bytes(b[16..].try_into().unwrap()),
    }))
}
fn writers(root: &Path, side: &str) -> io::Result<Vec<BufWriter<File>>> {
    (0..PARTS)
        .map(|p| {
            Ok(BufWriter::with_capacity(
                BUFFER,
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(root.join(format!("{side}-{p}.rows")))?,
            ))
        })
        .collect()
}
fn finish(w: Vec<BufWriter<File>>) -> io::Result<()> {
    for mut f in w {
        f.flush()?;
        f.get_ref().sync_all()?;
    }
    Ok(())
}
fn increasing(previous: &mut Option<u64>, id: u64) -> io::Result<()> {
    if previous.is_some_and(|p| id <= p) {
        return Err(invalid(
            "input row identities must be strictly increasing within each relation",
        ));
    }
    *previous = Some(id);
    Ok(())
}
fn partition_tsv(path: &Path, root: &Path, side: &str) -> io::Result<u64> {
    let mut input = BufReader::with_capacity(BUFFER, File::open(path)?);
    let mut out = writers(root, side)?;
    let mut count = 0;
    let mut previous = None;
    loop {
        let mut bytes = Vec::with_capacity(129);
        let n = input.by_ref().take(129).read_until(b'\n', &mut bytes)?;
        if n == 0 {
            break;
        }
        if n > 128 {
            return Err(invalid("TSV row exceeds 128-byte limit"));
        }
        let line = std::str::from_utf8(&bytes)
            .map_err(invalid)?
            .trim_end_matches(['\n', '\r']);
        let f: Vec<_> = line.split('\t').collect();
        if f.len() != 3 {
            return Err(invalid("TSV row requires id, key or NULL, value"));
        }
        let id = f[0].parse().map_err(invalid)?;
        increasing(&mut previous, id)?;
        let value = f[2].parse().map_err(invalid)?;
        if f[1] != "NULL" {
            let key = f[1].parse().map_err(invalid)?;
            write_row(&mut out[partition(key)], DiskRow { id, key, value })?;
        }
        count += 1;
    }
    finish(out)?;
    Ok(count)
}
fn u64_read(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
/// PCD1 snapshots can be consumed without building either in-memory table.
fn partition_snapshot(path: &Path, root: &Path) -> io::Result<(u64, u64, i64)> {
    let mut input = BufReader::with_capacity(BUFFER, File::open(path)?);
    let mut magic = [0; 4];
    input.read_exact(&mut magic)?;
    if &magic != b"PCD1" {
        return Err(invalid("invalid snapshot magic"));
    }
    let _sequence = u64_read(&mut input)?;
    let _pipeline = u64_read(&mut input)?;
    let minimum = u64_read(&mut input)? as i64;
    let count = u64_read(&mut input)?;
    let mut left = writers(root, "left")?;
    let mut right = writers(root, "right")?;
    let mut previous = [None, None];
    let mut counts = [0, 0];
    for _ in 0..count {
        let mut flag = [0];
        input.read_exact(&mut flag)?;
        let side = usize::from(flag[0]);
        if side > 1 {
            return Err(invalid("snapshot contains non-upsert"));
        }
        let id = u64_read(&mut input)?;
        increasing(&mut previous[side], id)?;
        input.read_exact(&mut flag)?;
        if flag[0] > 1 {
            return Err(invalid("invalid null flag"));
        }
        let key = u64_read(&mut input)?;
        if flag[0] == 0 && key != 0 {
            return Err(invalid("noncanonical snapshot null key"));
        }
        let value = u64_read(&mut input)? as i64;
        if flag[0] == 1 {
            write_row(
                &mut (if side == 0 { &mut left } else { &mut right })
                    [partition(key)],
                DiskRow { id, key, value },
            )?;
        }
        counts[side] += 1;
    }
    let mut trailing = [0];
    if input.read(&mut trailing)? != 0 {
        return Err(invalid("trailing snapshot bytes"));
    }
    finish(left)?;
    finish(right)?;
    Ok((counts[0], counts[1], minimum))
}
#[derive(Debug)]
pub struct Stats {
    pub left_rows: u64,
    pub right_rows: u64,
    pub result_rows: u64,
    pub right_chunks: u64,
    pub probe_rows_read: u64,
    pub max_build_rows: usize,
    pub operator_buffer_bound: usize,
}
fn sizes(budget: usize, batch: usize) -> io::Result<(usize, usize)> {
    if batch == 0 || batch > 65536 {
        return Err(invalid("invalid batch"));
    }
    let output = batch
        .checked_mul(size_of::<Joined>())
        .ok_or_else(|| invalid("budget overflow"))?;
    // Partition ingestion has 32 file buffers plus one reader. Query has two
    // readers, one output buffer and a sort-in-place build chunk. Reserve the
    // larger ingestion fixed space in both phases, plus 4 KiB parser/control.
    let fixed = (2 * PARTS + 2) * BUFFER + 4096 + output;
    let available = budget
        .checked_sub(fixed)
        .ok_or_else(|| invalid("operator budget too small"))?;
    let rows = available / size_of::<DiskRow>();
    if rows == 0 {
        return Err(invalid("no build row fits budget"));
    }
    Ok((rows, fixed + rows * size_of::<DiskRow>()))
}
fn query(
    root: &Path,
    minimum: i64,
    budget: usize,
    batch_rows: usize,
    mut emit: impl FnMut(&[Joined]) -> io::Result<()>,
) -> io::Result<Stats> {
    let (capacity, bound) = sizes(budget, batch_rows)?;
    let mut build = Vec::with_capacity(capacity);
    let mut output = Vec::with_capacity(batch_rows);
    let mut stats = Stats {
        left_rows: 0,
        right_rows: 0,
        result_rows: 0,
        right_chunks: 0,
        probe_rows_read: 0,
        max_build_rows: 0,
        operator_buffer_bound: bound,
    };
    for p in 0..PARTS {
        let mut right = BufReader::with_capacity(
            BUFFER,
            File::open(root.join(format!("right-{p}.rows")))?,
        );
        loop {
            build.clear();
            while build.len() < capacity {
                match read_row(&mut right)? {
                    Some(r) => build.push(r),
                    None => break,
                }
            }
            if build.is_empty() {
                break;
            }
            stats.right_chunks += 1;
            stats.max_build_rows = stats.max_build_rows.max(build.len());
            build.sort_unstable_by_key(|r| (r.key, r.id));
            let mut left = BufReader::with_capacity(
                BUFFER,
                File::open(root.join(format!("left-{p}.rows")))?,
            );
            while let Some(l) = read_row(&mut left)? {
                stats.probe_rows_read += 1;
                if l.value < minimum {
                    continue;
                }
                let lo = build.partition_point(|r| r.key < l.key);
                let hi = build.partition_point(|r| r.key <= l.key);
                for r in &build[lo..hi] {
                    let value = l
                        .value
                        .checked_mul(r.value)
                        .ok_or_else(|| invalid("join product overflow"))?;
                    output.push(Joined {
                        left_id: l.id,
                        right_id: r.id,
                        key: l.key,
                        value,
                    });
                    stats.result_rows = stats
                        .result_rows
                        .checked_add(1)
                        .ok_or_else(|| invalid("result count overflow"))?;
                    if output.len() == batch_rows {
                        emit(&output)?;
                        output.clear();
                    }
                }
            }
        }
    }
    if !output.is_empty() {
        emit(&output)?;
    }
    Ok(stats)
}
pub fn snapshot_join(
    input: &Path,
    scratch: &Path,
    budget: usize,
    batch: usize,
    emit: impl FnMut(&[Joined]) -> io::Result<()>,
) -> io::Result<Stats> {
    sizes(budget, batch)?;
    fs::create_dir(scratch)?;
    let (left, right, minimum) = partition_snapshot(input, scratch)?;
    let mut stats = query(scratch, minimum, budget, batch, emit)?;
    stats.left_rows = left;
    stats.right_rows = right;
    Ok(stats)
}
pub fn tsv_join(
    left: &Path,
    right: &Path,
    scratch: &Path,
    minimum: i64,
    budget: usize,
    batch: usize,
    emit: impl FnMut(&[Joined]) -> io::Result<()>,
) -> io::Result<Stats> {
    sizes(budget, batch)?;
    fs::create_dir(scratch)?;
    let l = partition_tsv(left, scratch, "left")?;
    let r = partition_tsv(right, scratch, "right")?;
    let mut stats = query(scratch, minimum, budget, batch, emit)?;
    stats.left_rows = l;
    stats.right_rows = r;
    Ok(stats)
}
pub fn command(args: &[String]) -> io::Result<bool> {
    if args.get(1).map(String::as_str) != Some("spill-join") {
        return Ok(false);
    }
    if args.len() != 7 {
        return Err(invalid(
            "spill-join SNAPSHOT.pcd NEW_SCRATCH_DIR OUTPUT.rows BUDGET_BYTES BATCH_ROWS",
        ));
    }
    let budget = args[5].parse().map_err(invalid)?;
    let batch = args[6].parse().map_err(invalid)?;
    let mut output = BufWriter::with_capacity(
        BUFFER,
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&args[4])?,
    );
    let stats = snapshot_join(
        Path::new(&args[2]),
        Path::new(&args[3]),
        budget,
        batch,
        |rows| {
            for r in rows {
                output.write_all(&r.left_id.to_le_bytes())?;
                output.write_all(&r.right_id.to_le_bytes())?;
                output.write_all(&r.key.to_le_bytes())?;
                output.write_all(&r.value.to_le_bytes())?;
            }
            Ok(())
        },
    )?;
    output.flush()?;
    output.get_ref().sync_all()?;
    println!("{stats:?}");
    Ok(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Row, Store};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn root() -> std::path::PathBuf {
        let p = wasm_direct_example_base::temporary_root().join(format!(
            "spill-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }
    #[test]
    fn skew_exceeds_build_capacity_and_matches_independent_nested_oracle() {
        let root = root();
        let mut s = Store::new();
        for i in 0..61 {
            s.left.put(Row {
                id: i,
                key: if i % 7 == 0 { None } else { Some(i % 3) },
                value: i as i64 - 5,
            });
        }
        for i in 0..317 {
            s.right.put(Row {
                id: i,
                key: Some(i % 3),
                value: (i % 5) as i64,
            });
        }
        s.minimum = 3;
        fs::write(root.join("input.pcd"), engine::encode(&s.snapshot()))
            .unwrap();
        let mut actual = Vec::new();
        let batch = 7;
        let budget = (2 * PARTS + 2) * BUFFER
            + 4096
            + batch * size_of::<Joined>()
            + 11 * size_of::<DiskRow>();
        let stats = snapshot_join(
            &root.join("input.pcd"),
            &root.join("scratch"),
            budget,
            batch,
            |r| {
                assert!(r.len() <= batch);
                actual.extend_from_slice(r);
                Ok(())
            },
        )
        .unwrap();
        let mut expected = Vec::new();
        for l in s.left.rows.values() {
            for r in s.right.rows.values() {
                if l.value >= s.minimum && l.key.is_some() && l.key == r.key {
                    expected.push(Joined {
                        left_id: l.id,
                        right_id: r.id,
                        key: l.key.unwrap(),
                        value: l.value * r.value,
                    });
                }
            }
        }
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
        assert!(stats.right_chunks > PARTS as u64);
        assert_eq!(stats.max_build_rows, 11);
        assert!(stats.operator_buffer_bound <= budget);
    }
    #[test]
    fn malformed_identity_and_truncation_rejected() {
        let root = root();
        fs::write(root.join("left"), "1\tNULL\t2\n1\t2\t3\n").unwrap();
        fs::write(root.join("right"), "1\t2\t3\n").unwrap();
        assert!(
            tsv_join(
                &root.join("left"),
                &root.join("right"),
                &root.join("scratch"),
                i64::MIN,
                200000,
                1,
                |_| Ok(())
            )
            .is_err()
        );
        fs::write(root.join("bad"), b"PCD1").unwrap();
        assert!(
            snapshot_join(
                &root.join("bad"),
                &root.join("bad-scratch"),
                200000,
                1,
                |_| Ok(())
            )
            .is_err()
        );
    }
    #[test]
    fn overflow_and_consumer_failure_propagate() {
        let root = root();
        fs::write(root.join("left"), format!("1\t1\t{}\n", i64::MAX)).unwrap();
        fs::write(root.join("right"), "1\t1\t2\n").unwrap();
        let e = tsv_join(
            &root.join("left"),
            &root.join("right"),
            &root.join("scratch"),
            0,
            200000,
            1,
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(e.to_string().contains("overflow"));
        fs::write(root.join("left2"), "1\t1\t2\n").unwrap();
        let e = tsv_join(
            &root.join("left2"),
            &root.join("right"),
            &root.join("scratch2"),
            0,
            200000,
            1,
            |_| Err(invalid("sink failure")),
        )
        .unwrap_err();
        assert!(e.to_string().contains("sink failure"));
    }
}
