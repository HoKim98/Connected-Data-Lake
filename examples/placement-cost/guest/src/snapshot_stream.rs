//! Merge a bounded transaction into a sorted PCD1 snapshot without loading
//! the base relations. Caller owns immutable input files and the transaction.
//! The new snapshot is fsynced and published exclusively; failed pending bytes
//! remain available. The disk-backed live store uses this merge implementation.
use crate::engine::{Change, Delta, Row};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
fn invalid(s: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.to_string())
}
fn integer(r: &mut impl Read) -> io::Result<u64> {
    let mut b = [0; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
fn byte(r: &mut impl Read) -> io::Result<u8> {
    let mut b = [0];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
fn emit(w: &mut impl Write, right: bool, row: &Row) -> io::Result<()> {
    w.write_all(&[u8::from(right)])?;
    w.write_all(&row.id.to_le_bytes())?;
    w.write_all(&[u8::from(row.key.is_some())])?;
    w.write_all(&row.key.unwrap_or(0).to_le_bytes())?;
    w.write_all(&row.value.to_le_bytes())
}
#[derive(Debug)]
pub struct Applied {
    pub sequence: u64,
    pub pipeline: u64,
    pub rows: u64,
    pub distinct_changes: usize,
    pub source_bytes: u64,
    pub output_bytes: u64,
}
pub fn apply(
    input: &Path,
    delta: &Delta,
    output: &Path,
    max_changes: usize,
) -> io::Result<Applied> {
    if delta.changes.len() > max_changes {
        return Err(invalid(
            "transaction exceeds streaming merge change budget",
        ));
    }
    let mut reader = BufReader::with_capacity(65536, File::open(input)?);
    let source_bytes = reader.get_ref().metadata()?.len();
    let mut magic = [0; 4];
    reader.read_exact(&mut magic)?;
    if &magic != b"PCD1" {
        return Err(invalid("bad snapshot magic"));
    }
    let sequence = integer(&mut reader)?;
    let pipeline = integer(&mut reader)?;
    let minimum = integer(&mut reader)? as i64;
    let count = integer(&mut reader)?;
    if sequence.checked_add(1) != Some(delta.sequence) {
        return Err(invalid("snapshot transaction sequence gap or replay"));
    }
    if delta.pipeline < pipeline
        || delta.pipeline > pipeline.saturating_add(1)
        || (delta.pipeline == pipeline && delta.minimum != minimum)
    {
        return Err(invalid("invalid streaming pipeline transition"));
    }
    let mut changes = BTreeMap::new();
    for c in &delta.changes {
        match c {
            Change::Upsert { right, row } => {
                changes.insert((*right, row.id), Some(row));
            }
            Change::Delete { right, id } => {
                changes.insert((*right, *id), None);
            }
        }
    }
    let distinct_changes = changes.len();
    let mut changes = changes.into_iter().peekable();
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = output
        .file_name()
        .ok_or_else(|| invalid("missing snapshot output name"))?
        .to_string_lossy();
    let pending = parent.join(format!(
        "{name}.{}-{}.pending",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut writer = BufWriter::with_capacity(
        65536,
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&pending)?,
    );
    writer.write_all(b"PCD1")?;
    for x in [delta.sequence, delta.pipeline, delta.minimum as u64, 0] {
        writer.write_all(&x.to_le_bytes())?;
    }
    let mut rows = 0u64;
    let mut previous = None;
    for _ in 0..count {
        let tag = byte(&mut reader)?;
        if tag > 1 {
            return Err(invalid("snapshot contains non-upsert"));
        }
        let right = tag == 1;
        let id = integer(&mut reader)?;
        let valid = byte(&mut reader)?;
        if valid > 1 {
            return Err(invalid("invalid snapshot null flag"));
        }
        let key = integer(&mut reader)?;
        if valid == 0 && key != 0 {
            return Err(invalid("noncanonical snapshot null key"));
        }
        let value = integer(&mut reader)? as i64;
        let row = Row {
            id,
            key: if valid == 1 { Some(key) } else { None },
            value,
        };
        let identity = (right, id);
        if previous.is_some_and(|p| p >= identity) {
            return Err(invalid(
                "snapshot rows must be sorted unique table/identity pairs",
            ));
        }
        previous = Some(identity);
        while changes.peek().is_some_and(|(id, _)| *id < identity) {
            let ((side, _), update) = changes.next().unwrap();
            if let Some(row) = update {
                emit(&mut writer, side, row)?;
                rows = rows
                    .checked_add(1)
                    .ok_or_else(|| invalid("snapshot count overflow"))?;
            }
        }
        if changes.peek().is_some_and(|(id, _)| *id == identity) {
            let ((side, _), update) = changes.next().unwrap();
            if let Some(row) = update {
                emit(&mut writer, side, row)?;
                rows += 1;
            }
        } else {
            emit(&mut writer, right, &row)?;
            rows += 1;
        }
    }
    let mut trailing = [0];
    if reader.read(&mut trailing)? != 0 {
        return Err(invalid("trailing snapshot bytes"));
    }
    for ((right, _), update) in changes {
        if let Some(row) = update {
            emit(&mut writer, right, row)?;
            rows = rows
                .checked_add(1)
                .ok_or_else(|| invalid("snapshot count overflow"))?;
        }
    }
    writer.seek(SeekFrom::Start(28))?;
    writer.write_all(&rows.to_le_bytes())?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    let output_bytes = writer.get_ref().metadata()?.len();
    drop(writer);
    fs::hard_link(&pending, output)?;
    File::open(parent)?.sync_all()?;
    fs::remove_file(&pending)?;
    File::open(parent)?.sync_all()?;
    Ok(Applied {
        sequence: delta.sequence,
        pipeline: delta.pipeline,
        rows,
        distinct_changes,
        source_bytes,
        output_bytes,
    })
}
pub fn command(args: &[String]) -> io::Result<bool> {
    if args.get(1).map(String::as_str) != Some("apply-streaming-snapshot") {
        return Ok(false);
    }
    if args.len() != 6 {
        return Err(invalid(
            "apply-streaming-snapshot INPUT.pcd DELTA.pcd NEW_OUTPUT.pcd MAX_CHANGES",
        ));
    }
    let f = File::open(&args[3])?;
    if f.metadata()?.len() > 16 * 1024 * 1024 {
        return Err(invalid("delta file exceeds 16 MiB input cap"));
    }
    let mut bytes = Vec::new();
    f.take(16 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(invalid("growing delta file exceeds input cap"));
    }
    let delta = crate::engine::decode(&bytes).map_err(invalid)?;
    let limit = args[5].parse().map_err(invalid)?;
    println!(
        "{:?}",
        apply(Path::new(&args[2]), &delta, Path::new(&args[4]), limit)?
    );
    Ok(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{self, Store};
    fn root() -> std::path::PathBuf {
        let p = wasm_direct_example_base::temporary_root().join(format!(
            "snapshot-stream-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }
    #[test]
    fn streaming_changes_match_indexed_engine_and_publish_exclusively() {
        let root = root();
        let mut s = Store::new();
        for right in [false, true] {
            for id in 0..257 {
                let t = if right { &mut s.right } else { &mut s.left };
                t.put(Row {
                    id,
                    key: if id % 7 == 0 { None } else { Some(id % 31) },
                    value: id as i64 - 9,
                });
            }
        }
        let input = root.join("base.pcd");
        fs::write(&input, engine::encode(&s.snapshot())).unwrap();
        let mut previous = input;
        for sequence in 1..=7 {
            let mut changes = Vec::new();
            for i in 0..31 {
                let right = i % 2 == 0;
                let id = (sequence * 31 + i) % 300;
                changes.push(Change::Delete { right, id });
                changes.push(Change::Upsert {
                    right,
                    row: Row {
                        id,
                        key: Some(i % 17),
                        value: i as i64,
                    },
                });
                if i % 3 == 0 {
                    changes.push(Change::Delete { right, id });
                }
            }
            let d = Delta {
                sequence,
                pipeline: sequence,
                minimum: sequence as i64,
                changes,
            };
            let out = root.join(format!("{sequence}.pcd"));
            let applied = apply(&previous, &d, &out, 100).unwrap();
            s.apply(&d).unwrap();
            assert_eq!(fs::read(&out).unwrap(), engine::encode(&s.snapshot()));
            assert_eq!(
                applied.rows,
                (s.left.rows.len() + s.right.rows.len()) as u64
            );
            assert!(apply(&previous, &d, &out, 100).is_err());
            previous = out;
        }
    }
    #[test]
    fn malformed_base_and_metadata_do_not_publish() {
        let root = root();
        let base = root.join("base");
        let mut bytes = engine::encode(&Store::new().snapshot());
        bytes.push(0);
        fs::write(&base, bytes).unwrap();
        let d = Delta {
            sequence: 1,
            pipeline: 0,
            minimum: i64::MIN,
            changes: vec![],
        };
        let out = root.join("out");
        assert!(apply(&base, &d, &out, 0).is_err());
        assert!(!out.exists());
        assert!(fs::read_dir(&root).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".pending")
        }));
        let mut d = d;
        d.sequence = 2;
        assert!(apply(&base, &d, &out, 0).is_err());
    }
}
