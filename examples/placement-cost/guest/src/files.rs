//! Files: exclusive publication, fresh directories, observation sinks,
//! runner reports and the tab-separated relation and change formats.
//!
//! [`publish`] writes a new file under a pending name, syncs it, links it to
//! its final name and syncs the directory, so a published file is complete
//! and an existing one keeps its bytes. A publication that stops halfway
//! leaves its pending file for inspection.
//!
//! A relation file holds one row per line: `id`, `key` or `NULL`, `value`,
//! tab-separated. A change file holds one change per line: `upsert`, `left`
//! or `right`, `id`, `key` or `NULL`, `value`; or `delete`, `left` or
//! `right`, `id`.

use alloc::{boxed::Box, format, vec::Vec};
use std::{
    fs::{self, File},
    io::{self, BufRead, BufWriter, Read, Write},
    path::{Path, PathBuf},
    process,
    str::FromStr,
    sync::atomic::{AtomicU64, Ordering},
};

use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    consts::files::{PENDING_SUFFIX, STREAM_BUFFER},
    engine::{self, Change, Delta, Joined, Row, Side, Table},
};

/// The counter that keeps pending names of one process apart.
static NEXT: AtomicU64 = AtomicU64::new(0);

/// Answers a fresh pending path inside `directory`.
pub fn pending(directory: &Path, label: &str) -> PathBuf {
    directory.join(format!(
        "{label}-{}-{}{PENDING_SUFFIX}",
        process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    ))
}

/// Syncs the entries of one directory.
pub fn sync_directory(directory: &Path) -> Result<()> {
    File::open(directory)?.sync_all()?;
    Ok(())
}

/// Answers the directory holding `path`.
pub fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Publishes a new file at `path` with the bytes `write` produces.
///
/// The file reaches `path` complete and synced, and an existing file at
/// `path` keeps its bytes while the publication answers an error.
pub fn publish<T>(
    path: &Path,
    write: impl FnOnce(&mut BufWriter<File>) -> Result<T>,
) -> Result<T> {
    let directory = parent(path);
    let Some(name) = path.file_name() else {
        bail!(InvalidFilename, "{} names a directory", path.display())
    };
    let pending = pending(directory, &name.to_string_lossy());
    let file = File::create_new(&pending)?;
    let mut file = BufWriter::with_capacity(STREAM_BUFFER, file);
    let answer = write(&mut file)?;
    file.flush()?;
    file.get_ref().sync_all()?;
    drop(file);
    fs::hard_link(&pending, path)?;
    sync_directory(directory)?;
    fs::remove_file(&pending)?;
    sync_directory(directory)?;
    Ok(answer)
}

/// Creates a fresh directory `<root>/<label>-<process>-<n>` and answers it.
pub fn fresh_directory(root: &Path, label: &str) -> Result<PathBuf> {
    fs::create_dir_all(root)?;
    loop {
        let path = root.join(format!(
            "{label}-{}-{}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// Answers the sink of one measurement: a new file at `path`, or `fallback`.
pub fn observations<'a>(
    path: Option<&Path>,
    fallback: &'a mut dyn Write,
) -> Result<Box<dyn Write + 'a>> {
    Ok(match path {
        Some(path) => {
            fs::create_dir_all(parent(path))?;
            Box::new(BufWriter::new(File::create_new(path)?))
        }
        None => Box::new(fallback),
    })
}

/// Opens the report of one runner: the file at `path`, created where it is
/// absent and appended to, behind one buffer; `/dev/stdout` names standard
/// output.
pub fn report(path: &Path) -> Result<BufWriter<File>> {
    let file = File::options().append(true).create(true).open(path)?;
    Ok(BufWriter::with_capacity(STREAM_BUFFER, file))
}

/// Reads one file of at most `limit` bytes.
pub fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        bail!(FileTooLarge, "{} holds over {limit} bytes", path.display())
    }
    Ok(bytes)
}

/// Reads one encoded delta of at most `limit` bytes.
pub fn read_delta(path: &Path, limit: u64) -> Result<Delta> {
    engine::decode(&read_limited(path, limit)?)
}

/// Parses one field.
fn field<T: FromStr>(text: &str, line: usize) -> Result<T> {
    text.parse()
        .or_else(|_| bail!(InvalidData, "line {line}: field {text:?}"))
}

/// Parses one key field, `NULL` included.
fn key(text: &str, line: usize) -> Result<Option<u64>> {
    if text == "NULL" {
        Ok(None)
    } else {
        field(text, line).map(Some)
    }
}

/// Parses one relation name.
fn side(text: &str, line: usize) -> Result<Side> {
    match text {
        "left" => Ok(Side::Left),
        "right" => Ok(Side::Right),
        _ => bail!(InvalidData, "line {line}: relation {text:?}"),
    }
}

/// Reads one relation file.
pub fn relation(reader: impl BufRead) -> Result<Table> {
    let mut table = Table::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        let number = index.saturating_add(1);
        let [id, key_text, value] = *line.split('\t').collect::<Vec<_>>()
        else {
            bail!(InvalidData, "line {number}: id, key or NULL, value")
        };
        let row = Row {
            id: field(id, number)?,
            key: key(key_text, number)?,
            value: field(value, number)?,
        };
        if table.get(row.id).is_some() {
            bail!(InvalidData, "line {number}: row {} repeats", row.id)
        }
        table.put(row);
    }
    Ok(table)
}

/// Reads one change file.
pub fn changes(reader: impl BufRead) -> Result<Vec<Change>> {
    let mut changes = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        let number = index.saturating_add(1);
        let change = match *line.split('\t').collect::<Vec<_>>() {
            ["upsert", relation, id, key_text, value] => Change::Upsert {
                side: side(relation, number)?,
                row: Row {
                    id: field(id, number)?,
                    key: key(key_text, number)?,
                    value: field(value, number)?,
                },
            },
            ["delete", relation, id] => Change::Delete {
                side: side(relation, number)?,
                id: field(id, number)?,
            },
            _ => bail!(
                InvalidData,
                "line {number}: upsert with five fields or delete with three",
            ),
        };
        changes.push(change);
    }
    Ok(changes)
}

/// Writes joined rows as tab-separated lines: left id, right id, key, value.
pub fn write_rows(out: &mut impl Write, rows: &[Joined]) -> Result<()> {
    for row in rows {
        writeln!(
            out,
            "{}\t{}\t{}\t{}",
            row.left_id, row.right_id, row.key, row.value,
        )?;
    }
    Ok(())
}
