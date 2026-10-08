//! Host and PE frames for the authored resident execution loop.

use std::io;

pub const MAGIC: u32 = 0x304e_5450;
pub const HEADER_BYTES: usize = 16;
pub const REPLY_BYTES: usize = 16;
pub const INIT: u16 = 1;
pub const LOAD: u16 = 2;
pub const RUN: u16 = 3;
pub const COPY: u16 = 4;
pub const RUN_COPIES: u16 = 5;
pub const RUN_CACHED: u16 = 6;
/// Runs remembered RUN frames one after another and answers once.
pub const RUN_BATCH: u16 = 7;
/// Entries one RUN_BATCH frame holds: 24 header bytes and one u64 per entry.
pub const BATCH_LIMIT: usize = (1000 - 24) / 8;
/// Names the PE program cache address of each listed task: the PE keeps the
/// task's program there, and a task listed at address 0 streams its program
/// before each run. From the first PLACE on, the host owns every placement.
pub const PLACE: u16 = 8;
pub const COMMAND_CACHE_BYTES: usize = 256 * 1024;
/// Argument words one RUN frame carries in place.
pub const FRAME_ARGV: usize = 122;
/// A RUN frame whose two argument words are `[ARGV_MARKER, count]` hands the
/// task `count` words at [`ARGV_AREA`]: the frame's copy records write them
/// there before the task enters.
pub const ARGV_MARKER: u64 = 0x5344_524f_5756_4752;
/// PE SPM bytes past the reply frame that hold a task's argument words.
pub const ARGV_AREA: u64 = 0x2a_1000;
/// Argument words [`ARGV_AREA`] holds.
pub const ARGV_LIMIT: usize = (0x2b_0000 - 0x2a_1000) / 8;
pub const TASK_LIMIT: u32 = 4096;

fn frame(op: u16, task: u32, body: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(HEADER_BYTES + body.len());
    result.extend_from_slice(&MAGIC.to_le_bytes());
    result.extend_from_slice(&op.to_le_bytes());
    result.extend_from_slice(&0u16.to_le_bytes());
    result.extend_from_slice(&task.to_le_bytes());
    result.extend_from_slice(&(body.len() as u32).to_le_bytes());
    result.extend_from_slice(body);
    result
}

pub fn init(chip: u32, pe: u32, peer: u32, timeout_millis: u64, cache_programs: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    for value in [chip, pe, peer, peer] {
        body.extend_from_slice(&value.to_le_bytes());
    }
    body.extend_from_slice(&timeout_millis.saturating_mul(25_000).to_le_bytes());
    body.extend_from_slice(&(0x10_0000u64 | (u64::from(cache_programs) << 32)).to_le_bytes());
    frame(INIT, 0, &body)
}

pub fn load(task: u32, address: u64, bytes: u32, entry: u32) -> io::Result<Vec<u8>> {
    if task == 0 || task >= TASK_LIMIT || bytes == 0 || bytes > 0x10_0000 || entry >= bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "resident PE task geometry"));
    }
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&address.to_le_bytes());
    body.extend_from_slice(&bytes.to_le_bytes());
    body.extend_from_slice(&entry.to_le_bytes());
    Ok(frame(LOAD, task, &body))
}

pub fn run(task: u32, argv: &[u64]) -> io::Result<Vec<u8>> {
    run_copies(task, argv, &[])
}

pub fn run_cached(task: u32, slot: u16) -> Vec<u8> {
    frame(RUN_CACHED, task, &u64::from(slot).to_le_bytes())
}

/// One frame that runs the remembered RUN frames of `entries` (task, frame
/// cache slot) in order on the lead PE. The reply carries the summed program
/// copy and task ticks, or the first failing status.
pub fn run_batch(entries: &[(u32, u16)]) -> io::Result<Vec<u8>> {
    if entries.is_empty() || entries.len() > BATCH_LIMIT
        || entries.iter().any(|&(task, slot)| task == 0 || task >= TASK_LIMIT || slot == 0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "resident PE batch geometry"));
    }
    let mut body = Vec::with_capacity(8 + entries.len() * 8);
    body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    for &(task, slot) in entries {
        body.extend_from_slice(&(u64::from(task) | (u64::from(slot) << 32)).to_le_bytes());
    }
    Ok(frame(RUN_BATCH, 0, &body))
}

/// One frame that places the programs of `entries` (task, PE cache address
/// or 0) in the lead PE's program cache.
pub fn place(entries: &[(u32, u32)]) -> io::Result<Vec<u8>> {
    if entries.is_empty() || entries.len() > BATCH_LIMIT
        || entries.iter().any(|&(task, address)| task == 0 || task >= TASK_LIMIT || address % 4096 != 0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "resident PE placement geometry"));
    }
    let mut body = Vec::with_capacity(8 + entries.len() * 8);
    body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    for &(task, address) in entries {
        body.extend_from_slice(&(u64::from(task) | (u64::from(address) << 32)).to_le_bytes());
    }
    Ok(frame(PLACE, 0, &body))
}

pub fn run_copies(task: u32, argv: &[u64], transfers: &[(u64, u64, u64)]) -> io::Result<Vec<u8>> {
    if task == 0 || task >= TASK_LIMIT || argv.len() > FRAME_ARGV {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "resident PE invocation geometry"));
    }
    let extent = 24 + argv.len() * 8 + transfers.len() * 24;
    if extent > 1000 { return Err(io::Error::new(io::ErrorKind::InvalidInput, "resident combined frame extent")); }
    let mut body = Vec::with_capacity(extent - HEADER_BYTES);
    body.extend_from_slice(&(argv.len() as u32).to_le_bytes());
    body.extend_from_slice(&(transfers.len() as u32).to_le_bytes());
    for value in argv { body.extend_from_slice(&value.to_le_bytes()); }
    for &(source, destination, bytes) in transfers {
        for value in [source, destination, bytes] { body.extend_from_slice(&value.to_le_bytes()); }
    }
    Ok(frame(if transfers.is_empty() { RUN } else { RUN_COPIES }, task, &body))
}

pub fn copy(transfers: &[(u64, u64, u64)]) -> Vec<u8> {
    let mut body = Vec::with_capacity(transfers.len() * 24);
    for &(source, destination, bytes) in transfers {
        for value in [source, destination, bytes] { body.extend_from_slice(&value.to_le_bytes()); }
    }
    frame(COPY, 0, &body)
}

pub fn reply(bytes: &[u8], opcode: u16, task: u32) -> io::Result<()> {
    if bytes.len() < REPLY_BYTES {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "PE reply frame extent"));
    }
    let word = |start| u32::from_le_bytes(bytes[start..start + 4].try_into().unwrap());
    if word(0) != MAGIC || u16::from_le_bytes(bytes[4..6].try_into().unwrap()) != opcode
        || word(8) != task {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "PE reply frame identity"));
    }
    let status = word(12) as i32;
    if status == 0 { Ok(()) }
    else { Err(io::Error::from_raw_os_error(status.checked_abs().unwrap_or(5))) }
}
