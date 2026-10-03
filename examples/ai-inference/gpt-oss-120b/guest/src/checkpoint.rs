//! The checkpoint this container decodes with.
//!
//! The first request that reaches the decoder places the published payload in
//! this container's memory: every tensor is read whole, by one positioned
//! read of its own byte range, and stays resident for the process lifetime.
//! [`held`] answers that placement to every later request, and nothing while
//! it is being made. A request that arrives first answers `503` as a value.

pub mod assets;

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::{
    ptr,
    sync::atomic::{AtomicPtr, AtomicU8, Ordering},
};

use crate::{consts::SERVED_CONTEXT, engine::Refusal, stage_model, tokenizer::OfficialTokenizer};
use wasm_direct_core::fd::AsRawFd;
use wasm_direct_core::fs::{File, FileOptions};
use wasm_direct_core::path::{Path, PathBuf};

/// Checkpoint location mounted into the Linux VM serving the model.
pub const CHECKPOINT_PATH: &str = "/mnt/build/models/furiosa-ai/gpt-oss-120b";

// 0: unopened; 1: one request is loading; 2: placed; 3: failed.
static INIT_STATE: AtomicU8 = AtomicU8::new(0);

/// One placed checkpoint, shared read-only by serving requests.
pub struct Placement {
    /// The resident tensors the stages read.
    pub model: stage_model::Model,
    /// The checked official byte-level BPE vocabulary and merge ranks.
    pub tokenizer: OfficialTokenizer,
    /// Tokens one served conversation reaches.
    pub context: usize,
}

/// The placement this container holds, published once after binding.
static HELD: AtomicPtr<Placement> = AtomicPtr::new(ptr::null_mut());

async fn host_resident_budget() -> Option<u64> {
    let path = PathBuf::try_from("/proc/meminfo").ok()?;
    let file = File::open(&path, FileOptions::default().read_only()).await.ok()?;
    // Procfs supplies live counters through reads while its stat size is zero.
    let mut bytes = Vec::with_capacity(8192);
    let read = wasm_direct_core::builtins::pipe::pread(
        file.fd.as_raw_fd(), 0, &mut bytes, 8192, false).await;
    file.close().await.ok()?;
    read.ok()?;
    let text = core::str::from_utf8(&bytes).ok()?;
    let available_kib = text.lines().find_map(|line| {
        let value = line.strip_prefix("MemAvailable:")?;
        value.split_whitespace().next()?.parse::<u64>().ok()
    })?;
    available_kib.checked_mul(1024)
}

/// The placement this container holds, and nothing before one is made.
pub(crate) fn held() -> Option<&'static Placement> {
    let raw = HELD.load(Ordering::Acquire);
    if raw.is_null() {
        return None;
    }
    // SAFETY: the single installer publishes the allocation after
    // initialization and never frees it. Readers borrow it immutably.
    Some(unsafe { &*raw })
}

/// Whether this container holds a checkpoint.
#[inline]
pub fn is_held() -> bool {
    held().is_some()
}

/// Reads every published tensor into resident memory and binds the stages.
async fn load_and_hold(directory: &Path) -> Result<(), Refusal> {
    let inventory = assets::inspect(directory)
        .await
        .map_err(|_| Refusal::CheckpointRejected)?;
    let tokenizer = OfficialTokenizer::load(directory)
        .await
        .map_err(|_| Refusal::CheckpointRejected)?;
    let required = inventory.payload_bytes().checked_add(1 << 30)
        .ok_or(Refusal::CheckpointRejected)?;
    if host_resident_budget().await.is_none_or(|budget| budget < required) {
        return Err(Refusal::CheckpointAbsent);
    }
    let mut placed: BTreeMap<String, (u64, usize)> = BTreeMap::new();
    let names: Vec<String> = inventory.names().map(String::from).collect();
    for name in names {
        let bytes = inventory.read_tensor(&name).await
            .map_err(|_| Refusal::CheckpointRejected)?;
        // The resident payload lives as long as the published placement.
        let resident: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        placed.insert(name, (resident.as_ptr() as usize as u64, resident.len()));
    }
    inventory.close().await.map_err(|_| Refusal::CheckpointRejected)?;
    let model = stage_model::Model::bind(|name| placed.get(name).copied(), SERVED_CONTEXT)
        .ok_or(Refusal::CheckpointRejected)?;
    let raw = Box::into_raw(Box::new(Placement { model, tokenizer, context: SERVED_CONTEXT }));
    if HELD.compare_exchange(ptr::null_mut(), raw, Ordering::AcqRel, Ordering::Acquire).is_err() {
        // SAFETY: the failed publication leaves this allocation private.
        drop(unsafe { Box::from_raw(raw) });
        return Err(Refusal::CheckpointRejected);
    }
    Ok(())
}

/// Starts the single checkpoint placement on the first decoding request.
/// Concurrent arrivals receive a service-unavailable value while it loads.
pub async fn ensure_loaded() -> Result<(), Refusal> {
    if held().is_some() { return Ok(()); }
    match INIT_STATE.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {}
        Err(1) => return Err(Refusal::CheckpointAbsent),
        Err(_) => return Err(Refusal::CheckpointRejected),
    }
    let result = match PathBuf::try_from(CHECKPOINT_PATH) {
        Ok(path) => load_and_hold(&path).await,
        Err(_) => Err(Refusal::CheckpointRejected),
    };
    INIT_STATE.store(if result.is_ok() { 2 } else { 3 }, Ordering::Release);
    result
}
