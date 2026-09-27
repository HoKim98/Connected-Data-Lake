//! The checkpoint this container decodes with.
//!
//! Every tensor of [`Model`] is borrowed: `wasm_direct_core::math::weights`
//! holds `&'a [u8]` and decodes out of it, so the published payload has to
//! stand in this container's own memory for the whole life of the decoder.
//! That is one placement, made once, and this module is where it is made and
//! where the served request reads it back.
//!
//! [`hold`] takes the borrowed checkpoint and the checked official tokenizer,
//! shape-checks them against [`crate::config`] through [`Model::validate`],
//! and keeps the placement that survives the check. [`held`] answers that
//! placement to the record that serves a request, and answers nothing until
//! a placement has been made. A request that arrives before one answers
//! `503` as a value rather than decoding against memory this container does
//! not hold.
//!
//! The container holds one placement, not one per request: the placement
//! borrows tens of gigabytes and every request reads the same tensors.

pub mod assets;

use alloc::{boxed::Box, vec::Vec};
use core::{
    ptr,
    sync::atomic::{AtomicPtr, AtomicU8, Ordering},
};

use crate::{
    consts::SERVED_CONTEXT, decoder::Model, engine::Refusal,
    tokenizer::OfficialTokenizer,
};
use wasm_direct_core::path::{Path, PathBuf};

/// Checkpoint location mounted into the Linux VM serving the model.
pub const CHECKPOINT_PATH: &str = "/mnt/build/models/furiosa-ai/gpt-oss-120b";

// 0: unopened; 1: one request is loading; 2: placed; 3: failed.
static INIT_STATE: AtomicU8 = AtomicU8::new(0);

/// The bounded model source retained for HTTP serving.
pub struct StreamedPlacement {
    /// Published shard locations and checked tensor shapes.
    pub inventory: assets::Inventory,
    /// The checked official byte-level BPE vocabulary and merge ranks.
    pub tokenizer: OfficialTokenizer,
    /// Final normalization weights.
    pub final_norm: Vec<f32>,
    /// Tokens one served conversation reaches.
    pub context: usize,
}

static STREAMED: AtomicPtr<StreamedPlacement> = AtomicPtr::new(ptr::null_mut());

pub(crate) fn streamed() -> Option<&'static StreamedPlacement> {
    let raw = STREAMED.load(Ordering::Acquire);
    if raw.is_null() {
        return None;
    }
    // SAFETY: the single installer publishes a completed owner and retains
    // it for the process lifetime.
    Some(unsafe { &*raw })
}

/// One placed checkpoint, shared read-only by serving requests.
pub struct Placement {
    /// The borrowed decoder tensors.
    pub model: Model<'static>,
    /// The checked official byte-level BPE vocabulary and merge ranks.
    pub tokenizer: OfficialTokenizer,
    /// Tokens one served conversation reaches.
    pub context: usize,
}

/// The placement this container holds, published once after full validation.
static HELD: AtomicPtr<Placement> = AtomicPtr::new(ptr::null_mut());

/// Places the published checkpoint in this container.
///
/// The shapes are read against [`crate::config`] before the placement is
/// kept, so a payload that disagrees with the published release is refused
/// here rather than at the first token. A second placement is refused.
///
/// # Safety
///
/// The borrowed model buffers remain immutable and valid for the process
/// lifetime. This call publishes one placement atomically for all readers.
pub unsafe fn hold(
    model: Model<'static>,
    tokenizer: OfficialTokenizer,
) -> Result<(), Refusal> {
    model.validate().ok_or(Refusal::CheckpointRejected)?;
    let placement = Placement {
        model,
        tokenizer,
        context: SERVED_CONTEXT,
    };
    let raw = Box::into_raw(Box::new(placement));
    match HELD.compare_exchange(
        ptr::null_mut(),
        raw,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Ok(()),
        Err(_) => {
            // SAFETY: the failed publication leaves this new allocation
            // private to the caller; no reader can have observed it.
            drop(unsafe { Box::from_raw(raw) });
            Err(Refusal::CheckpointRejected)
        }
    }
}

/// The placement this container holds, and nothing before one is made.
pub(crate) fn held() -> Option<&'static Placement> {
    let raw = HELD.load(Ordering::Acquire);
    if raw.is_null() {
        return None;
    }
    // SAFETY: `hold` publishes the allocation only after initialization and
    // never frees a published placement. Readers borrow it immutably.
    Some(unsafe { &*raw })
}

/// Whether this container holds a checkpoint.
#[inline]
pub fn is_held() -> bool {
    held().is_some() || streamed().is_some()
}

/// Installs the bounded inventory, tokenizer, and final norm for HTTP serving.
async fn load_and_hold(directory: &Path) -> Result<(), Refusal> {
    let inventory = assets::inspect(directory)
        .await
        .map_err(|_| Refusal::CheckpointRejected)?;
    let tokenizer = OfficialTokenizer::load(directory)
        .await
        .map_err(|_| Refusal::CheckpointRejected)?;
    let final_norm = inventory
        .read_final_norm()
        .await
        .map_err(|_| Refusal::CheckpointRejected)?;
    let owner = Box::new(StreamedPlacement {
        inventory,
        tokenizer,
        final_norm,
        context: SERVED_CONTEXT,
    });
    STREAMED.store(Box::into_raw(owner), Ordering::Release);
    Ok(())
}

/// Starts the single checkpoint installation on the first valid HTTP request.
/// Concurrent arrivals receive a service-unavailable value while it loads.
pub async fn ensure_loaded() -> Result<(), Refusal> {
    if INIT_STATE.load(Ordering::Acquire) == 2 {
        return streamed()
            .is_some()
            .then_some(())
            .ok_or(Refusal::CheckpointRejected);
    }
    match INIT_STATE.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
    {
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
