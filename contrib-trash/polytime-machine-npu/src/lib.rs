//! The Furiosa RNGD card as polytime's machine: [`RngdMachine`], the target
//! a record the placement leaves to the card runs on.
//!
//! The crate exposes that impl struct alone: device discovery and
//! architecture identity, the compiler from PolyASM images to device stages
//! (lifting, stage plans over the target description, lowering), the
//! resident runtime and the serving of bound call sites all answer through
//! the struct's trait impls.
#![allow(
    clippy::as_conversions,
    reason = "every cast places a value into an RNGD command word, descriptor \
              or register field at the width the device defines for it"
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(feature = "std", feature(decl_macro, macro_metavar_expr_concat))]

extern crate alloc;

#[cfg(feature = "std")]
mod arch;
#[cfg(feature = "std")]
mod compiler;
#[cfg(feature = "std")]
mod consts;
#[cfg(feature = "std")]
mod layout;
#[cfg(feature = "std")]
mod lift;
#[cfg(feature = "std")]
mod machine;
#[cfg(all(feature = "linux", target_os = "linux"))]
mod offload;
#[cfg(all(feature = "linux", target_os = "linux"))]
mod pci;
#[cfg(all(feature = "linux", target_os = "linux"))]
mod runtime;
#[cfg(feature = "std")]
mod stage;
#[cfg(feature = "std")]
mod target;

#[cfg(feature = "std")]
use std::{
    collections::BTreeSet,
    path::PathBuf,
    string::String,
    sync::{Arc, OnceLock},
};

/// The RNGD card as a polytime machine.
///
/// Settings are its public fields, and a deployment states them over
/// [`Default`]; everything else the machine does goes through its trait
/// impls.
#[cfg(feature = "std")]
pub struct RngdMachine {
    /// The `.poly` container the machine lowers and serves.
    pub source: Arc<[u8]>,
    /// The wasm-direct-fs root the stage files go to; empty for the root
    /// this process attached.
    pub store: String,
    /// The directory of the stage sets under that root, one subdirectory
    /// per record.
    pub directory: String,
    /// The PEs each device stage spans.
    pub pes: u32,
    /// Device outputs stay on the card until a host access reads them.
    pub lazy: bool,
    /// Bound call sites hand every argument register and the guest stack
    /// pointer (the linear call protocol).
    pub linear: bool,
    /// Each work boundary waits until the deployment serves.
    pub wait: bool,
    /// Call sites another machine serves, by caller record and call pc.
    pub served: BTreeSet<(u32, u32)>,
    /// Where the linear deployment writes its written-granule comparison.
    pub dump: Option<PathBuf>,
    /// The share of the outer time a stored profile ranks a candidate by.
    pub profile_share: u64,
    /// Every guest fault on device pages goes to the log.
    pub host_visibility_trace: bool,
    /// Per-stage phase timing of every resident call.
    pub resident_timing: bool,
    /// Each program's steps of every device stage carry profile pairs
    /// beside the stage's own (layout `profile` "kinds").
    pub profile_kinds: bool,
    /// Wide inputs of every resident call go to the log.
    pub resident_trace: bool,
    /// Every residency decision goes to the log.
    pub residency_decisions: bool,
    /// Sealed pages a later epoch left clean stay sealed.
    pub seal_log: bool,
    /// Fresh ports from 64 KiB take guest pages of their own.
    pub own_pages: bool,
    /// Outputs a call writes whole stay resident whole.
    pub resident_whole: bool,
    /// Inputs compare the pages opened since their last call.
    pub opened_pages: bool,
    /// Outputs the guest reads at once come back with the call.
    pub eager_reads: bool,
    /// The directory every stepped instance of a warm-up writes its
    /// captures to, through the observer factory the machine answers
    /// (`From<RngdMachine>`); the working directory where it names none.
    pub observe: Option<PathBuf>,
    /// The lowering half, opened over the settings at its first use.
    lowering: OnceLock<std::result::Result<machine::Lowering, String>>,
    /// The serving half, opened over the settings at its first iteration.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    serving: OnceLock<Option<crate::offload::OffloadModule>>,
    /// The record a sequential walk opened.
    open: Option<u32>,
    registers: [u64; consts::machine::REGISTERS],
    floats: [u64; consts::machine::REGISTERS],
}
