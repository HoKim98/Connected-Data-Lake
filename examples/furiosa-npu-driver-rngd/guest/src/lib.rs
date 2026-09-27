//! The freestanding half of an RNGD driver, built on wasm-direct-core.
//!
//! This crate carries the driver logic that needs no kernel object: the
//! identities, the window arithmetic, the occupancy bookkeeping and the
//! descriptor shapes. Each module exports its own `extern "C"` surface, and
//! the Rust-for-Linux half under `src/kmod/` calls that surface after kbuild
//! links the archive this crate produces.
//!
//! The two halves are built by different compilers. `cargo` builds these
//! sources for `x86_64-unknown-none`, `ld -r` folds the archive into one
//! relocatable object, and Ubuntu's `rustc 1.91.1` builds `src/kmod/` against
//! the kernel module tree. `examples/furiosa-npu-driver-rngd/runner` drives
//! both steps.
//!
//! Every module answers an unserved contract with a value. No path in this
//! crate ends in a panic, and the kernel boundary carries the refusal as
//! `REFUSED`.

#![no_std]

pub mod identity;
pub mod manage;
pub mod node;
pub mod serve;
pub mod transfer;

/// The code the kernel boundary carries for a contract this crate does not
/// serve yet. It is `-ENOSYS`, which a caller reads as "the driver has no
/// implementation of this operation".
pub const REFUSED: i32 = -38;

/// The code the kernel boundary carries for a caller-supplied buffer too
/// small for the answer. It is `-ENOSPC`.
pub const NO_ROOM: i32 = -28;

/// A refusal naming the contract that is not served yet.
///
/// The name is the vendor contract this crate owes, spelled the way the
/// reverse-engineering record spells it, so a refusal reports which vendor
/// function a caller reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unserved {
    contract: &'static str,
}

impl Unserved {
    /// Names a contract this crate owes and does not serve yet.
    #[must_use]
    pub const fn new(contract: &'static str) -> Self {
        Self { contract }
    }

    /// The vendor contract this refusal names.
    #[must_use]
    pub const fn contract(&self) -> &'static str {
        self.contract
    }
}

/// The answer shape every driver operation carries.
pub type Answer<T> = Result<T, Unserved>;

/// Carries an answer with no value across the kernel boundary.
///
/// A served contract answers zero and an unserved one answers [`REFUSED`].
#[must_use]
pub const fn code(answer: Answer<()>) -> i32 {
    match answer {
        Ok(()) => 0,
        Err(_) => REFUSED,
    }
}

/// Carries a counted answer across the kernel boundary.
///
/// A served contract answers the count and an unserved one answers
/// [`REFUSED`]. A count above `i32::MAX` answers [`REFUSED`] as well, because
/// the boundary carries no wider value.
#[must_use]
pub fn count(answer: Answer<usize>) -> i32 {
    match answer {
        Ok(value) => match i32::try_from(value) {
            Ok(value) => value,
            Err(_) => REFUSED,
        },
        Err(_) => REFUSED,
    }
}

/// Places text in a caller-supplied buffer and answers its byte count.
///
/// The answer is the number of bytes written, [`NO_ROOM`] when the buffer
/// holds fewer bytes than the text, and [`REFUSED`] when the text is an
/// unserved contract. No terminator is appended: the caller owns the
/// framing, and the kernel half of this driver supplies its own.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
pub unsafe fn place(
    answer: Answer<&str>,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    let text = match answer {
        Ok(text) => text,
        Err(_) => return REFUSED,
    };
    let bytes = text.as_bytes();
    if bytes.len() > capacity {
        return NO_ROOM;
    }
    if buffer.is_null() {
        return REFUSED;
    }
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, the length check above keeps the copy inside that range, and the
    // source is an immutable slice that cannot overlap it.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, bytes.len())
    };
    match i32::try_from(bytes.len()) {
        Ok(written) => written,
        Err(_) => NO_ROOM,
    }
}

// The kernel supplies no wasm-direct work queue, so the runtime ABI
// wasm-direct-core imports resolves to inert definitions inside the module.
// `crates/wasm-direct-core/src/runtime/abi.rs` declares these eight symbols
// and defines none of them; without these definitions `ld -r` leaves the
// archive with undefined symbols and kbuild refuses the module.

/// Answers the work-queue abort import with no work to abort.
#[unsafe(export_name = "wasm-direct::runtime::abort")]
pub extern "C" fn runtime_abort(_work_id: i32) {}

/// Answers the work-queue termination import with a running work item.
#[unsafe(export_name = "wasm-direct::runtime::is-terminated")]
pub extern "C" fn runtime_is_terminated(_work_id: i32) -> bool {
    false
}

/// Answers the work-queue wake import with no queue to wake.
#[unsafe(export_name = "wasm-direct::runtime::wake")]
pub extern "C" fn runtime_wake(_work_id: i32) {}

/// Answers the current-work abort import with no work to abort.
#[unsafe(export_name = "wasm-direct::runtime::current::abort")]
pub extern "C" fn runtime_current_abort() {}

/// Answers the current-work identity import with the module's single context.
#[unsafe(export_name = "wasm-direct::runtime::current::id")]
pub extern "C" fn runtime_current_id() -> i32 {
    0
}

/// Answers the current-work wake import with no queue to wake.
#[unsafe(export_name = "wasm-direct::runtime::current::wake")]
pub extern "C" fn runtime_current_wake() {}

/// Answers the current-work abort query with a work item that continues.
#[unsafe(export_name = "wasm-direct::runtime::current::will-abort")]
pub extern "C" fn runtime_current_will_abort() -> bool {
    false
}

/// Answers the current-work wake query with a work item that continues.
#[unsafe(export_name = "wasm-direct::runtime::current::will-wake")]
pub extern "C" fn runtime_current_will_wake() -> bool {
    false
}

// Page geometry, reached from wasm-direct-core. Every module needs the same
// arithmetic for a mapping window, a descriptor ring and a firmware staging
// buffer, so the crate root carries it once and the kernel half reads it
// through these three exports.

/// The page size wasm-direct-core reports for this target.
pub const PAGE: usize = wasm_direct_core::page::PAGE_SIZE;

/// The whole number of pages a window of `size` bytes occupies.
#[must_use]
pub const fn pages(size: usize) -> usize {
    wasm_direct_core::page::page_size_upper(size) / PAGE
}

/// Reports whether an address starts a page.
#[must_use]
pub const fn aligned(value: usize) -> bool {
    wasm_direct_core::page::is_page_size(value)
}

/// Carries [`PAGE`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_page_size() -> usize {
    PAGE
}

/// Carries [`pages`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_window_pages(size: usize) -> usize {
    pages(size)
}

/// Carries [`aligned`] to the kernel half as zero or one.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_page_aligned(value: usize) -> i32 {
    i32::from(aligned(value))
}
