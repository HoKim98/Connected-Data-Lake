//! The freestanding half of an RNGD driver, built on wasm-direct-core.
//!
//! This crate carries the driver logic that needs no kernel object: the
//! identities, the window arithmetic, the occupancy bookkeeping and the
//! descriptor shapes. Each module exports its own `extern "C"` surface, and
//! the Rust-for-Linux half under `src/kmod/` calls that surface after kbuild
//! links the archive this crate produces. The surface carries its kernel
//! symbol names on the freestanding target (`target_os = "none"`) the kernel
//! half links; a PolyASM build of the same sources carries Rust paths alone,
//! and PolyASM publishes functions through `#[export]` and `#[offload]`.
//!
//! The two halves are built by different compilers. `cargo` builds these
//! sources for `x86_64-unknown-none`, `ld -r` folds the archive into one
//! relocatable object, and Ubuntu's `rustc 1.91.1` builds `src/kmod/` against
//! the kernel module tree. `examples/furiosa-npu-driver-rngd/runner` drives
//! both steps.
//!
//! Every module answers an unserved interface with a value. No path in this
//! crate ends in a panic, and the kernel boundary carries the fault as
//! `UNSERVED`.

#![no_std]

pub use self::consts::{NO_ROOM, PAGE, UNSERVED};

mod consts;
pub mod identity;
pub mod manage;
pub mod node;
pub mod table;
pub mod transfer;

/// A fault naming the interface this crate leaves unserved.
///
/// The name is the vendor interface this crate owes, spelled the way the
/// reverse-engineering record spells it, so a fault reports which vendor
/// function a caller reached.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Unserved {
    interface: &'static str,
}

impl Unserved {
    /// Names an interface this crate owes and leaves unserved.
    #[must_use]
    pub const fn new(interface: &'static str) -> Self {
        Self { interface }
    }

    /// The vendor interface this fault names.
    #[must_use]
    pub const fn interface(&self) -> &'static str {
        self.interface
    }
}

/// The answer shape every driver operation carries.
pub type Answer<T> = Result<T, Unserved>;

/// Carries an answer with no value across the kernel boundary.
///
/// A served interface answers zero and an unserved one answers [`UNSERVED`].
#[must_use]
pub const fn code(answer: Answer<()>) -> i32 {
    match answer {
        Ok(()) => 0,
        Err(_) => UNSERVED,
    }
}

/// Carries a counted answer across the kernel boundary.
///
/// A served interface answers the count and an unserved one answers
/// [`UNSERVED`]. A count above `i32::MAX` answers [`UNSERVED`] as well, because
/// the boundary carries no wider value.
#[must_use]
pub fn count(answer: Answer<usize>) -> i32 {
    match answer {
        Ok(value) => match i32::try_from(value) {
            Ok(value) => value,
            Err(_) => UNSERVED,
        },
        Err(_) => UNSERVED,
    }
}

/// Places text in a caller-supplied buffer and answers its byte count.
///
/// The answer is the number of bytes written, [`NO_ROOM`] when the buffer
/// holds fewer bytes than the text, and [`UNSERVED`] when the text is an
/// unserved interface. No terminator is appended: the caller owns the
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
        Err(_) => return UNSERVED,
    };
    let bytes = text.as_bytes();
    if bytes.len() > capacity {
        return NO_ROOM;
    }
    if buffer.is_null() {
        return UNSERVED;
    }
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, the length check above keeps the copy inside that range, and the
    // source is an immutable slice apart from it.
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
// archive with undefined symbols and kbuild fails the module.

/// Answers the work-queue abort import with no work to abort.
#[cfg_attr(
    target_os = "none",
    unsafe(export_name = "wasm-direct::runtime::abort")
)]
pub extern "C" fn runtime_abort(_work_id: i32) {}

/// Answers the work-queue termination import with a running work item.
#[cfg_attr(
    target_os = "none",
    unsafe(export_name = "wasm-direct::runtime::is-terminated")
)]
pub extern "C" fn runtime_is_terminated(_work_id: i32) -> bool {
    false
}

/// Answers the work-queue wake import with no queue to wake.
#[cfg_attr(
    target_os = "none",
    unsafe(export_name = "wasm-direct::runtime::wake")
)]
pub extern "C" fn runtime_wake(_work_id: i32) {}

/// Answers the current-work abort import with no work to abort.
#[cfg_attr(
    target_os = "none",
    unsafe(export_name = "wasm-direct::runtime::current::abort")
)]
pub extern "C" fn runtime_current_abort() {}

/// Answers the current-work identity import with the module's single context.
#[cfg_attr(
    target_os = "none",
    unsafe(export_name = "wasm-direct::runtime::current::id")
)]
pub extern "C" fn runtime_current_id() -> i32 {
    0
}

/// Answers the current-work wake import with no queue to wake.
#[cfg_attr(
    target_os = "none",
    unsafe(export_name = "wasm-direct::runtime::current::wake")
)]
pub extern "C" fn runtime_current_wake() {}

/// Answers the current-work abort query with a work item that continues.
#[cfg_attr(
    target_os = "none",
    unsafe(export_name = "wasm-direct::runtime::current::will-abort")
)]
pub extern "C" fn runtime_current_will_abort() -> bool {
    false
}

/// Answers the current-work wake query with a work item that continues.
#[cfg_attr(
    target_os = "none",
    unsafe(export_name = "wasm-direct::runtime::current::will-wake")
)]
pub extern "C" fn runtime_current_will_wake() -> bool {
    false
}

// Page geometry, reached from wasm-direct-core. Every module needs the same
// arithmetic for a mapping window, a descriptor ring and a firmware staging
// buffer, so the crate root carries it once and the kernel half reads it
// through these three exports.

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
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_page_size() -> usize {
    PAGE
}

/// Carries [`pages`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_window_pages(size: usize) -> usize {
    pages(size)
}

/// Carries [`aligned`] to the kernel half as zero or one.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_page_aligned(value: usize) -> i32 {
    i32::from(aligned(value))
}
