//! Every static this crate defines.
//!
//! There are two, and both exist because the thing they name has to be one
//! per process rather than one per caller.
//!
//! [`ALLOCATOR`] is the process's global allocator. `#[global_allocator]`
//! selects it by attribute, so it has to be a `static` -- there is no other
//! form the attribute accepts -- and there can be exactly one in a linked
//! artifact. [`MEMORY_TEST_LOCK`] serialises the tests that install a guest
//! memory, which is likewise process-wide state: two such tests running on
//! different threads of one harness would otherwise interleave their
//! installations. Neither is mutable state the program reads for its own
//! sake; each is a process-scoped resource that has no owner to hang off.

#[cfg(not(test))]
use ::wasm_direct_core::alloc::GlobalAlloc;
#[cfg(test)]
use core::sync::atomic::AtomicBool;

/// Serialises the tests that install a guest memory.
///
/// A guest memory is installed at a fixed virtual base, so two tests that
/// install one at the same time would contend for the same address range and
/// one of them would fail to map. The lock is an `AtomicBool` spun on rather
/// than a mutex because the crate is `no_std` and the contention is between a
/// handful of tests, not a workload.
///
/// It is a `static` because the address range it guards is process-wide:
/// there is no instance for it to belong to.
#[cfg(test)]
pub(crate) static MEMORY_TEST_LOCK: AtomicBool = AtomicBool::new(false);

/// The process's global allocator.
///
/// `wasm-direct-core` is taken with `foreign-lang-items`, so the artifact that
/// links it owns the allocator rather than the library: a `std` test harness
/// linking the same rlib owns it through `std`, and this binary owns it here.
/// That is why it is gated out under `cfg(test)` -- two global allocators in
/// one artifact do not link. It is the core's own first-party Linux
/// allocator, so the binary carries no allocator of its own.
///
/// It is a `static` because `#[global_allocator]` accepts nothing else.
#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: GlobalAlloc = GlobalAlloc::new();
