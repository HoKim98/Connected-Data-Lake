//! What the memory a stepped instance runs over answers about its own spans.
//!
//! One pair of values sent a reading wrong: `read_only_enforced = false`
//! standing beside `read_only.len() = 1`. Read as "the host protects nothing,
//! so the image marked nothing", it says a write into the image's non-writable
//! span is a write the memory admits, and a store refused at that span then
//! looks like a lost base rather than a refused permission.
//!
//! The pair means something narrower, and this file is that meaning as values.
//! A stepped instance lends a boxed allocation, which is not the head of a
//! guest address-space reservation, so the host has no mapping to protect and
//! answers that it enforces nothing. The span the linker recorded is still
//! carried, and the memory still refuses every write into it by its own test.
//! Not enforced is not permitted.
//!
//! The two refusals are asserted apart here for the same reason: a write past
//! the window and a write into a span lent for reading answer two different
//! kinds, so anything that folds them into one absence is throwing away an
//! answer the memory already has.
#![cfg(feature = "runtime-portable")]

use ::polytime_core::portable::error::ErrorKind;
use ::polytime_machine_host::{
    fixed::guest_page_bytes,
    portable::memory::{Memory, PortableGuestMemory, PrivateStack},
};

/// How many guest pages the lending below stands over.
///
/// One, which is the fewest an instance can lend and enough to hold every
/// span this file names.
const PAGES: u32 = 1;

/// How many bytes of image the lending below is initialized from.
const IMAGE_BYTES: usize = 4096;

/// Where the image's non-writable span starts.
const READ_ONLY_AT: usize = 1024;

/// Where it ends.
const READ_ONLY_END: usize = 2048;

/// How many bytes every access below reaches.
const WIDTH: usize = 8;

/// The byte the image is written from, so a read answers the image and not a
/// zeroed allocation.
const WRITTEN: u8 = 0x5A;

/// Answers the memory one stepped instance lends, over one boxed allocation.
///
/// The same allocation shape the facade builds for a stepped run: a boxed
/// slice of one guest page, the image written over its head, and the one
/// non-writable span the linker recorded. No private stack, because nothing
/// here names a stack address and a stack would be an extent these assertions
/// are not about.
fn lent() -> Memory<Box<[u8]>> {
    let linear: Box<[u8]> = vec![0_u8; guest_page_bytes()].into_boxed_slice();
    let image = vec![WRITTEN; IMAGE_BYTES];

    Memory::preserving(
        linear,
        PAGES,
        &image,
        ::core::slice::from_ref(&(READ_ONLY_AT..READ_ONLY_END)),
        PrivateStack::Absent,
    )
    .expect("one page of guest memory over a boxed allocation")
}

#[test]
fn a_boxed_allocation_carries_the_span_it_does_not_enforce() {
    let memory = self::lent();

    assert!(
        !memory.read_only_enforced(),
        "a boxed allocation heads no guest reservation, so the host has no \
         mapping to protect and enforces nothing",
    );
    assert_eq!(
        memory.read_only_ranges(),
        [READ_ONLY_AT..READ_ONLY_END],
        "the spans the linker recorded are carried whether or not the host \
         protects them, and each is carried as itself: a hull folded them to \
         one range and put the writable heap standing between two of them \
         inside it",
    );
}

#[test]
fn a_span_the_host_enforces_nothing_of_is_still_refused_by_the_memory() {
    let mut memory = self::lent();

    let held = memory
        .read(u64::try_from(READ_ONLY_AT).unwrap_or_default(), WIDTH, None)
        .expect("a span the image marked non-writable is readable");
    assert_eq!(held, [WRITTEN; WIDTH]);

    let refused = memory
        .write(u64::try_from(READ_ONLY_AT).unwrap_or_default(), WIDTH, None)
        .expect_err("a span the image marked non-writable admits no write");
    assert_eq!(
        refused.kind(),
        ErrorKind::MemoryReadOnly,
        "enforced by the host and permitted by the memory are two facts, and \
         only the first is false here",
    );
}

#[test]
fn the_span_below_the_read_only_one_is_lent_for_writing() {
    let mut memory = self::lent();

    memory
        .write(0, WIDTH, None)
        .expect("the window below the non-writable span is writable");
}

#[test]
fn a_write_past_the_window_answers_a_different_kind_than_a_read_only_one() {
    let mut memory = self::lent();
    let beyond = u64::try_from(guest_page_bytes().saturating_add(WIDTH))
        .unwrap_or_default();

    let outside = memory
        .write(beyond, WIDTH, None)
        .expect_err("an address past the window is lent for nothing");
    let readable = memory
        .write(u64::try_from(READ_ONLY_AT).unwrap_or_default(), WIDTH, None)
        .expect_err("a span the image marked non-writable admits no write");

    assert_eq!(outside.kind(), ErrorKind::MemoryOutOfBounds);
    assert_eq!(readable.kind(), ErrorKind::MemoryReadOnly);
    assert_ne!(
        outside.kind(),
        readable.kind(),
        "the memory answers the two reasons apart, so a caller that folds \
         them into one absence is dropping an answer it was already given",
    );
}
