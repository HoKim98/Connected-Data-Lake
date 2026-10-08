//! The guest address space this run stands in, asked rather than declared.
//!
//! A guest is placed inside one reservation of its whole address space: the
//! linear extent at offset zero, the private stack in its own window above it,
//! and an unreadable page at the very top so that no address the guest forms
//! leaves the width it names addresses in. Where those two windows meet is not
//! a property of this build. Two runs of one binary on one kernel are lent
//! different stacks, because the limit is inherited from whoever started the
//! process, and a heap is aligned to whatever page the host it runs on has.
//! So every figure here is a call: a `const` would fix one run's answer into
//! the tree and hand it to every other run.
//!
//! The chain runs one way and each step is the one above it minus what the
//! host answered:
//!
//! - [`guest_address_bytes`] is how much a guest can name at all.
//! - [`guest_page_bytes`] is the granularity every window is cut at.
//! - [`stack_bytes`] is what this host lends, and the only figure asked.
//! - [`max_memory_pages`] is what is left below the stack and the top page.
//! - [`stack_base`] is where those pages end, which is where the stack begins.
//! - [`stack_top`] is where the stack ends, one page below the ceiling.
//!
//! Nothing is answered where the host states no stack. That is one answer and
//! not a failure: a host that lends without limit states no length for the
//! window a guest's stack pointer starts at the top of, and a figure invented
//! for it would be a bound nothing enforces. A caller turns the absence into
//! its own refusal, because "this host places no guest" is a thing a caller
//! reports and never a thing this module decides by picking a number.

use ::polyasm_format::syscall::PointerWidth;
use ::wasm_direct_core::{
    page::{PAGE_SIZE, page_size},
    primitive::{BigPrimitive, Primitive},
};

use crate::global::{remember_stack_bytes, remembered_stack_bytes};

/// How many bytes one guest page holds.
///
/// The host's own page, because every window here is admitted and refused by
/// the kernel a page at a time: a stack window committed at a finer grain
/// would be rounded up by `mprotect` into bytes the guest never asked for, and
/// a read-only extent cut at a finer grain could not be made unwritable at
/// all. `wasm-direct-core` already answers what that page is and nothing is
/// stood up beside it here.
///
/// It says nothing about the wire format, which declares a memory in bytes
/// and carries no page at all. The page is how this host cuts what the image
/// declared, so an image is as valid on a host with a wider page as on one
/// with a narrower.
#[inline]
pub fn guest_page_bytes() -> usize {
    PAGE_SIZE
}

/// How many bytes a guest can name.
///
/// A portable guest forms every address in a `u32` and nothing widens it, so
/// the space it addresses is exactly what that width spans. It is spelled
/// from the width rather than written as a figure, so that a guest whose
/// addresses grew would carry this with it instead of leaving a number here
/// that agreed with nothing.
#[inline]
pub fn guest_address_bytes() -> u64 {
    guest_address_bytes_for(PointerWidth::Bits32)
}

/// The mapped guest-address budget for one pointer ABI.
///
/// PolyASM64 keeps its full 64-bit arithmetic and reserves a one-terabyte
/// virtual window. The window holds large model checkpoints and a separate
/// guest stack; addresses outside it still receive an ordinary bounds fault.
/// Linux maps this window without allocating its physical pages up front.
#[inline]
pub const fn guest_address_bytes_for(width: PointerWidth) -> u64 {
    match width {
        PointerWidth::Bits32 => if cfg!(target_pointer_width = "32") { 1_u64 << 25 } else { 1_u64 << u32::BITS },
        PointerWidth::Bits64 => 1_u64 << 40,
    }
}

/// How many bytes of private stack this run places a guest on.
///
/// What the host lends a thread, cut down to whole guest pages, because the
/// window is committed a page at a time and a tail the kernel would round up
/// is stack the guest was never promised. The host is asked once: the answer
/// cannot change while the process stands, and every stepped guest access
/// resolves its address against this window.
///
/// Nothing where the host states no limit, and nothing where what it lends
/// does not reach one page.
#[inline]
pub fn stack_bytes() -> Option<usize> {
    if let Some(bytes) = remembered_stack_bytes() {
        return Some(bytes);
    }
    let lent = ::wasm_direct_core::stack::stack_bytes().ok()??;
    let held = page_size(lent);
    if held == 0 {
        return None;
    }
    remember_stack_bytes(held);
    Some(held)
}

/// How many guest pages the linear extent may hold.
///
/// Everything the guest can name, less the page at the ceiling and less the
/// stack window, counted in pages. This is the figure that keeps the two
/// windows disjoint: a linear extent of exactly this many pages ends where
/// the stack begins, and one page more would overlap the first stack address.
///
/// Nothing where [`stack_bytes`] answers nothing, and nothing where the stack
/// this host lends is wider than the space a guest addresses.
#[inline]
pub fn max_memory_pages() -> Option<u32> {
    max_memory_pages_for(PointerWidth::Bits32)
}

/// Guest linear pages below the private stack for this pointer ABI.
#[inline]
pub fn max_memory_pages_for(width: PointerWidth) -> Option<u32> {
    let page = u64::from_usize(guest_page_bytes());
    let below = guest_address_bytes_for(width)
        .checked_sub(page)?
        .checked_sub(u64::from_usize(stack_bytes()?))?;
    below.checked_div(page)?.try_to_u32()
}

/// The lowest guest address the private stack occupies.
///
/// Where the linear extent ends, which is the same boundary read from the
/// other side. The linker is handed this as the end of the heap, so an image
/// that carries a boundary record carries this run's boundary and no other.
#[inline]
pub fn stack_base() -> Option<u64> {
    stack_base_for(PointerWidth::Bits32)
}

/// First guest stack address for this pointer ABI.
#[inline]
pub fn stack_base_for(width: PointerWidth) -> Option<u64> {
    u64::from(max_memory_pages_for(width)?)
        .checked_mul(u64::from_usize(guest_page_bytes()))
}

/// The guest address one past the last byte of the private stack.
///
/// Where a guest's stack pointer starts, because PolyASM pushes downward. It
/// lands one page below what a guest can name, so the address is still one a
/// guest forms and the page above it is mapped by nothing.
#[inline]
pub fn stack_top() -> Option<u64> {
    stack_top_for(PointerWidth::Bits32)
}

/// Initial descending stack pointer for this pointer ABI.
#[inline]
pub fn stack_top_for(width: PointerWidth) -> Option<u64> {
    stack_base_for(width)?.checked_add(u64::from_usize(stack_bytes()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_guest_windows_meet_and_never_overlap() {
        let Some(base) = stack_base() else {
            return;
        };
        let Some(top) = stack_top() else {
            return;
        };
        let Some(bytes) = stack_bytes() else {
            return;
        };
        let Some(pages) = max_memory_pages() else {
            return;
        };
        let page = u64::from_usize(guest_page_bytes());
        assert_eq!(u64::from(pages) * page, base);
        assert_eq!(base + u64::from_usize(bytes), top);
        assert!(top < guest_address_bytes());
        assert_eq!(top, guest_address_bytes() - page);
    }

    #[test]
    fn every_window_is_cut_at_whole_guest_pages() {
        let page = guest_page_bytes();
        assert!(page > 0);
        assert!(::wasm_direct_core::page::is_page_size(page));
        if let Some(bytes) = stack_bytes() {
            assert!(::wasm_direct_core::page::is_page_size(bytes));
        }
    }

    #[test]
    fn asking_twice_answers_once() {
        assert_eq!(stack_bytes(), stack_bytes());
        assert_eq!(stack_base(), stack_base());
        assert_eq!(stack_top(), stack_top());
    }

    #[test]
    fn polyasm64_places_a_large_linear_extent_below_its_private_stack() {
        let Some(base) = stack_base_for(PointerWidth::Bits64) else {
            return;
        };
        let Some(top) = stack_top_for(PointerWidth::Bits64) else {
            return;
        };
        assert!(base > 65_u64 * (1 << 30));
        assert_eq!(
            top,
            guest_address_bytes_for(PointerWidth::Bits64)
                - u64::from_usize(guest_page_bytes())
        );
        assert_eq!(
            u64::from(max_memory_pages_for(PointerWidth::Bits64).unwrap())
                * u64::from_usize(guest_page_bytes()),
            base
        );
    }
}
