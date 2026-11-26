//! The functions of the transfer set over bytes.

use crate::{Descriptor, intrinsics};

/// The functions of the transfer set over bytes.
pub trait Transfer: Sized {
    /// Copies the strided block `descriptor` names from `from` into `to`.
    ///
    /// # Safety
    ///
    /// `from` names every byte of the block the call reads and `to` names
    /// every byte of the block the call writes.
    unsafe fn copy_strided(
        descriptor: Descriptor,
        to: *mut Self,
        from: *const Self,
    );

    /// Writes into each row of `width` bytes of `to` the row of `table` the
    /// index at its place in `indices` names.
    fn gather_rows(
        width: usize,
        indices: &[usize],
        table: &[Self],
        to: &mut [Self],
    );

    /// Writes each row of `width` bytes of `from` into the row of `table`
    /// the index at its place in `indices` names.
    fn scatter_rows(
        width: usize,
        indices: &[usize],
        from: &[Self],
        table: &mut [Self],
    );
}

#[cfg(not(bootstrap))]
impl Transfer for u8 {
    #[inline(always)]
    unsafe fn copy_strided(
        descriptor: Descriptor,
        to: *mut u8,
        from: *const u8,
    ) {
        // SAFETY: forwarded from the caller.
        unsafe { intrinsics::__copy_strided(descriptor, to, from) }
    }

    #[inline(always)]
    fn gather_rows(
        width: usize,
        indices: &[usize],
        table: &[u8],
        to: &mut [u8],
    ) {
        intrinsics::__gather_rows(width, indices, table, to)
    }

    #[inline(always)]
    fn scatter_rows(
        width: usize,
        indices: &[usize],
        from: &[u8],
        table: &mut [u8],
    ) {
        intrinsics::__scatter_rows(width, indices, from, table)
    }
}
