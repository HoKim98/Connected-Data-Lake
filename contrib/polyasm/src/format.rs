//! Fixed `.poly` record sizes this crate reads, named once by the format,
//! and the arithmetic every codec pass measures records with.
//!
//! Every size here is defined by `polyasm-format`, the one place a PolyASM
//! specification number lives. This module lists the ones this crate
//! advances by, so a reader sees the shape of record it walks.

pub(crate) use polyasm_format::{
    CONTAINER_HEADER_SIZE,
    record::{
        ALWAYS_SCOPE_SIZE, DEBUG_PROJECTION_SIZE, DEBUG_RANGE_SIZE,
        DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE, HINT_SIZE, LOCATION_SIZE,
        RECORD_FUNCTION_HEADER_BYTES, SOURCE_HEADER_SIZE,
    },
};

use crate::{
    error::{Error, ErrorKind},
    result::Result,
};

/// Narrows one count to the width of the field that carries it, and stops
/// with `LimitExceeded` on a count that field cannot spell.
pub(crate) fn narrow<T: TryFrom<usize>>(count: usize) -> Result<T> {
    T::try_from(count).map_err(|_| Error::module(ErrorKind::LimitExceeded))
}

/// Sums `count * stride` over every `(count, stride)` run of a record, and
/// answers [`None`] when any product or the running total overflows.
pub(crate) fn sized(runs: &[(usize, usize)]) -> Option<usize> {
    runs.iter().try_fold(0_usize, |size, &(count, stride)| {
        size.checked_add(count.checked_mul(stride)?)
    })
}
