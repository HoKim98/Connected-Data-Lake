//! Fixed `.poly` record sizes this crate reads, named once by the format.
//!
//! Every size here is defined by `polyasm-format`, which is the only place a
//! PolyASM specification number lives. This module is the list of the ones
//! this crate advances by, so a reader can see what shape of record it walks
//! without the sizes themselves being restated here and free to drift.

pub(crate) use polyasm_format::{
    CONTAINER_HEADER_SIZE,
    record::{
        ALWAYS_SCOPE_SIZE, DEBUG_PROJECTION_SIZE, DEBUG_RANGE_SIZE,
        DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE, HINT_SIZE, LOCATION_SIZE,
        RECORD_FUNCTION_HEADER_BYTES, SOURCE_HEADER_SIZE,
    },
};
