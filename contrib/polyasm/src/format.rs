//! Fixed `.poly` record sizes shared by format producers and consumers.

pub(crate) use polyasm_format::CONTAINER_HEADER_SIZE;

pub(crate) use crate::consts::{
    ALWAYS_SCOPE_SIZE, DEBUG_PROJECTION_SIZE, DEBUG_RANGE_SIZE,
    DEBUG_SCOPE_SIZE, DEBUG_VARIABLE_HEADER_SIZE, FUNCTION_HEADER_SIZE,
    HINT_SIZE, LOCATION_SIZE, SOURCE_HEADER_SIZE,
};
