//! Fixed `.poly` record sizes shared by format producers and consumers.

pub(crate) const ALWAYS_SCOPE_SIZE: usize = 16;
pub(crate) const DEBUG_PROJECTION_SIZE: usize = 16;
pub(crate) const DEBUG_RANGE_SIZE: usize = 8;
pub(crate) const DEBUG_SCOPE_SIZE: usize = 4;
pub(crate) const DEBUG_VARIABLE_HEADER_SIZE: usize = 20;
pub(crate) const FUNCTION_HEADER_SIZE: usize = 36;
pub(crate) const HINT_SIZE: usize = 20;
pub(crate) const LOCATION_SIZE: usize = 16;
pub(crate) const SOURCE_HEADER_SIZE: usize = 8;

pub(crate) use polyasm_format::HEADER_SIZE;
