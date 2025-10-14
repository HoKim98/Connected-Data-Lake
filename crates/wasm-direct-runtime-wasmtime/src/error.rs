use thiserror::Error;

use crate::feature::Feature;

#[derive(Debug, Error)]
pub(crate) enum RuntimeError {
    #[error("Conflicted resource: {0}")]
    ConflictedResource(u32),
    #[error("Disabled feature: {0}")]
    Disabled(Feature),
    #[error("Cannot find the resource: {0}")]
    MissingResource(u32),
    #[error("Cannot find the resource")]
    MissingResourceMulti,
    #[error("Cannot find the resource")]
    MissingResourceUnique,
}

#[macro_export(local_inner_macros)]
macro_rules! disabled {
    ( $feature:expr ) => {{
        let error = $crate::error::RuntimeError::Disabled($feature);
        #[cfg(debug_assertions)]
        {
            ::core::panic!("{error}");
        }
        #[cfg(not(debug_assertions))]
        {
            return Err(error.into());
        }
    }};
}
