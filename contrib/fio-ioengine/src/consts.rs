//! Every constant this crate defines.

use crate::{Error, FIO_IOOPS_VERSION};

/// The engine ABI revision `fio` takes an engine at.
///
/// `fio` publishes it as an unsigned number and reads it back from an engine
/// in a signed field, so the two widths meet here and the narrowing answers.
/// A revision past the signed field stops the build here, so `fio` reads the
/// revision this engine was built against.
pub(crate) const IOENGINE_ABI_VERSION: Error =
    match Error::try_from(FIO_IOOPS_VERSION) {
        Ok(version) => version,
        Err(_) => {
            panic!(
                "the engine ABI revision outgrew the field `fio` reads it in"
            )
        }
    };
