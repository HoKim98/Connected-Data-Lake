use cranelift_codegen::settings::{self, Configurable};

use crate::error::{Error, ErrorKind, Result};

pub(crate) use ::polyasm_format::CLIF_SHARED_SETTINGS as CLIF_SETTINGS;

pub(crate) fn builder() -> Result<settings::Builder> {
    let mut builder = settings::builder();
    for (name, value) in CLIF_SETTINGS {
        builder
            .set(name, value)
            .map_err(|_| Error::new(ErrorKind::NativeCompilation))?;
    }
    Ok(builder)
}

#[cfg(feature = "guard-verify")]
pub(crate) fn flags() -> Result<settings::Flags> {
    builder().map(settings::Flags::new)
}
