#[cfg(feature = "derive")]
pub use wasm_direct_bindgen::TryDefault;

use crate::error::Error;

pub const trait TryDefault: Sized {
    type Error = Error;

    /// Creates a new one with recommended features.
    fn try_default() -> Result<Self, Self::Error>;

    /// Creates a new one without any features.
    #[inline]
    fn try_empty() -> Result<Self, Self::Error> {
        Self::try_default()
    }

    /// Creates a new one with all features.
    #[inline]
    fn try_full() -> Result<Self, Self::Error> {
        Self::try_default()
    }
}

const impl<T> TryDefault for T
where
    Self: [const] Default,
{
    type Error = !;

    #[inline]
    fn try_default() -> Result<Self, Self::Error> {
        Ok(Default::default())
    }
}
