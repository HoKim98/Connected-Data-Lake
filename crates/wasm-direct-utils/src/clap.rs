#[cfg(feature = "clap")]
pub use ::clap::{Args, FromArgMatches};

#[cfg(not(feature = "clap"))]
pub use ::core::any::{Any as Args, Any as FromArgMatches};
