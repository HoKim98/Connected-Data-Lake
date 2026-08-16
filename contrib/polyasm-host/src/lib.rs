#![no_std]

#[cfg(feature = "runtime")]
mod budgeted_core_host;
#[cfg(feature = "runtime")]
mod core_host;
mod error;

#[cfg(feature = "runtime")]
pub use self::budgeted_core_host::BudgetedCorePortableHost;
#[cfg(feature = "runtime")]
pub use self::core_host::{CoreAbi, CorePortableHost, UnavailableCoreAbi};
pub use self::error::map_result;
