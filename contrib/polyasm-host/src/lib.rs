#![no_std]

#[cfg(feature = "runtime")]
extern crate alloc;

#[cfg(feature = "runtime")]
mod budgeted_core_host;
#[cfg(feature = "runtime")]
mod core_host;
mod error;
#[cfg(feature = "runtime")]
mod linked_core_abi;

#[cfg(feature = "runtime")]
pub use self::budgeted_core_host::BudgetedCorePortableHost;
#[cfg(feature = "runtime")]
pub use self::core_host::{CoreAbi, CorePortableHost, UnavailableCoreAbi};
pub use self::error::map_result;
#[cfg(feature = "runtime")]
pub use self::linked_core_abi::{LinkedCoreAbi, LinkedWorkCoreAbi};
