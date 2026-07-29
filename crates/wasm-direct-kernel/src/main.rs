#![cfg_attr(not(feature = "std"), no_main)]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(target_os = "uefi", allow(incomplete_features))]
#![cfg_attr(target_os = "uefi", feature(const_convert))]
#![cfg_attr(target_os = "uefi", feature(const_option_ops))]
#![cfg_attr(target_os = "uefi", feature(generic_const_exprs))]
#![feature(const_trait_impl)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

#[cfg(not(feature = "std"))]
mod bootloader;
#[cfg(not(feature = "std"))]
mod no_std;

#[cfg(not(feature = "std"))]
pub(crate) use self::no_std::init;
