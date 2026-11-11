// The boot image and the hosted check are the same source, and only the parts
// that *are* lang items differ between them.
//
// Gating `no_std` and `no_main` on `not(feature = "std")` holds for every
// hosted build too, and a hosted `no_std` binary refuses outright: the dev
// profile unwinds, and unwinding wants `std`. Under that gate a plain
// `cargo check --workspace` stops at `unwinding panics are not supported
// without std` and reads none of the bootloader.
//
// The condition that holds is the *target*: a boot image is what a target with
// no operating system underneath gets. The bootloader tables, the boot info
// and the entry point are ordinary code that type-checks anywhere, so they
// stay compiled on every target, and the gate covers only [`no_std::panic`] (a
// `#[panic_handler]`, which `std` supplies) and these two crate attributes.
#![cfg_attr(any(target_os = "none", target_os = "uefi"), no_main)]
#![cfg_attr(any(target_os = "none", target_os = "uefi"), no_std)]
#![cfg_attr(target_os = "uefi", allow(incomplete_features))]
#![cfg_attr(target_os = "uefi", feature(const_convert))]
#![cfg_attr(target_os = "uefi", feature(const_option_ops))]
#![cfg_attr(target_os = "uefi", feature(gca_const_items))]
#![cfg_attr(target_os = "uefi", feature(gca_min_const_items))]
#![cfg_attr(target_os = "uefi", feature(generic_const_items))]
#![feature(const_trait_impl)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

mod bootloader;
mod consts;
mod no_std;

#[expect(
    unused_imports,
    reason = "the boot image's entry point is named by \
    the firmware, not by a caller inside this crate; the re-export is what \
    makes it reachable under the name the bootloader spells"
)]
pub(crate) use self::no_std::init;

/// What running the boot image on a hosted target means.
///
/// Nothing: the firmware hands [`init`](self::no_std::init) a
/// [`BootInfo`](self::bootloader::info::BootInfo), and a hosted process has no
/// firmware to be handed one by. The binary still exists on this target so
/// that the code above is type-checked by an ordinary `cargo check`, and
/// saying so is all it can do.
#[cfg(not(any(target_os = "none", target_os = "uefi")))]
fn main() -> ::std::process::ExitCode {
    ::std::eprintln!(
        "{name} is a boot image: it is entered by firmware with a boot info \
         table, and this target has an operating system underneath it \
         instead. Build it for a bare target ({bare}) to get something that \
         can run.",
        name = ::core::env!("CARGO_PKG_NAME"),
        bare = "x86_64-unknown-uefi",
    );
    ::std::process::ExitCode::FAILURE
}
