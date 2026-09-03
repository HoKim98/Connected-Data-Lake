use core::{hint, panic};

/// Handle on panic.
///
/// Only a target with no operating system underneath it needs this: on a
/// hosted target `std` already defines `panic_impl`, and defining it a second
/// time is `E0152`. The rest of the crate is target-independent and stays
/// compiled everywhere so that an ordinary `cargo check` still reads it.
#[cfg(any(target_os = "none", target_os = "uefi"))]
#[panic_handler]
fn panic_handler(_info: &panic::PanicInfo) -> ! {
    loop {
        hint::spin_loop()
    }
}
