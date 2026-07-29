use core::panic;

/// Handle on panic.
#[panic_handler]
fn panic_handler(info: &panic::PanicInfo) -> ! {
    loop {}
}
