use core::panic::PanicInfo;

#[cfg(all(
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    ),
    target_os = "linux",
    target_pointer_width = "64"
))]
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}

/// Hands an aborting panic to the machine through its abort intrinsic.
///
/// PolyASM lowers this intrinsic to `Trap`. The machine owns termination and
/// trap diagnostics; the guest does not invoke formatting callbacks or write
/// a panic record before transferring control.
#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    crate::intrinsics::abort()
}
