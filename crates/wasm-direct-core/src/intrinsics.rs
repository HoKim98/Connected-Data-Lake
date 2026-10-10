#[inline]
pub fn abort() -> ! {
    cfg_select! {
        feature = "std" => {
            {
                extern crate std;
                std::process::exit(
                    101, // normal Rust `panic` return code
                )
            }
        }
        feature = "sys" => unsafe {
            ::libc::exit(
                101, // normal Rust `panic` return code
            )
        },
        _ => ::core::intrinsics::abort_immediate(),
    }
}
