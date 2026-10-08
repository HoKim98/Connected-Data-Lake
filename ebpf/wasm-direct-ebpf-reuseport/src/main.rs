//! The socket-selection program a reuseport group hands an incoming
//! connection to.
//!
//! A `SK_REUSEPORT` program runs when several sockets share one port and the
//! kernel asks which of them a connection belongs to. This one passes TCP and
//! drops everything else, which is the whole of what it decides.
//!
//! # Where this is built
//!
//! Two conditions decide it, and both concern the target.
//!
//! `macros::sk_reuseport`, `programs::SkReuseportContext`, `programs::SK_PASS`
//! and `programs::SK_DROP` live in the `epheo/aya` fork, on its
//! `BPF_PROG_TYPE_SK_REUSEPORT` branch, and the `[patch.crates-io]` in
//! `../Cargo.toml` points `aya-ebpf` at that fork.
//!
//! The program is a `no_std` binary that aborts on panic, so it builds for
//! its own target, `bpfel-unknown-none`. `ebpf/` therefore stands as its own
//! workspace, excluded from the outer one:
//!
//! ```sh
//! cd ebpf && cargo build --target bpfel-unknown-none
//! ```
//!
//! `../.cargo/config.toml` supplies `-Cpanic=abort` and the BTF link flag for
//! that target, `.cargo/config.toml` beside it compiles `core` from source
//! for this tier-3 target, and `build.rs` finds the `bpf-linker` the object
//! comes out of.

#![no_main]
#![no_std]

mod consts;

use aya_ebpf::{
    macros::sk_reuseport,
    programs::{SK_DROP, SK_PASS, SkReuseportContext},
};

use crate::consts::IPPROTO_TCP;

/// Answers whether the reuseport group admits one incoming connection.
///
/// TCP passes and everything else drops; the kernel picks the socket of the
/// group that receives a passed connection.
#[sk_reuseport]
pub fn wasm_direct_ebpf_reuseport(ctx: SkReuseportContext) -> u32 {
    if ctx.ip_protocol() == IPPROTO_TCP {
        SK_PASS
    } else {
        SK_DROP
    }
}

/// Stops the program on a panic.
#[panic_handler]
fn panic(_info: &::core::panic::PanicInfo) -> ! {
    loop {}
}

/// The license the kernel reads to admit GPL-only helpers.
#[unsafe(link_section = "license")]
#[used]
static LICENSE: [u8; 4] = *b"GPL\0";
