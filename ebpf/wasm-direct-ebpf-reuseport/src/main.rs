//! The socket-selection program a reuseport group hands an incoming
//! connection to.
//!
//! A `SK_REUSEPORT` program runs when several sockets share one port and the
//! kernel has to say which of them a connection belongs to. This one admits
//! TCP and refuses everything else, which is the whole of what it decides.
//!
//! # Where this is built
//!
//! Two conditions decide it, and both concern the target rather than the text.
//!
//! `macros::sk_reuseport`, `programs::SkReuseportContext`, `programs::SK_PASS`
//! and `programs::SK_DROP`, together with
//! `helpers::generated::bpf_sk_select_reuseport` and
//! `maps::ReusePortSockArray` that a selection wants, live only in the
//! `epheo/aya` fork, on its `BPF_PROG_TYPE_SK_REUSEPORT` branch. Upstream
//! `aya` carries no `SK_REUSEPORT` program type at all, so the
//! `[patch.crates-io]` in `../Cargo.toml` points `aya-ebpf` at that fork; with
//! that patch absent, this program names a set of items nothing in the
//! resolved graph defines.
//!
//! Under that sits a second condition that no import settles: this is a
//! `no_std` binary, and `x86_64-unknown-linux-gnu`'s precompiled `core`
//! unwinds, so a host build answers "unwinding panics are not supported
//! without std" before reading a line. That answer names the host as the wrong
//! target. `ebpf/` therefore stands as its own workspace, excluded from the
//! outer one, and this program is built for the one target it has:
//!
//! ```sh
//! cd ebpf && cargo build --target bpfel-unknown-none
//! ```
//!
//! `../.cargo/config.toml` supplies `-Cpanic=abort` and the BTF link flag for
//! that target, `.cargo/config.toml` beside it compiles `core` from source
//! (rustup ships none for a tier-3 target), and `build.rs` finds the
//! `bpf-linker` the object comes out of.

#![no_main]
#![no_std]

use aya_ebpf::{
    macros::sk_reuseport,
    programs::{SK_DROP, SK_PASS, SkReuseportContext},
};

/// The protocol number a TCP connection carries.
const IPPROTO_TCP: u32 = 6;

/// Answers whether the reuseport group admits one incoming connection.
///
/// TCP is admitted and everything else refused. Selecting *which* socket of
/// the group receives an admitted connection is what
/// `bpf_sk_select_reuseport` and a `ReusePortSockArray` decide, and this
/// program calls neither: a group whose program selects nothing lets the
/// kernel choose, which is the behaviour answered here. Nothing in this tree
/// loads the program yet, so there is no socket array for it to choose from.
#[sk_reuseport]
pub fn wasm_direct_ebpf_reuseport(ctx: SkReuseportContext) -> u32 {
    if ctx.ip_protocol() == IPPROTO_TCP {
        SK_PASS
    } else {
        SK_DROP
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &::core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
