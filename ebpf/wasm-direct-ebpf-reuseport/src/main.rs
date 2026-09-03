//! The socket-selection program a reuseport group hands an incoming
//! connection to.
//!
//! A `SK_REUSEPORT` program runs when several sockets share one port and the
//! kernel has to say which of them a connection belongs to. This one admits
//! TCP and refuses everything else, which is the whole of what it decides
//! today.
//!
//! # This crate does not build, and has not for some time
//!
//! It is a workspace member, so `cargo check --workspace --all-targets`
//! reaches it and stops here, and nothing else in this tree says why. The
//! reason is a dependency that was swapped out from under it.
//!
//! Every item named below (`helpers::generated::bpf_sk_select_reuseport`,
//! `macros::sk_reuseport`, `maps::ReusePortSockArray`,
//! `programs::SkReuseportContext`, `programs::SK_PASS` and
//! `programs::SK_DROP`) lives only in the `epheo/aya` fork, on its
//! `BPF_PROG_TYPE_SK_REUSEPORT` branch. Upstream `aya` carries no
//! `SK_REUSEPORT` program type at all. The root `Cargo.toml` used to point
//! `[patch.crates-io]` at that fork for `aya`, `aya-build`, `aya-ebpf`,
//! `aya-log` and `aya-log-ebpf`; those five lines are commented out, and the
//! pin beside them resolves `aya-ebpf` to `=0.1` from crates.io instead. So
//! this program has named a set of items nothing in the resolved graph
//! defines since the moment the fork was turned off.
//!
//! There is a second refusal underneath the first, and it will still be there
//! when the imports resolve: this is a `no_std` binary whose `core` is the
//! precompiled unwinding one, so the host target answers "unwinding panics
//! are not supported without std". It is built for `bpfel-unknown-none`
//! through `bpf-linker`, which `build.rs` looks for, and a workspace-wide
//! host check reaches it for a target it was never written for.
//!
//! Neither is fixed here. Which of the two answers is wanted (restore the
//! fork, or write this against upstream `aya` and drop the socket selection
//! the fork exists for) is not a decision this file can make, and a crate
//! that quietly did not build was the thing worth saying out loud.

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
/// `bpf_sk_select_reuseport` and a `ReusePortSockArray` would decide, and
/// neither is reachable while the fork above is turned off; a group with no
/// selection lets the kernel choose, which is the behaviour this answers.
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
