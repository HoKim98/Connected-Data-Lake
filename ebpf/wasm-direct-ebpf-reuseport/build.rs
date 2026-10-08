//! Keys the rebuild of the program on the `bpf-linker` binary.

use std::io::Write;

use which::which;

/// Rebuilds the crate whenever the `bpf-linker` that `PATH` names changes.
///
/// The program links through `bpf-linker`, a binary outside the dependency
/// graph, so cargo keys the rebuild on the mtime of the one `which
/// bpf-linker` finds.
fn main() {
    let bpf_linker = which("bpf-linker").unwrap();
    let mut stdout = ::std::io::stdout().lock();
    writeln!(
        stdout,
        "cargo:rerun-if-changed={}",
        bpf_linker.to_str().unwrap()
    )
    .unwrap();
}
