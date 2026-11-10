//! Zero-copy delivery proxy: maps a file and folds FNV-1a over the mapping in
//! place, with zero read() copies into a user buffer. This models the CXL
//! transport's consumer, which reads the shared slot in place with zero
//! boundary copies. Compare against exp-fnvfold (read() plus fold, the
//! copy-based delivery): the fold and so the checksum match, and the delivery
//! copy is the one difference.
use std::{
    fs::File, io, os::fd::AsRawFd, path::PathBuf, process::ExitCode, ptr, slice,
};

use clap::Parser;
use wasm_direct_example_cxl_experiments::{Fold, consts, emit, execute};

/// Folds one file through a private read-only mapping.
#[derive(Parser)]
#[command(about = "Fold FNV-1a over a file mapping in place")]
struct Arguments {
    /// File to map and fold.
    file: PathBuf,
    /// File the fold appends to; the log when unset.
    #[arg(long)]
    output: Option<PathBuf>,

    /// The log level and export of every event the tool records.
    #[cfg(feature = "tracing")]
    #[command(flatten)]
    runtime: ::wasm_direct_core::RuntimeBuilder,
}

fn main() -> ExitCode {
    let Arguments {
        file: path,
        output: target,
        #[cfg(feature = "tracing")]
        runtime,
    } = Arguments::parse();
    #[cfg(feature = "tracing")]
    ::wasm_direct_core::edma::EDMABuilder::observe(runtime.edma.openark);
    execute(|| {
        let file = File::open(&path)?;
        let len = usize::try_from(file.metadata()?.len())
            .map_err(io::Error::other)?;
        // SAFETY: a fresh private read-only mapping of an open file.
        let base = unsafe {
            ::libc::mmap(
                ptr::null_mut(),
                len,
                consts::PROT_READ,
                consts::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if base == consts::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the mapping spans `len` readable bytes until the unmap.
        let bytes = unsafe { slice::from_raw_parts(base.cast::<u8>(), len) };
        // Read in place: zero boundary copies.
        let fold = Fold::Fnv.fold(Fold::Fnv.init(), bytes);
        // SAFETY: `base` and `len` name the mapping above, unused from here.
        unsafe { ::libc::munmap(base, len) };
        emit(target.as_deref(), format_args!("{fold:016x}"))
    })
}
