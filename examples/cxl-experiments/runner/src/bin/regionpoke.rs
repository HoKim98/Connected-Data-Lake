//! Byte-level poke into a shared region: reads bytes from stdin and stores
//! them at `<byte-offset>` in `<path>` through a `MAP_SHARED` mapping.
//!
//! The fault-injection scripts corrupt region bytes with `dd conv=notrunc`,
//! which works for a regular backing file; a Device-DAX character device
//! exposes `mmap(2)` alone, with zero `write(2)` paths. This helper is the
//! substrate-independent equivalent: for a regular file a shared-mapping
//! store and `dd` are interchangeable, so the suite uses this one mechanism
//! for both substrates.
//!
//! Usage: `printf '\xde\xad' | regionpoke <path> <byte-offset>`
//!        `regionpoke --zero <byte-length> <path> <byte-offset>`
//!
//! `--zero` blanks `[offset, offset+length)`, giving an offset region on a
//! shared device the same fresh-region semantics a deleted-and-recreated
//! backing file has: a consumer that attaches early sees an unformatted
//! region and waits for the producer's format instead of accepting the
//! previous trial's completed stream.

use std::{
    fs::OpenOptions,
    io::{self, Read},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    ptr,
};

use clap::Parser;
use wasm_direct_example_cxl_experiments::consts;

/// One store into a shared region.
#[derive(Parser)]
#[command(about = "Store standard input, or zeros, into a shared region")]
struct Arguments {
    /// Blank this many bytes instead of storing standard input.
    #[arg(long, value_name = "BYTE_LENGTH")]
    zero: Option<usize>,
    /// Region backing file or Device-DAX device.
    path: PathBuf,
    /// Byte offset of the store.
    offset: u64,
}

/// A shared mapping of the page-aligned span covering one store.
struct Mapping {
    base: *mut ::libc::c_void,
    span: usize,
    /// The store's first byte inside the mapping.
    start: *mut u8,
}

impl Mapping {
    /// Maps the page-aligned span covering `[offset, offset + len)`.
    fn new(path: &Path, offset: u64, len: usize) -> Self {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("open region");
        // SAFETY: `sysconf` reads a system constant.
        let page =
            u64::try_from(unsafe { ::libc::sysconf(consts::_SC_PAGESIZE) })
                .expect("the page size is a positive number of bytes");
        let map_start = offset / page * page;
        let in_map = usize::try_from(offset - map_start)
            .expect("the in-page offset fits usize");
        let span = in_map + len;
        // SAFETY: a fresh shared mapping of an open region file.
        let base = unsafe {
            ::libc::mmap(
                ptr::null_mut(),
                span,
                consts::PROT_READ | consts::PROT_WRITE,
                consts::MAP_SHARED,
                file.as_raw_fd(),
                ::libc::off_t::try_from(map_start)
                    .expect("the mapping offset fits off_t"),
            )
        };
        assert!(base != consts::MAP_FAILED, "mmap region");
        // SAFETY: `in_map` lies inside the `span` bytes just mapped.
        let start = unsafe { base.cast::<u8>().add(in_map) };
        Self { base, span, start }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `base` and `span` name the mapping `new` made.
        unsafe { ::libc::munmap(self.base, self.span) };
    }
}

fn main() {
    let Arguments { zero, path, offset } = Arguments::parse();
    if let Some(len) = zero {
        if len != 0 {
            let mapping = Mapping::new(&path, offset, len);
            // SAFETY: the mapping holds `len` bytes from `start`.
            unsafe { ptr::write_bytes(mapping.start, 0, len) };
        }
        return;
    }
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).expect("read stdin");
    if bytes.is_empty() {
        return;
    }
    let mapping = Mapping::new(&path, offset, bytes.len());
    for (i, b) in bytes.iter().enumerate() {
        // Volatile stores keep every corrupting store in place and in order.
        // SAFETY: the mapping holds `bytes.len()` bytes from `start`.
        unsafe { mapping.start.add(i).write_volatile(*b) };
    }
}
