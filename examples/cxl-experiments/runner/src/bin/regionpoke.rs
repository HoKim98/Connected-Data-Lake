//! Byte-level poke into a shared region: read bytes from stdin and store them
//! at `<byte-offset>` in `<path>` through a `MAP_SHARED` mapping.
//!
//! The fault-injection scripts corrupt region bytes with `dd conv=notrunc`,
//! which works for a regular backing file but not for a Device-DAX character
//! device: devdax exposes no `write(2)` path, only `mmap(2)`. This helper is
//! the substrate-independent equivalent — for a regular file a shared-mapping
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

use std::{io::Read, os::fd::AsRawFd};

fn map_shared(path: &str, offset: u64, len: usize) -> (*mut u8, usize, usize) {
    let file = ::std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open region");
    // Map the page-aligned span covering [offset, offset + len).
    let page = u64::try_from(unsafe { ::libc::sysconf(::libc::_SC_PAGESIZE) })
        .expect("the page size is a positive number of bytes");
    let map_start = offset / page * page;
    let in_map = (offset - map_start) as usize;
    let span = in_map + len;
    let base = unsafe {
        ::libc::mmap(
            ::std::ptr::null_mut(),
            span,
            ::libc::PROT_READ | ::libc::PROT_WRITE,
            ::libc::MAP_SHARED,
            file.as_raw_fd(),
            map_start as ::libc::off_t,
        )
    };
    assert!(base != ::libc::MAP_FAILED, "mmap region");
    (base as *mut u8, in_map, span)
}

fn main() {
    let args: Vec<String> =
        wasm_direct_example_base::arguments().into_iter().collect();
    if args.len() == 5 && args[1] == "--zero" {
        let len: usize = args[2].parse().expect("length must be a byte count");
        let offset: u64 = args[4].parse().expect("offset must be a byte count");
        if len == 0 {
            return;
        }
        let (base, in_map, span) = map_shared(&args[3], offset, len);
        unsafe { ::std::ptr::write_bytes(base.add(in_map), 0, len) };
        unsafe { ::libc::munmap(base as *mut ::libc::c_void, span) };
        return;
    }
    if args.len() != 3 {
        eprintln!(
            "usage: regionpoke <path> <byte-offset>  (bytes on stdin)\n       regionpoke --zero <byte-length> <path> <byte-offset>"
        );
        ::std::process::exit(2);
    }
    let offset: u64 = args[2].parse().expect("offset must be a byte count");
    let mut bytes = Vec::new();
    ::std::io::stdin()
        .read_to_end(&mut bytes)
        .expect("read stdin");
    if bytes.is_empty() {
        return;
    }
    let (base, in_map, span) = map_shared(&args[1], offset, bytes.len());
    for (i, b) in bytes.iter().enumerate() {
        // Volatile stores so the corruption is not elided or reordered away.
        unsafe { base.add(in_map + i).write_volatile(*b) };
    }
    unsafe { ::libc::munmap(base as *mut ::libc::c_void, span) };
}
