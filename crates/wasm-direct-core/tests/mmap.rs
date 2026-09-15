#![cfg(all(feature = "mmap", feature = "runtime", feature = "std", unix))]

use std::{mem, ptr, slice};

use wasm_direct_core::{
    buf::{Buf, BufMut},
    mmap::Mmap,
};

#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
struct Message<'a> {
    int: i32,
    str: &'a str,
}

impl Message<'static> {
    fn sample() -> Self {
        Self {
            int: 42,
            str: "foo",
        }
    }

    const fn as_bytes(&self) -> &[u8] {
        let data = ptr::from_ref(self).cast();
        let len = size_of::<Self>();
        // SAFETY: Valid ptr and size
        unsafe { slice::from_raw_parts(data, len) }
    }

    unsafe fn from_bytes_unchecked(bytes: &[mem::MaybeUninit<u8>]) -> &Self {
        let ptr: *const Self = bytes.as_ptr().cast();
        {
            let len = bytes.len();
            assert_eq!(len, size_of::<Self>())
        }
        // SAFETY: The caller should take care of the safety.
        unsafe { ptr.as_ref().unwrap() }
    }
}

#[test]
fn test_mmap_simple() {
    ::wasm_direct_core::block_on(async move {
        // Create a new mmap
        let len = size_of::<Message>();
        let mut mmap = Mmap::with_capacity(len)
            .private()
            .build()
            .expect("Failed to build a new mmap");

        // Write a data
        let msg = Message::sample();
        let sent = msg.clone();
        mmap.as_mut_slice().write_copy_of_slice(sent.as_bytes());
        mem::forget(sent);

        // Read a data
        // SAFETY: Data is stored without lifetime
        let recv = unsafe {
            let buf = mmap.as_slice();
            Message::from_bytes_unchecked(buf)
        };
        assert_eq!(msg, *recv);
        Ok(())
    })
}

#[cfg(target_os = "linux")]
#[test]
fn borrowed_file_mapping_has_exact_length_and_is_unmapped_on_drop() {
    use std::os::{fd::AsRawFd, unix::fs::FileExt};
    let file = tempfile::tempfile().unwrap();
    // Three pages must not become four: device BAR mmap handlers check size.
    let len = 3 * wasm_direct_core::page::PAGE_SIZE;
    file.set_len(u64::try_from(len).unwrap()).unwrap();
    let map = Mmap::with_capacity(len)
        .exact_capacity()
        .fd(file.as_raw_fd())
        .shared()
        .build()
        .unwrap();
    let address = map.as_ptr().addr();
    let extent = format!("{address:x}-{:x}", address + len);
    assert!(
        std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .any(|line| line.starts_with(&format!("{extent} ")))
    );
    drop(map);
    assert!(
        !std::fs::read_to_string("/proc/self/maps")
            .unwrap()
            .lines()
            .any(|line| line.starts_with(&format!("{extent} ")))
    );
    // The builder borrowed this descriptor; dropping its mapping must not close
    // it.
    file.write_all_at(&[42], 0).unwrap();
    let mut byte = [0];
    file.read_exact_at(&mut byte, 0).unwrap();
    assert_eq!(byte, [42]);
}
