#![cfg(all(feature = "mmap", feature = "runtime", feature = "std", unix))]

use std::{mem, slice};

use wasm_direct_core::{
    buf::{Buf, BufMut},
    mmap::Mmap,
};

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(C)]
struct Message<'a> {
    int: i32,
    str: &'a str,
}

#[allow(dead_code)]
impl Message<'static> {
    fn sample() -> Self {
        Self {
            int: 42,
            str: "foo",
        }
    }

    const fn as_bytes(&self) -> &[u8] {
        let data = (self as *const Self).cast();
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
