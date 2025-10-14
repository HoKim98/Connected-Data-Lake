#![feature(maybe_uninit_write_slice)]

mod common;

use std::mem;

use wasm_direct_async_runtime::mmap::Mmap;

use crate::common::{Message, rt::block_on_scope_with};

#[test]
fn test_mmap_simple() {
    block_on_scope_with(move || {
        // Create a new mmap
        let len = size_of::<Message>();
        let mut mmap = Mmap::new_rw(len).expect("Failed to build a new mmap");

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
        assert_eq!(msg, *recv)
    })
}
