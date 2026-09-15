//! Bounded correctness observations of the actual ePipe buffer API.
//!
//! This executable reports states and payload lengths. It takes no timing
//! measurements and is not a performance lane. The ordinary performance
//! runner continues to use `wasm-direct bench` for every timing result.

use std::{
    alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error},
    future::Future,
    mem::MaybeUninit,
    pin::pin,
    task::{Context, Poll, Waker},
};

use wasm_direct_core::{
    buf::{Buf, BufDyn, BufMut},
    epipe::{EPipeBuf, EPipeBufQueue},
};

const CHUNK: usize = 64;
const PAYLOAD: &[u8] = b"cow-probe-16-byte";
const POLLS: usize = 32;

struct Region {
    ptr: *mut MaybeUninit<u8>,
    layout: Layout,
}

impl Region {
    fn new() -> Self {
        let layout = Layout::from_size_align(8192, CHUNK).unwrap();
        // SAFETY: a valid nonzero layout; all bytes start initialized.
        let raw = unsafe { alloc_zeroed(layout) };
        if raw.is_null() {
            handle_alloc_error(layout);
        }
        Self {
            ptr: raw.cast(),
            layout,
        }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: every queue/guard/future is dropped before this region.
        unsafe { dealloc(self.ptr.cast(), self.layout) };
    }
}

fn fill(region: &Region) -> (EPipeBufQueue, Vec<EPipeBuf>) {
    // SAFETY: one pool owns this fresh, aligned region. Its lifetime extends
    // through all queues and guards. No other mapping accesses this probe.
    let mut queue = unsafe {
        EPipeBufQueue::create_in(region.ptr, region.layout.size(), CHUNK, 1)
    }
    .unwrap();
    let mut buffers = Vec::new();
    while let Ok(mut buffer) = queue.try_alloc() {
        buffer.extend_from_slice(PAYLOAD).unwrap();
        buffers.push(buffer.freeze());
        assert!(buffers.len() < 8192 / CHUNK);
    }
    assert!(buffers.len() > 1);
    (queue, buffers)
}

fn departed_reader(release_before_poll: bool) -> (usize, usize, usize) {
    let region = Region::new();
    let (_queue, mut buffers) = fill(&region);
    let chunks = buffers.len();
    let writer = buffers.pop().unwrap();
    let reader = writer.try_clone().unwrap();
    let mut reader = Some(reader);
    if release_before_poll {
        drop(reader.take());
    }
    let mut future = pin!(writer.to_mut());
    let mut cx = Context::from_waker(Waker::noop());
    let mut pending = 0;
    let mut ready_length = 0;
    for _ in 0..POLLS {
        match future.as_mut().poll(&mut cx) {
            Poll::Pending => pending += 1,
            Poll::Ready(buffer) => {
                assert_eq!(buffer.as_slice(), PAYLOAD);
                ready_length = buffer.len();
                break;
            }
        }
        // The late-release case enters to_mut with two live references.
        drop(reader.take());
    }
    (chunks, pending, ready_length)
}

fn available_copy() -> (usize, bool, bool) {
    let region = Region::new();
    let (_queue, mut buffers) = fill(&region);
    let writer = buffers.pop().unwrap();
    let reader = writer.try_clone().unwrap();
    // Free every unrelated chunk so allocator search order is not a cause.
    drop(buffers);
    let mut future = pin!(writer.to_mut());
    let mut cx = Context::from_waker(Waker::noop());
    let mut copied = match future.as_mut().poll(&mut cx) {
        Poll::Ready(buffer) => buffer,
        Poll::Pending => panic!("copy control waits with free chunks"),
    };
    let copied_length = copied.len();
    let copied_payload = copied.as_slice().starts_with(PAYLOAD);
    copied.as_mut_slice()[0] ^= 0xff;
    let original_preserved = reader.as_slice() == PAYLOAD;
    (copied_length, copied_payload, original_preserved)
}

fn main() {
    let early = departed_reader(true);
    let late = departed_reader(false);
    let copy = available_copy();
    println!(
        "{{\"kind\":\"actual-api-correctness\",\"poll_bound\":{},\"chunk_bytes\":{},\"logical_bytes\":{},\"full_pool_chunks\":{},\"release_before\":{{\"pending_polls\":{},\"ready_length\":{}}},\"release_after\":{{\"pending_polls\":{},\"ready_length\":{}}},\"spare_capacity\":{{\"ready_length\":{},\"payload_prefix_correct\":{},\"reader_preserved\":{}}}}}",
        POLLS,
        CHUNK,
        PAYLOAD.len(),
        early.0,
        early.1,
        early.2,
        late.1,
        late.2,
        copy.0,
        copy.1,
        copy.2,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_input_reuses_the_full_pool_chunk() {
        let (_, pending, len) = departed_reader(true);
        assert_eq!(pending, 0);
        assert_eq!(len, PAYLOAD.len());
    }

    #[test]
    fn departed_alias_restores_progress_without_a_free_chunk() {
        let (_, pending, len) = departed_reader(false);
        assert_eq!(pending, 1);
        assert_eq!(len, PAYLOAD.len());
    }

    #[test]
    fn copy_preserves_logical_length_and_the_readers_value() {
        let (len, payload, reader) = available_copy();
        assert_eq!(len, PAYLOAD.len());
        assert!(payload && reader);
    }

    #[test]
    fn two_writers_keep_the_shared_original_immutable() {
        let region = Region::new();
        let (_queue, mut buffers) = fill(&region);
        let first = buffers.pop().unwrap();
        let second = first.try_clone().unwrap();
        let mut first = pin!(first.to_mut());
        let mut second = pin!(second.to_mut());
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..POLLS {
            assert!(first.as_mut().poll(&mut cx).is_pending());
            assert!(second.as_mut().poll(&mut cx).is_pending());
        }
    }
}
