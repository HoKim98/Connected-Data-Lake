#![cfg(all(feature = "builtins-time", feature = "runtime", feature = "std"))]

use std::{future::poll_fn, task::Poll};

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_waker_clone() {
    ::wasm_direct_core::block_on(async move {
        let future = poll_fn(|cx| {
            let _ = cx.waker().clone();
            Poll::Ready(())
        });

        future.await;
        Ok(())
    })
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_waker_wake() {
    ::wasm_direct_core::block_on(async move {
        let future = poll_fn(|cx| {
            cx.waker().clone().wake();
            Poll::Ready(())
        });

        future.await;
        Ok(())
    })
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_waker_wake_by_ref() {
    ::wasm_direct_core::block_on(async move {
        let future = poll_fn(|cx| {
            cx.waker().wake_by_ref();
            Poll::Ready(())
        });

        future.await;
        Ok(())
    })
}
