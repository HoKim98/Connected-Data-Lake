mod common;

use std::{future::poll_fn, task::Poll};

use crate::common::rt::block_on_scope;

#[test]
fn test_waker_clone() {
    block_on_scope(move |rt| {
        let future = poll_fn(|cx| {
            let _ = cx.waker().clone();
            Poll::Ready(())
        });

        rt.block_on(future)
    })
}

#[test]
fn test_waker_wake() {
    block_on_scope(move |rt| {
        let future = poll_fn(|cx| {
            cx.waker().clone().wake();
            Poll::Ready(())
        });

        rt.block_on(future)
    })
}

#[test]
fn test_waker_wake_by_ref() {
    block_on_scope(move |rt| {
        let future = poll_fn(|cx| {
            cx.waker().wake_by_ref();
            Poll::Ready(())
        });

        rt.block_on(future)
    })
}
