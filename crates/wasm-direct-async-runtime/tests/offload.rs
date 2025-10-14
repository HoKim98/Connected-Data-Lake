#![feature(future_join)]

mod common;

use std::{
    future::join,
    time::{Duration, Instant},
};

use rand::RngCore;
use wasm_direct_async_runtime::offload;

use crate::common::rt::block_on_scope;

#[test]
fn test_offload_1() {
    block_on_scope(move |rt| {
        let count = 1_000_000;
        let future = async move {
            offload!(|count: u64| async move {
                ::std::thread::sleep(Duration::from_millis(100));
                (0..count).sum()
            })
            .await
            .unwrap()
        };

        let instant = Instant::now();
        let sum: u64 = { rt.block_on(future) };
        let elapsed = instant.elapsed();
        drop(rt);

        assert!(elapsed > Duration::from_millis(100), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(200), "{elapsed:?}");
        assert_eq!(sum, (count * (count - 1)) / 2);
    })
}

#[test]
fn test_offload_2() {
    block_on_scope(move |rt| {
        let count = 1_000_000;
        let future = async move {
            let a = offload!(|count: u64| async move {
                ::std::thread::sleep(Duration::from_millis(100));
                (0..count).sum()
            });
            let b = offload!(|count: u64| async move {
                ::std::thread::sleep(Duration::from_millis(200));
                (0..count).sum()
            });
            let (a, b) = join!(a, b).await;
            let a = a.unwrap();
            let b = b.unwrap();
            assert_eq!(a, b);
            a
        };

        let instant = Instant::now();
        let sum: u64 = { rt.block_on(future) };
        let elapsed = instant.elapsed();
        drop(rt);

        assert!(elapsed > Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(300), "{elapsed:?}");
        assert_eq!(sum, (count * (count - 1)) / 2);
    })
}

#[test]
fn test_offload_big_data() {
    block_on_scope(move |rt| {
        // Prepare a big buffer
        const COUNT: usize = 1_000_000;
        let mut data = [0; COUNT];

        // Fill with random data
        let mut rng = ::rand::rng();
        rng.fill_bytes(&mut data);

        // Offload the big data
        let future = async move { data };
        let recv = { rt.block_on(future) };
        drop(rt);

        assert_eq!(data, recv);
    })
}
