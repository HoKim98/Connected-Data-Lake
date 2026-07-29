#![cfg_attr(feature = "builtins-pipe", allow(incomplete_features))]
#![cfg_attr(feature = "builtins-pipe", feature(async_drop))]

use std::mem;

use criterion::{Criterion, criterion_group, criterion_main};
use wasm_direct_core::{
    coroutine::Coroutine, default::TryDefault, future::yield_now,
    result::Result, runtime::LocalRuntime,
};

fn build_tokio_rt() -> ::tokio::runtime::Runtime {
    ::tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn build_tokio_rt_local() -> ::tokio::runtime::LocalRuntime {
    let options = ::tokio::runtime::LocalOptions::default();
    ::tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build_local(options)
        .unwrap()
}

fn bench_runtime(c: &mut Criterion) {
    c.bench_function("bench_runtime/block_on/async", |b| {
        let rt = LocalRuntime::try_default().unwrap();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move { expected });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
    c.bench_function("bench_runtime/block_on/coroutine", |b| {
        let rt = LocalRuntime::try_default().unwrap();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move {
                Coroutine::new(async move {}).await;
                expected
            });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
    c.bench_function("bench_runtime/block_on/tokio", |b| {
        let rt = build_tokio_rt();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move { expected });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
    c.bench_function("bench_runtime/block_on/tokio_local", |b| {
        let rt = build_tokio_rt_local();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move { expected });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });

    c.bench_function("bench_runtime/spawn/async", |b| {
        let rt = LocalRuntime::try_default().unwrap();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move {
                let handle =
                    ::wasm_direct_core::future::spawn_local(async move {});
                handle.await;
                expected
            });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
    c.bench_function("bench_runtime/spawn/async-tokio_local", |b| {
        let rt = LocalRuntime::try_default().unwrap();

        // Install tokio runtime
        rt.block_on(async move {
            let rt = ::wasm_direct_core::edma::tokio::LocalTokio::try_default()
                .unwrap();
            ::wasm_direct_core::runtime::spawn_local_module(rt).unwrap();
        });

        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move {
                let handle =
                    ::wasm_direct_core::edma::tokio::spawn_local(async move {
                        Result::Ok(expected)
                    });
                handle.await.unwrap()
            });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
    c.bench_function("bench_runtime/spawn/coroutine", |b| {
        let rt = LocalRuntime::try_default().unwrap();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move {
                let handle = ::wasm_direct_core::runtime::spawn_local_work(
                    Coroutine::new(async move {}),
                );
                handle.await;
                expected
            });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
    c.bench_function("bench_runtime/spawn/tokio", |b| {
        let rt = build_tokio_rt();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move {
                let handle = ::tokio::task::spawn(async move { expected });
                handle.await.unwrap()
            });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
    c.bench_function("bench_runtime/spawn/tokio_local", |b| {
        let rt = build_tokio_rt_local();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move {
                let handle =
                    ::tokio::task::spawn_local(async move { expected });
                handle.await.unwrap()
            });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });

    c.bench_function("bench_runtime/yield_now/async", |b| {
        let rt = LocalRuntime::try_default().unwrap();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move {
                yield_now().await;
                expected
            });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
    c.bench_function("bench_runtime/yield_now/coroutine", |b| {
        let rt = LocalRuntime::try_default().unwrap();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move {
                Coroutine::new(yield_now()).await;
                expected
            });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
    c.bench_function("bench_runtime/yield_now/tokio", |b| {
        let rt = build_tokio_rt();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move {
                yield_now().await;
                expected
            });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
    c.bench_function("bench_runtime/yield_now/tokio_local", |b| {
        let rt = build_tokio_rt_local();
        let expected = 42;
        b.iter(|| {
            let given = rt.block_on(async move {
                yield_now().await;
                expected
            });
            assert_eq!(expected, given);
        });
        mem::drop(rt)
    });
}

criterion_group!(benches, bench_runtime);
criterion_main!(benches);
