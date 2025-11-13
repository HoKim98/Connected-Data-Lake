#![feature(const_default)]
#![feature(const_trait_impl)]

use std::{fmt, hint::black_box};

use criterion::{Bencher, Criterion, criterion_group, criterion_main};
use wasm_direct_core::{
    builtins::tests::{DefaultTestsModule, Tests},
    default::TryDefault,
    edma::guest::Guest,
    future::block_on,
    result::Result,
    runtime::{LocalRuntime, spawn_local},
};

const X: i32 = i32::MAX;
const Y: i32 = i32::MAX;
const EXPECTED: i32 = X.wrapping_add(Y);

struct AsyncAbiCase {
    num_batches: usize,
}

struct AsyncAbiCaseUnit<T> {
    kind: &'static str,
    num_batches: usize,
    task: T,
}

impl<T> fmt::Display for AsyncAbiCaseUnit<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let &Self {
            kind,
            num_batches,
            task: _,
        } = self;
        write!(f, "bench_call/native/async/abi:{kind}/{num_batches}")
    }
}

impl<T> AsyncAbiCaseUnit<T> {
    fn bench<'a, Fut>(self, c: &'a mut Criterion) -> &'a mut Criterion
    where
        T: Copy + FnMut(i32, i32) -> Fut,
        Fut: Future<Output = Result<i32>> + 'static,
    {
        let id = self.to_string();
        match self.num_batches {
            0 => panic!("`num_batches` must be not zero"),
            1 => c.bench_function(&id, |b| block_on_rt_once(b, self.task)),
            num_batches => c.bench_function(&id, |b| {
                block_on_rt_batch(b, num_batches, self.task)
            }),
        }
    }
}

impl AsyncAbiCase {
    fn bench<'a>(&self, c: &'a mut Criterion) -> &'a mut Criterion {
        let &Self { num_batches } = self;
        const GUEST: Guest = Guest::default();

        AsyncAbiCaseUnit {
            kind: "native",
            num_batches,
            task: |a, b| GUEST.add_native(a, b),
        }
        .bench(c);

        AsyncAbiCaseUnit {
            kind: "inlined",
            num_batches,
            task: |a, b| GUEST.add_inlined(a, b),
        }
        .bench(c);

        AsyncAbiCaseUnit {
            kind: "spawned",
            num_batches,
            task: |a, b| GUEST.add(a, b),
        }
        .bench(c);

        c
    }
}

#[inline(always)]
fn assert(given: i32) {
    debug_assert_eq!(EXPECTED, given)
}

#[inline(always)]
fn block_on_rt(f: impl FnOnce(&LocalRuntime)) {
    let mut rt = LocalRuntime::try_default().unwrap();

    // Start a `tests` module
    let module = DefaultTestsModule::default();
    rt.spawn_local_module(module).unwrap();

    let guard = rt.enter();
    f(&rt);
    drop(guard);
    drop(rt);
}

#[inline(always)]
fn block_on_rt_batch<F, Fut>(b: &mut Bencher, num_batches: usize, mut task: F)
where
    F: Copy + FnMut(i32, i32) -> Fut,
    Fut: Future<Output = Result<i32>> + 'static,
{
    block_on_rt(move |rt| {
        let min_len = rt.len();
        b.iter(|| {
            // Spawn
            for _ in 0..num_batches {
                let x = black_box(X);
                let y = black_box(Y);
                let future = task(x, y);
                spawn_local(async move {
                    let given = future.await.unwrap();
                    assert(given)
                });
            }

            // Join
            while rt.len() > min_len {
                unsafe { LocalRuntime::poll_over_guard() }
            }
        })
    })
}

#[inline(always)]
fn block_on_rt_once<F, Fut>(b: &mut Bencher, mut task: F)
where
    F: Copy + FnMut(i32, i32) -> Fut,
    Fut: Future<Output = Result<i32>> + 'static,
{
    block_on_rt(move |_| {
        b.iter(move || {
            invoke(move |a, b| {
                let future = task(a, b);
                unsafe { LocalRuntime::block_on_over_guard(future).unwrap() }
            })
        })
    })
}

#[inline(always)]
fn invoke(f: impl FnOnce(i32, i32) -> i32) {
    let x = black_box(X);
    let y = black_box(Y);
    let given = f(x, y);
    assert(given)
}

fn bench_call(c: &mut Criterion) {
    // Native calls (sync)
    c.bench_function("bench_call/native", |b| {
        b.iter(move || invoke(move |x, y| x.wrapping_add(y)))
    });

    // Native calls (async)
    c.bench_function("bench_call/native/async/naked", |b| {
        b.iter(move || {
            invoke(move |x, y| {
                let future = async move { x.wrapping_add(y) };
                block_on(future)
            })
        })
    });

    // Native calls (async+abi)
    let cases = &[
        AsyncAbiCase { num_batches: 1 },
        AsyncAbiCase { num_batches: 10 },
        AsyncAbiCase { num_batches: 100 },
    ];
    for case in cases {
        case.bench(c);
    }
}

criterion_group!(benches, bench_call);
criterion_main!(benches);
