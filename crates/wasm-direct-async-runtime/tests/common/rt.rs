#![cfg(unix)]

#[global_allocator]
static GLOBAL: ::jemalloc::Jemalloc = ::jemalloc::Jemalloc;

use std::{fs, sync::Mutex};

use wasm_direct_async_runtime::{
    boxed::BOX_PROFILER,
    dma::{
        DMAFallback, DefaultDMA, pool::PoolBuilder, rt::Runtime, task::TASK_PROFILER,
        worker::NAME_PREFIX,
    },
};

fn get_opened_fds() -> usize {
    let entries = fs::read_dir("/proc/self/fd").expect("Failed to get fds");
    entries.count()
}

fn assert_no_worker_threads() {
    for result in fs::read_dir("/proc/self/task").unwrap() {
        let entry = result.unwrap();

        let mut comm_path = entry.path();
        comm_path.push("comm");

        if let Ok(name) = fs::read_to_string(comm_path) {
            if name.trim().starts_with(NAME_PREFIX) {
                panic!("Unterminated worker thread: {name}");
            }
        }
    }
}

/// Block the threads until the function is completed.
///
/// # Panics
///
/// Panic if the executor is failed.
///
#[allow(dead_code)]
#[inline]
#[track_caller]
pub(crate) fn block_on_scope<F>(f: F)
where
    F: FnOnce(Runtime),
{
    block_on_scope_with(move || {
        let rt = Runtime::current_or_new();
        f(rt)
    })
}

/// Block the threads until the async function is completed.
///
/// # Panics
///
/// Panic if the executor is failed.
///
#[allow(dead_code)]
#[inline]
#[track_caller]
pub(crate) fn block_on_scope_async<F>(future: F)
where
    F: Future<Output = ()> + Send,
{
    block_on_scope(move |rt| rt.block_on(future))
}

/// Block the threads until the function is completed.
///
#[allow(dead_code)]
#[inline]
#[track_caller]
pub(crate) fn block_on_scope_async_single_thread<F>(future: F)
where
    F: Future<Output = ()> + Send,
{
    block_on_scope_single_thread(move |rt| rt.block_on(future))
}

/// Block the threads until the function is completed.
///
/// # Panics
///
/// Panic if the executor is failed.
///
#[allow(dead_code)]
#[inline]
#[track_caller]
pub(crate) fn block_on_scope_single_thread<F>(f: F)
where
    F: FnOnce(Runtime),
{
    block_on_scope_with(move || {
        let dma = <DefaultDMA as DMAFallback>::new_dyn();
        let pool = {
            let mut builder = PoolBuilder::default();
            builder.set_max_local_threads(0);
            builder.set_schedule_current_thread(false);
            builder
        };
        let rt = Runtime::new(dma, pool);
        f(rt)
    })
}

/// Block the threads until the function is completed.
///
#[allow(dead_code)]
#[inline]
pub(crate) fn block_on_scope_with<F>(f: F)
where
    F: FnOnce(),
{
    static GUARD: Mutex<()> = Mutex::new(());

    let guard = match GUARD.lock() {
        Ok(guard) => guard,
        Err(error) => error.into_inner(),
    };

    // SAFETY: The test code is guarded.
    unsafe {
        BOX_PROFILER.clear();
        TASK_PROFILER.clear();
    };

    {
        let fds = get_opened_fds();

        f();

        let now_fds = get_opened_fds();
        assert_eq!(
            fds,
            now_fds,
            "{remaining} fd(s) are still open",
            remaining = now_fds.saturating_sub(fds),
        );
        assert_no_worker_threads();
    }

    // Find a memory leak
    {
        BOX_PROFILER.assert_empty();
        TASK_PROFILER.assert_empty();
    }

    drop(guard);
}
