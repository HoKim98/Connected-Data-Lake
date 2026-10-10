//! The worker threads one row spreads over.
//!
//! A row hands [`run`] a count of independent tasks and one closure; the
//! calling thread and every worker claim tasks from one counter until none
//! is left, and `run` returns once every task completed, so the closure is
//! free to borrow the caller's stack. Between rows, which a decode step issues
//! back to back, a worker spins briefly, then yields its core to any runnable
//! thread (the one issuing the rows first of all), and sleeps once the rows
//! stop. A row entered while another row holds the workers, or from inside a
//! task, runs its tasks on its own thread.

use crate::consts::kernels::pool::{SPINS, YIELDING};
use ::std::cell::Cell;
use ::std::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use ::std::sync::{Condvar, Mutex, OnceLock};
use std::{format, prelude::rust_2024::*, thread_local};

/// One row's tasks.
struct Job {
    call: *const (dyn Fn(usize) + Sync),
    tasks: usize,
    next: AtomicUsize,
    done: AtomicUsize,
}

/// What the caller and the workers share.
struct Shared {
    epoch: AtomicU64,
    job: AtomicPtr<Job>,
    busy: AtomicUsize,
    sleepers: AtomicUsize,
    lock: Mutex<()>,
    wake: Condvar,
    submit: Mutex<()>,
}

// SAFETY: the job pointer is read only while its caller waits in `run`.
unsafe impl Sync for Shared {}
// SAFETY: as above.
unsafe impl Send for Shared {}

thread_local! {
    /// Whether this thread runs a task now, or is a worker.
    static INSIDE: Cell<bool> = const { Cell::new(false) };
}

static THREADS: OnceLock<usize> = OnceLock::new();
static POOL: OnceLock<&'static Shared> = OnceLock::new();

/// Fixes how many threads a row spreads over, ahead of the first row.
///
/// Answers whether the count took hold: the first row fixes the count it
/// reads, and every later call keeps that one.
pub(crate) fn set_threads(count: ::core::num::NonZeroUsize) -> bool {
    THREADS.set(count.get()).is_ok()
}

/// How many threads a row spreads over: the count [`set_threads`] fixed, or
/// every hardware thread of the host.
pub(crate) fn threads() -> usize {
    *THREADS.get_or_init(|| {
        ::std::thread::available_parallelism()
            .map_or(1, ::core::num::NonZero::get)
    })
}

fn pool() -> &'static Shared {
    POOL.get_or_init(|| {
        let shared: &'static Shared = Box::leak(Box::new(Shared {
            epoch: AtomicU64::new(0),
            job: AtomicPtr::new(::core::ptr::null_mut()),
            busy: AtomicUsize::new(0),
            sleepers: AtomicUsize::new(0),
            lock: Mutex::new(()),
            wake: Condvar::new(),
            submit: Mutex::new(()),
        }));
        for index in 1..threads() {
            let _ = ::std::thread::Builder::new()
                .name(format!("polytime-kernel-{index}"))
                .spawn(move || worker(shared));
        }
        shared
    })
}

fn worker(shared: &'static Shared) {
    INSIDE.set(true);
    let mut seen = shared.epoch.load(Ordering::SeqCst);
    loop {
        let mut spins = 0_u32;
        let mut since: Option<::std::time::Instant> = None;
        loop {
            let now = shared.epoch.load(Ordering::SeqCst);
            if now != seen {
                seen = now;
                break;
            }
            spins += 1;
            if spins < SPINS {
                ::core::hint::spin_loop();
                continue;
            }
            // Between rows the core goes to whatever else is runnable: the
            // thread that issues the next row first of all.
            let began = *since.get_or_insert_with(::std::time::Instant::now);
            if began.elapsed() < YIELDING {
                ::std::thread::yield_now();
                continue;
            }
            let mut guard = shared
                .lock
                .lock()
                .unwrap_or_else(::std::sync::PoisonError::into_inner);
            shared.sleepers.fetch_add(1, Ordering::SeqCst);
            while shared.epoch.load(Ordering::SeqCst) == seen {
                guard = shared
                    .wake
                    .wait(guard)
                    .unwrap_or_else(::std::sync::PoisonError::into_inner);
            }
            shared.sleepers.fetch_sub(1, Ordering::SeqCst);
            drop(guard);
            spins = 0;
            since = None;
        }
        shared.busy.fetch_add(1, Ordering::SeqCst);
        let job = shared.job.load(Ordering::SeqCst);
        if !job.is_null() {
            // SAFETY: the caller of the job waits for `busy` to drain before
            // the job leaves its stack.
            unsafe { work(&*job) };
        }
        shared.busy.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Claims and runs tasks of one job until none is left.
unsafe fn work(job: &Job) {
    loop {
        let index = job.next.fetch_add(1, Ordering::Relaxed);
        if index >= job.tasks {
            break;
        }
        // SAFETY: the closure outlives the job.
        unsafe { (*job.call)(index) };
        job.done.fetch_add(1, Ordering::Release);
    }
}

/// Runs `call(0) .. call(tasks - 1)`, spread over the worker threads where
/// `spread` holds, and returns once every one completed.
pub(crate) fn run(tasks: usize, spread: bool, call: &(dyn Fn(usize) + Sync)) {
    if tasks == 0 {
        return;
    }
    if !spread || tasks == 1 || threads() == 1 || INSIDE.get() {
        for index in 0..tasks {
            call(index);
        }
        return;
    }
    let shared = pool();
    let Ok(_held) = shared.submit.try_lock() else {
        for index in 0..tasks {
            call(index);
        }
        return;
    };
    INSIDE.set(true);
    // SAFETY: the job stays on this stack until every worker left it.
    let call: &'static (dyn Fn(usize) + Sync) =
        unsafe { ::core::mem::transmute(call) };
    let job = Job {
        call,
        tasks,
        next: AtomicUsize::new(0),
        done: AtomicUsize::new(0),
    };
    shared
        .job
        .store(::core::ptr::from_ref(&job).cast_mut(), Ordering::SeqCst);
    shared.epoch.fetch_add(1, Ordering::SeqCst);
    if shared.sleepers.load(Ordering::SeqCst) > 0 {
        let _guard = shared
            .lock
            .lock()
            .unwrap_or_else(::std::sync::PoisonError::into_inner);
        shared.wake.notify_all();
    }
    // SAFETY: the job lives on this stack for the whole call.
    unsafe { work(&job) };
    while job.done.load(Ordering::Acquire) < tasks {
        ::core::hint::spin_loop();
    }
    shared.job.store(::core::ptr::null_mut(), Ordering::SeqCst);
    while shared.busy.load(Ordering::SeqCst) != 0 {
        ::core::hint::spin_loop();
    }
    INSIDE.set(false);
}

/// Splits `count` items into tasks of at least `grain` items, about four
/// per thread, answering the task count and the items per task.
pub(crate) fn split(
    count: usize,
    grain: usize,
    align: usize,
) -> (usize, usize) {
    if count == 0 {
        return (0, 0);
    }
    let wanted = threads() * 4;
    let mut each = count.div_ceil(wanted).max(grain.max(1));
    let align = align.max(1);
    each = each.div_ceil(align) * align;
    (count.div_ceil(each), each)
}
