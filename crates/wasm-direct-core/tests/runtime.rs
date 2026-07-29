#![cfg(all(feature = "runtime", feature = "std"))]
#![feature(unsafe_cell_access)]

use std::{
    cell::{RefCell, UnsafeCell},
    mem,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};

use futures::{StreamExt, stream::FuturesUnordered};
use wasm_direct_core::{
    default::TryDefault,
    future::{spawn_local, yield_now},
    runtime::LocalRuntime,
};

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_runtime_block_on() {
    let rt = LocalRuntime::try_default().unwrap();
    let expected = 42;
    let given = rt.block_on(async move {
        yield_now().await;
        expected
    });
    assert_eq!(expected, given);
    mem::drop(rt);
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_runtime_block_and_spawn() {
    let rt = LocalRuntime::try_default().unwrap();
    let expected = 42;
    let given = rt.block_on(async move {
        spawn_local(async move {
            // empty task
        });
        let handle = spawn_local(async move {
            yield_now().await;
            expected
        });
        spawn_local(async move {
            // empty task
        });
        handle.await
    });
    assert_eq!(expected, given);
    mem::drop(rt);
}
#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_runtime_spawn() {
    let mut rt = LocalRuntime::try_default().unwrap();
    let expected = 42;
    let given = Rc::new(UnsafeCell::new(0));
    rt.spawn_local({
        let given = given.clone();
        async move {
            yield_now().await;
            unsafe { *given.as_mut_unchecked() = expected }
        }
    });
    while !rt.is_empty() {
        rt.poll()
    }
    assert_eq!(expected, Rc::into_inner(given).unwrap().into_inner());
    mem::drop(rt);
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_runtime_spawn_nested() {
    let mut rt = LocalRuntime::try_default().unwrap();
    let expected = 42;
    let given = Rc::new(UnsafeCell::new(0));
    rt.spawn_local({
        let given = given.clone();
        async move {
            spawn_local(async move {
                // empty task
            });
            let handle = spawn_local(async move {
                yield_now().await;
                unsafe { *given.as_mut_unchecked() = expected }
            });
            spawn_local(async move {
                // empty task
            });
            handle.await
        }
    });
    while !rt.is_empty() {
        rt.poll()
    }
    assert_eq!(expected, Rc::into_inner(given).unwrap().into_inner());
    mem::drop(rt);
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_runtime_drop() {
    let rt = LocalRuntime::try_default().unwrap();
    let ptr = Rc::new(42);
    rt.block_on({
        let ptr = ptr.clone();
        async move {
            let handle = spawn_local(async move {
                yield_now().await;
                yield_now().await;
                drop(ptr);
            });
            handle.abort()
        }
    });
    mem::drop(ptr);
    mem::drop(rt);
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_runtime_join() {
    let rt = LocalRuntime::try_default().unwrap();
    let expected = 42;
    let ptr = Rc::new(RefCell::new(0));
    {
        let ptr = ptr.clone();
        rt.block_on(async move {
            let handles = FuturesUnordered::new();
            for _ in 0..expected {
                let ptr = ptr.clone();
                handles.push(async move {
                    yield_now().await;
                    *ptr.borrow_mut() += 1
                })
            }
            handles.collect::<()>().await
        })
    }

    let given = *ptr.borrow();
    assert_eq!(expected, given);
    mem::drop(rt);
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_runtime_wake() {
    #[derive(Default)]
    struct PleaseWakeMe {
        requested: bool,
    }

    impl Future for PleaseWakeMe {
        type Output = ();

        fn poll(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            if self.requested {
                return Poll::Ready(());
            }

            self.requested = true;
            Poll::Pending
        }
    }

    let rt = LocalRuntime::try_default().unwrap();
    let expected = 42;
    let given = rt.block_on(async move {
        let handle = spawn_local(async move {
            // Enters standby mode (park).
            for _ in 0..10 {
                PleaseWakeMe::default().await;
            }
            expected
        });
        handle.busy_join().await
    });
    assert_eq!(expected, given);
    mem::drop(rt);
}
