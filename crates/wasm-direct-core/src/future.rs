#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
pub use core::future::Future;
use core::{
    pin::{Pin, pin},
    task::{Context, Poll},
};

use futures::future::FusedFuture;
#[cfg(feature = "alloc")]
use futures::{Stream, stream::FusedStream};
use pin_project::pin_project;

#[cfg(feature = "alloc")]
pub type DynFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

#[cfg(feature = "alloc")]
pub type DynStream<'a, T> = Pin<Box<dyn Stream<Item = T> + 'a>>;

#[cfg(feature = "alloc")]
pub type DynSendFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[cfg(feature = "alloc")]
pub type DynSendStream<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + 'a>>;

#[cfg(feature = "alloc")]
pub type DynFusedFuture<'a, T> = Pin<Box<dyn FusedFuture<Output = T> + 'a>>;

#[cfg(feature = "alloc")]
pub type DynFusedStream<'a, T> = Pin<Box<dyn FusedStream<Item = T> + 'a>>;

#[cfg(feature = "alloc")]
pub type DynFusedSendFuture<'a, T> =
    Pin<Box<dyn FusedFuture<Output = T> + Send + 'a>>;

#[cfg(feature = "alloc")]
pub type DynFusedSendStream<'a, T> =
    Pin<Box<dyn FusedStream<Item = T> + Send + 'a>>;

#[inline]
pub fn ready<T>(value: T) -> impl Future<Output = T> + Unpin {
    #[pin_project]
    struct Ready<T>(Option<T>);

    impl<T> Future for Ready<T> {
        type Output = T;

        #[inline]
        fn poll(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            let this = self.project();
            match this.0.take() {
                Some(value) => Poll::Ready(value),
                None => panic!("double poll"),
            }
        }
    }

    impl<T> FusedFuture for Ready<T> {
        #[inline]
        fn is_terminated(&self) -> bool {
            self.0.is_none()
        }
    }

    Ready(Some(value))
}

/// Requeues the future once regardless of the poll.
#[inline]
pub fn requeue() -> impl Future<Output = ()> + Send + Unpin {
    struct Requeue;

    impl Future for Requeue {
        type Output = ();

        #[inline]
        fn poll(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            cx.waker().wake_by_ref();
            Poll::Ready(())
        }
    }

    Requeue
}

/// Yields the current CPU time. To pre-verify a long-running operation, you
/// must call it in every interval.
#[inline]
pub fn yield_now() -> impl Future<Output = ()> + Send + Unpin {
    struct Yield(bool);

    impl Future for Yield {
        type Output = ();

        #[inline]
        fn poll(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    impl FusedFuture for Yield {
        #[inline]
        fn is_terminated(&self) -> bool {
            self.0
        }
    }

    Yield(false)
}

/// Yields the current CPU time without waking up the current work. To
/// pre-verify a long-running operation, you must call it in every interval.
#[inline]
pub fn yield_now_and_forget() -> impl Future<Output = ()> + Send + Unpin {
    struct Yield(bool);

    impl Future for Yield {
        type Output = ();

        #[inline]
        fn poll(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    impl FusedFuture for Yield {
        #[inline]
        fn is_terminated(&self) -> bool {
            self.0
        }
    }

    Yield(false)
}

/// Blocks the future in the runtime.
#[inline]
pub fn block_on<F>(future: F) -> F::Output
where
    F: Future,
{
    let waker = crate::runtime::current_waker();
    let mut cx = Context::from_waker(waker);

    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Pending => continue,
            Poll::Ready(output) => break output,
        }
    }
}

/// Polls the future once.
#[inline]
pub fn poll_once<F>(future: Pin<&mut F>) -> Poll<F::Output>
where
    F: Future + ?Sized,
{
    let waker = crate::runtime::current_waker();
    let mut cx = Context::from_waker(waker);
    future.poll(&mut cx)
}

cfg_select! {
    all(feature = "alloc", feature = "runtime") => {
        mod spawn_local {
            extern crate alloc;

            use alloc::rc::Rc;
            use core::{
                cell::UnsafeCell,
                pin::Pin,
                task::{Context, Poll},
            };

            use futures::future::FusedFuture;
            use pin_project::pin_project;

            use crate::runtime::WorkId;

            struct LocalJoinHandleState<T> {
                completed: UnsafeCell<bool>,
                output: UnsafeCell<Option<T>>,
            }

            impl<T> Default for LocalJoinHandleState<T> {
                #[inline]
                fn default() -> Self {
                    Self {
                        completed: Default::default(),
                        output: Default::default(),
                    }
                }
            }

            pub struct LocalJoinHandle<T> {
                id: WorkId,
                state: Rc<LocalJoinHandleState<T>>,
            }

            impl<T> Future for LocalJoinHandle<T> {
                type Output = T;

                fn poll(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<Self::Output> {
                    // Do nothing if the task is still running.
                    if !self.is_terminated() {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }

                    // When the child is terminated, the parent must wake up.

                    // Load
                    // The task is finished, so the host releases that
                    // memory area. The result must still exist.
                    match unsafe { self.state.output.as_mut_unchecked().take() }
                    {
                        Some(output) => Poll::Ready(output),
                        None => panic!("double poll"),
                    }
                }
            }

            impl<T> FusedFuture for LocalJoinHandle<T> {
                #[inline]
                fn is_terminated(&self) -> bool {
                    // SAFETY: The state object does not escape the thread
                    // boundary.
                    unsafe { *self.state.completed.as_ref_unchecked() }
                }
            }

            impl<T> LocalJoinHandle<T> {
                /// Aborts the running work.
                #[inline]
                pub fn abort(&self) {
                    self.id.abort()
                }

                /// Waits for the task to complete. Unlike awaiting the handle,
                /// this method always tries to wake up the work.
                #[inline]
                pub async fn busy_join(self) -> T {
                    #[pin_project]
                    struct Join<T>(#[pin] LocalJoinHandle<T>);

                    impl<T> Future for Join<T> {
                        type Output = T;

                        #[inline]
                        fn poll(
                            self: Pin<&mut Self>,
                            cx: &mut Context<'_>,
                        ) -> Poll<Self::Output> {
                            let mut this = self.project();
                            match this.0.as_mut().poll(cx) {
                                Poll::Pending => {
                                    this.0.id.wake();
                                    Poll::Pending
                                }
                                Poll::Ready(output) => Poll::Ready(output),
                            }
                        }
                    }

                    Join(self).await
                }

                /// Wakes the running work.
                #[inline]
                pub fn wake(&self) {
                    self.id.wake()
                }
            }

            #[inline]
            pub fn spawn_local<F>(future: F) -> LocalJoinHandle<F::Output>
            where
                F: Future + 'static,
                F::Output: 'static,
            {
                #[pin_project]
                struct SpawnedFuture<F>
                where
                    F: Future,
                {
                    #[pin]
                    future: F,
                    state: Rc<LocalJoinHandleState<F::Output>>,
                }

                impl<F> Future for SpawnedFuture<F>
                where
                    F: Future,
                {
                    type Output = ();

                    #[inline]
                    fn poll(
                        self: Pin<&mut Self>,
                        cx: &mut Context<'_>,
                    ) -> Poll<Self::Output> {
                        let this = self.project();
                        match this.future.poll(cx) {
                            Poll::Pending => Poll::Pending,
                            // SAFETY: The state object does not escape the
                            // thread boundary.
                            Poll::Ready(output) => unsafe {
                                *this.state.output.as_mut_unchecked() =
                                    Some(output);
                                *this.state.completed.as_mut_unchecked() = true;
                                Poll::Ready(())
                            },
                        }
                    }
                }

                // Store the guest future to the heap space
                let state = Rc::new(LocalJoinHandleState::default());
                let id = {
                    let state = state.clone();
                    crate::runtime::spawn_local(SpawnedFuture { future, state })
                };
                LocalJoinHandle { id, state }
            }
        }
        pub use self::spawn_local::{LocalJoinHandle, spawn_local};
    }
    _ => {}
}
