use core::{
    mem,
    panic::{AssertUnwindSafe, UnwindSafe},
    pin::{Pin, pin},
    task::{Context, Poll},
};

use corosensei::{CoroutineResult, stack::Stack};
use futures::future::FusedFuture;
use pin_project::pin_project;

use crate::{
    panic::{PanicHookOptions, set_hook_and_catch_unwind},
    runtime::WorkHandle,
};

type Return = ();
type DefaultStack = ::corosensei::stack::DefaultStack;
type Inner =
    ::corosensei::Coroutine<Signal<'static>, Yield, Return, DefaultStack>;

enum Signal<'a> {
    Continue(&'a mut Context<'a>),
    Terminate,
}

enum Yield {
    Pending,
}

/// A coroutine instance.
#[pin_project]
pub struct Coroutine {
    #[pin]
    inner: Inner,
}

impl Coroutine {
    pub fn new<F>(future: F) -> Self
    where
        F: Future<Output = ()> + UnwindSafe + 'static,
    {
        // Create a stack
        let stack = DefaultStack::default();
        let stack_base = stack.base();
        let stack_limit = stack.limit();

        // Align the growing order
        let (stack_start, stack_end) = if stack_base <= stack_limit {
            (stack_base, stack_limit)
        } else {
            (stack_limit, stack_base)
        };

        // Apply stack range on panicking
        let options = PanicHookOptions::default()
            .stack_range(stack_start.into(), stack_end.into());

        // Create a coroutine
        let inner = Inner::with_stack(stack, move |yielder, mut signal| {
            let mut future = pin!(future);
            loop {
                // Take a context
                let cx = match signal {
                    Signal::Continue(cx) => cx,
                    Signal::Terminate => return, // Graceful termination
                };

                // Poll once
                let closure = AssertUnwindSafe(|| future.as_mut().poll(cx));
                match set_hook_and_catch_unwind(options, closure) {
                    Ok(Poll::Pending) => {
                        signal = yielder.suspend(Yield::Pending)
                    }
                    Ok(Poll::Ready(())) | Err(_) => break,
                }
            }
        });

        Self { inner }
    }
}

impl Future for Coroutine {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: The context's lifetime was bound into the closure.
        let cx =
            unsafe { mem::transmute::<&mut Context<'_>, &mut Context<'_>>(cx) };
        let signal = Signal::Continue(cx);

        let mut this = self.project();
        match this.inner.resume(signal) {
            CoroutineResult::Yield(Yield::Pending) => Poll::Pending,
            CoroutineResult::Return(()) => Poll::Ready(()),
        }
    }
}

impl FusedFuture for Coroutine {
    #[inline]
    fn is_terminated(&self) -> bool {
        self.inner.done()
    }
}

impl WorkHandle for Coroutine {
    #[inline]
    fn terminate(&mut self) -> Poll<()> {
        // Do nothing if the work has already been terminated.
        if self.is_terminated() {
            return Poll::Ready(());
        }

        let signal = Signal::Terminate;
        match self.inner.resume(signal) {
            CoroutineResult::Yield(Yield::Pending) => Poll::Pending,
            CoroutineResult::Return(()) => Poll::Ready(()),
        }
    }
}
