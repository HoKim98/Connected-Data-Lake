use std::{
    cell::UnsafeCell,
    io,
    marker::PhantomPinned,
    pin::Pin,
    task::{Context, Poll},
};

use crate::dma::{DMA, DMAFallback, DefaultDMA, executor::Executor, pool::PoolBuilder, task::Task};

thread_local! {
    static BORROWED: UnsafeCell<bool> = const { UnsafeCell::new(false) };
}

/// A local-threaded runtime instance.
/// All tasks are executed in the current thread.
///
#[derive(Debug)]
pub struct LocalRuntime {
    __pin: PhantomPinned,
    __rt: Runtime,
}

impl LocalRuntime {
    /// Wait for the future to be completed.
    ///
    /// # Panics
    ///
    /// Panic if the executor is failed.
    ///
    #[inline]
    pub fn block_on<F>(&self, future: F) -> F::Output
    where
        F: Future,
    {
        #[repr(transparent)]
        struct LocalFuture<T>(T);

        unsafe impl<T> Send for LocalFuture<T> {}

        impl<T> Future for LocalFuture<T>
        where
            T: Future,
        {
            type Output = T::Output;

            #[inline]
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                // SAFETY: This future is already pinned in the task.
                let inner = unsafe { Pin::map_unchecked_mut(self, |x| &mut x.0) };
                inner.poll(cx)
            }
        }

        // SAFETY: Executor is initialized by `Runtime::new`
        let executor = unsafe { Executor::get_unchecked() };
        let future = LocalFuture(future);
        let is_sendable = false;
        let task = Task::new(future, is_sendable);
        let output = executor.block_on(task);

        // SAFETY: Successful executor always returns the exact output
        unsafe { output.into_inner() }
    }
}

/// A local-threaded runtime instance.
/// It can also sends some tasks if possible.
///
#[derive(Debug)]
pub struct Runtime {
    __guard: (),
}

impl Runtime {
    /// Return the current thread's [Runtime].
    /// Create a new one if not exists.
    ///
    /// # Panics
    ///
    /// - Panic if the [DefaultDMA] is failed to be initialized.
    /// - Panic if the other [Runtime] has been created in the same thread.
    ///
    pub fn current_or_new() -> Self {
        match Executor::get() {
            Some(_) => Self::borrow(),
            None => {
                let dma = <DefaultDMA as DMAFallback>::new_dyn();
                let pool = None;
                let rx = None;
                let _ = Executor::init(Box::new(dma), pool, rx);
                Self::borrow()
            }
        }
    }

    /// Create a new [Runtime] with given [DMA].
    ///
    /// # Panics
    ///
    /// - Panic if the [Runtime] is already initialized.
    ///
    #[inline]
    pub fn new<D>(dma: D, pool: PoolBuilder) -> Self
    where
        D: DMA + 'static,
    {
        match Self::try_new(dma, pool) {
            Ok(rt) => rt,
            Err(error) => panic!("{error}"),
        }
    }

    /// Create a new [Runtime] with given [DMA].
    /// Return an error if the [Runtime] is already initialized.
    ///
    #[inline]
    pub fn try_new<D>(dma: D, pool: PoolBuilder) -> io::Result<Self>
    where
        D: DMA + 'static,
    {
        let dma = Box::new(dma);
        let pool = Some(pool);
        let rx = None;
        match Executor::init(dma, pool, rx) {
            Some(_) => Ok(Self::borrow()),
            None => {
                let kind = io::ErrorKind::AlreadyExists;
                let error = "Runtime is already initialized";
                Err(io::Error::new(kind, error))
            }
        }
    }

    /// Create a new [Runtime].
    ///
    /// # Panics
    ///
    /// - Panic if the [Runtime] is already initialized.
    ///
    /// # Safety
    ///
    /// This method should only be called by below:
    ///
    /// - [Self::current_or_new]
    /// - [Self::new]
    ///
    #[inline]
    fn borrow() -> Self {
        BORROWED.with(|value| {
            // SAFETY: The executor is defined globally.
            let borrowed = unsafe { value.as_mut_unchecked() };

            if *borrowed {
                panic!("Runtime instance is already created");
            } else {
                *borrowed = true;
                Self { __guard: () }
            }
        })
    }

    /// Bind the upcoming tasks in the current thread.
    ///
    #[inline]
    pub fn local(self) -> LocalRuntime {
        LocalRuntime {
            __pin: PhantomPinned,
            __rt: self,
        }
    }

    /// Wait for the future to be completed.
    ///
    /// # Panics
    ///
    /// Panic if the executor is failed.
    ///
    #[inline]
    pub fn block_on<F>(&self, future: F) -> F::Output
    where
        F: Future + Send,
    {
        // SAFETY: Executor is initialized by `Runtime::new`
        let executor = unsafe { Executor::get_unchecked() };
        let is_sendable = true;
        let task = Task::new(future, is_sendable);
        let output = executor.block_on(task);

        // SAFETY: Successful executor always returns the exact output
        unsafe { output.into_inner() }
    }

    /// Destroy the current thread's [Runtime].
    ///
    /// # Safety
    ///
    /// This method should only be called by [Self::drop].
    ///
    fn destroy(&mut self) {
        // SAFETY: Executor is initialized by `Runtime::new`
        unsafe { Executor::destroy() };

        // Release the lock
        BORROWED.with(|value| {
            // SAFETY: The executor is defined globally.
            let borrowed = unsafe { value.as_mut_unchecked() };

            debug_assert!(*borrowed, "Runtime instance is already released");

            *borrowed = false;
        })
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.destroy()
    }
}
