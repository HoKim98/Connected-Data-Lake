#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
use core::{
    cell::UnsafeCell,
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use crate::result::Result;

use super::{
    register::ContextRegisterBar, work_handle::WorkHandle, work_id::WorkId,
};

#[derive(Debug)]
pub(super) enum WorkState {
    Pending,
    Yield,
    Ready,
}

pub(super) struct WorkBuilder {
    handle: *mut dyn WorkHandle,
    context: ContextRegisterBar,
}

impl WorkBuilder {
    #[inline]
    pub(super) fn spawn(mut self) -> Self {
        self.context.set_spawned();
        self
    }

    #[inline]
    pub(super) fn build(self) -> Work {
        let Self { handle, context } = self;
        Work {
            handle,
            bar: UnsafeCell::new(context),
        }
    }
}

pub(super) struct Work {
    handle: *mut dyn WorkHandle,
    bar: UnsafeCell<ContextRegisterBar>,
}

impl Work {
    #[cfg(feature = "alloc")]
    #[inline]
    pub(super) fn new_builder<F>(future: F) -> WorkBuilder
    where
        F: WorkHandle + 'static,
    {
        let handle: Box<dyn WorkHandle> = Box::new(future);
        WorkBuilder {
            handle: Box::leak(handle),
            context: ContextRegisterBar::new_owned(),
        }
    }

    #[inline]
    pub(super) const fn new_builder_static(
        handle: *mut dyn WorkHandle,
    ) -> WorkBuilder {
        WorkBuilder {
            handle,
            context: ContextRegisterBar::new_static(),
        }
    }

    /// Aborts the work.
    #[inline]
    pub(super) fn abort(self: Pin<&Self>) {
        self.wake(); // Prevent re-queueing
        self.with_bar(|bar| bar.abort())
    }

    #[inline]
    pub(super) fn context(self: Pin<&Self>) -> ContextRegisterBar {
        self.with_bar(|bar| *bar)
    }

    #[inline]
    fn is_handle_owned(&self) -> bool {
        self.with_bar(|bar| bar.is_handle_owned())
    }

    #[inline]
    pub(super) fn is_queued(&self) -> bool {
        self.with_bar(|bar| bar.is_queued())
    }

    #[inline]
    pub(super) fn is_spawned(&self) -> bool {
        self.with_bar(|bar| bar.is_spawned())
    }

    #[inline]
    pub(super) fn is_terminated(&self) -> bool {
        self.with_bar(|bar| bar.is_terminated())
    }

    /// Polls with the given context.
    ///
    /// # Safety
    ///
    /// The scheduler should be locked ahead. The work should be running.
    #[inline]
    pub(super) unsafe fn poll(
        self: Pin<&Self>,
        cx: &mut Context<'_>,
        blocking: bool,
    ) -> WorkState {
        // Do nothing if the work is complete.
        if self.with_bar(|bar| bar.is_terminated()) {
            return WorkState::Ready;
        }

        // Release the `wake` state
        self.with_bar(|bar| bar.forget());

        // SAFETY: The handle is thread-local.
        let handle =
            unsafe { Pin::new_unchecked(self.handle.as_mut_unchecked()) };

        // Read the spawned state ahead, since a work the poll spawns may grow
        // the work tree and move this work.
        let spawned = self.is_spawned();

        // Poll once
        let poll = if !blocking {
            handle.poll(cx)
        } else {
            handle.block(cx)
        };

        // Handle state
        if poll.is_ready() || spawned && super::abi::will_abort() {
            WorkState::Ready
        } else if super::abi::will_wake() {
            WorkState::Yield
        } else {
            WorkState::Pending
        }
    }

    /// Resets the registers.
    #[inline]
    pub(super) fn reset(self: Pin<&Self>) {
        self.with_bar(|bar| bar.reset())
    }

    #[inline]
    pub(super) fn set_work_id(&mut self, id: WorkId) {
        self.with_bar(|bar| bar.set_work_id(id))
    }

    /// Starts the runtime work.
    ///
    /// # Safety
    ///
    /// The handle's type should be matched.
    #[cfg(feature = "runtime")]
    #[inline]
    pub(super) unsafe fn start<F>(self: Pin<&Self>) -> Result<()>
    where
        F: super::work_module::WorkModule + 'static,
    {
        // SAFETY: The handle is thread-local.
        let handle = unsafe { self.handle.cast::<F>().as_mut_unchecked() };
        handle.start(self.work_id())
    }

    /// Terminates the work.
    #[inline]
    pub(super) fn terminate(&self) -> Poll<()> {
        // SAFETY: The handle is thread-local.
        let handle = unsafe { self.handle.as_mut_unchecked() };
        handle.terminate()
    }

    /// Wakes the work.
    #[inline]
    pub(super) fn wake(&self) {
        self.with_bar(|bar| bar.wake())
    }

    #[inline]
    fn with_bar<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut ContextRegisterBar) -> R,
        R: 'static,
    {
        // SAFETY: The handle is thread-local. It does not return any
        // references, so it can maintain its state even when different tasks
        // access it concurrently.
        let bar = unsafe { self.bar.as_mut_unchecked() };
        f(bar)
    }

    #[inline]
    pub(super) fn work_id(&self) -> WorkId {
        self.with_bar(|bar| bar.work_id())
    }
}

impl fmt::Debug for Work {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Work")
            .field("work_id", &self.work_id())
            .field("owned", &self.is_handle_owned())
            .field("queued", &self.with_bar(|bar| bar.is_queued()))
            .field("spawned", &self.with_bar(|bar| bar.is_spawned()))
            .field("terminated", &self.with_bar(|bar| bar.is_terminated()))
            .field("handle", &self.handle)
            .finish()
    }
}

#[cfg(feature = "alloc")]
impl Drop for Work {
    #[inline]
    fn drop(&mut self) {
        // Do nothing if the handle is not owned.
        if !self.is_handle_owned() {
            return;
        }

        // Drop the handle
        // SAFETY: The handle is bound to this work.
        unsafe { ::core::mem::drop(Box::from_raw(self.handle)) }
    }
}
