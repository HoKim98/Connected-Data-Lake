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

#[derive(Copy, Debug, PartialEq, Eq)]
#[derive_const(Clone)]
pub(super) enum WorkState {
    Pending,
    Yield,
    Ready,
}

#[derive(Copy)]
#[derive_const(Clone)]
pub(super) struct WorkCall {
    context: ContextRegisterBar,
    handle: *mut dyn WorkHandle,
}

impl WorkCall {
    #[inline]
    pub(super) const fn context(self) -> ContextRegisterBar {
        self.context
    }

    /// Polls the stable handle without retaining a reference into the work
    /// table across user code.
    ///
    /// # Safety
    ///
    /// The owning work must remain present and marked as polling until this
    /// call returns.
    #[inline]
    pub(super) unsafe fn poll(
        self,
        cx: &mut Context<'_>,
        blocking: bool,
    ) -> WorkState {
        if self.context.is_terminated() {
            return WorkState::Ready;
        }

        // SAFETY: The handle allocation is owned by the live work slot.
        let handle =
            unsafe { Pin::new_unchecked(self.handle.as_mut_unchecked()) };
        let poll = if blocking {
            handle.block(cx)
        } else {
            handle.poll(cx)
        };
        if poll.is_ready()
            || self.context.is_spawned() && super::abi::will_abort()
        {
            WorkState::Ready
        } else if super::abi::will_wake() {
            WorkState::Yield
        } else {
            WorkState::Pending
        }
    }

    /// Starts the stable module handle.
    ///
    /// # Safety
    ///
    /// The handle's concrete type must match `F`, and the owning work must
    /// remain present until this call returns.
    #[cfg(feature = "runtime")]
    #[inline]
    pub(super) unsafe fn start<F>(self) -> Result<()>
    where
        F: super::work_module::WorkModule + 'static,
    {
        // SAFETY: The caller proves the concrete handle type.
        let handle = unsafe { (self.handle as *mut F).as_mut_unchecked() };
        handle.start(self.context.work_id())
    }

    #[inline]
    pub(super) fn terminate(self) -> Poll<()> {
        // SAFETY: The owning work keeps the handle allocation alive.
        unsafe { self.handle.as_mut_unchecked() }.terminate()
    }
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
        WorkBuilder {
            handle: Box::leak(Box::new(future) as Box<dyn WorkHandle>),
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

    #[inline]
    pub(super) fn call(&self) -> WorkCall {
        WorkCall {
            // SAFETY: This short borrow cannot move the work.
            context: unsafe { Pin::new_unchecked(self) }.context(),
            handle: self.handle,
        }
    }

    #[inline]
    pub(super) fn prepare_poll(&self) -> WorkCall {
        let context = self.with_bar(|bar| {
            if !bar.is_terminated() {
                bar.forget()
            }
            *bar
        });
        WorkCall {
            context,
            handle: self.handle,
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
        unsafe { self.prepare_poll().poll(cx, blocking) }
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
        unsafe { self.call().start::<F>() }
    }

    /// Terminates the work.
    #[inline]
    pub(super) fn terminate(&self) -> Poll<()> {
        self.call().terminate()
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
    fn drop(&mut self) {
        // Do nothing if the handle is not owned.
        if !self.is_handle_owned() {
            return;
        }

        // Drop the handle
        // SAFETY: The handle was bound to this work.
        unsafe { ::core::mem::drop(Box::from_raw(self.handle)) }
    }
}
