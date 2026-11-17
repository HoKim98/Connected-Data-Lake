extern crate alloc;

use alloc::vec::Vec;
use core::{
    cell::UnsafeCell,
    ffi::c_int,
    mem::MaybeUninit,
    pin::Pin,
    ptr,
    task::{Context, Poll, Waker},
};

use crate::{
    consts,
    error::{Error, bail},
    fd::RawFd,
    link_builtins,
    result::Result,
    runtime::{WorkHandle, WorkId, WorkModule},
};

/// The number of events one wait takes from the queue.
const EVENTS: usize = 64;

#[thread_local]
static ID: UnsafeCell<WorkId> = Default::default();

/// The queue of the module of this local thread, `-1` while none runs.
#[thread_local]
static QUEUE: UnsafeCell<RawFd> = UnsafeCell::new(-1);

/// The identifier of the last timer of this local thread.
#[thread_local]
static TIMER: UnsafeCell<usize> = UnsafeCell::new(0);

/// The events the works of this local thread wait on, each the identifier and
/// the filter of its event with the waker of its work.
#[thread_local]
static WAITS: UnsafeCell<Vec<(usize, i16, Waker)>> =
    UnsafeCell::new(Vec::new());

link_builtins! {
    struct LinkSet: LocalKqueue {
        #[cfg(feature = "builtins-clock")]
        clock: ClockModule,
        #[cfg(feature = "builtins-fs")]
        fs: FilesystemModule,
        #[cfg(feature = "builtins-fs")]
        fs_stream: FilesystemStreamModule,
        #[cfg(feature = "builtins-pipe")]
        pipe: PipeModule,
        #[cfg(feature = "builtins-process")]
        process: ProcessModule,
        #[cfg(feature = "builtins-socket")]
        socket: SocketModule,
        #[cfg(all(feature = "alloc", feature = "builtins-socket"))]
        socket_stream: SocketStreamModule,
        #[cfg(feature = "builtins-time")]
        time: TimeModule,
    }
}

/// A thread-local kqueue runtime module builder.
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
#[derive(Clone, Debug, Default)]
pub struct LocalKqueueBuilder {}

impl LocalKqueueBuilder {
    /// Creates a new [`LocalKqueue`].
    #[inline]
    pub fn build(self) -> Result<LocalKqueue> {
        // Open a kernel event queue
        // SAFETY: kqueue takes no parameters.
        let fd = unsafe { ::libc::kqueue() };
        if fd == -1 {
            return Err(Error::last_os_error());
        }

        // Complete building a module
        Ok(LocalKqueue {
            fd,
            is_started: false,
            links: Default::default(),
        })
    }
}

/// A thread-local kqueue runtime module.
#[derive(Debug)]
pub struct LocalKqueue {
    fd: RawFd,
    is_started: bool,
    links: LinkSet,
}

impl LocalKqueue {
    /// Takes the ready events of the queue, waiting up to `timeout` (`null`
    /// waits until one event is ready), and wakes the works that wait on them.
    fn wait(
        &self,
        cx: &mut Context<'_>,
        timeout: *const ::libc::timespec,
    ) -> Poll<()> {
        let mut events =
            [const { MaybeUninit::<::libc::kevent>::uninit() }; EVENTS];
        // SAFETY: events and timeout remain valid for this synchronous call.
        let count = unsafe {
            ::libc::kevent(
                self.fd,
                ptr::null(),
                0,
                events.as_mut_ptr().cast(),
                c_int::try_from(EVENTS).unwrap_or(c_int::MAX),
                timeout,
            )
        };

        // Poll
        // SAFETY: The set is not thread-safe, thus not shared across threads.
        let waits = unsafe { WAITS.as_mut_unchecked() };
        let count = usize::try_from(count).unwrap_or_default();
        for event in &events[..count] {
            // SAFETY: kevent wrote the first `count` events.
            let event = unsafe { event.assume_init_ref() };
            waits.retain(|(ident, filter, waker)| {
                let is_ready = *ident == event.ident && *filter == event.filter;
                if is_ready {
                    waker.wake_by_ref();
                }
                !is_ready
            });
        }

        // Yield
        if !waits.is_empty() {
            cx.waker().wake_by_ref()
        }
        Poll::Pending
    }
}

impl WorkModule for LocalKqueue {
    fn start(&mut self, id: WorkId) -> Result<()> {
        // Validate
        if unsafe { !ID.as_ref_unchecked().is_nil() } {
            bail!(ResourceBusy, "another `kqueue` runtime is running");
        }

        // Register
        unsafe {
            *ID.as_mut_unchecked() = id;
            *QUEUE.as_mut_unchecked() = self.fd;
        }

        // Link submodules
        self.links.link(id, self)?;

        // Complete
        self.is_started = true;
        Ok(())
    }
}

impl WorkHandle for LocalKqueue {
    #[inline]
    fn block(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // SAFETY: The set is not thread-safe, thus not shared across threads.
        if unsafe { WAITS.as_ref_unchecked() }.is_empty() {
            // Poll once, since no event could end a wait
            return self.poll(cx);
        }

        // Block once
        self.wait(cx, ptr::null())
    }
}

impl Future for LocalKqueue {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Poll once
        let timeout = ::libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        self.wait(cx, &raw const timeout)
    }
}

impl Drop for LocalKqueue {
    fn drop(&mut self) {
        // Close the queue
        // SAFETY: The module owns its queue.
        unsafe { ::libc::close(self.fd) };

        // Do nothing if the module is not registered.
        if !self.is_started {
            return;
        }

        // Unregister
        // SAFETY: The module is registered.
        unsafe {
            let id = ID.as_mut_unchecked();
            debug_assert!(!id.is_nil());
            *id = WorkId::default();
            *QUEUE.as_mut_unchecked() = -1;
            WAITS.as_mut_unchecked().clear();
        }

        // Complete
        self.is_started = false;
    }
}

/// Wakes the works that wait on the descriptor `fd` before it closes, since
/// the queue drops the events of a closed descriptor without an answer.
pub(crate) fn close(fd: RawFd) {
    let Ok(ident) = usize::try_from(fd) else {
        return;
    };
    // SAFETY: The set is not thread-safe, thus not shared across threads.
    let waits = unsafe { WAITS.as_mut_unchecked() };
    waits.retain(|(i, filter, waker)| {
        let is_closed = *i == ident && *filter != consts::EVFILT_TIMER;
        if is_closed {
            waker.wake_by_ref();
        }
        !is_closed
    });
}

/// Forgets the timer `ident` of this local thread, whose sleep ends before
/// the timer fires or takes a new timer.
pub(crate) fn forget(ident: usize) {
    // SAFETY: The set is not thread-safe, thus not shared across threads.
    let waits = unsafe { WAITS.as_mut_unchecked() };
    waits.retain(|(i, filter, _)| {
        *i != ident || *filter != consts::EVFILT_TIMER
    });

    // SAFETY: The queue is thread-local.
    let fd = unsafe { *QUEUE.as_ref_unchecked() };
    if fd == -1 {
        return;
    }

    // Delete the event
    let change = ::libc::kevent {
        ident,
        filter: consts::EVFILT_TIMER,
        flags: consts::EV_DELETE,
        fflags: 0,
        data: 0,
        udata: ptr::null_mut(),
    };
    // SAFETY: change remains valid for this synchronous call. A timer that
    // has fired answers ENOENT, which leaves nothing to forget.
    unsafe {
        ::libc::kevent(
            fd,
            &raw const change,
            1,
            ptr::null_mut(),
            0,
            ptr::null(),
        )
    };
}

/// Forgets the wait of the work behind `waker` on the descriptor `fd` for the
/// poll `events`, whose work ends before the descriptor is ready, so the queue
/// wakes no ended work.
pub(crate) fn forget_readiness(fd: RawFd, events: i16, waker: &Waker) {
    let Ok(ident) = usize::try_from(fd) else {
        return;
    };
    let filter = if events & consts::POLLOUT != 0 {
        consts::EVFILT_WRITE
    } else {
        consts::EVFILT_READ
    };
    // SAFETY: The set is not thread-safe, thus not shared across threads.
    let waits = unsafe { WAITS.as_mut_unchecked() };
    waits
        .retain(|(i, f, w)| *i != ident || *f != filter || !w.will_wake(waker));
}

/// Wakes the polling work through `waker` once the descriptor `fd` is ready
/// for the poll `events`. Answers `false` while no queue runs on this local
/// thread.
pub(crate) fn readiness(fd: RawFd, events: i16, waker: &Waker) -> bool {
    let Ok(ident) = usize::try_from(fd) else {
        return false;
    };
    let filter = if events & consts::POLLOUT != 0 {
        consts::EVFILT_WRITE
    } else {
        consts::EVFILT_READ
    };
    self::watch(ident, filter, 0, 0, waker)
}

/// Wakes the polling work through `waker` once `nanos` nanoseconds pass, and
/// answers the identifier of the timer. Answers `None` while no queue runs on
/// this local thread.
pub(crate) fn sleep(nanos: isize, waker: &Waker) -> Option<usize> {
    // SAFETY: The timer is not thread-safe, thus not shared across threads.
    let ident = unsafe {
        let timer = TIMER.as_mut_unchecked();
        *timer = timer.wrapping_add(1);
        *timer
    };
    self::watch(
        ident,
        consts::EVFILT_TIMER,
        consts::NOTE_NSECONDS,
        nanos,
        waker,
    )
    .then_some(ident)
}

/// Adds the one-shot event of `ident` and `filter` to the queue of this local
/// thread with the waker of the polling work.
fn watch(
    ident: usize,
    filter: i16,
    fflags: u32,
    data: isize,
    waker: &Waker,
) -> bool {
    // SAFETY: The queue is thread-local.
    let fd = unsafe { *QUEUE.as_ref_unchecked() };
    if fd == -1 {
        return false;
    }

    // Register the event
    let change = ::libc::kevent {
        ident,
        filter,
        flags: consts::EV_ADD | consts::EV_ONESHOT,
        fflags,
        data,
        udata: ptr::null_mut(),
    };
    // SAFETY: change remains valid for this synchronous call.
    if unsafe {
        ::libc::kevent(
            fd,
            &raw const change,
            1,
            ptr::null_mut(),
            0,
            ptr::null(),
        )
    } == -1
    {
        return false;
    }

    // Register the waker
    // SAFETY: The set is not thread-safe, thus not shared across threads.
    let waits = unsafe { WAITS.as_mut_unchecked() };
    let waker = waker.clone();
    if !waits
        .iter()
        .any(|(i, f, w)| *i == ident && *f == filter && w.will_wake(&waker))
    {
        waits.push((ident, filter, waker));
    }

    // Wake the module
    // SAFETY: The ID is not nil while the queue runs.
    unsafe { ID.as_ref_unchecked() }.wake();
    true
}
