use core::{
    cell::UnsafeCell,
    fmt, mem,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use crate::{
    error::{Error, bail},
    link_builtins,
    result::Result,
    runtime::{WorkHandle, WorkId, WorkModule},
};

#[thread_local]
static ID: UnsafeCell<WorkId> = Default::default();

#[thread_local]
static WAKER: UnsafeCell<Option<Waker>> = Default::default();

link_builtins! {
    struct LinkSet: LocalTokio {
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

/// A thread-local tokio runtime module builder.
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
#[derive(Clone, Debug, Default)]
pub struct LocalTokioBuilder {}

impl LocalTokioBuilder {
    /// Creates a new [`LocalTokio`].
    #[inline]
    pub fn build(self) -> Result<LocalTokio> {
        // Build a foreign runtime
        let options = ::tokio::runtime::LocalOptions::default();
        let rt = ::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build_local(options)?;

        // Complete building a module
        Ok(LocalTokio::new(rt))
    }
}

/// A thread-local tokio runtime module.
pub struct LocalTokio {
    guard: Option<::tokio::runtime::EnterGuard<'static>>,
    rt: ::tokio::runtime::LocalRuntime,
    is_started: bool,
    links: LinkSet,
}

impl LocalTokio {
    /// Creates a new local tokio runtime module.
    #[inline]
    pub const fn new(rt: ::tokio::runtime::LocalRuntime) -> Self {
        Self {
            guard: None,
            rt,
            is_started: false,
            links: Default::default(),
        }
    }
}

impl fmt::Debug for LocalTokio {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalTokio")
            .field("rt", &self.rt)
            .field("is_started", &self.is_started)
            .field("links", &self.links)
            .finish()
    }
}

impl WorkModule for LocalTokio {
    fn start(&mut self, id: WorkId) -> Result<()> {
        // Validate
        if unsafe { !ID.as_ref_unchecked().is_nil() } {
            bail!(ResourceBusy, "another `tokio` runtime is running");
        }

        // Activate
        debug_assert!(self.guard.is_none());
        self.guard = Some(unsafe {
            mem::transmute::<
                ::tokio::runtime::EnterGuard<'_>,
                ::tokio::runtime::EnterGuard<'static>,
            >(self.rt.enter())
        });

        // Register
        unsafe { *ID.as_mut_unchecked() = id };

        // Link submodules
        self.links.link(id, self)?;

        // Complete
        self.is_started = true;
        Ok(())
    }
}

impl WorkHandle for LocalTokio {
    fn block(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        #[derive_const(Default)]
        struct Blocking {
            waiting: bool,
        }

        impl Future for Blocking {
            type Output = ();

            #[inline]
            fn poll(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Self::Output> {
                if self.waiting {
                    return Poll::Ready(());
                }

                // Register the waker
                unsafe { *WAKER.as_mut_unchecked() = Some(cx.waker().clone()) };

                // Complete
                self.waiting = true;
                Poll::Pending
            }
        }

        impl Drop for Blocking {
            #[inline]
            fn drop(&mut self) {
                // Unregister the waker
                unsafe { *WAKER.as_mut_unchecked() = None }
            }
        }

        // Block once
        self.rt.block_on(Blocking::default());

        // Yield
        if self.rt.metrics().num_alive_tasks() > 0 {
            cx.waker().wake_by_ref()
        }
        Poll::Pending
    }
}

impl Future for LocalTokio {
    type Output = ();

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Poll once
        self.rt.block_on(::tokio::task::yield_now());

        // Yield
        if self.rt.metrics().num_alive_tasks() > 0 {
            cx.waker().wake_by_ref()
        }
        Poll::Pending
    }
}

impl Drop for LocalTokio {
    fn drop(&mut self) {
        // Do nothing if the module is not registered.
        if !self.is_started {
            return;
        }

        // Unregister
        // SAFETY: The module is registered.
        unsafe {
            let id = ID.as_mut_unchecked();
            debug_assert!(!id.is_nil());
            *id = WorkId::default()
        }

        // Complete
        self.is_started = false;
    }
}

/// Runs the provided closure on a thread where blocking is acceptable.
#[cfg(feature = "threads")]
#[inline]
pub async fn spawn_blocking<F, R>(f: F) -> Result<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    // Encapsulate
    let future = ::tokio::task::spawn_blocking(f);

    // Wait
    let output = spawn_local(future).await?;
    Ok(output)
}

/// Spawns an `!Send` future on the current tokio runtime module.
#[inline]
pub async fn spawn_local<F, R, E>(future: F) -> Result<R>
where
    E: 'static,
    Error: From<E>,
    F: Future<Output = ::core::result::Result<R, E>> + 'static,
    R: 'static,
{
    // Wake the module
    wake();

    // Spawn
    let id = WorkId::current();
    let handle = ::tokio::task::spawn_local(async move {
        let output = future.await;

        // Wake the module
        if let Some(waker) = unsafe { WAKER.as_mut_unchecked().take() } {
            waker.wake()
        }

        // Wake the work
        id.wake();

        // Complete
        output
    });

    // Wait
    let output = handle.await??;
    Ok(output)
}

/// Wakes the current tokio module.
#[inline]
pub fn wake() {
    // SAFETY: The ID must not be nil.
    unsafe {
        let id = ID.as_ref_unchecked();
        debug_assert!(!id.is_nil(), "`tokio` runtime is not ready");
        id.wake()
    };
}
