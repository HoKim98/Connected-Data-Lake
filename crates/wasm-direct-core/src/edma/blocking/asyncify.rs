use core::{
    marker::PhantomData,
    pin::Pin,
    task::{Context, Poll},
};

use futures::Stream;
use pin_project::pin_project;

use crate::{
    consts,
    edma::result::IntoReturn,
    error::{Error, bail},
    fd,
    primitive::{SignedPrimitive, U64Primitive},
    result::Result,
    runtime::{WorkHandle, WorkId},
};

#[derive(Copy, Debug)]
#[derive_const(Clone, Default)]
struct AsyncifyOptions {
    /// Whether the work answers a descriptor, which a closed descriptor
    /// answers with its error, since zero would name descriptor 0.
    is_fd: bool,
    readiness: Option<(fd::RawFd, i16)>,
}

#[derive(Copy, Debug)]
#[derive_const(Clone, Default)]
pub(super) struct AsyncifyBuilder {
    options: AsyncifyOptions,
}

impl AsyncifyBuilder {
    /// Wait briefly for descriptor readiness after EAGAIN, while retaining
    /// cooperative scheduling for the other works on this local thread.
    #[inline]
    pub(super) const fn readiness(
        mut self,
        fd: fd::RawFd,
        events: i16,
    ) -> Self {
        self.options.readiness = Some((fd, events));
        self
    }

    #[inline]
    pub(super) fn repeat<F, FR>(
        self,
        mut handle: F,
    ) -> Asyncify<impl FnMut() -> Poll<Option<FR>> + Unpin, FR>
    where
        F: FnMut() -> FR + Unpin,
        FR: SignedPrimitive + Unpin,
    {
        let Self { options } = self;
        Asyncify {
            handle: move || Poll::Ready(Some(handle())),
            options,
            output: PhantomData,
            #[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
            waker: None,
        }
    }
}

#[derive(Debug)]
pub(super) struct Asyncify<F, FR> {
    handle: F,
    options: AsyncifyOptions,
    output: PhantomData<FR>,
    /// The waker a kqueue module of this local thread holds for the
    /// readiness of the descriptor.
    #[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
    waker: Option<::core::task::Waker>,
}

#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
impl AsyncifyBuilder {
    /// Answers the descriptor and the poll events of the readiness wait.
    #[inline]
    pub(super) const fn readiness_of(&self) -> Option<(fd::RawFd, i16)> {
        self.options.readiness
    }
}

#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
impl<F, FR> Asyncify<F, FR> {
    /// Takes the waker a kqueue module holds for the readiness wait, so an
    /// owner that outlives this poll forgets the wait in its place.
    #[inline]
    pub(super) fn take_waker(&mut self) -> Option<::core::task::Waker> {
        self.waker.take()
    }
}

#[cfg(all(feature = "edma-kqueue", target_os = "macos"))]
impl<F, FR> Drop for Asyncify<F, FR> {
    #[inline]
    fn drop(&mut self) {
        // Forget the wait of a work that ends before the descriptor is ready
        if let (Some(waker), Some((fd, events))) =
            (self.waker.take(), self.options.readiness)
        {
            crate::edma::kqueue::forget_readiness(fd, events, &waker);
        }
    }
}

impl<F, FR> Asyncify<F, FR>
where
    F: FnMut() -> Poll<Option<FR>> + Unpin,
    FR: SignedPrimitive + Unpin,
{
    #[inline]
    pub(super) fn block_once(mut self) -> Result<FR> {
        let AsyncifyOptions { .. } = self.options;

        // Call
        let poll = (self.handle)();
        let ret = match poll {
            Poll::Pending | Poll::Ready(None) => {
                bail!(WouldBlock, "cannot poll once")
            }
            Poll::Ready(Some(ret)) => ret,
        };

        if ret != FR::MINUS_ONE {
            Ok(ret)
        } else {
            Err(Error::last_os_error())
        }
    }

    #[inline]
    pub(super) fn return_fd(
        mut self,
    ) -> AsyncifyAnd<F, FR, impl Fn(FR) -> fd::RawFd + Unpin, fd::RawFd>
    where
        FR::Unsigned: fd::IntoRawFd,
    {
        self.options.is_fd = true;
        AsyncifyAnd {
            asyncify: self,
            cast: move |ret: FR| fd::IntoRawFd::into_raw_fd(ret.to_unsigned()),
            output: PhantomData,
        }
    }

    #[inline]
    pub(super) fn return_ok(
        self,
    ) -> AsyncifyAnd<F, FR, impl Fn(FR) + Unpin, ()> {
        AsyncifyAnd {
            asyncify: self,
            cast: move |_: FR| (),
            output: PhantomData,
        }
    }

    #[inline]
    pub(super) fn return_u64(
        self,
    ) -> AsyncifyAnd<F, FR, impl Fn(FR) -> u64 + Unpin, u64>
    where
        FR::Unsigned: U64Primitive,
    {
        AsyncifyAnd {
            asyncify: self,
            cast: move |ret: FR| ret.to_unsigned().to_u64(),
            output: PhantomData,
        }
    }
}

impl<F, FR> Future for Asyncify<F, FR>
where
    F: FnMut() -> Poll<Option<FR>> + Unpin,
    FR: SignedPrimitive + Unpin,
{
    type Output = Result<FR>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.poll_next(cx) {
            Poll::Pending | Poll::Ready(None) => Poll::Pending,
            Poll::Ready(Some(ret)) => Poll::Ready(ret),
        }
    }
}

impl<F, FR> Stream for Asyncify<F, FR>
where
    F: FnMut() -> Poll<Option<FR>> + Unpin,
    FR: SignedPrimitive + Unpin,
{
    type Item = Result<FR>;

    #[inline]
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        let AsyncifyOptions { is_fd, readiness } = self.options;

        // Call
        let poll = (self.handle)();
        let ret = match poll {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Some(ret)) => ret,
            Poll::Ready(None) => return Poll::Ready(None),
        };

        if ret != FR::MINUS_ONE {
            Poll::Ready(Some(Ok(ret)))
        } else {
            // handle an error
            let errno = cfg_select! {
                target_os = "macos" => unsafe { *::libc::__error() },
                _ => unsafe { *::libc::__errno_location() },
            };
            match errno {
                consts::EBADF if is_fd => {
                    // bad file descriptor, which answers no descriptor
                    Poll::Ready(Some(Err(Error::last_os_error())))
                }
                consts::EBADF => {
                    // bad file descriptor
                    Poll::Ready(Some(Ok(FR::ZERO)))
                }
                consts::EAGAIN | consts::EALREADY | consts::EINPROGRESS => {
                    // Nonblocking listeners and worker pipes otherwise retry
                    // read/accept immediately and consume a core while idle.
                    // ppoll resumes as soon as the descriptor is ready. The
                    // short timeout lets another local work run promptly even
                    // when this descriptor stays idle; operations without a
                    // descriptor use the same bounded pause.
                    if let Some((fd, events)) = readiness {
                        let mut pollfd = ::libc::pollfd {
                            fd,
                            events,
                            revents: 0,
                        };
                        cfg_select! {
                            target_os = "macos" => {
                                // A kqueue module of this local thread wakes
                                // the work once the descriptor is ready.
                                #[cfg(feature = "edma-kqueue")]
                                if crate::edma::kqueue::readiness(
                                    fd,
                                    events,
                                    cx.waker(),
                                ) {
                                    self.waker = Some(cx.waker().clone());
                                    return Poll::Pending;
                                }

                                // Darwin takes no `ppoll`, so `poll` looks at
                                // the descriptor without waiting: a ready
                                // descriptor resumes at once, and an idle one
                                // takes the same bounded pause as an operation
                                // without a descriptor.
                                // SAFETY: pollfd remains valid for this
                                // synchronous call. The next read handles
                                // errors.
                                if unsafe {
                                    ::libc::poll(&raw mut pollfd, 1, 0)
                                } == 0
                                {
                                    let pause = ::libc::timespec {
                                        tv_sec: 0,
                                        tv_nsec: 20_000,
                                    };
                                    // SAFETY: pause remains valid for this
                                    // synchronous call.
                                    unsafe {
                                        ::libc::nanosleep(
                                            &raw const pause,
                                            ::core::ptr::null_mut(),
                                        );
                                    }
                                }
                            }
                            _ => {
                                let timeout = ::libc::timespec {
                                    tv_sec: 0,
                                    tv_nsec: 20_000,
                                };
                                // SAFETY: pollfd and timeout remain valid for
                                // this synchronous call. The next read handles
                                // errors.
                                unsafe {
                                    ::libc::ppoll(
                                        &raw mut pollfd,
                                        1,
                                        &raw const timeout,
                                        ::core::ptr::null(),
                                    );
                                }
                            }
                        }
                    } else {
                        let pause = ::libc::timespec {
                            tv_sec: 0,
                            tv_nsec: 20_000,
                        };
                        // SAFETY: pause remains valid for this synchronous
                        // call.
                        unsafe {
                            ::libc::nanosleep(
                                &raw const pause,
                                ::core::ptr::null_mut(),
                            );
                        }
                    }
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                // unknown errors
                _ => Poll::Ready(Some(Err(Error::last_os_error()))),
            }
        }
    }
}

pub(super) struct AsyncifyAnd<F, FR, C, CR> {
    asyncify: Asyncify<F, FR>,
    cast: C,
    output: PhantomData<CR>,
}

impl<F, FR, C, CR> AsyncifyAnd<F, FR, C, CR>
where
    F: FnMut() -> Poll<Option<FR>> + Unpin,
    FR: SignedPrimitive + Unpin,
    C: Fn(FR) -> CR + Unpin,
    CR: Unpin,
{
    #[inline]
    pub(super) fn block_once(self) -> Result<CR> {
        let ret = self.asyncify.block_once()?;
        Ok((self.cast)(ret))
    }
}

impl<F, FR, C, CR> Future for AsyncifyAnd<F, FR, C, CR>
where
    F: FnMut() -> Poll<Option<FR>> + Unpin,
    FR: SignedPrimitive + Unpin,
    C: Fn(FR) -> CR + Unpin,
    CR: Unpin,
{
    type Output = Result<CR>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.poll_next(cx) {
            Poll::Pending | Poll::Ready(None) => Poll::Pending,
            Poll::Ready(Some(ret)) => Poll::Ready(ret),
        }
    }
}

impl<F, FR, C, CR> Stream for AsyncifyAnd<F, FR, C, CR>
where
    F: FnMut() -> Poll<Option<FR>> + Unpin,
    FR: SignedPrimitive + Unpin,
    C: Fn(FR) -> CR + Unpin,
    CR: Unpin,
{
    type Item = Result<CR>;

    #[inline]
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Self::Item>> {
        match Pin::new(&mut self.asyncify).poll_next(cx) {
            Poll::Pending | Poll::Ready(None) => Poll::Pending,
            Poll::Ready(Some(Ok(ret))) => {
                Poll::Ready(Some(Ok((self.cast)(ret))))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
        }
    }
}

impl<F, FR, C, CR> AsyncifyAnd<F, FR, C, CR>
where
    F: FnMut() -> Poll<Option<FR>> + Unpin,
    FR: SignedPrimitive + Unpin,
    C: Fn(FR) -> CR + Unpin,
    CR: Copy + Unpin + 'static,
{
    pub(super) fn into_work(
        self,
        ret: &'static IntoReturn<Result<CR>>,
    ) -> impl WorkHandle {
        #[pin_project]
        struct Work<F, FR, C, CR>
        where
            CR: Copy + 'static,
        {
            #[pin]
            stream: AsyncifyAnd<F, FR, C, CR>,
            ret: &'static IntoReturn<Result<CR>>,
            work_id: WorkId,
        }

        impl<F, FR, C, CR> Future for Work<F, FR, C, CR>
        where
            F: FnMut() -> Poll<Option<FR>> + Unpin,
            FR: SignedPrimitive + Unpin,
            C: Fn(FR) -> CR + Unpin,
            CR: Copy + Unpin + 'static,
        {
            type Output = ();

            #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
                level = tracing::Level::INFO,
                skip(self, cx),
                fields(self.work_id),
            ))]
            fn poll(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Self::Output> {
                let this = self.project();

                // Do nothing if the data is not taken yet.
                if this.ret.is_ready() {
                    return Poll::Pending;
                }

                // Poll next
                match this.stream.poll_next(cx) {
                    Poll::Pending => Poll::Pending,

                    // Send
                    Poll::Ready(Some(item)) => {
                        this.ret.write(item);
                        this.work_id.wake(); // yield
                        Poll::Pending
                    }

                    // Close
                    Poll::Ready(None) => {
                        this.ret.close();
                        this.work_id.wake();
                        Poll::Ready(())
                    }
                }
            }
        }

        impl<F, FR, C, CR> WorkHandle for Work<F, FR, C, CR>
        where
            F: FnMut() -> Poll<Option<FR>> + Unpin,
            FR: SignedPrimitive + Unpin,
            C: Fn(FR) -> CR + Unpin,
            CR: Copy + Unpin + 'static,
        {
        }

        let work_id = WorkId::current();
        Work {
            stream: self,
            ret,
            work_id,
        }
    }
}
