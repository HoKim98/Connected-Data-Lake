pub mod blocking;

#[cfg(feature = "tracing")]
use std::time::Instant;
use std::{collections::VecDeque, io, mem, net, time};
#[cfg(feature = "dma")]
use std::{
    marker::PhantomData,
    path::Path,
    pin::Pin,
    task::{Context, Poll},
};

#[cfg(feature = "dma")]
use bytes::BytesMut;
#[cfg(feature = "dma")]
use futures::{
    future::FusedFuture,
    stream::{FusedStream, Stream},
};
use pin_project::{pin_project, pinned_drop};

use crate::{boxed::DynBox, buf::PagedBytesMut, chunk::Chunk, fd, fs, signal::SignalTx};
#[cfg(feature = "dma")]
use crate::{
    dma::{
        DMA, DMATask, DMATaskKind,
        executor::{Executor, get_default_dma, try_get_default_dma},
        rt::Runtime,
        task::{JoinHandle, LocalJoinHandle},
        worker::Variable,
    },
    signal::{Siginfo, WorkerSignal},
};

trait OpcodeInput {
    type Output;

    fn as_input(&mut self) -> Self::Output;
}

impl<T> OpcodeInput for &T
where
    T: ?Sized + 'static,
{
    type Output = Self;

    #[inline]
    fn as_input(&mut self) -> Self::Output {
        // SAFETY: The lifetime is bound to the upper scope.
        unsafe { mem::transmute(&**self) }
    }
}

impl<T> OpcodeInput for &mut T
where
    T: ?Sized + 'static,
{
    type Output = &'static mut T;

    #[inline]
    fn as_input(&mut self) -> Self::Output {
        // SAFETY: The lifetime is bound to the upper scope.
        unsafe { mem::transmute(&mut **self) }
    }
}

#[allow(dead_code, reason = "To be used by: Buffered I/O")]
pub(crate) type ByteStream = TypedStream<Chunk>;
pub(crate) type TypedStream<T> = VecDeque<Option<io::Result<T>>>;

macro_rules! define_opcode_input {
    {
        @primitive $( $ty:ty, )*
    } => {
        $(
            impl OpcodeInput for $ty {
                type Output = Self;

                #[inline]
                fn as_input(&mut self) -> Self::Output {
                    *self
                }
            }
        )*
    };
}

define_opcode_input! { @primitive
    // rust primitives
    (), bool,
    i8, i16, i32, i64,
    u8, u16, u32, u64,
    f32, f64,
    // rust cheap types
    net::SocketAddr,
    net::Shutdown,
    time::Duration,
    // crate cheap types
    DynBox,
    SignalTx<DynBox>,
    // crate fd types
    fd::AnyFd,
    fd::RawFd,
    // crate fs types
    fs::FileOptions,
    fs::UnlinkOptions,
}

macro_rules! define_future {
    ( $vis:vis fn $fn:ident($($field:ident : $ty:ty),* $(,)?) $(-> $ret:ty)? {
        const Send = $send:tt;
        type Op = $op:ident;
    } ) => {
        #[cfg(feature = "dma")]
        #[pin_project(PinnedDrop)]
        $vis struct $op<'a> {
            #[cfg(feature = "tracing")]
            instant: Instant,
            is_terminated: bool,
            lifetime: PhantomData<&'a ()>,
            ret: define_opcode!(@ret_ty $($ret)? {
                const Multishot = Some(false);
            }),
            task: Option<DMATask>,
            $( $field: $ty ),*
        }

        #[cfg(feature = "dma")]
        unsafe impl Send for $op<'_> {}

        #[cfg(feature = "dma")]
        impl<'a> Future for $op<'a> {
            type Output = define_opcode!(@ret_ty $($ret)? {
                const Multishot = None;
            });

            fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
                let this = self.project();
                debug_assert!(!*this.is_terminated);

                if this.task.is_none() {
                    match cx.$fn($(this.$field.as_input(),)* &mut *this.ret) {
                        Some(task) => {
                            *this.task = Some(task);
                            Poll::Pending
                        },
                        None => {
                            *this.is_terminated = true;
                            // SAFETY: The task output is ready.
                            let output = unsafe { this.ret.take().unwrap_unchecked() };
                            #[cfg(feature = "tracing")]
                            {
                                let elapsed = this.instant.elapsed();
                                tracing::trace!("[future] {}: {:?}", stringify!($fn), elapsed);
                            }
                            Poll::Ready(output)
                        }
                    }
                } else {
                    match this.ret.take() {
                        Some(output) => {
                            *this.is_terminated = true;
                            #[cfg(feature = "tracing")]
                            {
                                let elapsed = this.instant.elapsed();
                                tracing::trace!("[future] {}: {:?}", stringify!($fn), elapsed);
                            }
                            Poll::Ready(output)
                        },
                        None => {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    }
                }
            }
        }

        #[cfg(feature = "dma")]
        impl<'a> FusedFuture for $op<'a> {
            #[inline]
            fn is_terminated(&self) -> bool {
                self.is_terminated
            }
        }

        #[cfg(feature = "dma")]
        #[pinned_drop]
        impl PinnedDrop for $op<'_> {
            fn drop(self: Pin<&mut Self>) {
                let this = self.project();
                // Cancel the submitted task
                if !*this.is_terminated {
                    if let Some(task) = this.task.take()
                        && let Some(dma) = try_get_default_dma()
                    {
                        dma.cancel(task).expect("Failed to cancel a DMA future")
                    }
                }
            }
        }

        #[allow(dead_code)]
        #[cfg(feature = "dma")]
        $vis fn $fn<'a>($($field: $ty),*) -> $op<'a> {
            $op {
                #[cfg(feature = "tracing")]
                instant: Instant::now(),
                is_terminated: false,
                lifetime: PhantomData,
                ret: Default::default(),
                task: None,
                $( $field ),*
            }
        }
    };
}

macro_rules! define_stream {
    ( $vis:vis fn $fn:ident($($field:ident : $ty:ty),* $(,)?) $(-> $ret:ty)? {
        const Send = $send:tt;
        type Op = $op:ident;
    } ) => {
        #[cfg(feature = "dma")]
        #[pin_project(PinnedDrop)]
        $vis struct $op<'a> {
            #[cfg(feature = "tracing")]
            instant: Instant,
            is_terminated: bool,
            lifetime: PhantomData<&'a ()>,
            ret: define_opcode!(@ret_ty $($ret)? {
                const Multishot = Some(true);
            }),
            task: Option<DMATask>,
            $( $field: $ty ),*
        }

        #[cfg(feature = "dma")]
        unsafe impl Send for $op<'_> {}

        #[cfg(feature = "dma")]
        impl<'a> Stream for $op<'a> {
            type Item = define_opcode!(@ret_ty $($ret)? {
                const Multishot = None;
            });

            fn poll_next(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
                let this = self.project();

                // Spawn a task
                if this.task.is_none() && !*this.is_terminated {
                    match cx.$fn($(this.$field.as_input(),)* &mut *this.ret) {
                        Some(task) => *this.task = Some(task),
                        None => *this.is_terminated = true,
                    }
                }

                // Take an output
                match this.ret.pop_front() {
                    Some(output) => {
                        *this.is_terminated = output.is_none();
                        #[cfg(feature = "tracing")]
                        {
                            let elapsed = this.instant.elapsed();
                            tracing::trace!("[stream] {}: {:?}", stringify!($fn), elapsed);
                        }
                        Poll::Ready(output)
                    },
                    None => {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
            }
        }

        #[cfg(feature = "dma")]
        impl<'a> FusedStream for $op<'a> {
            #[inline]
            fn is_terminated(&self) -> bool {
                self.is_terminated && self.ret.is_empty()
            }
        }

        #[cfg(feature = "dma")]
        #[pinned_drop]
        impl PinnedDrop for $op<'_> {
            fn drop(self: Pin<&mut Self>) {
                let this = self.project();
                // Cancel the submitted task
                if !*this.is_terminated {
                    if let Some(task) = this.task.take()
                        && let Some(dma) = try_get_default_dma()
                    {
                        dma.cancel(task).expect("Failed to cancel a DMA future")
                    }
                }
            }
        }

        #[cfg(feature = "dma")]
        $vis fn $fn<'a>($($field: $ty),*) -> $op<'a> {
            $op {
                #[cfg(feature = "tracing")]
                instant: Instant::now(),
                is_terminated: false,
                lifetime: PhantomData,
                ret: VecDeque::new(),
                task: None,
                $( $field ),*
            }
        }
    };
}

macro_rules! define_opcode {
    ( @ret_kind {
        const Multishot = false;
    } ) => { DMATaskKind::Future };
    ( @ret_kind {
        const Multishot = true;
    } ) => { DMATaskKind::Stream };
    ( @ret_ty {
        const Multishot = None;
    } ) => { () };
    ( @ret_ty {
        const Multishot = Some(false);
    } ) => { Option<()> };
    ( @ret_ty {
        const Multishot = Some(true);
    } ) => { VecDeque<Option<()>> };
    ( @ret_ty $ret:ty {
        const Multishot = None;
    } ) => { $ret };
    ( @ret_ty $ret:ty {
        const Multishot = Some(false);
    } ) => { Option<$ret> };
    ( @ret_ty $ret:ty {
        const Multishot = Some(true);
    } ) => { VecDeque<Option<$ret>> };
    { @impl_fn $vis:vis fn $fn:ident($($field:ident : $ty:ty),* $(,)?) $(-> $ret:ty)? {
        const Multishot = false;
        const Send = $send:tt;
        type Op = $op:ident;
    } } => {
        define_future!($vis fn $fn($($field: $ty),*) $(-> $ret)? {
            const Send = $send;
            type Op = $op;
        });
    };
    { @impl_fn $vis:vis fn $fn:ident($($field:ident : $ty:ty),* $(,)?) $(-> $ret:ty)? {
        const Multishot = true;
        const Send = $send:tt;
        type Op = $op:ident;
    } } => {
        define_stream!($vis fn $fn($($field: $ty),*) $(-> $ret)? {
            const Send = $send;
            type Op = $op;
        });
    };
    {
        $(
            $vis:vis fn $fn:ident($($field:ident : $ty:ty),* $(,)?) $(-> $ret:ty)? {
                const Multishot = $multishot:tt;
                const Send = $send:tt;
                type Op = $op:ident;
            }
        )*
    } => {
        #[cfg(feature = "dma")]
        mod sealed {
            use super::*;

            $(
                #[derive(Debug)]
                pub struct $op<'a> {
                    $( $vis $field: $ty, )*
                    $vis ret: &'a mut define_opcode!(@ret_ty define_opcode!(@ret_ty $($ret)? {
                        const Multishot = None;
                    }) {
                        const Multishot = Some($multishot);
                    }),
                }

                impl $op<'_> {
                    pub(super) const fn kind(&self) -> DMATaskKind {
                        define_opcode!(@ret_kind {
                            const Multishot = $multishot;
                        })
                    }
                }
            )*
        }

        #[cfg(feature = "dma")]
        pub mod opcode {
            use std::{collections::VecDeque, io};

            use crate::fd;

            pub(crate) struct RecvSignal<'a, T, const IOPRIO: u16> {
                pub(crate) rx: fd::AnyFd,
                pub(crate) ret: &'a mut Option<io::Result<T>>,
            }

            pub(crate) struct RecvSignalMultishot<'a, T, const IOPRIO: u16> {
                pub(crate) capacity: Option<u16>,
                pub(crate) rx: fd::AnyFd,
                pub(crate) ret: &'a mut VecDeque<Option<io::Result<T>>>,
            }

            pub(crate) struct SendSignal<'a, T, const IOPRIO: u16> {
                pub(crate) tx: fd::AnyFd,
                pub(crate) output: T,
                pub(crate) ret: &'a mut Option<io::Result<()>>,
            }

            $(
                $vis use super::sealed::$op;
            )*
        }

        #[cfg(feature = "dma")]
        #[derive(Debug)]
        pub enum OpCode<'a> {
            $(
                $op(self::sealed::$op<'a>),
            )*
        }

        #[cfg(feature = "dma")]
        impl OpCode<'_> {
            pub(crate) const fn kind(&self) -> DMATaskKind {
                match self {
                    $(
                        Self::$op(op) => op.kind(),
                    )*
                }
            }
        }

        #[cfg(feature = "dma")]
        pub trait DMAClient {
            $(
                #[allow(clippy::needless_lifetimes)]
                fn $fn<'a>(
                    &mut self,
                    $($field: $ty,)*
                    ret: &'a mut define_opcode!(@ret_ty $($ret)? {
                        const Multishot = Some($multishot);
                    }),
                ) -> Option<DMATask>;
            )*
        }

        #[cfg(feature = "dma")]
        impl DMAClient for ::core::task::Context<'_> {
            $(
                #[allow(clippy::needless_lifetimes)]
                fn $fn<'a>(
                    &mut self,
                    $($field: $ty,)*
                    ret: &'a mut define_opcode!(@ret_ty $($ret)? {
                        const Multishot = Some($multishot);
                    }),
                ) -> Option<DMATask> {
                    let dma = get_default_dma();
                    let waker = self.waker().clone();
                    let opcode = OpCode::$op(self::sealed::$op {
                        $( $field, )*
                        ret,
                    });

                    let result = dma.request(waker, opcode);
                    result.expect("Failed to request a DMA call")
                }
            )*
        }

        $(
            define_opcode!(@impl_fn $vis fn $fn($($field: $ty),*) $(-> $ret)? {
                const Multishot = $multishot;
                const Send = $send;
                type Op = $op;
            });
        )*
    };
}

define_opcode! {
    pub fn close(fd: fd::AnyFd) -> io::Result<()> {
        const Multishot = false;
        const Send = true;
        type Op = Close;
    }

    pub fn copy(
        src: fd::AnyFd,
        src_offset: i64,
        dst: fd::AnyFd,
        dst_offset: i64,
        len: u64,
    ) -> io::Result<u64> {
        const Multishot = false;
        const Send = true;
        type Op = Copy;
    }

    pub fn copy_stream(
        src: fd::AnyFd,
        dst: fd::AnyFd,
    ) -> io::Result<()> {
        const Multishot = false;
        const Send = true;
        type Op = CopyStream;
    }

    pub fn fsync(fd: fd::AnyFd) -> io::Result<()> {
        const Multishot = false;
        const Send = true;
        type Op = Fsync;
    }

    pub fn ftruncate(fd: fd::AnyFd, len: u64) -> io::Result<()> {
        const Multishot = false;
        const Send = true;
        type Op = Ftruncate;
    }

    pub fn mkdir(path: &'a Path, recursive: bool) -> io::Result<()> {
        const Multishot = false;
        const Send = true;
        type Op = Mkdir;
    }

    pub fn open_file(
        path: &'a Path,
        options: fs::FileOptions,
    ) -> io::Result<fd::OwnedAnyFd> {
        const Multishot = false;
        const Send = true;
        type Op = OpenFile;
    }

    pub fn open_file_with_statx(
        path: &'a Path,
        options: fs::FileOptions,
    ) -> io::Result<fs::File> {
        const Multishot = false;
        const Send = true;
        type Op = OpenFileWithStatx;
    }

    pub fn read_bytes(
        src: fd::AnyFd,
        src_offset: i64,
        dst: &'a mut BytesMut,
        len: u64,
    ) -> io::Result<u64> {
        const Multishot = false;
        const Send = true;
        type Op = ReadBytes;
    }

    pub fn read_dir(
        path: &'a Path,
        entries: &'a mut Vec<fs::DirEntry>,
    ) -> io::Result<u32> {
        const Multishot = false;
        const Send = true;
        type Op = ReadDir;
    }

    pub fn read_paged(
        src: fd::AnyFd,
        src_offset: i64,
        dst: &'a mut PagedBytesMut,
        len: u64,
    ) -> io::Result<u64> {
        const Multishot = false;
        const Send = true;
        type Op = ReadPaged;
    }

    pub fn read_vec(
        src: fd::AnyFd,
        src_offset: i64,
        dst: &'a mut Vec<u8>,
        len: u64,
    ) -> io::Result<u64> {
        const Multishot = false;
        const Send = true;
        type Op = ReadVec;
    }

    pub(crate) fn recv_process_signal(rx: fd::AnyFd) -> io::Result<Siginfo> {
        const Multishot = false;
        const Send = true;
        type Op = RecvProcessSignal;
    }

    pub(crate) fn recv_user_signal(rx: fd::AnyFd) -> io::Result<DynBox> {
        const Multishot = false;
        const Send = true;
        type Op = RecvUserSignal;
    }

    pub(crate) fn recv_user_signal_multishot(
        capacity: u16,
        rx: fd::AnyFd,
    ) -> io::Result<DynBox> {
        const Multishot = true;
        const Send = true;
        type Op = RecvUserSignalMultishot;
    }

    pub(crate) fn recv_worker_signal(rx: fd::AnyFd) -> io::Result<WorkerSignal> {
        const Multishot = false;
        const Send = false;
        type Op = RecvWorkerSignal;
    }

    pub fn rename(src: &'a Path, dst: &'a Path) -> io::Result<()> {
        const Multishot = false;
        const Send = true;
        type Op = Rename;
    }

    pub(crate) fn send_user_signal(
        tx: fd::AnyFd,
        output: DynBox,
    ) -> io::Result<()> {
        const Multishot = false;
        const Send = true;
        type Op = SendUserSignal;
    }

    pub fn sleep(timeout: time::Duration) {
        const Multishot = false;
        const Send = true;
        type Op = Sleep;
    }

    pub fn socket_accept(fd: fd::AnyFd) -> io::Result<fd::OwnedAnyFd> {
        const Multishot = false;
        const Send = true;
        type Op = SocketAccept;
    }

    pub fn socket_accept_multishot(fd: fd::AnyFd) -> io::Result<fd::OwnedAnyFd> {
        const Multishot = true;
        const Send = true;
        type Op = SocketAcceptMultishot;
    }

    pub fn socket_bind_tcp(addr: net::SocketAddr) -> io::Result<fd::OwnedAnyFd> {
        const Multishot = false;
        const Send = true;
        type Op = SocketBindTcp;
    }

    pub fn socket_connect_tcp(addr: net::SocketAddr) -> io::Result<fd::OwnedAnyFd> {
        const Multishot = false;
        const Send = true;
        type Op = SocketConnectTcp;
    }

    pub fn socket_listen(fd: fd::AnyFd, backlog: i32) -> io::Result<()> {
        const Multishot = false;
        const Send = true;
        type Op = SocketListen;
    }

    pub fn socket_recv_bytes(
        src: fd::AnyFd,
        dst: &'a mut BytesMut,
        len: u64,
        nonblock: bool,
    ) -> io::Result<u64> {
        const Multishot = false;
        const Send = true;
        type Op = SocketRecvBytes;
    }

    pub fn socket_recv_paged(
        src: fd::AnyFd,
        dst: &'a mut PagedBytesMut,
        len: u64,
        nonblock: bool,
    ) -> io::Result<u64> {
        const Multishot = false;
        const Send = true;
        type Op = SocketRecvPaged;
    }

    pub fn socket_recv_vec(
        src: fd::AnyFd,
        dst: &'a mut Vec<u8>,
        len: u64,
        nonblock: bool,
    ) -> io::Result<u64> {
        const Multishot = false;
        const Send = true;
        type Op = SocketRecvVec;
    }

    pub fn socket_send(
        src: &'a [u8],
        dst: fd::AnyFd,
        len: u64,
        zero_copy: bool,
    ) -> io::Result<u64> {
        const Multishot = false;
        const Send = true;
        type Op = SocketSend;
    }

    pub fn socket_shutdown(
        fd: fd::AnyFd,
        how: net::Shutdown,
    ) -> io::Result<()> {
        const Multishot = false;
        const Send = true;
        type Op = SocketShutdown;
    }

    pub fn statx(path: &'a Path) -> io::Result<fs::FileMetadata> {
        const Multishot = false;
        const Send = true;
        type Op = Statx;
    }

    pub fn unlink(path: &'a Path, options: fs::UnlinkOptions) -> io::Result<()> {
        const Multishot = false;
        const Send = true;
        type Op = Unlink;
    }

    pub fn write(
        src: &'a [u8],
        dst: fd::AnyFd,
        dst_offset: i64,
        len: u64,
    ) -> io::Result<u64> {
        const Multishot = false;
        const Send = true;
        type Op = Write;
    }
}

mod buf {
    use crate::buf::PagedBytesMut;

    use super::{BytesMut, fd, io};

    pub trait BufOpImpl {
        fn read(
            &mut self,
            src: fd::AnyFd,
            src_offset: i64,
            len: u64,
        ) -> impl Future<Output = io::Result<u64>> + Send;

        fn socket_recv(
            &mut self,
            src: fd::AnyFd,
            len: u64,
            nonblock: bool,
        ) -> impl Future<Output = io::Result<u64>> + Send;
    }

    impl BufOpImpl for BytesMut {
        #[inline]
        fn read(
            &mut self,
            src: fd::AnyFd,
            src_offset: i64,
            len: u64,
        ) -> impl Future<Output = io::Result<u64>> + Send {
            let dst = self;
            super::read_bytes(src, src_offset, dst, len)
        }

        #[inline]
        fn socket_recv(
            &mut self,
            src: fd::AnyFd,
            len: u64,
            nonblock: bool,
        ) -> impl Future<Output = io::Result<u64>> + Send {
            let dst = self;
            super::socket_recv_bytes(src, dst, len, nonblock)
        }
    }

    impl BufOpImpl for PagedBytesMut {
        #[inline]
        fn read(
            &mut self,
            src: fd::AnyFd,
            src_offset: i64,
            len: u64,
        ) -> impl Future<Output = io::Result<u64>> + Send {
            let dst = self;
            super::read_paged(src, src_offset, dst, len)
        }

        #[inline]
        fn socket_recv(
            &mut self,
            src: fd::AnyFd,
            len: u64,
            nonblock: bool,
        ) -> impl Future<Output = io::Result<u64>> + Send {
            let dst = self;
            super::socket_recv_paged(src, dst, len, nonblock)
        }
    }

    impl BufOpImpl for Vec<u8> {
        #[inline]
        fn read(
            &mut self,
            src: fd::AnyFd,
            src_offset: i64,
            len: u64,
        ) -> impl Future<Output = io::Result<u64>> + Send {
            let dst = self;
            super::read_vec(src, src_offset, dst, len)
        }

        #[inline]
        fn socket_recv(
            &mut self,
            src: fd::AnyFd,
            len: u64,
            nonblock: bool,
        ) -> impl Future<Output = io::Result<u64>> + Send {
            let dst = self;
            super::socket_recv_vec(src, dst, len, nonblock)
        }
    }
}

pub trait BufOp: self::buf::BufOpImpl {}

impl<T> BufOp for T where Self: self::buf::BufOpImpl {}

#[inline]
pub fn read<T>(
    src: fd::AnyFd,
    src_offset: i64,
    dst: &mut T,
    len: u64,
) -> impl Future<Output = io::Result<u64>> + Send + use<'_, T>
where
    T: BufOp,
{
    dst.read(src, src_offset, len)
}

#[inline]
pub fn socket_recv<T>(
    src: fd::AnyFd,
    dst: &mut T,
    len: u64,
    nonblock: bool,
) -> impl Future<Output = io::Result<u64>> + Send + use<'_, T>
where
    T: BufOp,
{
    dst.socket_recv(src, len, nonblock)
}

/// Wait for the future to be completed.
///
/// # Panics
///
/// Panic if the executor is failed.
///
#[cfg(feature = "dma")]
#[inline]
#[track_caller]
pub fn block_on<F>(future: F) -> F::Output
where
    F: Future,
{
    Runtime::current_or_new().local().block_on(future)
}

/// [offload!] macro is an advanced function to spawn a future
/// with given black-boxed arguments.
///
/// It estimates the correlations between the arguments and the future's cost.
/// When a new future is created in the same zone, it dynamically adjusts the
/// offloading strategy based on previously collected metrics. Depending on the
/// circumstances, it may not cross thread boundaries.
///
/// Even if no arguments are provided, this function tries to estimate the
/// average cost of the future itself. Finally, unlike [spawn], [offload!]
/// always tries to estimate and optimize the cost. This cost estimation
/// process is usually cheap. If you are not happy with this, it is
/// recommended to call [spawn].
///
/// Alternatively, if you know the arguments you want to optimize for, or if
/// they are complex and special-purpose, and cost suggestions are difficult,
/// please use the [offload] function instead.
///
#[macro_export]
macro_rules! offload {
    (|$($arg:ident $(: $ty:ty)?),*| async move { $($stmt:stmt);* }) => {{
        $(
            let $arg $(: $ty)? = ::core::hint::black_box($arg);
        );*
        let name = concat!(file!(), ":", line!());
        let args = &[];
        let future = async move { $($stmt)* };
        $crate::ops::offload(name, args, future)
    }};
}

/// Spawn a future with given black-boxed arguments.
///
/// It estimates the correlations between the arguments and the future's cost.
/// When a new future is created with the same name, it dynamically adjusts the
/// offloading strategy based on previously collected metrics. Depending on the
/// circumstances, it may not cross thread boundaries.
///
/// Even if no arguments are provided, this function tries to estimate the
/// average cost of the future itself. Finally, unlike [spawn], [offload]
/// always tries to estimate and optimize the cost. This cost estimation
/// process is usually cheap. If you are not happy with this, it is
/// recommended to call [spawn].
///
#[cfg(feature = "dma")]
#[inline]
#[track_caller]
pub fn offload<F>(name: &'static str, args: &[Variable], future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send,
{
    let name = Some(name);
    unsafe { Executor::get_unchecked().offload(name, args, future) }
}

/// Spawn a future into the other thread.
///
/// CPU-intensive operations, such as calculating hash values, can be sent to
/// another thread to reduce the CPU load. I/O-intensive operations, such as
/// copying files, are performed by [crate::dma::DMA], so you cannot expect
/// any performance improvement.
///
/// If you are performing an operation that supports acceleration on a
/// particular architecture (such as hash calculations performed on the `DPU`),
/// it is a good idea to write a branch code that determines whether to
/// offload into [crate::dma::DMA] at compile time.
///
#[cfg(feature = "dma")]
#[inline]
#[track_caller]
pub fn spawn<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send,
{
    let name = None;
    let args = &[];
    unsafe { Executor::get_unchecked().offload(name, args, future) }
}

/// Spawn a future into the other thread and do not receive the outputs.
///
/// CPU-intensive operations, such as calculating hash values, can be sent to
/// another thread to reduce the CPU load. I/O-intensive operations, such as
/// copying files, are performed by [crate::dma::DMA], so you cannot expect
/// any performance improvement.
///
/// If you are performing an operation that supports acceleration on a
/// particular architecture (such as hash calculations performed on the `DPU`),
/// it is a good idea to write a branch code that determines whether to
/// offload into [crate::dma::DMA] at compile time.
///
#[cfg(feature = "dma")]
#[inline]
#[track_caller]
pub fn spawn_anonymous<F>(future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let name = None;
    let args = &[];
    unsafe { Executor::get_unchecked().offload_anonymous(name, args, future) }
}

/// Spawn a future into the current thread.
///
/// I/O-intensive operations, such as copying files, are performed by
/// [crate::dma::DMA], so you can expect some concurrent performance
/// improvement.
///
#[cfg(feature = "dma")]
#[inline]
pub fn spawn_local<'a, F>(future: F) -> LocalJoinHandle<F::Output>
where
    F: Future + 'a,
{
    unsafe { Executor::get_unchecked().spawn_local(future) }
}

/// Spawn a future into the current thread and do not receive the outputs.
///
/// I/O-intensive operations, such as copying files, are performed by
/// [crate::dma::DMA], so you can expect some concurrent performance
/// improvement.
///
#[cfg(feature = "dma")]
#[inline]
#[track_caller]
pub fn spawn_local_anonymous<'a, F>(future: F)
where
    F: Future<Output = ()> + 'a,
{
    unsafe { Executor::get_unchecked().spawn_local_anonymous(future) }
}
