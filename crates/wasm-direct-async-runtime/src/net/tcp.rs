use std::{io, net};

use futures::{TryFutureExt, TryStreamExt, future::FusedFuture, stream::FusedStream};

use crate::{
    fd::{self, AsAnyFd},
    ops,
};

#[derive(Copy, Clone, Debug)]
pub struct TcpStream<T = fd::OwnedAnyFd>(T);

impl<T> fd::AsAnyFd for TcpStream<T>
where
    T: fd::AsAnyFd,
{
    #[inline]
    fn as_any_fd(&self) -> fd::AnyFd {
        self.0.as_any_fd()
    }

    #[inline]
    fn is_owned(&self) -> bool {
        self.0.is_owned()
    }
}

impl<T> fd::IntoAnyFd for TcpStream<T>
where
    T: fd::IntoAnyFd,
{
    #[inline]
    fn into_any_fd(self) -> fd::AnyFd {
        self.0.into_any_fd()
    }
}

impl TcpStream {
    /// Bind a new TCP socket.
    ///
    pub async fn bind(addr: net::SocketAddr) -> io::Result<Self> {
        #[cfg_attr(not(feature = "tracing"), allow(clippy::map_identity))]
        ops::socket_bind_tcp(addr).await.map(Self).map_err(|error| {
            #[cfg(feature = "tracing")]
            ::tracing::error!("Failed to bind a TCP socket: {error}");
            error
        })
    }

    /// Start listening new connections.
    ///
    pub async fn listen(self, backlog: i32) -> io::Result<TcpListener> {
        let Self(fd) = self;

        // Attach eBPF reuseport
        // if let Err(error) = ::wasm_direct_ebpf::attach_reuseport(&fd) {
        //     #[cfg(feature = "tracing")]
        //     ::tracing::error!("Failed to attach eBPF reuseport: {error}");
        //     let _ = error;
        // }

        #[cfg_attr(not(feature = "tracing"), allow(clippy::map_identity))]
        ops::socket_listen(fd.as_any_fd(), backlog)
            .await
            .map(|()| TcpListener(fd))
            .map_err(|error| {
                #[cfg(feature = "tracing")]
                ::tracing::error!("Failed to listen connections: {error}");
                error
            })
    }
}

#[derive(Copy, Clone, Debug)]
pub struct TcpListener<T = fd::OwnedAnyFd>(T);

impl<T> fd::AsAnyFd for TcpListener<T>
where
    T: fd::AsAnyFd,
{
    #[inline]
    fn as_any_fd(&self) -> fd::AnyFd {
        self.0.as_any_fd()
    }

    #[inline]
    fn is_owned(&self) -> bool {
        self.0.is_owned()
    }
}

impl<T> fd::IntoAnyFd for TcpListener<T>
where
    T: fd::IntoAnyFd,
{
    #[inline]
    fn into_any_fd(self) -> fd::AnyFd {
        self.0.into_any_fd()
    }
}

impl<T> TcpListener<T>
where
    T: fd::AsAnyFd,
{
    /// Stream new accepted connections.
    ///
    pub fn accept(&self) -> impl FusedFuture<Output = io::Result<TcpStream>> + Send + use<T> {
        let fd = self.0.as_any_fd();
        ops::socket_accept(fd).map_ok(TcpStream)
    }

    /// Stream new accepted connections.
    ///
    pub fn to_stream(&self) -> impl FusedStream<Item = io::Result<TcpStream>> + Send + use<T> {
        let fd = self.0.as_any_fd();
        // SO_INCOMING_CPU
        // {
        //     if {
        //         let socket = fd;
        //         let level = ::libc::SOL_SOCKET;
        //         let name = ::libc::SO_INCOMING_CPU;
        //         let value: i32 = CpuSet::current().unwrap().iter().next().unwrap() as _;
        //         let option_len = size_of::<i32>() as _;
        //         unsafe {
        //             let value = (&value as *const i32).cast();
        //             ::libc::setsockopt(socket, level, name, value, option_len)
        //         }
        //     } != 0
        //     {
        //         let error = io::Error::last_os_error();
        //         panic!("{error}");
        //     }
        // }
        // SO_BUSY_POLL
        // {
        //     if {
        //         let socket = fd;
        //         let level = ::libc::SOL_SOCKET;
        //         let name = ::libc::SO_BUSY_POLL;
        //         let value: i32 = 1;
        //         let option_len = size_of::<i32>() as _;
        //         unsafe {
        //             let value = (&value as *const i32).cast();
        //             ::libc::setsockopt(socket, level, name, value, option_len)
        //         }
        //     } != 0
        //     {
        //         let error = io::Error::last_os_error();
        //         panic!("{error}");
        //     }
        // }
        ops::socket_accept_multishot(fd).map_ok(TcpStream)
    }
}
