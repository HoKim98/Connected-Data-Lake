use core::net;

use futures::{TryFutureExt, future::FusedFuture};

use crate::{builtins, fd, result::Result};

#[derive(Copy, Clone, Debug)]
pub struct TcpStream<T = fd::OwnedFd>(T);

impl TcpStream {
    /// Bind a new TCP socket.
    pub async fn bind(addr: net::SocketAddr) -> Result<Self> {
        #[cfg_attr(not(feature = "tracing"), allow(clippy::map_identity))]
        builtins::socket::bind_tcp(addr)
            .await
            .map(Self)
            .map_err(|error| {
                #[cfg(feature = "tracing")]
                ::tracing::error!("Failed to bind a TCP socket: {error}");
                error
            })
    }
}

impl<T> TcpStream<T>
where
    T: fd::AsRawFd,
{
    /// Start listening new connections.
    pub async fn listen(self, backlog: i32) -> Result<TcpListener<T>> {
        let Self(fd) = self;

        // Attach eBPF reuseport
        // if let Err(error) = ::wasm_direct_ebpf::attach_reuseport(&fd) {
        //     #[cfg(feature = "tracing")]
        //     ::tracing::error!("Failed to attach eBPF reuseport: {error}");
        //     let _ = error;
        // }

        #[cfg_attr(not(feature = "tracing"), allow(clippy::map_identity))]
        builtins::socket::listen(fd.as_raw_fd(), backlog)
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
pub struct TcpListener<T = fd::OwnedFd>(T);

impl<T> TcpListener<T>
where
    T: fd::AsRawFd,
{
    /// Stream new accepted connections.
    #[inline]
    pub fn accept(
        &self,
    ) -> impl FusedFuture<Output = Result<TcpStream>> + use<T> {
        let fd = self.0.as_raw_fd();
        builtins::socket::accept(fd).map_ok(TcpStream)
    }

    // /// Stream new accepted connections.
    // pub async fn to_stream(
    //     &self,
    // ) -> Result<impl FusedStream<Item = Result<TcpStream>> + use<T>>
    // {
    //     let fd = self.0.as_raw_fd();
    //     // SO_INCOMING_CPU
    //     // {
    //     //     if {
    //     //         let socket = fd;
    //     //         let level = ::libc::SOL_SOCKET;
    //     //         let name = ::libc::SO_INCOMING_CPU;
    //     //         let value: i32 =
    //     // CpuSet::current().unwrap().iter().next().unwrap() as _;
    //     //         let option_len = size_of::<i32>() as _;
    //     //         unsafe {
    //     //             let value = (&value as *const i32).cast();
    //     //             ::libc::setsockopt(socket, level, name, value,
    //     // option_len)         }
    //     //     } != 0
    //     //     {
    //     //         let error = io::Error::last_os_error();
    //     //         panic!("{error}");
    //     //     }
    //     // }
    //     // SO_BUSY_POLL
    //     // {
    //     //     if {
    //     //         let socket = fd;
    //     //         let level = ::libc::SOL_SOCKET;
    //     //         let name = ::libc::SO_BUSY_POLL;
    //     //         let value: i32 = 1;
    //     //         let option_len = size_of::<i32>() as _;
    //     //         unsafe {
    //     //             let value = (&value as *const i32).cast();
    //     //             ::libc::setsockopt(socket, level, name, value,
    //     // option_len)         }
    //     //     } != 0
    //     //     {
    //     //         let error = io::Error::last_os_error();
    //     //         panic!("{error}");
    //     //     }
    //     // }
    //     let stream = builtins::socket_stream::accept_multishot(fd).await?;
    //     Ok(stream.map_ok(TcpStream))
    // }
}
