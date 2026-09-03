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
}
