use core::net;

use crate::{builtins, fd, result::Result};

#[derive(Copy, Clone, Debug)]
pub struct UdpStream<T = fd::OwnedFd>(T);

impl UdpStream {
    /// Bind a new UDP socket.
    pub async fn bind(addr: net::SocketAddr) -> Result<Self> {
        #[cfg_attr(not(feature = "tracing"), allow(clippy::map_identity))]
        builtins::socket::bind_udp(addr)
            .await
            .map(Self)
            .map_err(|error| {
                #[cfg(feature = "tracing")]
                ::tracing::error!("Failed to bind a UDP socket: {error}");
                error
            })
    }
}
