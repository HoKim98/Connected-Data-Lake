use std::{fmt, net};

/// A union of available socket addresses.
/// It's reference can be used as [::libc::sockaddr].
///
pub(crate) union SocketAddr {
    #[allow(dead_code)]
    v4: ::libc::sockaddr_in,
}

impl fmt::Debug for SocketAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Addr").finish()
    }
}

impl SocketAddr {
    pub(crate) const fn new(addr: net::SocketAddr, family: u16) -> (Self, usize) {
        match addr {
            net::SocketAddr::V4(sa) => {
                let addr = SocketAddr {
                    v4: ::libc::sockaddr_in {
                        sin_family: family,
                        sin_port: ::libc::htons(sa.port()),
                        sin_addr: ::libc::in_addr {
                            s_addr: u32::from_ne_bytes(sa.ip().octets()),
                        },
                        sin_zero: [0; 8],
                    },
                };
                let addrlen = size_of::<::libc::sockaddr_in>();
                (addr, addrlen)
            }
            net::SocketAddr::V6(_) => todo!(),
            // net::SocketAddr::V6(_) => {
            //     let addr = todo!();
            //     let addrlen = size_of::<::libc::sockaddr_in6>();
            //     (addr, addrlen)
            // }
        }
    }
}
