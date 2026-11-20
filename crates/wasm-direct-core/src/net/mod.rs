#[cfg(feature = "builtins-socket")]
mod tcp;
#[cfg(feature = "builtins-socket")]
mod udp;

use core::mem;

#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum IpVersion {
    V4,
}

#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
#[repr(C)]
pub struct Ipv4Addr {
    pub(crate) octats: [u8; 4],
}

const impl From<::core::net::Ipv4Addr> for Ipv4Addr {
    #[inline]
    fn from(value: ::core::net::Ipv4Addr) -> Self {
        Self {
            octats: value.octets(),
        }
    }
}

#[derive(Copy)]
#[derive_const(Clone)]
#[repr(C)]
pub struct SocketAddrV4 {
    pub(crate) addr: Ipv4Addr,
    pub(crate) port: u16,
}

#[derive(Copy)]
#[derive_const(Clone)]
#[repr(C)]
pub(crate) union SocketAddrIn {
    pub(crate) v4: SocketAddrV4,
}

pub type RawSocketAddr = u64;

#[derive(Copy)]
#[derive_const(Clone)]
#[repr(C, align(8))]
pub struct SocketAddr {
    pub(crate) version: IpVersion,
    pub(crate) reserved: u8,
    pub(crate) addr: SocketAddrIn,
}

// Validate the memory layout
const _: () = {
    assert!(size_of::<SocketAddr>() == size_of::<RawSocketAddr>());
    assert!(align_of::<SocketAddr>() == align_of::<RawSocketAddr>());
};

const impl From<::core::net::SocketAddr> for SocketAddr {
    fn from(addr: ::core::net::SocketAddr) -> Self {
        match addr {
            ::core::net::SocketAddr::V4(sa) => Self {
                version: IpVersion::V4,
                reserved: 0,
                addr: SocketAddrIn {
                    v4: SocketAddrV4 {
                        addr: (*sa.ip()).into(),
                        port: sa.port(),
                    },
                },
            },
            ::core::net::SocketAddr::V6(_) => todo!(),
            // net::SocketAddr::V6(_) => {
            //     let addr = todo!();
            //     let addrlen = size_of::<::libc::sockaddr_in6>();
            //     (addr, addrlen)
            // }
        }
    }
}

const impl From<SocketAddr> for RawSocketAddr {
    #[inline]
    fn from(value: SocketAddr) -> Self {
        // SAFETY: Same memory layout
        unsafe { mem::transmute(value) }
    }
}

const impl From<RawSocketAddr> for SocketAddr {
    #[inline]
    fn from(value: RawSocketAddr) -> Self {
        // SAFETY: Same memory layout
        unsafe { mem::transmute(value) }
    }
}

const impl From<SocketAddr> for ::core::net::SocketAddr {
    #[inline]
    fn from(value: SocketAddr) -> Self {
        match value.version {
            IpVersion::V4 => {
                // SAFETY: The version names the field
                let sa = unsafe { value.addr.v4 };
                let [a, b, c, d] = sa.addr.octats;
                Self::V4(::core::net::SocketAddrV4::new(
                    ::core::net::Ipv4Addr::new(a, b, c, d),
                    sa.port,
                ))
            }
        }
    }
}

#[cfg(feature = "runtime")]
const impl crate::runtime::KnownType for SocketAddr {
    const GENERIC: crate::runtime::GenericType =
        <RawSocketAddr as crate::runtime::KnownType>::GENERIC;
}

#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
pub enum Shutdown {
    Read,
    Write,
    Both,
}

#[cfg(feature = "builtins-socket")]
pub use self::{
    tcp::{TcpListener, TcpStream},
    udp::UdpStream,
};
