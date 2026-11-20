use core::ffi::{c_char, c_void};

use crate::{fd, net, result::Result};

impl crate::builtins::socket::Socket for super::LocalTokio {
    #[inline]
    async fn accept_raw(&self, fd: fd::RawFd) -> Result<fd::RawFd> {
        super::spawn_local(crate::edma::blocking::socket::accept_raw(fd)).await
    }

    #[inline]
    async fn bind_tcp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd> {
        super::spawn_local(crate::edma::blocking::socket::bind_tcp_raw(addr))
            .await
    }

    #[inline]
    async fn bind_udp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd> {
        super::spawn_local(crate::edma::blocking::socket::bind_udp_raw(addr))
            .await
    }

    #[inline]
    async unsafe fn bind_unix_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<fd::RawFd> {
        super::spawn_local(unsafe {
            crate::edma::blocking::socket::bind_unix_raw(path_ptr, path_len)
        })
        .await
    }

    #[inline]
    async fn connect_tcp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd> {
        super::spawn_local(crate::edma::blocking::socket::connect_tcp_raw(addr))
            .await
    }

    #[inline]
    async fn connect_udp_raw(
        &self,
        addr: net::RawSocketAddr,
    ) -> Result<fd::RawFd> {
        super::spawn_local(crate::edma::blocking::socket::connect_udp_raw(addr))
            .await
    }

    #[inline]
    async unsafe fn connect_unix_raw(
        &self,
        path_ptr: *const c_char,
        path_len: u64,
    ) -> Result<fd::RawFd> {
        super::spawn_local(unsafe {
            crate::edma::blocking::socket::connect_unix_raw(path_ptr, path_len)
        })
        .await
    }

    #[inline]
    async fn listen(&self, fd: fd::RawFd, backlog: i32) -> Result<()> {
        super::spawn_local(crate::edma::blocking::socket::listen(fd, backlog))
            .await
    }

    #[inline]
    async unsafe fn recv_raw(
        &self,
        src: fd::RawFd,
        dst: *mut c_void,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        super::spawn_local(unsafe {
            crate::edma::blocking::socket::recv_raw(src, dst, count, nonblock)
        })
        .await
    }

    #[inline]
    async unsafe fn recv_from_raw(
        &self,
        src: fd::RawFd,
        dst: *mut c_void,
        count: u64,
        addr: *mut c_void,
    ) -> Result<u64> {
        super::spawn_local(unsafe {
            crate::edma::blocking::socket::recv_from_raw(src, dst, count, addr)
        })
        .await
    }

    #[inline]
    async unsafe fn send_raw(
        &self,
        src: *const c_void,
        dst: fd::RawFd,
        count: u64,
        nonblock: bool,
    ) -> Result<u64> {
        super::spawn_local(unsafe {
            crate::edma::blocking::socket::send_raw(src, dst, count, nonblock)
        })
        .await
    }

    #[inline]
    async fn shutdown(&self, fd: fd::RawFd) -> Result<()> {
        super::spawn_local(crate::edma::blocking::socket::shutdown(fd))
            .await
    }
}
