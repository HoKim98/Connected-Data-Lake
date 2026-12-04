//! Winsock endpoint information for the VPN.

use core::mem::{MaybeUninit, size_of_val};

use wasm_direct_core::{
    error::{Error, ErrorKind},
    fd::RawFd,
    primitive::ShortPrimitive,
    result::Result,
};

#[repr(C)]
struct Address {
    family: u16,
    port: u16,
    address: u32,
    padding: [u8; 8],
}

// Binding port zero through eDMA lets Windows choose an available UDP port.
// The bind work returns only the socket. Use getsockname to publish the port
// selected by Windows in the VPN rendezvous.
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn getsockname(
        socket: usize,
        address: *mut Address,
        length: *mut i32,
    ) -> i32;
}

pub(super) fn port(socket: RawFd) -> Result<u16> {
    let mut address = MaybeUninit::<Address>::uninit();
    let mut length = i32::try_from(size_of_val(&address))
        .map_err(|_| ErrorKind::InvalidData)?;
    // SAFETY: the caller holds the IPv4 socket, and address and length stay
    // writable for the call.
    if unsafe {
        getsockname(
            socket.cast_unsigned().to_usize(),
            address.as_mut_ptr(),
            &mut length,
        )
    } != 0
    {
        return Err(Error::last_os_error());
    }
    if usize::try_from(length).ok() != Some(size_of_val(&address)) {
        return Err(ErrorKind::InvalidData.into());
    }
    // SAFETY: getsockname initialized the IPv4 address and reported its size.
    let port = u16::from_be(unsafe { address.assume_init() }.port);
    if port == 0 {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(port)
}
