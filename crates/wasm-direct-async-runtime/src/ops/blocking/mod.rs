mod close;
mod fcntl;
mod ftruncate;
mod mkdir;
mod openat;
mod socket_accept;
mod socket_bind_tcp;
mod socket_listen;
mod socket_shutdown;
mod statx;
mod unlink;

pub use self::{
    close::close,
    fcntl::set_nonblock,
    ftruncate::ftruncate,
    mkdir::mkdir,
    openat::openat,
    socket_accept::{socket_accept, socket_accept_multishot, try_socket_accept},
    socket_bind_tcp::socket_bind_tcp,
    socket_listen::socket_listen,
    socket_shutdown::socket_shutdown,
    statx::statx,
    unlink::unlink,
};

#[macro_export(local_inner_macros)]
macro_rules! block_on {
    ( $fn:ident { $($stmt:stmt);* } ) => {{
        #[cfg(feature = "tracing")]
        let instant = ::std::time::Instant::now();

        let ret = { $($stmt)* };

        #[cfg(feature = "tracing")]
        ::tracing::trace!("[block] {}: {:?}", ::std::stringify!($fn), instant.elapsed());

        if ret < 0 {
            // Store the error.
            let error = ::std::io::Error::last_os_error();
            ::std::io::Result::Err(error)
        } else {
            ::std::io::Result::Ok(ret)
        }
    }};
    ( $fn:ident == 0 { $($stmt:stmt);* } ) => {{
        let ret = block_on!( $fn { $($stmt);* })?;
        ::std::debug_assert_eq!(ret, 0);
        ::std::io::Result::Ok(())
    }};
}
