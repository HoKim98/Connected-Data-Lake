use core::ptr;

use crate::{edma::result::IntoReturn, fd, result::Result, runtime::WorkId};

use super::consts;

impl crate::builtins::socket_stream::SocketStreamModule for super::Blocking {
    #[inline]
    fn __accept_multishot_raw(
        &self,
        ret: &'static IntoReturn<Result<fd::RawFd>>,
        fd: fd::RawFd,
    ) -> WorkId {
        self::accept_multishot_raw(ret, fd)
    }
}

pub(crate) fn accept_multishot_raw(
    ret: &'static IntoReturn<Result<fd::RawFd>>,
    fd: fd::RawFd,
) -> WorkId {
    let fd = match crate::fd::validate(fd) {
        Ok(fd) => fd,
        Err(error) => {
            ret.write(Err(error));
            return WorkId::NIL;
        }
    };
    let address = ptr::null_mut();
    let address_len = ptr::null_mut();
    let handle = move || unsafe {
        // SAFETY: Valid parameters
        ::libc::accept(fd, address, address_len)
    };
    let future = super::asyncify::AsyncifyBuilder::default()
        .readiness(fd, consts::POLLIN)
        .repeat(handle)
        .return_fd()
        .into_work(ret);
    crate::runtime::spawn_local_work(future)
}
