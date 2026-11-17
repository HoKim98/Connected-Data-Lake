use crate::{edma::result::IntoReturn, fd, result::Result, runtime::WorkId};

impl crate::builtins::socket_stream::SocketStreamModule for super::LocalKqueue {
    #[inline]
    fn __accept_multishot_raw(
        &self,
        ret: &'static IntoReturn<Result<fd::RawFd>>,
        fd: fd::RawFd,
    ) -> WorkId {
        crate::edma::blocking::socket_stream::accept_multishot_raw(ret, fd)
    }
}
