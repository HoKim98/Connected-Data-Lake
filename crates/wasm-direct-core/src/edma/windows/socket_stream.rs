use crate::{edma::result::IntoReturn, fd, result::Result, runtime::WorkId};

impl crate::builtins::socket_stream::SocketStreamModule for super::LocalIocp {
    #[inline]
    fn __accept_multishot_raw(
        &self,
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
        let state = super::State {
            entry: None,
            key: None,
            repeat: Some(fd),
            prepare: None,
        };
        state.spawn_local(ret)
    }
}
