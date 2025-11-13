use io_uring::{opcode, types};

use crate::{edma::result::IntoReturn, fd, result::Result, runtime::WorkId};

impl crate::builtins::socket_stream::SocketStreamModule
    for super::LocalIoUring
{
    #[inline]
    fn __accept_multishot_raw(
        &self,
        ret: &'static IntoReturn<Result<fd::RawFd>>,
        fd: fd::RawFd,
    ) -> WorkId {
        let fd = match crate::fd::validate(fd) {
            Ok(fd) => types::Fd(fd),
            Err(error) => {
                ret.write(Err(error));
                return WorkId::NIL;
            }
        };
        let entry = opcode::AcceptMulti::new(fd).build();
        let state = super::block_on(entry);
        state.spawn_local(ret)
    }
}
