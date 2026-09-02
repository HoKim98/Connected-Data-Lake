use crate::{fd, result::Result};

#[::wasm_direct_bindgen::attribute_interface_internal]
pub trait SocketStream {
    async fn accept_multishot_raw(&self, fd: fd::RawFd) -> Result<fd::RawFd>;
}

#[cfg(feature = "alloc")]
#[inline]
pub async fn accept_multishot(
    fd: fd::RawFd,
) -> Result<crate::edma::stream::WorkStream<fd::OwnedFd>> {
    use crate::edma::result::Return;

    // Call
    let mut ret = crate::edma::stream::StreamReturn::<fd::OwnedFd>::uninit();
    // SAFETY: `ret` owns a heap slot that outlives this call, so the pointer
    // the wrapper is handed stays valid for it. The cast holds because a
    // return of `OwnedFd` and a return of `RawFd` each carry one descriptor
    // and nothing else.
    let id = unsafe {
        self::__accept_multishot_raw(
            ret.as_ptr().cast::<Return<fd::RawFd>>(),
            fd,
        )
    };

    // Detect if the work is completed.
    if id.is_nil() {
        // SAFETY: The work is completed.
        return unsafe { ret.assume_init_error() };
    }

    // Cast
    Ok(crate::edma::stream::WorkStream::new(id, ret))
}
