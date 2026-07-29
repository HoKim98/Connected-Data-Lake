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
    let id = self::__accept_multishot_raw(
        ret.as_ptr().cast::<Return<fd::RawFd>>(),
        fd,
    );

    // Detect if the work has been completed.
    if id.is_nil() {
        // SAFETY: The work was completed.
        return unsafe { ret.assume_init_error() };
    }

    // Cast
    Ok(crate::edma::stream::WorkStream::new(id, ret))
}
