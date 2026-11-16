//! Linux and macOS socket interruption retains the admitted eDMA receive until CQ.

use wasm_direct_core::fd::RawFd;

use crate::consts;

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
// Socket interruption is the native lifetime boundary. Reads, writes and
// descriptor closure remain with eDMA and their original operation owners.
pub(super) fn interrupt(socket: RawFd) {
    // SAFETY: the exchange retains this descriptor until its read completes.
    unsafe {
        libc::shutdown(socket, consts::SHUT_RDWR);
    }
}
