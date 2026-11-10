// SPDX-License-Identifier: GPL-2.0
//! Computational Programs payload mapping for the Linux NVMe host driver.
//!
//! The upstream mapper pins ordinary, vector, and registered io_uring
//! buffers. This entry point applies the command-set-specific metadata rule
//! and fills CDW4 from the successfully mapped request byte count.

#[allow(
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unnecessary_transmutes,
    unreachable_pub
)]
mod ffi {
    include!("nvme-bindings.rs");
}

use core::{ffi::c_void, ptr};

use kernel::error::code::EINVAL;

use self::ffi::{iov_iter, nvme_ns, nvme_request, request};

const CSI_COMPUTATIONAL_PROGRAMS: u8 = 4;
const EXECUTE_PROGRAM: u8 = 1;

// Generated request types contain empty C lock-dependency structures.
#[allow(improper_ctypes)]
extern "C" {
    /// Pin the request's ordinary, vector, or registered user buffers.
    pub fn nvme_map_user_request_native(
        req: *mut request,
        user_buffer: u64,
        length: u32,
        metadata: *mut c_void,
        metadata_length: u32,
        iter: *mut iov_iter,
        flags: u32,
    ) -> i32;
}

/// Map an NVMe request and assign Computational Programs' payload length.
///
/// # Safety
///
/// The caller owns a live NVMe request, its driver PDU, and command. Buffer
/// arguments and the optional iterator satisfy the native mapper's rules.
#[no_mangle]
pub unsafe extern "C" fn nvme_map_user_request(
    req: *mut request,
    user_buffer: u64,
    length: u32,
    metadata: *mut c_void,
    metadata_length: u32,
    iter: *mut iov_iter,
    flags: u32,
) -> i32 {
    // SAFETY: NVMe allocates the request and its driver PDU as one object.
    // blk_mq_rq_to_pdu places the PDU immediately after struct request. The
    // namespace and command remain live through this synchronous mapping.
    unsafe {
        let ns = (*(*req).q).queuedata.cast::<nvme_ns>();
        let pdu = req.add(1).cast::<nvme_request>();
        let cmd = (*pdu).cmd;
        let execute = !ns.is_null()
            && (*(*ns).head).ids.csi == CSI_COMPUTATIONAL_PROGRAMS
            && (*cmd).__bindgen_anon_1.common.opcode == EXECUTE_PROGRAM;
        if execute && (!metadata.is_null() || metadata_length != 0) {
            return EINVAL.to_errno();
        }
        let status = nvme_map_user_request_native(
            req,
            user_buffer,
            length,
            metadata,
            metadata_length,
            iter,
            flags,
        );
        if status == 0 && execute {
            ptr::write_unaligned(
                ptr::addr_of_mut!((*cmd).__bindgen_anon_1.common.metadata),
                u64::from((*req).__data_len).to_le(),
            );
        }
        status
    }
}
