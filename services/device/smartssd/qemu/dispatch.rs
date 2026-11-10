// SPDX-License-Identifier: GPL-2.0-or-later
//! Computational Programs and SLM command dispatch over QEMU's NVMe queues.
//!
//! QEMU retains ownership of requests, scatter lists, and QOM objects. Each
//! synchronous endpoint call borrows its payload through a scoped DMA owner.

use std::{mem, ptr};

use crate::{ffi, INVALID_FIELD, NAMESPACES};
use ffi::{
    DeviceState, NvmeCmd, NvmeCtrl, NvmeNamespace, NvmeRequest, NvmeResetType,
    NvmeSg,
};

const INVALID_NSID: u16 = 0xb | (1 << 14);
const DATA_ERROR: u16 = 4 | (1 << 14);
const SG_DMA: i32 = 2;
const MAX_PAYLOAD: usize = 1 << 20;

extern "C" {
    pub fn nvme_io_cmd_native(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16;
    pub fn nvme_admin_cmd_native(
        n: *mut NvmeCtrl,
        req: *mut NvmeRequest,
    ) -> u16;
    pub fn nvme_cmd_effects_native(
        n: *mut NvmeCtrl,
        csi: u8,
        len: u32,
        off: u64,
        req: *mut NvmeRequest,
    ) -> u16;
    pub fn nvme_identify_nslist_csi_native(
        n: *mut NvmeCtrl,
        req: *mut NvmeRequest,
        active: bool,
    ) -> u16;
    pub fn nvme_csi_supported_native(n: *mut NvmeCtrl, csi: u8) -> bool;
    pub fn nvme_attach_ns_native(n: *mut NvmeCtrl, ns: *mut NvmeNamespace);
    pub fn nvme_detach_ns_native(n: *mut NvmeCtrl, ns: *mut NvmeNamespace);
    pub fn nvme_ctrl_reset_native(n: *mut NvmeCtrl, reset: NvmeResetType);
    pub fn nvme_pci_reset_native(device: *mut DeviceState);
    fn nvme_ns_hot_plug_native(
        handler: *mut ffi::HotplugHandler,
        device: *mut DeviceState,
        errp: *mut *mut ffi::Error,
    );
    fn nvme_update_dsm_limits_native(n: *mut NvmeCtrl, ns: *mut NvmeNamespace);
    static mut _TRACE_PCI_NVME_SIGBPF_DATA_DSTATE: u16;
}

pub(crate) fn tracing() -> bool {
    use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
    // SAFETY: QEMU owns these naturally aligned globals and updates the event
    // switch atomically. Match the generated event's relaxed load before its
    // log-backend switch; CONFIG_TRACE_LOG alone enables the backend globally.
    unsafe {
        AtomicU16::from_ptr(&raw mut _TRACE_PCI_NVME_SIGBPF_DATA_DSTATE)
            .load(Ordering::Relaxed) != 0
            && AtomicU32::from_ptr(&raw mut ffi::qemu_loglevel)
                .load(Ordering::Relaxed) & ffi::LOG_TRACE != 0
    }
}

pub(crate) unsafe fn word(cmd: *const NvmeCmd, offset: usize) -> u32 {
    // SAFETY: Command offsets come from its fixed 64-byte NVMe layout.
    u32::from_le(unsafe {
        ptr::read_unaligned(cmd.cast::<u8>().add(offset).cast())
    })
}

pub(crate) unsafe fn namespace(
    n: *mut NvmeCtrl,
    id: u32,
) -> *mut NvmeNamespace {
    // SAFETY: The controller owns all 257 namespace slots under BQL.
    if (1..=NAMESPACES as u32).contains(&id) {
        unsafe { (*n).namespaces[id as usize] }
    } else {
        ptr::null_mut()
    }
}

unsafe fn command_set(n: *mut NvmeCtrl) -> u32 {
    // SAFETY: The controller register block is live throughout dispatch.
    (u32::from_le(unsafe { ptr::read_unaligned(ptr::addr_of!((*n).bar.cc)) })
        >> 4)
        & 7
}

pub(crate) unsafe fn payload_limit(
    n: *mut NvmeCtrl,
    length: u64,
) -> Result<usize, u16> {
    // SAFETY: Read immutable controller configuration for this request.
    unsafe {
        let mdts = (*n).params.mdts;
        let maximum = u64::from((*n).page_size)
            .checked_shl(u32::from(mdts))
            .unwrap_or(u64::MAX);
        if length > MAX_PAYLOAD as u64 || (mdts != 0 && length > maximum) {
            Err(INVALID_FIELD)
        } else {
            Ok(length as usize)
        }
    }
}

fn attributes() -> ffi::MemTxAttrs {
    // SAFETY: QEMU defines unspecified transactions with zero attributes.
    let mut attrs: ffi::MemTxAttrs = unsafe { mem::zeroed() };
    attrs.unspecified = true;
    attrs
}

unsafe fn transfer(
    sg: *mut NvmeSg,
    data: *mut u8,
    length: usize,
    from_device: bool,
) -> u16 {
    // SAFETY: nvme_map_dptr owns and populates the scatter list. The payload
    // stays allocated through the synchronous DMA/IOVec operation.
    unsafe {
        if (*sg).flags & SG_DMA != 0 {
            let mut residual = 0;
            let qsg = ptr::addr_of_mut!((*sg).__bindgen_anon_1.qsg);
            let status = if from_device {
                ffi::dma_buf_read(
                    data.cast(),
                    length as u64,
                    &mut residual,
                    qsg,
                    attributes(),
                )
            } else {
                ffi::dma_buf_write(
                    data.cast(),
                    length as u64,
                    &mut residual,
                    qsg,
                    attributes(),
                )
            };
            if status != 0 {
                return DATA_ERROR;
            }
            if residual != 0 {
                return INVALID_FIELD;
            }
        } else {
            let iov = ptr::addr_of_mut!((*sg).__bindgen_anon_1.iov);
            let count = if from_device {
                ffi::qemu_iovec_from_buf(iov, 0, data.cast(), length)
            } else {
                ffi::qemu_iovec_to_buf(iov, 0, data.cast(), length)
            };
            if count != length {
                return INVALID_FIELD;
            }
        }
        0
    }
}

enum Storage {
    Empty,
    Dma {
        space: *mut ffi::AddressSpace,
        mapped: u64,
        write: bool,
    },
    Iovec,
    Owned,
}

pub(crate) struct Payload {
    pub(crate) data: *mut u8,
    pub(crate) length: usize,
    storage: Storage,
}

impl Payload {
    pub(crate) unsafe fn map(
        n: *mut NvmeCtrl,
        req: *mut NvmeRequest,
        length: usize,
        from_device: bool,
    ) -> Result<Self, u16> {
        let mut buffer = Self {
            data: ptr::null_mut(),
            length,
            storage: Storage::Empty,
        };
        if length == 0 {
            return Ok(buffer);
        }
        // SAFETY: The request remains live until dispatch returns; the owner
        // releases a DMA mapping before QEMU frees the request scatter list.
        unsafe {
            let sg = ptr::addr_of_mut!((*req).sg);
            let status = ffi::nvme_map_dptr(
                n,
                sg,
                length,
                ptr::addr_of_mut!((*req).cmd),
            );
            if status != 0 {
                return Err(status);
            }
            if (*sg).flags & SG_DMA != 0 {
                let qsg = ptr::addr_of_mut!((*sg).__bindgen_anon_1.qsg);
                if (*qsg).nsg == 1 {
                    let space =
                        ptr::addr_of_mut!((*n).parent_obj.bus_master_as);
                    let mut mapped = length as u64;
                    let data = ffi::address_space_map(
                        space,
                        (*(*qsg).sg).base,
                        &mut mapped,
                        from_device,
                        attributes(),
                    );
                    if !data.is_null() {
                        let mut ram_offset = 0;
                        let ram =
                            ffi::memory_region_from_host(data, &mut ram_offset);
                        if mapped == length as u64 && !ram.is_null() {
                            buffer.data = data.cast();
                            buffer.storage = Storage::Dma {
                                space,
                                mapped,
                                write: from_device,
                            };
                            return Ok(buffer);
                        }
                        // MMIO and unmapped addresses use QEMU bounce buffers.
                        // Transfer through the status-returning DMA API so
                        // errors reach the guest and direct references describe
                        // actual RAM ownership only.
                        ffi::address_space_unmap(
                            space,
                            data,
                            mapped,
                            from_device,
                            0,
                        );
                    }
                }
            } else {
                let iov = ptr::addr_of_mut!((*sg).__bindgen_anon_1.iov);
                if (*iov).niov == 1 && (*(*iov).iov).iov_len == length {
                    buffer.data = (*(*iov).iov).iov_base.cast();
                    buffer.storage = Storage::Iovec;
                    return Ok(buffer);
                }
            }
            buffer.data = ffi::g_malloc0(length as _).cast();
            buffer.storage = Storage::Owned;
            if !from_device {
                let status = transfer(sg, buffer.data, length, false);
                if status != 0 {
                    return Err(status);
                }
            }
        }
        Ok(buffer)
    }

    fn borrowed(&self) -> bool {
        matches!(self.storage, Storage::Dma { .. } | Storage::Iovec)
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        // SAFETY: This owner holds exactly one allocation or DMA mapping;
        // QEMU retains its address space throughout request ownership.
        unsafe {
            match self.storage {
                Storage::Dma {
                    space,
                    mapped,
                    write,
                } => ffi::address_space_unmap(
                    space,
                    self.data.cast(),
                    mapped,
                    write,
                    self.length as u64,
                ),
                Storage::Owned => ffi::g_free(self.data.cast()),
                Storage::Empty | Storage::Iovec => {}
            }
        }
    }
}

unsafe fn trace_payload(ns: *mut NvmeNamespace, payload: &Payload) {
    // SAFETY: Match QEMU's log trace backend and generated event state.
    unsafe {
        if tracing() {
            ffi::qemu_log(
                c"pci_nvme_sigbpf_data nsid=%u len=%llu borrowed=%d\n".as_ptr(),
                (*ns).params.nsid,
                payload.length as u64,
                i32::from(payload.borrowed()),
            );
        }
    }
}

unsafe fn execute(
    n: *mut NvmeCtrl,
    ns: *mut NvmeNamespace,
    req: *mut NvmeRequest,
    admin: bool,
) -> u16 {
    // SAFETY: Dispatch selected a live endpoint and keeps the request and
    // payload owned until the endpoint and optional scatter copy finish.
    unsafe {
        let cmd = ptr::addr_of_mut!((*req).cmd);
        if (*cmd).flags & 3 != 0 || (admin && (*cmd).flags >> 6 != 0) {
            return INVALID_FIELD;
        }
        let op = (*cmd).opcode;
        let mut from_device = false;
        let length = if admin {
            match op {
                0x85 if word(cmd, 40) & (1 << 24) == 0 => {
                    u64::from(word(cmd, 56))
                }
                0x89 if word(cmd, 40) & 15 == 0 => {
                    u64::from(word(cmd, 44) & 255) * 32
                }
                6 => {
                    from_device = true;
                    4096
                }
                2 => {
                    from_device = true;
                    ((((u64::from(word(cmd, 44)) & 0xffff) << 16)
                        | u64::from(word(cmd, 40) >> 16))
                        + 1)
                        * 4
                }
                _ => 0,
            }
        } else if (*ns).csi == 3 {
            match op {
                1 => {
                    if u16::from_le((*n).features.hbs.cdfe) & (1 << 4) == 0 {
                        return INVALID_FIELD;
                    }
                    u64::from((word(cmd, 48) & 255) + 1) * 32
                }
                2 | 5 => {
                    from_device = op == 2;
                    u64::from(word(cmd, 48))
                }
                _ => 0,
            }
        } else {
            u64::from(word(cmd, 16))
        };
        let length = match payload_limit(n, length) {
            Ok(length) => length,
            Err(status) => return status,
        };
        let payload = match Payload::map(n, req, length, from_device) {
            Ok(payload) => payload,
            Err(status) => return status,
        };
        trace_payload(ns, &payload);
        if !admin && (*ns).csi == 4 && op == 1 {
            return crate::execution::start(n, ns, req, payload);
        }
        let mut endpoint_command = ptr::read(cmd);
        if admin
            && op == 0x80
            && (*ns).csi == 3
            && (*n).features.hbs.lbafee == 0
        {
            // Base Format NVM ignores the upper format bits until the host
            // enables LBAFEE. Preserve the submitted request for error
            // reporting.
            let fields = word(cmd, 40) & !0x3000;
            ptr::write_unaligned(
                ptr::addr_of_mut!(endpoint_command)
                    .cast::<u8>()
                    .add(40)
                    .cast::<u32>(),
                fields.to_le(),
            );
        }
        let mut result = 0;
        let mut status = crate::nvme_sigbpf_call(
            n,
            ns,
            admin,
            ptr::addr_of_mut!(endpoint_command),
            payload.data,
            length,
            &mut result,
        );
        if status == 0 && from_device && length != 0 && !payload.borrowed() {
            status = transfer(
                ptr::addr_of_mut!((*req).sg),
                payload.data,
                length,
                true,
            );
        }
        ptr::write_unaligned(
            ptr::addr_of_mut!((*req).cqe).cast::<u64>(),
            result.to_le(),
        );
        status
    }
}

pub(crate) unsafe fn to_host(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    data: &mut [u8],
) -> u16 {
    // SAFETY: Both the response buffer and request live through transfer.
    unsafe {
        let sg = ptr::addr_of_mut!((*req).sg);
        let status = ffi::nvme_map_dptr(
            n,
            sg,
            data.len(),
            ptr::addr_of_mut!((*req).cmd),
        );
        if status != 0 {
            return status;
        }
        transfer(sg, data.as_mut_ptr(), data.len(), true)
    }
}

pub(crate) unsafe fn from_host(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    data: &mut [u8],
) -> u16 {
    // SAFETY: The request owns the scatter list for this bounded DMA transfer.
    unsafe {
        let sg = ptr::addr_of_mut!((*req).sg);
        let status = ffi::nvme_map_dptr(
            n,
            sg,
            data.len(),
            ptr::addr_of_mut!((*req).cmd),
        );
        if status != 0 {
            return status;
        }
        transfer(sg, data.as_mut_ptr(), data.len(), false)
    }
}

unsafe fn reachability(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    lid: u8,
) -> u16 {
    // SAFETY: The endpoint list remains stable in the NVMe execution context.
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let dw10 = word(cmd, 40);
        let lsp = (dw10 >> 8) & 15;
        let offset =
            (u64::from(word(cmd, 52)) << 32) | u64::from(word(cmd, 48));
        if !crate::events::supported(n)
            || lsp > 1
            || word(cmd, 56) & (1 << 23) != 0
            || offset & 3 != 0
        {
            return INVALID_FIELD;
        }
        let length = ((((u64::from(word(cmd, 44)) & 0xffff) << 16)
            | u64::from(dw10 >> 16))
            + 1)
            * 4;
        let length = match payload_limit(n, length) {
            Ok(length) => length,
            Err(status) => return status,
        };
        let mut bytes = 0;
        let source = crate::nvme_sigbpf_reachability(
            n,
            lid == 0x1b,
            lsp != 0,
            &mut bytes,
        );
        let data = Payload {
            data: source,
            length: bytes,
            storage: Storage::Owned,
        };
        if offset >= bytes as u64 {
            return INVALID_FIELD;
        }
        let mut response = vec![0; length];
        ptr::copy_nonoverlapping(
            data.data.add(offset as usize),
            response.as_mut_ptr(),
            length.min(bytes - offset as usize),
        );
        let status = to_host(n, req, &mut response);
        if status == 0 && dw10 & (1 << 15) == 0 {
            crate::events::clear(n, lid);
        }
        status
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_io_cmd(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
) -> u16 {
    // SAFETY: QEMU dispatches an owned request under its device context.
    unsafe {
        if crate::namespace::gate(n)
            || crate::firmware::gate(n)
            || crate::crypto::gate(n)
        {
            return 0x82;
        }
        crate::sanitize::prepare(n);
        let status = crate::sanitize::gate(n, req);
        if status != 0 {
            return status;
        }
        let status = crate::sanitize::begin_write(n, req);
        if status != 0 {
            return status;
        }
        let ns = namespace(n, word(ptr::addr_of!((*req).cmd), 4));
        let memory_copy = !ns.is_null()
            && (*ns).csi == 3
            && (*req).cmd.opcode == 1
            && matches!((word(ptr::addr_of!((*req).cmd), 48) >> 8) & 15, 2 | 3);
        let storage_copy = !ns.is_null()
            && (*ns).csi == 0
            && (*req).cmd.opcode == 0x19
            && (word(ptr::addr_of!((*req).cmd), 48) >> 8) & 15 == 4
            && crate::nvme_sigbpf_present(n);
        if memory_copy
            || storage_copy
            || (!ns.is_null() && !(*ns).sigbpf.is_null())
        {
            (*req).ns = ns;
            if crate::copy::defer(n, req, false) {
                return 0xffff;
            }
            if crate::execution::defer(n, req, false) {
                return 0xffff;
            }
        }
        if memory_copy || storage_copy {
            (*req).ns = ns;
            return crate::copy::start(n, ns, req, memory_copy);
        }
        if !ns.is_null() && !(*ns).sigbpf.is_null() {
            (*req).ns = ns;
            if (*ns).status != 0 {
                return (*ns).status;
            }
            if (*req).cmd.flags & 3 != 0 {
                return INVALID_FIELD;
            }
            if (*req).cmd.opcode == 0 {
                return 0;
            }
            return execute(n, ns, req, false);
        }
        nvme_io_cmd_native(n, req)
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_admin_cmd(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
) -> u16 {
    // SAFETY: Read the fixed command layout and select only attached endpoints.
    unsafe {
        if crate::namespace::gate(n)
            || crate::firmware::gate(n)
            || (crate::crypto::gate(n) && (*req).cmd.opcode != 8)
        {
            return 0x400c;
        }
        crate::sanitize::prepare(n);
        let status = crate::sanitize::gate(n, req);
        if status != 0 {
            return status;
        }
        let status = crate::sanitize::begin_write(n, req);
        if status != 0 {
            return status;
        }
        let cmd = ptr::addr_of!((*req).cmd);
        let op = (*cmd).opcode;
        let cns = word(cmd, 40) as u8;
        if matches!(op, 9 | 10) && cns == 1 {
            return crate::arbitration::command(n, req);
        }
        if matches!(op, 9 | 10) && cns == 2 {
            return crate::power::command(n, req);
        }
        if matches!(op, 9 | 10) && matches!(cns, 8 | 9) {
            return crate::interrupts::command(n, req);
        }
        if op == 6 && cns == 1 {
            crate::crypto::refresh(n);
        }
        if op == 0x80 && (word(cmd, 40) >> 9) & 7 > 2 {
            return INVALID_FIELD;
        }
        if op == 0x1a {
            return directive_receive(n, req);
        }
        if crate::firmware::enabled(n) {
            if matches!(op, 0x10 | 0x11) {
                return crate::firmware::command(n, req);
            }
            if op == 2 && cns == 3 {
                return crate::firmware::log(n, req);
            }
        }
        if op == 0x0d && crate::namespace::fixed_namespace(n, req) {
            return INVALID_FIELD;
        }
        if crate::namespace::enabled(n) {
            if op == 0x0d {
                return crate::namespace::command(n, req);
            }
            if op == 0x15 {
                return crate::namespace::attachment(n, req);
            }
            if op == 6 {
                crate::namespace::refresh(n);
                if cns == 0 && word(cmd, 4) == u32::MAX {
                    return crate::namespace::common(n, req);
                }
            }
        }
        if op == 2 && cns == 0x0d {
            return crate::persistent::log(n, req);
        }
        if op == 2 && cns == 0 && (*n).id_ctrl.lpa & (1 << 4) != 0 {
            return crate::persistent::supported(n, req);
        }
        if op == 0x14 {
            return crate::diagnostic::command(n, req);
        }
        if op == 2 && cns == 6 {
            return crate::diagnostic::log(n, req);
        }
        if op == 2 && matches!(cns, 7 | 8) {
            return crate::telemetry::log(n, req);
        }
        if matches!(op, 0x84 | 0x8c) {
            return crate::sanitize::command(n, req);
        }
        if op == 2 && cns == 1 {
            return crate::errors::log(n, req);
        }
        if op == 2 && matches!(cns, 0x7f | 0x81) {
            return crate::sanitize::log(n, req);
        }
        if op == 0x80
            && (crate::nvme_sigbpf_present(n)
                || (*n).id_ctrl.fna & (1 << 3) != 0)
        {
            // Mixed command sets use per-namespace formatting. FNA advertises
            // this scope and retains it when the last endpoint is detached.
            if word(cmd, 4) == u32::MAX {
                return INVALID_FIELD;
            }
        }
        if op == 0x80 && crate::copy::defer(n, req, true) {
            return 0xffff;
        }
        if op == 0x80 && crate::execution::defer(n, req, true) {
            return 0xffff;
        }
        if op == 0x80 && (word(cmd, 40) >> 9) & 7 == 2 {
            return crate::crypto::start(n, req);
        }
        if op == 0x80 {
            let status = crate::crypto::format_gate(n, req);
            if status != 0 {
                return status;
            }
        }
        let csi = (word(cmd, 44) >> 24) as u8;
        let nsid = word(cmd, 4);
        let mut ns = namespace(n, nsid);
        let identify = op == 6 && matches!(csi, 3 | 4) && matches!(cns, 5 | 6);
        let log = op == 2 && (0x82..=0x84).contains(&cns);
        if identify && cns == 6 {
            for id in 1..=NAMESPACES as u32 {
                let candidate = namespace(n, id);
                if !candidate.is_null()
                    && !(*candidate).sigbpf.is_null()
                    && (*candidate).csi == csi
                {
                    ns = candidate;
                    break;
                }
            }
        }
        if matches!(op, 0x85 | 0x88 | 0x89) || identify || log {
            if crate::copy::defer(n, req, true) {
                return 0xffff;
            }
            if ns.is_null()
                || (*ns).sigbpf.is_null()
                || (identify && (*ns).csi != csi)
            {
                return INVALID_NSID;
            }
            return execute(n, ns, req, true);
        }
        if op == 0x80 && !ns.is_null() && !(*ns).sigbpf.is_null() {
            if (*ns).csi == 3 {
                let status = execute(n, ns, req, true);
                if status == 0 {
                    crate::diagnostic::abort(n, Some(nsid), 4);
                }
                return status;
            }
            return INVALID_NSID;
        }
        if op == 2 && matches!(cns, 0x1a | 0x1b) {
            if (*cmd).flags & 3 != 0 || (*cmd).flags >> 6 != 0 {
                return INVALID_FIELD;
            }
            return reachability(n, req, cns);
        }
        if op == 6 && cns == 1 && crate::events::supported(n) {
            ptr::addr_of_mut!((*n).id_ctrl)
                .cast::<u8>()
                .add(134)
                .write(3);
            (*n).id_ctrl.oaes =
                (u32::from_le((*n).id_ctrl.oaes) | (1 << 17)).to_le();
        }
        if op == 6 && crate::events::supported(n) {
            if matches!(cns, 8 | 0x1f) {
                if ns.is_null()
                    && cns == 0x1f
                    && !(*n).subsys.is_null()
                    && (1..=NAMESPACES as u32).contains(&nsid)
                {
                    ns = (*(*n).subsys).namespaces[nsid as usize];
                }
                if !ns.is_null() {
                    ptr::write_unaligned(
                        ptr::addr_of_mut!((*ns).id_ns_ind)
                            .cast::<u8>()
                            .add(20)
                            .cast::<u32>(),
                        (*ns).sigbpf_group.to_le(),
                    );
                }
            }
        }
        if op == 6 && crate::nvme_sigbpf_present(n) {
            if cns == 1 {
                (*n).id_ctrl.fna = ((*n).id_ctrl.fna & 4) | (1 << 3);
                (*n).id_ctrl.ocfs =
                    (u16::from_le((*n).id_ctrl.ocfs) | (1 << 4)).to_le();
            } else if cns == 0x1c {
                if (*cmd).flags & 3 != 0 || (*cmd).flags >> 6 != 0 {
                    return INVALID_FIELD;
                }
                let mut response = [0_u8; 4096];
                response[0] = 5;
                for id in 1..=NAMESPACES as u32 {
                    let candidate = namespace(n, id);
                    if !candidate.is_null() && !(*candidate).sigbpf.is_null() {
                        let csi = (*candidate).csi as usize;
                        response[csi / 8] |= 1 << (csi % 8);
                    }
                }
                return to_host(n, req, &mut response);
            }
        }
        let smart = op == 2 && cns == 2;
        if smart {
            let length = (((u64::from(word(cmd, 44) & 0xffff) << 16)
                | u64::from(word(cmd, 40) >> 16))
                + 1)
                * 4;
            if let Err(status) = payload_limit(n, length) {
                return status;
            }
            if nsid == 0 {
                (*req).cmd.nsid = u32::MAX;
            }
        }
        let previous = if op == 9 && cns == 0x0e {
            Some(crate::persistent::before_timestamp(n))
        } else {
            None
        };
        let status = nvme_admin_cmd_native(n, req);
        if status == 0 {
            if let Some(previous) = previous {
                crate::persistent::changed_timestamp(n, previous);
            }
        }
        if status == 0 && op == 9 && cns == 0x0b {
            crate::telemetry::notify(n);
        }
        if op == 0x80 && matches!(status, 0 | 0xffff) && (*req).status == 0 {
            let global = nsid == u32::MAX
                || (*n).id_ctrl.fna & 1 != 0
                || (word(cmd, 40) >> 9 & 7 != 0 && (*n).id_ctrl.fna & 2 != 0);
            crate::diagnostic::abort(
                n,
                if global { None } else { Some(nsid) },
                4,
            );
        }
        if smart && nsid == 0 {
            (*req).cmd.nsid = 0;
        }
        if op == 0x0c && status == 0xffff {
            // The native AER path checks its linked event queue. Rust notices
            // share the outstanding requests and use their own bounded queue.
            crate::events::nvme_process_aers(n.cast());
        }
        if status == 0 && op == 2 && cns == 4 && word(cmd, 40) & (1 << 15) == 0
        {
            crate::events::clear(n, 4);
        }
        status
    }
}

unsafe fn directive_receive(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    // SAFETY: BQL retains the controller and its attached namespaces through
    // the synchronous transfer. NUMD is widened before zero-based decoding;
    // the transfer stops at the end of the returned directive structure.
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let fields = word(cmd, 44);
        let nsid = word(cmd, 4);
        if (*cmd).flags != 0 || nsid == u32::MAX || fields & 0xffff != 1 {
            return INVALID_FIELD;
        }
        if nsid == 0 || nsid > u32::from_le((*n).id_ctrl.nn) {
            return INVALID_NSID;
        }
        let ns = namespace(n, nsid);
        if ns.is_null() {
            return INVALID_FIELD;
        }
        let mut response = [0_u8; 4096];
        response[0] = 1;
        response[32] = 1;
        let group = (*ns).endgrp;
        if !group.is_null() && (*group).fdp.enabled {
            response[0] |= 1 << 2;
            response[32] |= 1 << 2;
            response[64] |= 1 << 2;
        }
        let length = ((u64::from(word(cmd, 40)) + 1) * 4)
            .min(response.len() as u64) as usize;
        to_host(n, req, &mut response[..length])
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_cmd_effects(
    n: *mut NvmeCtrl,
    csi: u8,
    length: u32,
    offset: u64,
    req: *mut NvmeRequest,
) -> u16 {
    // SAFETY: QEMU has checked the log request and owns its command tables.
    unsafe {
        let sanitize = crate::sanitize::prepare(n);
        let namespaces = crate::namespace::enabled(n);
        let firmware = crate::firmware::enabled(n);
        if !crate::nvme_sigbpf_present(n)
            && !sanitize
            && !namespaces
            && !firmware
        {
            return nvme_cmd_effects_native(n, csi, length, offset, req);
        }
        if offset >= 4096 {
            return INVALID_FIELD;
        }
        let mut response = [0_u8; 4096];
        ptr::copy_nonoverlapping(
            ptr::addr_of!((*n).cse.acs).cast::<u8>(),
            response.as_mut_ptr(),
            1024,
        );
        if namespaces {
            response[0x0d * 4..0x0e * 4]
                .copy_from_slice(&0x1000fu32.to_le_bytes());
        }
        if firmware {
            response[0x10 * 4..0x11 * 4]
                .copy_from_slice(&0x20001_u32.to_le_bytes());
            response[0x11 * 4..0x12 * 4].copy_from_slice(&1_u32.to_le_bytes());
        }
        for opcode in [0x85, 0x88, 0x89] {
            response[opcode * 4..opcode * 4 + 4]
                .copy_from_slice(&1_u32.to_le_bytes());
        }
        if sanitize {
            for opcode in [0x84, 0x8c] {
                response[opcode * 4..opcode * 4 + 4]
                    .copy_from_slice(&3_u32.to_le_bytes());
            }
        }
        let css = command_set(n);
        let table = if css == 0 || (css == 6 && csi == 0) {
            ptr::addr_of!((*n).cse.iocs.nvm)
        } else if css == 6 && csi == 2 {
            ptr::addr_of!((*n).cse.iocs.zoned)
        } else {
            ptr::null()
        };
        if !table.is_null() {
            ptr::copy_nonoverlapping(
                table.cast::<u8>(),
                response.as_mut_ptr().add(1024),
                1024,
            );
        }
        if css == 6 && matches!(csi, 3 | 4) {
            for opcode in 0..=5 {
                let flags: u32 = match (csi, opcode) {
                    (4, 0 | 1) | (3, 0 | 2) => 1,
                    (3, 1 | 4 | 5) => 3,
                    _ => 0,
                };
                response[1024 + opcode * 4..1028 + opcode * 4]
                    .copy_from_slice(&flags.to_le_bytes());
            }
        }
        let end = 4096.min(offset as usize + length as usize);
        to_host(n, req, &mut response[offset as usize..end])
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_identify_nslist_csi(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    active: bool,
) -> u16 {
    // SAFETY: Iterate stable controller/subsystem namespace arrays under BQL.
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let csi = (word(cmd, 44) >> 24) as u8;
        if !matches!(csi, 3 | 4) {
            return nvme_identify_nslist_csi_native(n, req, active);
        }
        let minimum = word(cmd, 4);
        if minimum >= 0xffff_fffe {
            return INVALID_NSID;
        }
        let mut response = [0_u8; 4096];
        let mut count = 0;
        for id in 1..=NAMESPACES as u32 {
            let mut ns = namespace(n, id);
            if ns.is_null() && !active && !(*n).subsys.is_null() {
                ns = (*(*n).subsys).namespaces[id as usize];
            }
            if !ns.is_null() && (*ns).params.nsid > minimum && (*ns).csi == csi
            {
                response[count * 4..count * 4 + 4]
                    .copy_from_slice(&(*ns).params.nsid.to_le_bytes());
                count += 1;
            }
        }
        to_host(n, req, &mut response)
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_csi_supported(n: *mut NvmeCtrl, csi: u8) -> bool {
    // SAFETY: Read the controller command-set selection under BQL.
    unsafe {
        if matches!(csi, 3 | 4) {
            command_set(n) == 6
        } else {
            nvme_csi_supported_native(n, csi)
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_attach_ns(
    n: *mut NvmeCtrl,
    ns: *mut NvmeNamespace,
) {
    // SAFETY: QEMU establishes the slot before exposing its new generation.
    unsafe {
        nvme_attach_ns_native(n, ns);
        (*n).sigbpf_change_count = (*n).sigbpf_change_count.wrapping_add(1);
        crate::events::topology(n, crate::events::single_member(n, ns));
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_update_dsm_limits(
    n: *mut NvmeCtrl,
    ns: *mut NvmeNamespace,
) {
    unsafe { nvme_update_dsm_limits_native(n, ns) }
}

/// A private hot-added namespace belongs to its constructing controller.
/// Explicit Namespace Attachment commands retain the native transfer rules.
#[no_mangle]
pub unsafe extern "C" fn nvme_ns_hot_plug(
    handler: *mut ffi::HotplugHandler,
    device: *mut DeviceState,
    errp: *mut *mut ffi::Error,
) {
    // SAFETY: The bus callback runs under BQL after namespace realization.
    // Realization records the owning controller and bounds the namespace ID.
    unsafe {
        let ns = device.cast::<NvmeNamespace>();
        if (*ns).params.shared {
            nvme_ns_hot_plug_native(handler, device, errp);
            return;
        }
        let n = (*ns).ctrl;
        if n.is_null()
            || !(*n).qs_created
            || (*ns).params.detached
            || !nvme_csi_supported(n, (*ns).csi)
        {
            return;
        }
        nvme_attach_ns(n, ns);
        nvme_update_dsm_limits_native(n, ns);
        let id = (*ns).params.nsid as usize;
        let width = std::ffi::c_ulong::BITS as usize;
        let slot = &mut (*n).changed_nsids[id / width];
        let bit = 1 << (id % width);
        if *slot & bit == 0 {
            *slot |= bit;
            crate::sanitize::nvme_enqueue_event(n, 2, 0, 4);
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_detach_ns(
    n: *mut NvmeCtrl,
    ns: *mut NvmeNamespace,
) {
    // SAFETY: QEMU detaches the slot before publishing the topology change.
    unsafe {
        let association = crate::events::single_member(n, ns);
        crate::diagnostic::abort(n, Some((*ns).params.nsid), 3);
        nvme_detach_ns_native(n, ns);
        (*n).sigbpf_change_count = (*n).sigbpf_change_count.wrapping_add(1);
        crate::events::topology(n, association);
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_ctrl_reset(
    n: *mut NvmeCtrl,
    reset: NvmeResetType,
) {
    // SAFETY: Reset serializes the controller and owns its namespace traversal.
    unsafe {
        (*n).sigbpf_change_count = 0;
        crate::arbitration::close(n);
        crate::power::close(n);
        crate::interrupts::close(n);
        crate::events::reset(n);
        let diagnostic = crate::diagnostic::pause(n);
        let paused = crate::sanitize::pause(n);
        crate::persistent::reset(n);
        nvme_ctrl_reset_native(n, reset);
        crate::firmware::reset(n);
        drop(paused);
        drop(diagnostic);
        crate::errors::reset(n);
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_pci_reset(device: *mut DeviceState) {
    // SAFETY: NvmeCtrl embeds PCIDevice, which embeds DeviceState, at offset 0.
    // The QOM reset callback supplies this controller's embedded DeviceState.
    unsafe {
        nvme_pci_reset_native(device);
        let n = device.cast::<NvmeCtrl>();
        for id in 1..=NAMESPACES as u32 {
            let ns = namespace(n, id);
            if !ns.is_null() {
                crate::nvme_sigbpf_reset(ns);
            }
        }
    }
}
