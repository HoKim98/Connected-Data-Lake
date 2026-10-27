// SPDX-License-Identifier: GPL-2.0-or-later
//! NVMe block-to-memory transfers with request-scoped RAM and backend owners.
//!
//! Block I/O borrows SLM storage until its asynchronous completion. Endpoint
//! commands queue behind that borrow. BQL serializes submission, cancellation,
//! completion, and the pending-command list; block workers access raw RAM only.

use crate::{dispatch, ffi, Endpoint, INVALID_FIELD};
use ffi::{BlockAIOCB, NvmeCtrl, NvmeNamespace, NvmeRequest};
use std::{ffi::c_void, mem, ptr, sync::Mutex};

const DNR: u16 = 1 << 14;
const INCOMPATIBLE: u16 = 0x185 | DNR;
const LIMIT: u16 = 0x183 | DNR;
const ADDRESS: u16 = 0x80 | DNR;
const NSID: u16 = 0xb | DNR;
const MAX_BYTES: usize = 1 << 20;

extern "C" {
    fn nvme_abort_native(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16;
    fn nvme_ns_drain_native(ns: *mut NvmeNamespace);
    fn nvme_misc_cb_native(opaque: *mut c_void, ret: i32);
    fn nvme_check_dulbe_native(
        ns: *mut NvmeNamespace,
        lba: u64,
        nlb: u32,
    ) -> u16;
}

#[no_mangle]
pub unsafe extern "C" fn nvme_abort(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
) -> u16 {
    // SAFETY: BQL serializes the outstanding queue and AIOCB ownership. The
    // queue bounds match QEMU's native check; native requests retain its ABI.
    unsafe {
        let command = dispatch::word(ptr::addr_of!((*req).cmd), 40);
        let sqid = (command & 0xffff) as usize;
        let cid = (command >> 16) as u16;
        if sqid <= (*n).conf_ioqpairs as usize {
            let sq = *(*n).sq.add(sqid);
            if !sq.is_null() {
                let mut current = (*sq).out_req_list.tqh_first;
                while !current.is_null() {
                    let acb = (*current).aiocb;
                    let request_cid = u16::from_le(ptr::read_unaligned(
                        ptr::addr_of!((*current).cqe.cid),
                    ));
                    if request_cid == cid
                        && !acb.is_null()
                        && (ptr::eq((*acb).aiocb_info, &COPY_INFO)
                            || ptr::eq((*acb).aiocb_info, &PENDING_INFO)
                            || crate::execution::owns(acb)
                            || crate::power::owns(acb)
                            || crate::crypto::owns(acb))
                    {
                        (*current).status = 7;
                        ffi::blk_aio_cancel_async(acb);
                        ptr::write_unaligned(
                            ptr::addr_of_mut!((*req).cqe.result),
                            0,
                        );
                        return 0;
                    }
                    current = (*current).entry.tqe_next;
                }
            }
        }
        nvme_abort_native(n, req)
    }
}

unsafe fn trace(req: *mut NvmeRequest, event: &std::ffi::CStr, owners: usize) {
    // SAFETY: Callers hold the request until completion and use static labels.
    unsafe {
        if ffi::qemu_loglevel & ffi::LOG_TRACE != 0 {
            ffi::qemu_log(
                c"pci_nvme_sigbpf_copy event=%s cid=%u sqid=%u status=%u owners=%llu\n".as_ptr(),
                event.as_ptr(),
                u16::from_le(ptr::read_unaligned(ptr::addr_of!((*req).cqe.cid))) as u32,
                (*(*req).sq).sqid as u32,
                (*req).status as u32,
                owners as u64,
            );
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_misc_cb(opaque: *mut c_void, ret: i32) {
    // SAFETY: Forward QEMU's original completion ABI unchanged.
    unsafe { nvme_misc_cb_native(opaque, ret) }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_check_dulbe(
    ns: *mut NvmeNamespace,
    lba: u64,
    nlb: u32,
) -> u16 {
    // SAFETY: Forward the original namespace allocation check.
    unsafe { nvme_check_dulbe_native(ns, lba, nlb) }
}

struct Gate {
    controller: usize,
    io: usize,
    pending: Vec<usize>,
}

static GATES: Mutex<Vec<Gate>> = Mutex::new(Vec::new());

pub(crate) unsafe fn touches(req: *mut NvmeRequest, nsid: u32) -> bool {
    unsafe {
        let acb = (*req).aiocb;
        if acb.is_null() || !ptr::eq((*acb).aiocb_info, &COPY_INFO) {
            return false;
        }
        (*(*(acb.cast::<CopyIo>())).state)
            ._owners
            .iter()
            .any(|owner| (*owner.ns).params.nsid == nsid)
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_ns_drain(ns: *mut NvmeNamespace) {
    // SAFETY: BQL keeps active copies and namespace owners live. Release the
    // gate lock before native draining invokes their completion callbacks.
    unsafe {
        let active = {
            let gates = GATES.lock().unwrap();
            let mut count = 0;
            for gate in gates.iter() {
                let io = gate.io as *mut CopyIo;
                let owners = &(*(*io).state)._owners;
                if owners.iter().any(|owner| owner.ns == ns) {
                    trace((*io).req, c"drain_enter", owners.len());
                    count += 1;
                }
            }
            count
        };
        nvme_ns_drain_native(ns);
        if active != 0 && ffi::qemu_loglevel & ffi::LOG_TRACE != 0 {
            ffi::qemu_log(
                c"pci_nvme_sigbpf_copy event=drain_exit nsid=%u copies=%u owners=0\n".as_ptr(),
                (*ns).params.nsid, active as u32,
            );
        }
    }
}

#[repr(C)]
struct Pending {
    common: BlockAIOCB,
    controller: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    namespace: *mut NvmeNamespace,
    bh: *mut ffi::QEMUBH,
    admin: bool,
    execution: bool,
}

unsafe fn pending_trace(pending: *mut Pending, event: &std::ffi::CStr) {
    // SAFETY: BQL retains the pending request through its completion callback.
    unsafe {
        if (*pending).execution {
            crate::execution::trace((*pending).req, event, 0);
        } else {
            trace((*pending).req, event, 0);
        }
    }
}

static PENDING_INFO: ffi::AIOCBInfo = ffi::AIOCBInfo {
    cancel_async: Some(cancel_pending),
    aiocb_size: mem::size_of::<Pending>(),
};

unsafe extern "C" fn cancel_pending(acb: *mut BlockAIOCB) {
    // SAFETY: QEMU retains the AIOCB during cancellation. Deleting its BH
    // excludes a later callback; removing its queue slot excludes rescheduling.
    unsafe {
        let pending = acb.cast::<Pending>();
        for gate in GATES.lock().unwrap().iter_mut() {
            gate.pending.retain(|value| *value != pending as usize);
        }
        crate::execution::forget_pending(pending as usize);
        ffi::qemu_bh_delete((*pending).bh);
        let req = (*pending).req;
        (*req).aiocb = ptr::null_mut();
        if (*req).status == 0 {
            (*req).status = 7;
        }
        pending_trace(pending, c"pending_cancel");
        nvme_misc_cb_native(req.cast(), 0);
        if !(*pending).namespace.is_null() {
            ffi::object_unref((*pending).namespace.cast());
        }
        ffi::qemu_aio_unref(pending.cast());
    }
}

unsafe extern "C" fn resume(opaque: *mut c_void) {
    // SAFETY: The queue owns the request until this BH or cancellation. A
    // resumed asynchronous command installs its own request AIOCB owner.
    unsafe {
        let pending = opaque.cast::<Pending>();
        let req = (*pending).req;
        ffi::qemu_bh_delete((*pending).bh);
        (*req).aiocb = ptr::null_mut();
        pending_trace(pending, c"pending_resume");
        let status = if (*pending).admin {
            dispatch::nvme_admin_cmd((*pending).controller, req)
        } else {
            dispatch::nvme_io_cmd((*pending).controller, req)
        };
        if status != 0xffff {
            (*req).status = status;
            nvme_misc_cb_native(req.cast(), 0);
        }
        if !(*pending).namespace.is_null() {
            ffi::object_unref((*pending).namespace.cast());
        }
        ffi::qemu_aio_unref(pending.cast());
    }
}

pub(crate) unsafe fn defer(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    admin: bool,
) -> bool {
    let mut gates = GATES.lock().unwrap();
    let Some(gate) =
        gates.iter_mut().find(|gate| gate.controller == n as usize)
    else {
        return false;
    };
    gate.pending.push(unsafe { pending(n, req, admin, false) });
    true
}

pub(crate) unsafe fn pending(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    admin: bool,
    execution: bool,
) -> usize {
    // SAFETY: Allocation uses the C prefix layout, and QEMU queue cancellation
    // owns the pending request throughout the unscheduled interval.
    unsafe {
        let pending = ffi::qemu_aio_get(
            &PENDING_INFO,
            ptr::null_mut(),
            Some(nvme_misc_cb_native),
            req.cast(),
        )
        .cast::<Pending>();
        (*pending).controller = n;
        (*pending).req = req;
        (*pending).namespace = (*req).ns;
        if !(*pending).namespace.is_null() {
            ffi::object_ref((*pending).namespace.cast());
        }
        (*pending).admin = admin;
        (*pending).execution = execution;
        (*pending).bh = ffi::qemu_bh_new_full(
            Some(resume),
            pending.cast(),
            c"sigbpf-copy-pending".as_ptr(),
            ptr::null_mut(),
        );
        (*req).aiocb = pending.cast();
        pending_trace(pending, c"pending");
        pending as usize
    }
}

pub(crate) unsafe fn wake(pending: usize) {
    // SAFETY: The owning gate transfers a live pending request to its BH.
    unsafe {
        ffi::qemu_bh_schedule((pending as *mut Pending).as_ref().unwrap().bh)
    }
}

unsafe fn release(n: *mut NvmeCtrl) {
    let gate = {
        let mut gates = GATES.lock().unwrap();
        let index = gates
            .iter()
            .position(|gate| gate.controller == n as usize)
            .unwrap();
        gates.remove(index)
    };
    for pending in gate.pending {
        // SAFETY: Cancellation removes its slot before releasing its AIOCB.
        unsafe { wake(pending) }
    }
}

pub(crate) struct Owner {
    pub(crate) ns: *mut NvmeNamespace,
    blk: *mut ffi::BlockBackend,
    memory: *mut ffi::MemoryRegion,
}

impl Owner {
    pub(crate) unsafe fn acquire(ns: *mut NvmeNamespace) -> Self {
        // SAFETY: BQL keeps QOM and backend ownership stable through
        // acquisition.
        unsafe {
            ffi::object_ref(ns.cast());
            let blk = (*ns).blkconf.blk;
            ffi::blk_ref(blk);
            ffi::blk_inc_in_flight(blk);
            let state = (*ns).sigbpf.cast::<Endpoint>();
            let memory = if state.is_null() {
                ptr::null_mut()
            } else {
                (*state).memory
            };
            if !memory.is_null() {
                ffi::memory_region_ref(memory);
            }
            Self { ns, blk, memory }
        }
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        // SAFETY: The final block callback has relinquished its RAM borrow.
        unsafe {
            if !self.memory.is_null() {
                ffi::memory_region_unref(self.memory);
            }
            ffi::blk_dec_in_flight(self.blk);
            ffi::blk_unref(self.blk);
            ffi::object_unref(self.ns.cast());
        }
    }
}

#[derive(Copy, Clone)]
struct Range {
    namespace: *mut NvmeNamespace,
    data: *mut u8,
    offset: i64,
    length: usize,
    lba: u64,
    blocks: u32,
}

struct State {
    ranges: Vec<Range>,
    _owners: Vec<Owner>,
    index: usize,
    to_memory: bool,
    flags: ffi::BdrvRequestFlags,
    canceled: bool,
    metadata: Vec<u8>,
    metadata_offset: i64,
    metadata_pending: bool,
}

#[repr(C)]
struct CopyIo {
    common: BlockAIOCB,
    child: *mut BlockAIOCB,
    controller: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    state: *mut State,
    iov: ffi::QEMUIOVector,
}

static COPY_INFO: ffi::AIOCBInfo = ffi::AIOCBInfo {
    cancel_async: Some(cancel_copy),
    aiocb_size: mem::size_of::<CopyIo>(),
};

unsafe extern "C" fn cancel_copy(acb: *mut BlockAIOCB) {
    // SAFETY: Every active copy has exactly one outstanding block request.
    // Cancellation completion follows the same owner-release path as I/O.
    unsafe {
        let io = acb.cast::<CopyIo>();
        (*(*io).state).canceled = true;
        trace((*io).req, c"cancel", (*(*io).state)._owners.len());
        let child = (*io).child;
        if !child.is_null() {
            ffi::blk_aio_cancel_async(child);
        }
    }
}

unsafe fn finish(io: *mut CopyIo) {
    // SAFETY: The final child callback has finished. Complete while namespace
    // owners remain live, then release AIO accounting and wake queued commands.
    unsafe {
        let req = (*io).req;
        let controller = (*io).controller;
        let state = Box::from_raw((*io).state);
        if (*req).status != 0 {
            ptr::write_unaligned(
                ptr::addr_of_mut!((*req).cqe.result),
                (state.index as u32).to_le(),
            );
        }
        (*req).aiocb = ptr::null_mut();
        ffi::qemu_iovec_destroy(ptr::addr_of_mut!((*io).iov));
        nvme_misc_cb_native(req.cast(), 0);
        drop(state);
        trace(req, c"released", 0);
        release(controller);
        ffi::qemu_aio_unref(io.cast());
    }
}

unsafe extern "C" fn completed(opaque: *mut c_void, ret: i32) {
    // SAFETY: Each block request invokes this callback once with its live
    // owner.
    unsafe {
        let io = opaque.cast::<CopyIo>();
        (*io).child = ptr::null_mut();
        let state = (*io).state;
        let req = (*io).req;
        if (*state).canceled {
            if (*req).status == 0 {
                (*req).status = 7;
            }
            finish(io);
        } else if ret < 0 {
            (*req).status = if (*state).to_memory { 0x281 } else { 0x280 };
            finish(io);
        } else {
            if (*state).to_memory {
                (*state).index += 1;
            } else if !(*state).metadata.is_empty()
                && !(*state).metadata_pending
            {
                (*state).metadata_pending = true;
            } else {
                (*state).index = (*state).ranges.len();
            }
            issue(io);
        }
    }
}

unsafe fn issue(io: *mut CopyIo) {
    // SAFETY: Metadata uses raw field access. SLM data goes directly to QEMU's
    // block layer without constructing a Rust reference during asynchronous
    // I/O.
    unsafe {
        let state = (*io).state;
        if (*state).index == (*state).ranges.len() {
            finish(io);
            return;
        }
        let range = (&(*state).ranges)[(*state).index];
        if (*state).to_memory
            && (*range.namespace).features.err_rec & (1 << 16) != 0
        {
            let status = nvme_check_dulbe_native(
                range.namespace,
                range.lba,
                range.blocks,
            );
            if status != 0 {
                (*(*io).req).status = status;
                finish(io);
                return;
            }
        }
        if (*state).canceled {
            if (*(*io).req).status == 0 {
                (*(*io).req).status = 7;
            }
            finish(io);
            return;
        }
        let iov = ptr::addr_of_mut!((*io).iov);
        ffi::qemu_iovec_reset(iov);
        if (*state).metadata_pending {
            ffi::qemu_iovec_add(
                iov,
                (*state).metadata.as_mut_ptr().cast(),
                (*state).metadata.len(),
            );
        } else if (*state).to_memory {
            ffi::qemu_iovec_add(iov, range.data.cast(), range.length);
        } else {
            for source in &(*state).ranges {
                ffi::qemu_iovec_add(iov, source.data.cast(), source.length);
            }
        }
        let blk = (*range.namespace).blkconf.blk;
        (*io).child = if (*state).to_memory {
            ffi::blk_aio_preadv(
                blk,
                range.offset,
                iov,
                0,
                Some(completed),
                io.cast(),
            )
        } else {
            ffi::blk_aio_pwritev(
                blk,
                if (*state).metadata_pending {
                    (*state).metadata_offset
                } else {
                    range.offset
                },
                iov,
                (*state).flags,
                Some(completed),
                io.cast(),
            )
        };
    }
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

unsafe fn memory(
    ns: *mut NvmeNamespace,
    start: u64,
    length: u64,
) -> Result<*mut u8, u16> {
    // SAFETY: The endpoint holds private SLM RAM. Raw bounds precede pointer
    // math.
    unsafe {
        if (*ns).csi != 3 || (*ns).sigbpf.is_null() {
            return Err(NSID);
        }
        if (start | length) & 3 != 0 {
            return Err(INVALID_FIELD);
        }
        let region = (*(*ns).sigbpf.cast::<Endpoint>()).memory;
        if region.is_null() {
            return Err(NSID);
        }
        let end = start.checked_add(length).ok_or(ADDRESS)?;
        if end > ffi::memory_region_size(region) {
            return Err(ADDRESS);
        }
        Ok(ffi::memory_region_get_ram_ptr(region)
            .cast::<u8>()
            .add(start as usize))
    }
}

unsafe fn bounds(
    ns: *mut NvmeNamespace,
    lba: u64,
    blocks: u64,
) -> Result<i64, u16> {
    // SAFETY: Namespace format remains stable until its backend drains this
    // copy.
    unsafe {
        if lba.checked_add(blocks).ok_or(ADDRESS)?
            > u64::from_le((*ns).id_ns.nsze)
        {
            return Err(ADDRESS);
        }
        let block = 1_u64.checked_shl((*ns).lbaf.ds as u32).ok_or(ADDRESS)?;
        let bytes = lba.checked_mul(block).ok_or(ADDRESS)?;
        i64::try_from(bytes).map_err(|_| ADDRESS)
    }
}

unsafe fn destination_metadata(
    ns: *mut NvmeNamespace,
    cmd: *const ffi::NvmeCmd,
    ranges: &[Range],
    start: u64,
    total: u64,
) -> Result<(Vec<u8>, i64), u16> {
    // SAFETY: BQL retains the namespace format and SLM mapping while the
    // command is admitted. Data stays in the source mappings; only PI tuples
    // are allocated. Descriptor boundaries may split a logical block.
    unsafe {
        let size = usize::from((*ns).lbaf.ms);
        if size == 0 {
            return Ok((Vec::new(), 0));
        }
        let kind = (*ns).id_ns.dps & 7;
        let control = (dispatch::word(cmd, 48) >> 26) & 15;
        let tuple = match (*ns).pif {
            0 => 8,
            2 => 16,
            _ => return Err(INCOMPATIBLE),
        };
        // A byte-addressable source supplies data and carries no metadata.
        // PRACT therefore inserts an entire PI tuple in each destination LBA.
        if !(1..=3).contains(&kind) || size != tuple || control & 8 == 0 {
            return Err(INCOMPATIBLE);
        }
        let mask = if tuple == 8 {
            0xffff_ffff
        } else {
            0xffff_ffff_ffff
        };
        let mut reference = (u64::from(dispatch::word(cmd, 56))
            | (u64::from(dispatch::word(cmd, 8)) << 32))
            & mask;
        if control & 1 != 0
            && (kind == 3 || (kind == 1 && start & mask != reference))
        {
            return Err(0x181 | DNR);
        }
        let application = (dispatch::word(cmd, 60) as u16).to_be_bytes();
        let block = 1_u64.checked_shl((*ns).lbaf.ds as u32).ok_or(ADDRESS)?;
        let count = usize::try_from(total / block).map_err(|_| LIMIT)?;
        let length = count.checked_mul(size).ok_or(LIMIT)?;
        let offset = start
            .checked_mul(size as u64)
            .and_then(|offset| i64::try_from(offset).ok())
            .and_then(|offset| (*ns).moff.checked_add(offset))
            .ok_or(ADDRESS)?;
        offset.checked_add(length as i64).ok_or(ADDRESS)?;
        let mut metadata = vec![0; length];
        let mut within = 0_u64;
        let mut row = 0;
        let mut crc16 = 0_u16;
        let mut crc64 = u64::MAX;
        for range in ranges {
            for index in 0..range.length {
                let byte = ptr::read_volatile(range.data.add(index));
                if tuple == 8 {
                    crc16 ^= u16::from(byte) << 8;
                    for _ in 0..8 {
                        crc16 = (crc16 << 1)
                            ^ if crc16 & 0x8000 != 0 { 0x8bb7 } else { 0 };
                    }
                } else {
                    crc64 ^= u64::from(byte);
                    for _ in 0..8 {
                        crc64 = (crc64 >> 1)
                            ^ if crc64 & 1 != 0 {
                                0x9a6c_9329_ac4b_c9b5
                            } else {
                                0
                            };
                    }
                }
                within += 1;
                if within == block {
                    let entry = &mut metadata[row * size..(row + 1) * size];
                    if tuple == 8 {
                        entry[..2].copy_from_slice(&crc16.to_be_bytes());
                        entry[2..4].copy_from_slice(&application);
                        entry[4..]
                            .copy_from_slice(&(reference as u32).to_be_bytes());
                    } else {
                        entry[..8].copy_from_slice(&(!crc64).to_be_bytes());
                        entry[8..10].copy_from_slice(&application);
                        entry[10..]
                            .copy_from_slice(&reference.to_be_bytes()[2..]);
                    }
                    if kind != 3 {
                        reference = reference.wrapping_add(1) & mask;
                    }
                    row += 1;
                    within = 0;
                    crc16 = 0;
                    crc64 = u64::MAX;
                }
            }
        }
        Ok((metadata, offset))
    }
}

unsafe fn prepare(
    n: *mut NvmeCtrl,
    ns: *mut NvmeNamespace,
    req: *mut NvmeRequest,
    to_memory: bool,
) -> Result<State, u16> {
    // SAFETY: Request parsing runs under BQL before acquiring asynchronous
    // owners.
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        if (*ns).status != 0 {
            return Err((*ns).status);
        }
        if (*cmd).flags & 3 != 0 {
            return Err(INVALID_FIELD);
        }
        let dw12 = dispatch::word(cmd, 48);
        let format = (dw12 >> 8) & 15;
        if u16::from_le((*n).features.hbs.cdfe) & (1 << format) == 0 {
            return Err(INVALID_FIELD);
        }
        let count = (dw12 & 255) as usize + 1;
        if count
            > if to_memory {
                128
            } else {
                usize::from((*ns).id_ns.msrc) + 1
            }
        {
            return Err(LIMIT);
        }
        if !to_memory && (*ns).params.zoned {
            return Err(INCOMPATIBLE);
        }
        let size = if format == 3 { 40 } else { 32 };
        let length = dispatch::payload_limit(n, (count * size) as u64)?;
        let payload = dispatch::Payload::map(n, req, length, false)?;
        // Descriptors are snapshotted before DMA starts; an already-admitted
        // I/O keeps its route and its backing-memory owner through guest
        // changes.
        let descriptors =
            std::slice::from_raw_parts(payload.data, length).to_vec();
        drop(payload);
        let start = u64::from(dispatch::word(cmd, 40))
            | (u64::from(dispatch::word(cmd, 44)) << 32);
        let expected = u64::from(dispatch::word(cmd, 8))
            | (u64::from(dispatch::word(cmd, 12)) << 32);
        if to_memory && expected > MAX_BYTES as u64 {
            return Err(LIMIT);
        }
        let mut ranges = Vec::with_capacity(count);
        let mut names = vec![ns];
        let mut total = 0_u64;
        for descriptor in descriptors.chunks_exact(size) {
            let id = u32_at(descriptor, 0);
            let peer = dispatch::namespace(n, id);
            if to_memory && id == (*ns).params.nsid {
                return Err(INCOMPATIBLE);
            }
            if peer.is_null() {
                return Err(if to_memory { INVALID_FIELD } else { NSID });
            }
            let status = crate::sanitize::namespace_status(n, id);
            if status != 0 {
                return Err(status);
            }
            if (*peer).status != 0 {
                return Err((*peer).status);
            }
            if (*peer).sigbpf_group != (*ns).sigbpf_group {
                return Err(0x188 | DNR);
            }
            if descriptor[23] & 0x80 != 0 {
                return Err(0x186 | DNR);
            }
            let source = u64_at(descriptor, 8);
            let (length, data, offset, lba, blocks, block_ns) = if to_memory {
                if (*peer).csi != 0 {
                    return Err(NSID);
                }
                // Memory Copy transfers LBADS bytes per logical block. QEMU
                // stores ordinary metadata after the complete data extent,
                // independently of its extended/separate host presentation.
                // PI sources additionally require the SLM PRACT encoding;
                // keep that admission explicit until its wire field is fixed.
                if (*peer).id_ns.dps & 7 != 0 {
                    return Err(INCOMPATIBLE);
                }
                let blocks = u32::from(u16_at(descriptor, 16)) + 1;
                let length = u64::from(blocks)
                    .checked_shl((*peer).lbaf.ds as u32)
                    .ok_or(LIMIT)?;
                if length > MAX_BYTES as u64 {
                    return Err(LIMIT);
                }
                let offset = bounds(peer, source, u64::from(blocks))?;
                let data = memory(
                    ns,
                    start.checked_add(total).ok_or(ADDRESS)?,
                    length,
                )?;
                (length, data, offset, source, blocks, peer)
            } else {
                let length = u64::from(u32_at(descriptor, 16));
                let data = memory(peer, source, length)?;
                if length
                    > u64::from(u16::from_le((*ns).id_ns.mssrl))
                        << (*ns).lbaf.ds
                {
                    return Err(LIMIT);
                }
                // Byte ranges form one continuous output stream. A descriptor
                // boundary falls anywhere, inside a destination logical block
                // too.
                let base = bounds(ns, start, 0)? as u64;
                let offset =
                    i64::try_from(base.checked_add(total).ok_or(ADDRESS)?)
                        .map_err(|_| ADDRESS)?;
                (length, data, offset, 0, 0, ns)
            };
            total = total.checked_add(length).ok_or(LIMIT)?;
            if total > MAX_BYTES as u64 {
                return Err(LIMIT);
            }
            ranges.push(Range {
                namespace: block_ns,
                data,
                offset,
                length: length as usize,
                lba,
                blocks,
            });
            if !names.contains(&peer) {
                names.push(peer);
            }
        }
        if to_memory {
            if total != expected {
                return Err(INVALID_FIELD);
            }
        } else {
            let block = 1_u64 << (*ns).lbaf.ds;
            if total % block != 0 {
                return Err(INVALID_FIELD);
            }
            if total / block > u64::from(u32::from_le((*ns).id_ns.mcl)) {
                return Err(LIMIT);
            }
            bounds(ns, start, total / block)?;
        }
        let (metadata, metadata_offset) = if to_memory {
            (Vec::new(), 0)
        } else {
            destination_metadata(ns, cmd, &ranges, start, total)?
        };
        let owners =
            names.into_iter().map(|peer| Owner::acquire(peer)).collect();
        Ok(State {
            ranges,
            _owners: owners,
            index: 0,
            to_memory,
            flags: if !to_memory && dw12 & (1 << 30) != 0 {
                0x10
            } else {
                0
            },
            canceled: false,
            metadata,
            metadata_offset,
            metadata_pending: false,
        })
    }
}

pub(crate) unsafe fn start(
    n: *mut NvmeCtrl,
    ns: *mut NvmeNamespace,
    req: *mut NvmeRequest,
    to_memory: bool,
) -> u16 {
    // SAFETY: Dispatch has selected the byte/block copy formats. Preparation
    // owns every namespace before the first asynchronous request is issued.
    unsafe {
        let state = match prepare(n, ns, req, to_memory) {
            Ok(state) => state,
            Err(status) => return status,
        };
        let io = ffi::qemu_aio_get(
            &COPY_INFO,
            ptr::null_mut(),
            Some(nvme_misc_cb_native),
            req.cast(),
        )
        .cast::<CopyIo>();
        (*io).child = ptr::null_mut();
        (*io).controller = n;
        (*io).req = req;
        (*io).state = Box::into_raw(Box::new(state));
        GATES.lock().unwrap().push(Gate {
            controller: n as usize,
            io: io as usize,
            pending: Vec::new(),
        });
        ffi::qemu_iovec_init(ptr::addr_of_mut!((*io).iov), 1);
        (*req).aiocb = io.cast();
        trace(req, c"acquired", (*(*io).state)._owners.len());
        issue(io);
        0xffff
    }
}
