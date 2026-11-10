// SPDX-License-Identifier: GPL-2.0-or-later
//! Retained Computational Programs invocations with bounded device execution.
//!
//! BQL owns admission, cancellation, and completion. Workers own only their
//! endpoint invocation and retained RAM. Disjoint ranges execute concurrently;
//! overlapping accesses wait for the owning invocation to finish.

use std::{ffi::c_void, mem, ptr, sync::Mutex};

use crate::{
    copy, dispatch, ffi, Access, End, Endpoint, Mapping, Run, NAMESPACES,
};
use ffi::{BlockAIOCB, NvmeCtrl, NvmeNamespace, NvmeRequest};

extern "C" {
    fn nvme_misc_cb_native(opaque: *mut c_void, ret: i32);
}

struct Gate {
    controller: usize,
    request: usize,
    ranges: Option<Vec<Range>>,
    pending: Vec<usize>,
}

struct Range {
    namespace: u32,
    start: u64,
    end: u64,
}

impl Range {
    fn conflicts(&self, other: &Self) -> bool {
        // A shared namespace owns one linear RAM mapping. Separate namespaces
        // retain conservative ordering across possible backing aliases.
        self.namespace != other.namespace || self.start < other.end && other.start < self.end
    }
}

static GATES: Mutex<Vec<Gate>> = Mutex::new(Vec::new());

pub(crate) unsafe fn defer(
    controller: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    admin: bool,
) -> bool {
    // Compute commands obtain their retained ranges in start(). Other memory
    // commands preserve controller-wide ordering with every active worker.
    if !admin && unsafe { !(*req).ns.is_null() && (*(*req).ns).csi == 4
        && (*req).cmd.opcode == 1
        && dispatch::word(ptr::addr_of!((*req).cmd), 16) == 0 } { return false; }
    let mut gates = GATES.lock().unwrap();
    let Some(gate) = gates
        .iter_mut()
        .find(|g| g.controller == controller as usize)
    else {
        return false;
    };
    // SAFETY: BQL keeps the request live until its owner completes or cancels.
    gate.pending
        .push(unsafe { copy::pending(controller, req, admin, true) });
    true
}

pub(crate) fn forget_pending(pending: usize) {
    for gate in GATES.lock().unwrap().iter_mut() {
        gate.pending.retain(|entry| *entry != pending);
    }
}

struct Work {
    invocation: *mut c_void,
    run: Run,
    end: End,
    access: Access,
    _payload: dispatch::Payload,
    owners: Vec<copy::Owner>,
    result: u64,
    status: u16,
}

impl Drop for Work {
    fn drop(&mut self) {
        // SAFETY: The AIO completion joins the worker before this drop. The
        // namespace owner keeps the endpoint library loaded through end().
        unsafe { (self.end)(self.invocation) }
    }
}

#[repr(C)]
struct InvocationIo {
    common: BlockAIOCB,
    child: *mut BlockAIOCB,
    controller: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    work: *mut Work,
    canceled: bool,
}

static INFO: ffi::AIOCBInfo = ffi::AIOCBInfo {
    cancel_async: Some(cancel),
    aiocb_size: mem::size_of::<InvocationIo>(),
};

pub(crate) unsafe fn owns(acb: *mut BlockAIOCB) -> bool {
    // SAFETY: The caller owns a live AIOCB in QEMU's outstanding request list.
    unsafe { ptr::eq((*acb).aiocb_info, &INFO) }
}

pub(crate) unsafe fn touches(req: *mut NvmeRequest, nsid: u32) -> bool {
    unsafe {
        let acb = (*req).aiocb;
        if acb.is_null() || !owns(acb) {
            return false;
        }
        let work = (*acb.cast::<InvocationIo>()).work;
        (&(*work).owners)
            .iter()
            .any(|owner| (*owner.ns).params.nsid == nsid)
    }
}

pub(crate) unsafe fn trace(
    req: *mut NvmeRequest,
    event: &std::ffi::CStr,
    owners: usize,
) {
    // SAFETY: Each event occurs under BQL with its live NVMe request.
    unsafe {
        if dispatch::tracing() {
            ffi::qemu_log(
                c"pci_nvme_sigbpf_execution event=%s cid=%u sqid=%u status=%u owners=%llu\n".as_ptr(),
                event.as_ptr(),
                u16::from_le(ptr::read_unaligned(ptr::addr_of!((*req).cqe.cid))) as u32,
                (*(*req).sq).sqid as u32,
                (*req).status as u32,
                owners as u64,
            );
        }
    }
}

unsafe extern "C" fn run(opaque: *mut c_void) -> i32 {
    // SAFETY: The worker owns invocation and result until thread-pool
    // completion publishes them to BQL with release/acquire synchronization.
    // QEMU objects, request fields, and the gate remain on the device thread.
    unsafe {
        let work = opaque.cast::<Work>();
        let status = ((*work).run)(
            (*work).invocation,
            ptr::addr_of_mut!((*work).result),
        );
        ptr::addr_of_mut!((*work).status).write(status);
    }
    0
}

unsafe extern "C" fn cancel(acb: *mut BlockAIOCB) {
    // SAFETY: A queued worker is canceled immediately. An active worker is
    // joined by its normal callback before RAM or program owners are released.
    unsafe {
        let io = acb.cast::<InvocationIo>();
        (*io).canceled = true;
        trace((*io).req, c"cancel", (&(*(*io).work).owners).len());
        if !(*io).child.is_null() {
            ffi::blk_aio_cancel_async((*io).child);
        }
    }
}

unsafe extern "C" fn completed(opaque: *mut c_void, ret: i32) {
    // SAFETY: The child has finished or was canceled before execution. Release
    // the payload before the native callback releases the request scatter list;
    // retain namespace owners through that callback and then wake the gate.
    unsafe {
        let io = opaque.cast::<InvocationIo>();
        let req = (*io).req;
        let controller = (*io).controller;
        (*io).child = ptr::null_mut();
        let mut work = Box::from_raw((*io).work);
        if (*req).status == 0 {
            (*req).status = if (*io).canceled {
                7
            } else if ret < 0 {
                6
            } else {
                work.status
            };
        }
        if (*req).status == 0 {
            ptr::write_unaligned(
                ptr::addr_of_mut!((*req).cqe).cast::<u64>(),
                work.result.to_le(),
            );
        }
        let written: Vec<_> = work
            .owners
            .iter()
            .map(|owner| (*owner.ns).params.nsid)
            .filter(|&nsid| (work.access)(work.invocation, nsid) & 2 != 0)
            .collect();
        crate::sanitize::finish_access(controller, req, &written);
        let owners = mem::take(&mut work.owners);
        drop(work);
        (*req).aiocb = ptr::null_mut();
        trace(req, c"completed", owners.len());
        nvme_misc_cb_native(req.cast(), 0);
        drop(owners);
        trace(req, c"released", 0);
        let pending = {
            let mut gates = GATES.lock().unwrap();
            let index = gates
                .iter()
            .position(|g| g.request == req as usize)
                .unwrap();
            gates.remove(index).pending
        };
        for entry in pending {
            copy::wake(entry);
        }
        ffi::qemu_aio_unref(io.cast());
    }
}

pub(crate) unsafe fn start(
    controller: *mut NvmeCtrl,
    ns: *mut NvmeNamespace,
    req: *mut NvmeRequest,
    payload: dispatch::Payload,
) -> u16 {
    // SAFETY: Dispatch holds BQL and an attached compute namespace. Admission
    // copies range descriptors and loans its program before worker submission.
    // Every mapped SLM backend and the payload remain owned through completion.
    unsafe {
        let endpoint = (*ns).sigbpf.cast::<Endpoint>();
        let (Some(begin), Some(run_fn), Some(end), Some(access)) = (
            (*endpoint).begin,
            (*endpoint).run,
            (*endpoint).end,
            (*endpoint).access,
        ) else {
            return 6;
        };
        let mut mappings = Vec::new();
        let mut owners = vec![copy::Owner::acquire(ns)];
        for index in 1..=NAMESPACES {
            let peer = (*controller).namespaces[index];
            if peer.is_null() {
                continue;
            }
            let state = (*peer).sigbpf.cast::<Endpoint>();
            if state.is_null() || (*state).memory.is_null() {
                continue;
            }
            owners.push(copy::Owner::acquire(peer));
            mappings.push(Mapping {
                namespace: index as u32,
                group: (*peer).sigbpf_group,
                data: ffi::memory_region_get_ram_ptr((*state).memory).cast(),
                length: ffi::memory_region_size((*state).memory) as usize,
                generation: (*state).generation,
            });
        }
        let mut invocation = ptr::null_mut();
        let status = begin(
            (*endpoint).endpoint,
            ptr::addr_of!((*req).cmd).cast(),
            payload.data,
            payload.length,
            mappings.as_ptr(),
            mappings.len(),
            (*ns).sigbpf_group,
            &mut invocation,
        );
        if status != 0 {
            return status;
        }
        let ranges = if let Some(span) = (*endpoint).span.filter(|_| payload.length == 0) {
            let mut ranges = Vec::new();
            let mut complete = false;
            for index in 0..=256 {
                let (mut namespace, mut start, mut length) = (0, 0, 0);
                match span(invocation, index, &mut namespace, &mut start, &mut length) {
                    0 => { complete = true; break; }
                    1 => {
                        let Some(end) = start.checked_add(length) else { break; };
                        if length != 0 { ranges.push(Range { namespace, start, end }); }
                    }
                    _ => break,
                }
            }
            complete.then_some(ranges)
        } else { None };
        {
            let mut gates = GATES.lock().unwrap();
            if let Some(gate) = gates.iter_mut().find(|gate| {
                gate.controller == controller as usize && match (&gate.ranges, &ranges) {
                    (Some(active), Some(incoming)) => active.iter()
                        .any(|old| incoming.iter().any(|new| old.conflicts(new))),
                    _ => true,
                }
            }) {
                end(invocation);
                gate.pending.push(copy::pending(controller, req, false, true));
                return 0xffff;
            }
        }
        owners.retain(|owner| {
            owner.ns == ns
                || access(invocation, (*owner.ns).params.nsid) & 1 != 0
        });
        let namespaces: Vec<_> = owners
            .iter()
            .filter(|owner| owner.ns != ns)
            .map(|owner| (*owner.ns).params.nsid)
            .collect();
        for &nsid in &namespaces {
            let status = crate::sanitize::namespace_status(controller, nsid);
            if status != 0 {
                end(invocation);
                return status;
            }
        }
        let status =
            crate::sanitize::begin_access(controller, req, &namespaces);
        if status != 0 {
            crate::sanitize::finish_access(controller, req, &[]);
            end(invocation);
            return status;
        }
        let mut work = Box::new(Work {
            invocation,
            run: run_fn,
            end,
            access,
            _payload: payload,
            owners,
            result: 0,
            status: 6,
        });
        let device_work = (*endpoint)
            .work_limit
            .map(|limit| limit(invocation))
            .unwrap_or(u64::MAX);
        if device_work <= 4096 {
            trace(req, c"inline", work.owners.len());
            run((&mut *work as *mut Work).cast());
            let status = work.status;
            if status == 0 {
                ptr::write_unaligned(
                    ptr::addr_of_mut!((*req).cqe).cast::<u64>(),
                    work.result.to_le(),
                );
            }
            let written: Vec<_> = work
                .owners
                .iter()
                .map(|owner| (*owner.ns).params.nsid)
                .filter(|&nsid| access(invocation, nsid) & 2 != 0)
                .collect();
            crate::sanitize::finish_access(controller, req, &written);
            let owners = mem::take(&mut work.owners);
            drop(work);
            trace(req, c"completed", owners.len());
            drop(owners);
            trace(req, c"released", 0);
            return status;
        }
        let work = Box::into_raw(work);
        let io = ffi::qemu_aio_get(
            &INFO,
            ptr::null_mut(),
            Some(nvme_misc_cb_native),
            req.cast(),
        )
        .cast::<InvocationIo>();
        (*io).controller = controller;
        (*io).req = req;
        (*io).work = work;
        (*io).canceled = false;
        (*req).aiocb = io.cast();
        GATES.lock().unwrap().push(Gate {
            controller: controller as usize,
            request: req as usize,
            ranges,
            pending: Vec::new(),
        });
        trace(req, c"begin", (&(*work).owners).len());
        (*io).child = ffi::thread_pool_submit_aio(
            Some(run),
            work.cast(),
            Some(completed),
            io.cast(),
        );
        0xffff
    }
}
