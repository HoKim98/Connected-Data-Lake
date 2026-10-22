// SPDX-License-Identifier: GPL-2.0-or-later
//! Controller-local notice delivery and reachability changes.
//!
//! QEMU serializes these callbacks under its device context. The native AER
//! request array and Notice mask remain shared with the other event types.

use crate::{ffi, NAMESPACES};
use ffi::{NvmeCtrl, NvmeNamespace};
use std::{ffi::c_void, ptr, sync::Mutex};

const NOTICE: u8 = 1 << 2;
const NAMESPACE: u32 = 1 << 8;
const ASSOCIATION: u32 = 1 << 17;
const GROUP: u32 = 1 << 18;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Notice {
    info: u8,
    log: u8,
}

struct Controller {
    address: usize,
    association_changes: u64,
    pending: Vec<Notice>,
    reported: Option<Notice>,
}

static CONTROLLERS: Mutex<Vec<Controller>> = Mutex::new(Vec::new());

fn state(states: &mut Vec<Controller>, n: *mut NvmeCtrl) -> &mut Controller {
    let index = states
        .iter()
        .position(|s| s.address == n as usize)
        .unwrap_or_else(|| {
            states.push(Controller {
                address: n as usize,
                association_changes: 0,
                pending: Vec::new(),
                reported: None,
            });
            states.len() - 1
        });
    &mut states[index]
}

pub(crate) fn association_count(n: *mut NvmeCtrl) -> u64 {
    CONTROLLERS
        .lock()
        .unwrap()
        .iter()
        .find(|s| s.address == n as usize)
        .map_or(0, |s| s.association_changes)
}

extern "C" {
    fn nvme_process_aers_native(opaque: *mut c_void);
}

pub(crate) unsafe fn supported(n: *mut NvmeCtrl) -> bool {
    // SAFETY: Namespace arrays are stable under the device context.
    unsafe {
        let cap = ptr::addr_of!((*n).id_ctrl).cast::<u8>().add(134).read();
        cap & 1 != 0
            || crate::nvme_sigbpf_present(n)
            || (!(*n).subsys.is_null()
                && (1..=NAMESPACES).any(|id| {
                    let ns = (*(*n).subsys).namespaces[id];
                    !ns.is_null() && !(*ns).sigbpf.is_null()
                }))
    }
}

pub(crate) unsafe fn single_member(
    n: *mut NvmeCtrl,
    ns: *mut NvmeNamespace,
) -> bool {
    unsafe {
        (1..=NAMESPACES)
            .filter(|&id| {
                let peer = (*n).namespaces[id];
                !peer.is_null() && (*peer).sigbpf_group == (*ns).sigbpf_group
            })
            .count()
            == 1
    }
}

pub(crate) unsafe fn topology(n: *mut NvmeCtrl, association: bool) {
    unsafe {
        if association {
            let mut states = CONTROLLERS.lock().unwrap();
            let controller = state(&mut states, n);
            controller.association_changes =
                controller.association_changes.wrapping_add(1);
        }
        if !(*n).qs_created || !supported(n) {
            return;
        }
        let enabled = (*n).features.async_config;
        // Base 2.4 Figure 155 gives the namespace notice precedence for the
        // same attach/detach operation. Its native producer runs separately.
        if enabled & NAMESPACE != 0 {
            return;
        }
        if enabled & GROUP != 0 {
            enqueue(n, 7, 0x1a);
        }
        if association && enabled & ASSOCIATION != 0 {
            enqueue(n, 8, 0x1b);
        }
    }
}

pub(crate) unsafe fn enqueue(n: *mut NvmeCtrl, info: u8, log: u8) {
    unsafe {
        if info == 0 && (*n).features.async_config & NAMESPACE == 0 {
            return;
        }
        let event = Notice { info, log };
        {
            let mut states = CONTROLLERS.lock().unwrap();
            let state = state(&mut states, n);
            if state.reported == Some(event)
                || state.pending.contains(&event)
                || (*n).aer_queued as u32 >= (*n).params.aer_max_queued
            {
                return;
            }
            state.pending.push(event);
            (*n).aer_queued += 1;
        }
        nvme_process_aers(n.cast());
    }
}

/// A successful RAE=0 read consumes this log's pending and reported notice.
pub(crate) unsafe fn clear(n: *mut NvmeCtrl, log: u8) {
    unsafe {
        {
            let mut states = CONTROLLERS.lock().unwrap();
            if let Some(state) =
                states.iter_mut().find(|s| s.address == n as usize)
            {
                let old = state.pending.len();
                state.pending.retain(|event| event.log != log);
                (*n).aer_queued -= (old - state.pending.len()) as i32;
                if state.reported.is_some_and(|event| event.log == log) {
                    state.reported = None;
                    (*n).aer_mask &= !NOTICE;
                }
            }
        }
        nvme_process_aers(n.cast());
    }
}

pub(crate) unsafe fn reset(n: *mut NvmeCtrl) {
    unsafe {
        let mut states = CONTROLLERS.lock().unwrap();
        if let Some(index) = states.iter().position(|s| s.address == n as usize)
        {
            let state = states.swap_remove(index);
            (*n).aer_queued -= state.pending.len() as i32;
        }
        (*n).aer_mask &= !NOTICE;
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_process_aers(opaque: *mut c_void) {
    // SAFETY: Native producers own each AER until this function removes it
    // from their bounded outstanding array. Release the Rust lock before
    // handing the request back to the native completion path.
    unsafe {
        nvme_process_aers_native(opaque);
        let n = opaque.cast::<NvmeCtrl>();
        if (*n).outstanding_aers == 0 || (*n).aer_mask & NOTICE != 0 {
            return;
        }
        let event = {
            let mut states = CONTROLLERS.lock().unwrap();
            let Some(state) =
                states.iter_mut().find(|s| s.address == n as usize)
            else {
                return;
            };
            if state.pending.is_empty() {
                return;
            }
            let event = state.pending.remove(0);
            state.reported = Some(event);
            event
        };
        (*n).aer_queued -= 1;
        (*n).aer_mask |= NOTICE;
        (*n).outstanding_aers -= 1;
        let req = *(*n).aer_reqs.add((*n).outstanding_aers as usize);
        let result =
            2 | (u64::from(event.info) << 8) | (u64::from(event.log) << 16);
        ptr::write_unaligned(
            ptr::addr_of_mut!((*req).cqe).cast::<u64>(),
            result.to_le(),
        );
        (*req).status = 0;
        crate::sanitize::nvme_enqueue_req_completion(
            ptr::addr_of_mut!((*n).admin_cq),
            req,
        );
    }
}
