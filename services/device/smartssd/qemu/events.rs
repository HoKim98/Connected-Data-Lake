// SPDX-License-Identifier: GPL-2.0-or-later
//! Controller-local notice delivery and reachability changes.
//!
//! QEMU serializes these callbacks under its device context. The native AER
//! request array and Notice mask remain shared with the other event types.

use std::{ffi::c_void, ptr, sync::Mutex};

use crate::{ffi, NAMESPACES};
use ffi::{NvmeCtrl, NvmeNamespace};

const NOTICE: u8 = 1 << 2;
const NAMESPACE: u32 = 1 << 8;
const ASSOCIATION: u32 = 1 << 17;
const GROUP: u32 = 1 << 18;

#[derive(Copy, Clone, PartialEq, Eq)]
struct Notice {
    kind: u8,
    info: u8,
    log: u8,
    parameter: u32,
}

struct Controller {
    address: usize,
    association_changes: u64,
    pending: Vec<Notice>,
    reported: Vec<Notice>,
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
                reported: Vec::new(),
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
        push(
            n,
            Notice {
                kind: 2,
                info,
                log,
                parameter: 0,
            },
        );
    }
}

pub(crate) unsafe fn sanitize(n: *mut NvmeCtrl, nsid: u32) {
    unsafe {
        push(
            n,
            Notice {
                kind: 6,
                info: 1,
                log: 0x81,
                parameter: nsid,
            },
        );
    }
}

unsafe fn push(n: *mut NvmeCtrl, event: Notice) {
    unsafe {
        {
            let mut states = CONTROLLERS.lock().unwrap();
            let state = state(&mut states, n);
            if state.reported.contains(&event)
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
        clear_target(n, log, None);
    }
}

pub(crate) unsafe fn clear_sanitize(n: *mut NvmeCtrl, nsid: u32) {
    unsafe {
        clear_target(n, 0x81, Some(nsid));
    }
}

unsafe fn clear_target(n: *mut NvmeCtrl, log: u8, parameter: Option<u32>) {
    unsafe {
        {
            let mut states = CONTROLLERS.lock().unwrap();
            if let Some(state) =
                states.iter_mut().find(|s| s.address == n as usize)
            {
                let old = state.pending.len();
                let matching = |event: &Notice| {
                    event.log == log
                        && parameter.is_none_or(|p| p == event.parameter)
                };
                state.pending.retain(|event| !matching(event));
                (*n).aer_queued -= (old - state.pending.len()) as i32;
                state.reported.retain(|event| {
                    if matching(event) {
                        (*n).aer_mask &= !(1 << event.kind);
                        false
                    } else {
                        true
                    }
                });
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
        (*n).aer_mask &= !(NOTICE | (1 << 6));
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
        if (*n).outstanding_aers == 0 {
            return;
        }
        let event = {
            let mut states = CONTROLLERS.lock().unwrap();
            let Some(state) =
                states.iter_mut().find(|s| s.address == n as usize)
            else {
                return;
            };
            let Some(index) = state
                .pending
                .iter()
                .position(|event| (*n).aer_mask & (1 << event.kind) == 0)
            else {
                return;
            };
            let event = state.pending.remove(index);
            state.reported.push(event);
            event
        };
        (*n).aer_queued -= 1;
        (*n).aer_mask |= 1 << event.kind;
        (*n).outstanding_aers -= 1;
        let req = *(*n).aer_reqs.add((*n).outstanding_aers as usize);
        let result = u64::from(event.kind)
            | (u64::from(event.info) << 8)
            | (u64::from(event.log) << 16)
            | (u64::from(event.parameter) << 32);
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
