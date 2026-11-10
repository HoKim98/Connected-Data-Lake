// SPDX-License-Identifier: GPL-2.0-or-later
//! NVMe power-state transitions and I/O admission in the virtual
//! controller.

use std::{
    collections::VecDeque,
    ffi::c_void,
    fs, mem, ptr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};

use crate::{dispatch, ffi, INVALID_FIELD};
use ffi::{BlockAIOCB, NvmeCtrl, NvmeRequest};

#[repr(C)]
struct TransitionIo {
    common: BlockAIOCB,
    controller: *mut NvmeCtrl,
    request: *mut NvmeRequest,
}

static INFO: ffi::AIOCBInfo = ffi::AIOCBInfo {
    cancel_async: Some(cancel),
    aiocb_size: mem::size_of::<TransitionIo>(),
};

struct Transition {
    value: u8,
    io: usize,
    deadline: Option<i64>,
}

// Host-configured virtual work energy, in femtojoules. Each admitted I/O
// consumes one quantum. The power descriptor supplies the replenishment
// rate; the one-quantum capacity bounds idle accumulation. This model
// controls virtual admission rather than measuring host electrical power.
struct Budget {
    quantum: u128,
    credit: u128,
    updated: i64,
    waiting: bool,
}

struct Controller {
    address: usize,
    states: Vec<[u8; 32]>,
    value: u8,
    operational: u8,
    pending: VecDeque<Transition>,
    gated: bool,
    timer: usize,
    migration: usize,
    budget: Option<Budget>,
}

static CONTROLLERS: Mutex<Vec<Controller>> = Mutex::new(Vec::new());
static GATED: AtomicUsize = AtomicUsize::new(0);
static BUDGETED: AtomicUsize = AtomicUsize::new(0);

fn microwatts(state: &[u8; 32]) -> u64 {
    let maximum = u64::from(u16::from_le_bytes([state[0], state[1]]));
    maximum * if state[3] & 1 == 0 { 10_000 } else { 100 }
}

impl Controller {
    fn nonoperational(&self) -> bool {
        self.states[usize::from(self.value & 31)][3] & 2 != 0
    }

    fn gate(&mut self) {
        let gated = self.nonoperational()
            || !self.pending.is_empty()
            || self.budget.as_ref().is_some_and(|b| b.credit < b.quantum);
        if gated != self.gated {
            self.gated = gated;
            if gated {
                GATED.fetch_add(1, Ordering::Release);
            } else {
                GATED.fetch_sub(1, Ordering::Release);
            }
        }
    }

    fn accrue(&mut self, now: i64) {
        let rate = if self.nonoperational() {
            0
        } else {
            microwatts(&self.states[usize::from(self.value & 31)])
        };
        if let Some(budget) = &mut self.budget {
            let elapsed = now.saturating_sub(budget.updated).max(0) as u128;
            budget.credit = (budget.credit + elapsed * u128::from(rate))
                .min(budget.quantum);
            budget.updated = now;
        }
    }

    unsafe fn schedule(&self, now: i64) {
        let mut deadline = self.pending.front().and_then(|t| t.deadline);
        if deadline.is_none() && !self.nonoperational() {
            if let Some(budget) = &self.budget {
                if budget.waiting && budget.credit < budget.quantum {
                    let rate = u128::from(microwatts(
                        &self.states[usize::from(self.value & 31)],
                    ));
                    let delay = (budget.quantum - budget.credit).div_ceil(rate);
                    deadline = Some(now.saturating_add(delay as i64));
                }
            }
        }
        unsafe {
            if let Some(deadline) = deadline {
                ffi::timer_mod_ns(self.timer as *mut _, deadline);
            } else {
                ffi::timer_del(self.timer as *mut _);
            }
        }
    }

    unsafe fn advance(&mut self, now: i64) -> Vec<usize> {
        let mut completed = Vec::new();
        let mut started = now;
        while let Some(next) = self.pending.front_mut() {
            let deadline = *next.deadline.get_or_insert_with(|| {
                if next.value & 31 == self.value & 31 {
                    return started;
                }
                let old = &self.states[usize::from(self.value & 31)];
                let new = &self.states[usize::from(next.value & 31)];
                let exit = u32::from_le_bytes(old[8..12].try_into().unwrap());
                let entry = u32::from_le_bytes(new[4..8].try_into().unwrap());
                started
                    .saturating_add((i64::from(exit) + i64::from(entry)) * 1000)
            });
            if deadline > now {
                break;
            }
            self.accrue(deadline);
            started = deadline;
            let next = self.pending.pop_front().unwrap();
            self.value = next.value;
            if !self.nonoperational() {
                self.operational = self.value & 31;
            }
            if next.io != 0 {
                completed.push(next.io);
            }
        }
        self.accrue(now);
        unsafe { self.schedule(now) };
        self.gate();
        completed
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        // SAFETY: BQL serializes timer expiry and owner removal. close()
        // retires every request while the native admin SQ/CQ still exists.
        unsafe {
            let timer = self.timer as *mut ffi::QEMUTimer;
            ffi::timer_del(timer);
            drop(Box::from_raw(timer));
            let mut reason = self.migration as *mut ffi::Error;
            ffi::migrate_del_blocker(&mut reason);
        }
        if self.gated {
            GATED.fetch_sub(1, Ordering::Release);
        }
        if self.budget.is_some() {
            BUDGETED.fetch_sub(1, Ordering::Release);
        }
    }
}

pub(crate) unsafe fn prepare(n: *mut NvmeCtrl) -> Result<(), ()> {
    // SAFETY: The controller is starting and Identify commands have yet to
    // enter. An optional host-supplied Identify page provides the guest
    // power descriptors; electrical consumption of the host remains a
    // separate physical measurement.
    unsafe {
        close(n);
        let states = if let Some(path) =
            std::env::var_os("SIGBPF_POWER_PROFILE")
        {
            let page = fs::read(path).map_err(|_| ())?;
            if page.len() != 4096 || page[263] >= 32 || page[2051] & 2 != 0 {
                return Err(());
            }
            page[2048..2048 + (usize::from(page[263]) + 1) * 32]
                .chunks_exact(32)
                .map(|state| state.try_into().unwrap())
                .collect::<Vec<_>>()
        } else {
            let count = usize::from((*n).id_ctrl.npss) + 1;
            let source = ptr::addr_of!((*n).id_ctrl.psd).cast::<u8>();
            (0..count)
                .map(|index| {
                    ptr::read_unaligned(
                        source.add(index * 32).cast::<[u8; 32]>(),
                    )
                })
                .collect()
        };
        if states.iter().any(|s| {
            s[2] != 0 || s[3] & !3 != 0 || s[12..16].iter().any(|v| *v > 31)
        }) {
            return Err(());
        }
        let budget = match std::env::var("SIGBPF_POWER_IO_NJ") {
            Err(std::env::VarError::NotPresent) => None,
            Err(_) => return Err(()),
            Ok(value) => {
                let nj = value.parse::<u64>().map_err(|_| ())?;
                let quantum = u128::from(nj) * 1_000_000;
                if nj == 0
                    || states.iter().any(|state| {
                        state[3] & 2 == 0
                            && (microwatts(state) == 0
                                || quantum
                                    .div_ceil(u128::from(microwatts(state)))
                                    > i64::MAX as u128)
                    })
                {
                    return Err(());
                }
                Some(Budget {
                    quantum,
                    credit: 0,
                    updated: ffi::qemu_clock_get_ns(1),
                    waiting: false,
                })
            }
        };
        let mut reason = ptr::null_mut();
        crate::error(
            &mut reason,
            c"NVMe power transitions belong to this controller",
        );
        let mut error = ptr::null_mut();
        if ffi::migrate_add_blocker(&mut reason, &mut error) != 0 {
            ffi::error_free(error);
            ffi::error_free(reason);
            return Err(());
        }
        let timer = Box::into_raw(Box::new(mem::zeroed::<ffi::QEMUTimer>()));
        ffi::timer_init_full(
            timer,
            ptr::null_mut(),
            1,
            1,
            0,
            Some(expire),
            n.cast(),
        );
        (*n).id_ctrl.npss = (states.len() - 1) as u8;
        let target = ptr::addr_of_mut!((*n).id_ctrl.psd).cast::<u8>();
        ptr::write_bytes(target, 0, 32 * 32);
        for (index, state) in states.iter().enumerate() {
            ptr::copy_nonoverlapping(
                state.as_ptr(),
                target.add(index * 32),
                32,
            );
        }
        let mut owner = Controller {
            address: n as usize,
            states,
            value: 0,
            operational: 0,
            pending: VecDeque::new(),
            gated: false,
            timer: timer as usize,
            migration: reason as usize,
            budget,
        };
        if owner.budget.is_some() {
            BUDGETED.fetch_add(1, Ordering::Release);
        }
        owner.gate();
        CONTROLLERS.lock().unwrap().push(owner);
        Ok(())
    }
}

unsafe fn wake(n: *mut NvmeCtrl) {
    // SAFETY: Timer dispatch and queue deletion are serialized by BQL.
    unsafe {
        for id in 1..=(*n).conf_ioqpairs as usize {
            let sq = *(*n).sq.add(id);
            if !sq.is_null() && (*sq).head != (*sq).tail {
                ffi::qemu_bh_schedule((*sq).bh);
            }
        }
    }
}

unsafe extern "C" fn complete(opaque: *mut c_void, _ret: i32) {
    unsafe {
        let req = opaque.cast::<NvmeRequest>();
        let sq = (*req).sq;
        let n = (*sq).ctrl;
        (*req).aiocb = ptr::null_mut();
        crate::sanitize::nvme_enqueue_req_completion(
            *(*n).cq.add(usize::from((*sq).cqid)),
            req,
        );
    }
}

unsafe fn finish(io: usize, status: u16) {
    unsafe {
        let io = io as *mut TransitionIo;
        if (*(*io).request).status == 0 {
            (*(*io).request).status = status;
        }
        ((*io).common.cb.unwrap())((*io).common.opaque, 0);
        ffi::qemu_aio_unref(io.cast());
    }
}

unsafe extern "C" fn expire(opaque: *mut c_void) {
    unsafe {
        let n = opaque.cast::<NvmeCtrl>();
        let completed = {
            let mut owners = CONTROLLERS.lock().unwrap();
            let Some(owner) =
                owners.iter_mut().find(|o| o.address == n as usize)
            else {
                return;
            };
            owner.advance(ffi::qemu_clock_get_ns(1))
        };
        for io in completed {
            finish(io, 0);
        }
        wake(n);
    }
}

pub(crate) unsafe fn owns(acb: *mut BlockAIOCB) -> bool {
    unsafe { ptr::eq((*acb).aiocb_info, &INFO) }
}

unsafe extern "C" fn cancel(acb: *mut BlockAIOCB) {
    unsafe {
        let n = (*acb.cast::<TransitionIo>()).controller;
        let completed = {
            let mut owners = CONTROLLERS.lock().unwrap();
            let Some(owner) =
                owners.iter_mut().find(|o| o.address == n as usize)
            else {
                return;
            };
            let Some(index) =
                owner.pending.iter().position(|job| job.io == acb as usize)
            else {
                return;
            };
            owner.pending.remove(index);
            if index == 0 {
                if let Some(next) = owner.pending.front_mut() {
                    next.deadline = None;
                }
            }
            owner.advance(ffi::qemu_clock_get_ns(1))
        };
        finish(acb as usize, 7);
        for io in completed {
            finish(io, 0);
        }
        wake(n);
    }
}

pub(crate) unsafe fn close(n: *mut NvmeCtrl) {
    let owner = {
        let mut owners = CONTROLLERS.lock().unwrap();
        owners
            .iter()
            .position(|o| o.address == n as usize)
            .map(|index| owners.swap_remove(index))
    };
    if let Some(mut owner) = owner {
        unsafe {
            ffi::timer_del(owner.timer as *mut _);
            for pending in owner.pending.drain(..) {
                if pending.io != 0 {
                    finish(pending.io, 8);
                }
            }
        }
    }
}

pub(crate) unsafe fn io_ready(n: *mut NvmeCtrl) -> bool {
    if GATED.load(Ordering::Acquire) == 0 {
        return true;
    }
    unsafe {
        let mut owners = CONTROLLERS.lock().unwrap();
        let Some(owner) = owners.iter_mut().find(|o| o.address == n as usize)
        else {
            return true;
        };
        if owner.nonoperational() && owner.pending.is_empty() {
            owner.pending.push_back(Transition {
                value: (owner.value & !31) | owner.operational,
                io: 0,
                deadline: None,
            });
            let completed = owner.advance(ffi::qemu_clock_get_ns(1));
            debug_assert!(completed.is_empty());
        }
        let now = ffi::qemu_clock_get_ns(1);
        owner.accrue(now);
        owner.gate();
        let gated = owner.gated;
        if let Some(budget) = &mut owner.budget {
            budget.waiting = gated;
        }
        owner.schedule(now);
        !owner.gated
    }
}

pub(crate) unsafe fn consume(n: *mut NvmeCtrl) {
    if BUDGETED.load(Ordering::Acquire) == 0 {
        return;
    }
    // SAFETY: The serialized SQ dispatcher calls io_ready before choosing
    // an I/O and consumes only after native atomic-write admission. Failed
    // command fetches and deferred atomic writes retain their energy.
    unsafe {
        let mut owners = CONTROLLERS.lock().unwrap();
        if let Some(owner) = owners.iter_mut().find(|o| o.address == n as usize)
        {
            owner.accrue(ffi::qemu_clock_get_ns(1));
            if let Some(budget) = &mut owner.budget {
                budget.credit = budget
                    .credit
                    .checked_sub(budget.quantum)
                    .expect("SQ admission owns a full energy quantum");
                budget.waiting = false;
            }
            owner.gate();
        }
    }
}

pub(crate) unsafe fn command(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let dw10 = dispatch::word(cmd, 40);
        let value = dispatch::word(cmd, 44);
        let nsid = dispatch::word(cmd, 4);
        let set = (*cmd).opcode == 9;
        let select = (dw10 >> 8) & 7;
        if (*cmd).flags != 0 || (!set && select > 3) {
            return INVALID_FIELD;
        }
        if set && dw10 & (1 << 31) != 0 {
            return 0x410d;
        }
        if nsid != 0 && nsid != u32::MAX {
            if nsid > u32::from_le((*n).id_ctrl.nn) {
                return 0x400b;
            }
            if set {
                return 0x410f;
            }
        }
        let mut owners = CONTROLLERS.lock().unwrap();
        let Some(owner) = owners.iter_mut().find(|o| o.address == n as usize)
        else {
            return 6;
        };
        if !set {
            (*req).cqe.result = match select {
                0 => u32::from(owner.value),
                3 => 4,
                _ => 0,
            }
            .to_le();
            return 0;
        }
        if value > 255
            || value >> 5 > 2
            || (value & 31) as usize >= owner.states.len()
        {
            return INVALID_FIELD;
        }
        let io = ffi::qemu_aio_get(
            &INFO,
            ptr::null_mut(),
            Some(complete),
            req.cast(),
        )
        .cast::<TransitionIo>();
        (*io).controller = n;
        (*io).request = req;
        (*req).aiocb = io.cast();
        owner.pending.push_back(Transition {
            value: value as u8,
            io: io as usize,
            deadline: None,
        });
        let completed = owner.advance(ffi::qemu_clock_get_ns(1));
        drop(owners);
        // Completion is queued after the request has entered QEMU's native
        // outstanding list, including transitions with zero entry/exit
        // delay.
        for io in completed {
            finish(io, 0);
        }
        0xffff
    }
}
