// SPDX-License-Identifier: GPL-2.0-or-later
//! Per-vector completion aggregation with controller-owned virtual timers.

use std::{ffi::c_void, ptr, sync::Mutex};

use crate::{dispatch, ffi, INVALID_FIELD};
use ffi::{NvmeCQueue, NvmeCtrl, NvmeRequest};

extern "C" {
    fn nvme_irq_assert_native(n: *mut NvmeCtrl, cq: *mut NvmeCQueue);
    fn nvme_irq_deassert_native(n: *mut NvmeCtrl, cq: *mut NvmeCQueue);
    fn nvme_free_cq_native(cq: *mut NvmeCQueue, n: *mut NvmeCtrl);
}

struct Queue {
    address: usize,
    tail: u32,
    pending: u32,
    error: bool,
}

struct Vector {
    number: u32,
    disabled: bool,
    deadline: i64,
}

struct Controller {
    address: usize,
    config: u16,
    queues: Vec<Queue>,
    vectors: Vec<Vector>,
    timer: usize,
    migration: usize,
}

impl Drop for Controller {
    fn drop(&mut self) {
        // SAFETY: BQL serializes timer dispatch, queue teardown and this
        // owner. The callback only holds the controller address
        // until timer removal.
        unsafe {
            let timer = self.timer as *mut ffi::QEMUTimer;
            ffi::timer_del(timer);
            drop(Box::from_raw(timer));
            let mut reason = self.migration as *mut ffi::Error;
            ffi::migrate_del_blocker(&mut reason);
        }
    }
}

static CONTROLLERS: Mutex<Vec<Controller>> = Mutex::new(Vec::new());

impl Controller {
    unsafe fn new(n: *mut NvmeCtrl) -> Result<Self, u16> {
        // SAFETY: Native queue slots and the admin queue are live under
        // BQL.
        unsafe {
            let mut reason = ptr::null_mut();
            crate::error(&mut reason, c"NVMe interrupt aggregation state belongs to this controller");
            let mut error = ptr::null_mut();
            if ffi::migrate_add_blocker(&mut reason, &mut error) != 0 {
                ffi::error_free(error);
                ffi::error_free(reason);
                return Err(6);
            }
            let timer = Box::into_raw(Box::new(std::mem::zeroed::<
                ffi::QEMUTimer,
            >()));
            ffi::timer_init_full(
                timer,
                ptr::null_mut(),
                1,
                1,
                0,
                Some(expire),
                n.cast(),
            );
            let mut owner = Self {
                address: n as usize,
                config: 0,
                queues: Vec::new(),
                vectors: Vec::new(),
                timer: timer as usize,
                migration: reason as usize,
            };
            for id in 1..=(*n).conf_ioqpairs as usize {
                let cq = *(*n).cq.add(id);
                if !cq.is_null() {
                    owner.queue(cq);
                }
            }
            Ok(owner)
        }
    }

    unsafe fn queue(&mut self, cq: *mut NvmeCQueue) -> usize {
        if let Some(index) =
            self.queues.iter().position(|q| q.address == cq as usize)
        {
            return index;
        }
        // SAFETY: Only live queues enter this registry; free_cq removes
        // them.
        unsafe {
            self.queues.push(Queue {
                address: cq as usize,
                tail: (*cq).tail,
                pending: 0,
                error: false,
            });
        }
        self.queues.len() - 1
    }

    unsafe fn vector(&mut self, n: *mut NvmeCtrl, number: u32) -> usize {
        if let Some(index) =
            self.vectors.iter().position(|v| v.number == number)
        {
            return index;
        }
        unsafe {
            self.vectors.push(Vector {
                number,
                disabled: number == (*n).admin_cq.vector,
                deadline: 0,
            });
        }
        self.vectors.len() - 1
    }

    unsafe fn pending(&self, number: u32) -> u64 {
        self.queues
            .iter()
            .filter(|q| unsafe {
                (*(q.address as *const NvmeCQueue)).vector == number
            })
            .map(|q| u64::from(q.pending))
            .sum()
    }

    unsafe fn clear(&mut self, number: u32) {
        for queue in &mut self.queues {
            unsafe {
                if (*(queue.address as *const NvmeCQueue)).vector == number
                {
                    queue.pending = 0;
                    queue.error = false;
                }
            }
        }
        for vector in &mut self.vectors {
            if vector.number == number {
                vector.deadline = 0;
            }
        }
    }

    unsafe fn schedule(&mut self) {
        unsafe {
            if let Some(deadline) = self
                .vectors
                .iter()
                .filter_map(|v| (v.deadline != 0).then_some(v.deadline))
                .min()
            {
                ffi::timer_mod_ns(self.timer as *mut _, deadline);
            } else {
                ffi::timer_del(self.timer as *mut _);
            }
        }
    }

    unsafe fn ready(&self, number: u32) -> Option<*mut NvmeCQueue> {
        self.queues.iter().find_map(|queue| unsafe {
            let cq = queue.address as *mut NvmeCQueue;
            ((*cq).vector == number
                && (*cq).irq_enabled != 0
                && (*cq).head != (*cq).tail)
                .then_some(cq)
        })
    }
}

unsafe extern "C" fn expire(opaque: *mut c_void) {
    // SAFETY: QEMU runs this virtual timer under BQL. Reset/exit removes it
    // before freeing the controller, and queue deletion removes its
    // pointers.
    unsafe {
        let n = opaque.cast::<NvmeCtrl>();
        let mut owners = CONTROLLERS.lock().unwrap();
        let Some(owner) =
            owners.iter_mut().find(|o| o.address == n as usize)
        else {
            return;
        };
        let now = ffi::qemu_clock_get_ns(1);
        let due: Vec<_> = owner
            .vectors
            .iter()
            .filter(|v| v.deadline != 0 && v.deadline <= now)
            .map(|v| v.number)
            .collect();
        let mut signal = Vec::new();
        for number in due {
            if let Some(cq) = owner.ready(number) {
                signal.push(cq);
            }
            owner.clear(number);
        }
        owner.schedule();
        drop(owners);
        for cq in signal {
            nvme_irq_assert_native(n, cq);
        }
    }
}

pub(crate) unsafe fn command(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
) -> u16 {
    // SAFETY: Fixed command fields and queue arrays are owned by this
    // request.
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let dw10 = dispatch::word(cmd, 40);
        let dw11 = dispatch::word(cmd, 44);
        let nsid = dispatch::word(cmd, 4);
        let fid = dw10 as u8;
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
        if !set && select == 3 {
            (*req).cqe.result = 4_u32.to_le();
            return 0;
        }
        let number = dw11 & 0xffff;
        if fid == 9 {
            if number > u32::from((*n).conf_ioqpairs) {
                return INVALID_FIELD;
            }
            if set
                && ((dw11 & 0xfffe0000) != 0
                    || !(1..=(*n).conf_ioqpairs as usize).any(|id| {
                        let cq = *(*n).cq.add(id);
                        !cq.is_null() && (*cq).vector == number
                    }))
            {
                return INVALID_FIELD;
            }
        } else if set && dw11 >> 16 != 0 {
            return INVALID_FIELD;
        }
        let mut owners = CONTROLLERS.lock().unwrap();
        let index = owners.iter().position(|o| o.address == n as usize);
        if !set {
            let mut result = if fid == 9 {
                number | (u32::from(number == (*n).admin_cq.vector) << 16)
            } else {
                0
            };
            if select == 0 {
                if let Some(index) = index {
                    let owner = &owners[index];
                    result = if fid == 8 {
                        u32::from(owner.config)
                    } else {
                        number
                            | (u32::from(
                                owner
                                    .vectors
                                    .iter()
                                    .find(|v| v.number == number)
                                    .map_or(
                                        number == (*n).admin_cq.vector,
                                        |v| v.disabled,
                                    ),
                            ) << 16)
                    };
                }
            }
            (*req).cqe.result = result.to_le();
            return 0;
        }
        let index = match index {
            Some(index) => index,
            None => match Controller::new(n) {
                Ok(owner) => {
                    owners.push(owner);
                    owners.len() - 1
                }
                Err(status) => return status,
            },
        };
        let owner = &mut owners[index];
        // Deliver each old interval before applying new thresholds or
        // vector policy; completed CQ entries remain owned by their
        // original queues.
        let affected: Vec<_> = owner
            .vectors
            .iter()
            .filter(|v| fid == 8 || v.number == number)
            .map(|v| v.number)
            .collect();
        let mut signal = Vec::new();
        for vector in affected {
            if owner.pending(vector) != 0 {
                if let Some(cq) = owner.ready(vector) {
                    signal.push(cq);
                }
            }
            owner.clear(vector);
        }
        if fid == 8 {
            owner.config = dw11 as u16;
        } else {
            let index = owner.vector(n, number);
            owner.vectors[index].disabled = dw11 & (1 << 16) != 0;
        }
        owner.schedule();
        drop(owners);
        for cq in signal {
            nvme_irq_assert_native(n, cq);
        }
        0
    }
}

pub(crate) unsafe fn completion(
    cq: *mut NvmeCQueue,
    req: *mut NvmeRequest,
) {
    unsafe {
        let n = (*cq).ctrl;
        if (*cq).cqid == 0 {
            return;
        }
        let mut owners = CONTROLLERS.lock().unwrap();
        if let Some(owner) =
            owners.iter_mut().find(|o| o.address == n as usize)
        {
            let index = owner.queue(cq);
            owner.queues[index].error |= (*req).status != 0;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_irq_assert(
    n: *mut NvmeCtrl,
    cq: *mut NvmeCQueue,
) {
    unsafe {
        if (*cq).cqid == 0 || (*cq).irq_enabled == 0 {
            nvme_irq_assert_native(n, cq);
            return;
        }
        let mut owners = CONTROLLERS.lock().unwrap();
        let Some(owner) =
            owners.iter_mut().find(|o| o.address == n as usize)
        else {
            drop(owners);
            nvme_irq_assert_native(n, cq);
            return;
        };
        let index = owner.queue(cq);
        let queue = &mut owner.queues[index];
        let posted = ((*cq).tail + (*cq).size - queue.tail) % (*cq).size;
        queue.tail = (*cq).tail;
        queue.pending = queue.pending.saturating_add(posted);
        let error = queue.error;
        let number = (*cq).vector;
        let vector = owner.vector(n, number);
        let threshold = owner.config & 255;
        let time = owner.config >> 8;
        let immediate = threshold == 0
            || time == 0
            || owner.vectors[vector].disabled
            || error
            || owner.pending(number) > u64::from(threshold);
        if immediate {
            owner.clear(number);
        } else if posted != 0 && owner.vectors[vector].deadline == 0 {
            owner.vectors[vector].deadline = ffi::qemu_clock_get_ns(1)
                .saturating_add(i64::from(time) * 100_000);
        }
        owner.schedule();
        drop(owners);
        if immediate {
            nvme_irq_assert_native(n, cq);
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_irq_deassert(
    n: *mut NvmeCtrl,
    cq: *mut NvmeCQueue,
) {
    unsafe {
        let mut owners = CONTROLLERS.lock().unwrap();
        if let Some(owner) =
            owners.iter_mut().find(|o| o.address == n as usize)
        {
            if (*cq).head == (*cq).tail {
                if let Some(queue) = owner
                    .queues
                    .iter_mut()
                    .find(|q| q.address == cq as usize)
                {
                    queue.pending = 0;
                    queue.error = false;
                }
                if owner.pending((*cq).vector) == 0 {
                    owner.clear((*cq).vector);
                }
                owner.schedule();
            }
        }
        drop(owners);
        nvme_irq_deassert_native(n, cq);
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_free_cq(
    cq: *mut NvmeCQueue,
    n: *mut NvmeCtrl,
) {
    unsafe {
        let mut owners = CONTROLLERS.lock().unwrap();
        if let Some(owner) =
            owners.iter_mut().find(|o| o.address == n as usize)
        {
            owner.queues.retain(|q| q.address != cq as usize);
            if owner.pending((*cq).vector) == 0 {
                owner.clear((*cq).vector);
            }
            owner.schedule();
        }
        drop(owners);
        nvme_free_cq_native(cq, n);
    }
}

pub(crate) unsafe fn close(n: *mut NvmeCtrl) {
    CONTROLLERS
        .lock()
        .unwrap()
        .retain(|owner| owner.address != n as usize);
}
