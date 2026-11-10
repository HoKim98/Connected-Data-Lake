// SPDX-License-Identifier: GPL-2.0-or-later
//! Controller-wide submission arbitration in QEMU's serialized device
//! context.

use std::{ffi::c_void, ptr, sync::Mutex};

use crate::{INVALID_FIELD, dispatch, ffi};
use ffi::{NvmeAtomic, NvmeCmd, NvmeCtrl, NvmeRequest, NvmeSQueue};

extern "C" {
    #[allow(dead_code)]
    fn nvme_process_sq_native(opaque: *mut c_void);
    fn nvme_init_ctrl_native(n: *mut NvmeCtrl, pci: *mut ffi::PCIDevice);
    fn nvme_create_sq_native(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16;
    fn nvme_free_sq_native(sq: *mut NvmeSQueue, n: *mut NvmeCtrl);
    fn nvme_addr_read(
        n: *mut NvmeCtrl,
        addr: u64,
        buf: *mut c_void,
        size: i32,
    ) -> i32;
    fn nvme_get_atomic(n: *mut NvmeCtrl, cmd: *mut NvmeCmd) -> *mut NvmeAtomic;
    fn nvme_atomic_write_check(
        n: *mut NvmeCtrl,
        cmd: *mut NvmeCmd,
        atomic: *mut NvmeAtomic,
    ) -> i32;
    fn nvme_update_sq_tail(sq: *mut NvmeSQueue);
    fn nvme_update_sq_eventidx(sq: *const NvmeSQueue);
    fn nvme_req_clear(req: *mut NvmeRequest);
}

// Retain the upstream controller's default unlimited burst and unit
// weights.
const DEFAULT: u32 = 7;
const QUANTUM: usize = 1024;

#[derive(Copy, Clone)]
struct Queue {
    address: usize,
    id: u16,
    priority: u8,
}

#[derive(Copy, Clone, Default)]
struct Grant {
    address: usize,
    remaining: u32,
}

#[derive(Copy, Clone)]
struct Choice {
    queue: Queue,
    class: usize,
    epoch: u64,
}

struct Controller {
    address: usize,
    config: u32,
    weighted: bool,
    running: bool,
    epoch: u64,
    queues: Vec<Queue>,
    cursor: [u16; 5],
    grants: [Grant; 5],
    credits: [u32; 3],
    migration: usize,
}

impl Drop for Controller {
    fn drop(&mut self) {
        // SAFETY: Reset/exit removes this owner while QEMU holds BQL.
        unsafe {
            let mut reason = self.migration as *mut ffi::Error;
            ffi::migrate_del_blocker(&mut reason);
        }
    }
}

static CONTROLLERS: Mutex<Vec<Controller>> = Mutex::new(Vec::new());

impl Controller {
    fn replenish(&mut self) {
        self.credits = [
            (self.config >> 24) + 1,
            ((self.config >> 16) & 255) + 1,
            ((self.config >> 8) & 255) + 1,
        ];
    }

    fn burst(&self) -> u32 {
        if self.config & 7 == 7 {
            u32::MAX
        } else {
            1 << (self.config & 7)
        }
    }

    fn choose(
        &mut self,
        ready: &[Queue],
        class: usize,
        limit: u32,
    ) -> Option<Choice> {
        let belongs = |q: &&Queue| match class {
            0 => true,
            1..=4 => q.id != 0 && usize::from(q.priority) + 1 == class,
            _ => false,
        };
        let grant = self.grants[class];
        let retained = ready
            .iter()
            .filter(belongs)
            .find(|q| q.address == grant.address && grant.remaining != 0);
        if retained.is_none() {
            self.grants[class] = Grant::default();
        }
        let queue = retained.or_else(|| {
            ready
                .iter()
                .filter(belongs)
                .filter(|q| q.id > self.cursor[class])
                .min_by_key(|q| q.id)
                .or_else(|| ready.iter().filter(belongs).min_by_key(|q| q.id))
        })?;
        if retained.is_none() {
            self.cursor[class] = queue.id;
            self.grants[class] = Grant {
                address: queue.address,
                remaining: self.burst().min(limit),
            };
        }
        Some(Choice {
            queue: *queue,
            class,
            epoch: self.epoch,
        })
    }

    fn pick(&mut self, ready: &[Queue]) -> Option<Choice> {
        if !self.weighted {
            return self.choose(ready, 0, u32::MAX);
        }
        if let Some(queue) = ready.iter().find(|q| q.id == 0) {
            return Some(Choice {
                queue: *queue,
                class: 5,
                epoch: self.epoch,
            });
        }
        if let Some(choice) = self.choose(ready, 1, u32::MAX) {
            return Some(choice);
        }
        for _ in 0..2 {
            for level in 0..3 {
                if self.credits[level] != 0 {
                    if let Some(choice) =
                        self.choose(ready, level + 2, self.credits[level])
                    {
                        return Some(choice);
                    }
                    self.credits[level] = 0;
                    self.grants[level + 2] = Grant::default();
                }
            }
            self.replenish();
        }
        None
    }

    fn consumed(&mut self, choice: Choice, pending: bool) {
        if choice.epoch != self.epoch || choice.class == 5 {
            return;
        }
        let grant = &mut self.grants[choice.class];
        if grant.address != choice.queue.address || grant.remaining == 0 {
            return;
        }
        grant.remaining -= 1;
        if !pending {
            *grant = Grant::default();
        }
        if choice.class >= 2 {
            self.credits[choice.class - 2] -= 1;
        }
    }
}

pub(crate) unsafe fn supported(n: *mut NvmeCtrl) -> bool {
    unsafe { (u32::from_le((*n).bar.cc) >> 11) & 7 <= 1 }
}

pub(crate) unsafe fn prepare(n: *mut NvmeCtrl) -> Result<(), ()> {
    // SAFETY: The native start operation owns the newly initialized admin
    // SQ.
    unsafe {
        close(n);
        let mut reason = ptr::null_mut();
        crate::error(&mut reason, c"NVMe arbitration credits and queue priorities belong to this controller");
        let mut error = ptr::null_mut();
        if ffi::migrate_add_blocker(&mut reason, &mut error) != 0 {
            ffi::error_free(error);
            ffi::error_free(reason);
            return Err(());
        }
        let mut owner = Controller {
            address: n as usize,
            config: DEFAULT,
            weighted: (u32::from_le((*n).bar.cc) >> 11) & 7 == 1,
            running: false,
            epoch: 0,
            queues: vec![Queue {
                address: (*(*n).sq) as usize,
                id: 0,
                priority: 0,
            }],
            cursor: [u16::MAX; 5],
            grants: [Grant::default(); 5],
            credits: [0; 3],
            migration: reason as usize,
        };
        owner.replenish();
        CONTROLLERS.lock().unwrap().push(owner);
        Ok(())
    }
}

pub(crate) unsafe fn close(n: *mut NvmeCtrl) {
    let removed = {
        let mut owners = CONTROLLERS.lock().unwrap();
        owners
            .iter()
            .position(|o| o.address == n as usize)
            .map(|index| owners.swap_remove(index))
    };
    drop(removed);
}

pub(crate) unsafe fn command(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    // SAFETY: The fixed command and result fields belong to the admin
    // request.
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let dw10 = dispatch::word(cmd, 40);
        let value = dispatch::word(cmd, 44);
        let nsid = dispatch::word(cmd, 4);
        let set = (*cmd).opcode == 9;
        let select = (dw10 >> 8) & 7;
        if (*cmd).flags != 0
            || (!set && select > 3)
            || (set && value & 0xf8 != 0)
        {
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
        if set {
            owner.config = value;
            owner.epoch = owner.epoch.wrapping_add(1);
            owner.grants = [Grant::default(); 5];
            owner.replenish();
        } else {
            (*req).cqe.result = match select {
                0 => owner.config,
                3 => 4,
                _ => DEFAULT,
            }
            .to_le();
        }
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_init_ctrl(
    n: *mut NvmeCtrl,
    pci: *mut ffi::PCIDevice,
) {
    unsafe {
        nvme_init_ctrl_native(n, pci);
        (*n).bar.cap = (u64::from_le((*n).bar.cap) | (1 << 17)).to_le();
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_create_sq(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
) -> u16 {
    unsafe {
        let dw10 = dispatch::word(ptr::addr_of!((*req).cmd), 40);
        let dw11 = dispatch::word(ptr::addr_of!((*req).cmd), 44);
        let status = nvme_create_sq_native(n, req);
        if status == 0 {
            let id = dw10 as u16;
            if let Some(owner) = CONTROLLERS
                .lock()
                .unwrap()
                .iter_mut()
                .find(|o| o.address == n as usize)
            {
                owner.queues.push(Queue {
                    address: *(*n).sq.add(usize::from(id)) as usize,
                    id,
                    priority: ((dw11 >> 1) & 3) as u8,
                });
            }
        }
        status
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_free_sq(sq: *mut NvmeSQueue, n: *mut NvmeCtrl) {
    unsafe {
        if let Some(owner) = CONTROLLERS
            .lock()
            .unwrap()
            .iter_mut()
            .find(|o| o.address == n as usize)
        {
            owner.queues.retain(|q| q.address != sq as usize);
            for grant in &mut owner.grants {
                if grant.address == sq as usize {
                    *grant = Grant::default();
                }
            }
        }
        nvme_free_sq_native(sq, n);
    }
}

unsafe fn ready(queue: Queue, blocked: &[usize]) -> bool {
    // SAFETY: Only live SQ addresses enter the owner; free_sq removes them.
    unsafe {
        let sq = queue.address as *mut NvmeSQueue;
        !blocked.contains(&queue.address)
            && (*sq).head != (*sq).tail
            && !(*sq).req_list.tqh_first.is_null()
    }
}

unsafe fn issue(n: *mut NvmeCtrl, sq: *mut NvmeSQueue) -> bool {
    // SAFETY: BQL and the controller's running guard serialize this
    // transfer. Each command moves exactly one native request from the
    // free list into the outstanding list. Native completion returns it
    // through its CQ.
    unsafe {
        if (*sq).head >= (*sq).size || (*sq).tail >= (*sq).size {
            (*n).bar.csts = 2_u32.to_le();
            return false;
        }
        let mut cmd = std::mem::zeroed::<NvmeCmd>();
        let addr = (*sq).dma_addr.checked_add(u64::from((*sq).head) << 6);
        if addr.is_none()
            || nvme_addr_read(
                n,
                addr.unwrap(),
                ptr::addr_of_mut!(cmd).cast(),
                64,
            ) != 0
        {
            (*n).bar.csts = 2_u32.to_le();
            return false;
        }
        let atomic = nvme_get_atomic(n, &mut cmd);
        let mut atomic_write = false;
        if (*sq).sqid != 0 && !atomic.is_null() {
            match nvme_atomic_write_check(n, &mut cmd, atomic) {
                0 => {
                    ffi::qemu_bh_schedule((*sq).bh);
                    return false;
                }
                1 => atomic_write = true,
                _ => (),
            }
        }
        if (*sq).sqid != 0 {
            crate::power::consume(n);
        }
        (*sq).head = ((*sq).head + 1) % (*sq).size;
        let req = (*sq).req_list.tqh_first;
        let next = (*req).entry.tqe_next;
        let previous = (*req).entry.tqe_circ.tql_prev;
        if next.is_null() {
            (*sq).req_list.tqh_circ.tql_prev = previous;
        } else {
            (*next).entry.tqe_circ.tql_prev = previous;
        }
        (*previous).tql_next = next.cast();
        (*req).entry.tqe_next = ptr::null_mut();
        let tail = (*sq).out_req_list.tqh_circ.tql_prev;
        (*req).entry.tqe_circ.tql_prev = tail;
        (*tail).tql_next = req.cast();
        (*sq).out_req_list.tqh_circ.tql_prev =
            ptr::addr_of_mut!((*req).entry.tqe_circ);
        nvme_req_clear(req);
        (*req).cqe.sq_id = (*sq).sqid.to_le();
        (*req).cqe.cid = cmd.cid;
        (*req).cmd = cmd;
        (*req).atomic_write = atomic_write;
        let cq = *(*n).cq.add(usize::from((*sq).cqid));
        let status = if (*sq).sqid == 0 {
            dispatch::nvme_admin_cmd(n, req)
        } else {
            dispatch::nvme_io_cmd(n, req)
        };
        if status != 0xffff {
            (*req).status = status;
            crate::sanitize::nvme_enqueue_req_completion(cq, req);
        }
        if (*n).dbbuf_enabled {
            nvme_update_sq_eventidx(sq);
            nvme_update_sq_tail(sq);
        }
        true
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_process_sq(opaque: *mut c_void) {
    // SAFETY: Native doorbells, eventfds and guarded BHs enter with BQL.
    // Reentrant block callbacks observe running=true. Locks are released
    // before DMA, command execution and migration callbacks.
    unsafe {
        let n = (*opaque.cast::<NvmeSQueue>()).ctrl;
        let queues = {
            let mut owners = CONTROLLERS.lock().unwrap();
            let Some(owner) =
                owners.iter_mut().find(|o| o.address == n as usize)
            else {
                return;
            };
            if owner.running {
                return;
            }
            owner.running = true;
            if (*n).dbbuf_enabled {
                owner.queues.clone()
            } else {
                Vec::new()
            }
        };
        if (*n).dbbuf_enabled {
            for queue in queues {
                nvme_update_sq_tail(queue.address as *mut NvmeSQueue);
            }
        }
        let mut blocked = Vec::new();
        let mut available = Vec::new();
        let mut issued = 0;
        while issued < QUANTUM && u32::from_le((*n).bar.csts) & 2 == 0 {
            let choice = {
                let mut owners = CONTROLLERS.lock().unwrap();
                let Some(owner) =
                    owners.iter_mut().find(|o| o.address == n as usize)
                else {
                    return;
                };
                available.clear();
                available.extend(
                    owner
                        .queues
                        .iter()
                        .copied()
                        .filter(|q| ready(*q, &blocked)),
                );
                if available.iter().any(|q| q.id != 0)
                    && !crate::power::io_ready(n)
                {
                    available.retain(|q| q.id == 0);
                }
                owner.pick(&available)
            };
            let Some(choice) = choice else {
                break;
            };
            if issue(n, choice.queue.address as *mut NvmeSQueue) {
                issued += 1;
                if let Some(owner) = CONTROLLERS
                    .lock()
                    .unwrap()
                    .iter_mut()
                    .find(|o| o.address == n as usize)
                {
                    owner.consumed(choice, ready(choice.queue, &[]));
                }
            } else {
                blocked.push(choice.queue.address);
            }
        }
        let resume = {
            let mut owners = CONTROLLERS.lock().unwrap();
            let Some(owner) =
                owners.iter_mut().find(|o| o.address == n as usize)
            else {
                return;
            };
            owner.running = false;
            if issued == QUANTUM {
                owner.queues.iter().copied().find(|q| ready(*q, &[]))
            } else {
                None
            }
        };
        if let Some(queue) = resume {
            ffi::qemu_bh_schedule((*(queue.address as *mut NvmeSQueue)).bh);
        }
    }
}
