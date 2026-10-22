// SPDX-License-Identifier: GPL-2.0-or-later
//! Subsystem sanitization for the file-backed NVMe and RAM-backed endpoints.
//!
//! QEMU's device context serializes this state machine. Each asynchronous job
//! retains its namespace and block owners until the final flush completes.
//! An operator-selected state directory retains command state across process
//! restarts; an interrupted operation starts again before data is accessible.

use crate::{dispatch, ffi, Endpoint, INVALID_FIELD, NAMESPACES};
use ffi::{NvmeCmd, NvmeCtrl, NvmeNamespace, NvmeRequest};
use std::{
    ffi::{c_void, CStr},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    mem,
    path::PathBuf,
    ptr,
    sync::{Mutex, OnceLock},
};

const INTERNAL: u16 = 6;
const IN_PROGRESS: u16 = 0x1d;
const FAILED: u16 = 0x1c;
const CHUNK: usize = 1024 * 1024;
const CAP: u32 = (1 << 30) | 6;
static DIRECTORY: OnceLock<Option<PathBuf>> = OnceLock::new();
static RECORDS: Mutex<Vec<Record>> = Mutex::new(Vec::new());

extern "C" {
    fn nvme_start_ctrl_native(n: *mut NvmeCtrl) -> i32;
    fn nvme_enqueue_event_native(n: *mut NvmeCtrl, kind: u8, info: u8, log: u8);
    fn nvme_clear_events_native(n: *mut NvmeCtrl, kind: u8);
    fn nvme_enqueue_req_completion_native(
        cq: *mut ffi::NvmeCQueue,
        req: *mut NvmeRequest,
    );
    fn nvme_exit_native(device: *mut ffi::PCIDevice);
}

#[derive(Clone, Copy)]
struct State {
    status: u16,
    progress: u16,
    command: u32,
    pattern: u32,
    failure: u8,
}

impl State {
    fn idle() -> Self {
        Self {
            status: 0,
            progress: u16::MAX,
            command: 0,
            pattern: 0,
            failure: 0,
        }
    }

    fn active(self) -> bool {
        self.status & 7 == 2
    }

    fn bytes(self) -> [u8; 24] {
        let mut bytes = [0; 24];
        bytes[..8].copy_from_slice(b"SIGBSAN1");
        bytes[8..10].copy_from_slice(&self.status.to_le_bytes());
        bytes[10..12].copy_from_slice(&self.progress.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.command.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.pattern.to_le_bytes());
        bytes[20] = self.failure;
        bytes
    }

    fn load(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() != 24 || &bytes[..8] != b"SIGBSAN1" || bytes[20] > 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sanitize state",
            ));
        }
        let state = Self {
            status: u16::from_le_bytes(bytes[8..10].try_into().unwrap()),
            progress: u16::from_le_bytes(bytes[10..12].try_into().unwrap()),
            command: u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
            pattern: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            failure: bytes[20],
        };
        if state.status & 7 > 3
            || state.active() && !matches!(state.command & 7, 2 | 3)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sanitize action",
            ));
        }
        Ok(state)
    }
}

struct Record {
    key: usize,
    path: PathBuf,
    state: State,
    controllers: Vec<usize>,
    job: usize,
    writers: Vec<usize>,
    restore_erased: bool,
}

impl Record {
    fn save(&self, state: State) -> io::Result<()> {
        let temporary = self.path.with_extension("pending");
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temporary)?;
        file.write_all(&state.bytes())?;
        file.sync_all()?;
        fs::rename(temporary, &self.path)?;
        File::open(self.path.parent().unwrap())?.sync_all()
    }
}

unsafe fn key(n: *mut NvmeCtrl) -> usize {
    unsafe {
        if (*n).subsys.is_null() {
            n as usize
        } else {
            (*n).subsys as usize
        }
    }
}

unsafe fn controllers(n: *mut NvmeCtrl) -> Vec<*mut NvmeCtrl> {
    unsafe {
        if (*n).subsys.is_null() {
            return vec![n];
        }
        (*(*n).subsys)
            .ctrls
            .iter()
            .copied()
            .filter(|n| !n.is_null() && *n as usize != 0xffff)
            .collect()
    }
}

unsafe fn namespaces(n: *mut NvmeCtrl) -> Vec<*mut NvmeNamespace> {
    unsafe {
        let slots = if (*n).subsys.is_null() {
            &(*n).namespaces
        } else {
            &(*(*n).subsys).namespaces
        };
        slots[1..=NAMESPACES]
            .iter()
            .copied()
            .filter(|ns| !ns.is_null())
            .collect()
    }
}

/// The capability requires an owned durable state directory and supported
/// namespace media. PMR and zoned namespaces keep their native capabilities.
pub(crate) unsafe fn prepare(n: *mut NvmeCtrl) -> bool {
    unsafe {
        let directory = DIRECTORY.get_or_init(|| {
            std::env::var_os("SIGBPF_SANITIZE_STATE_DIR").map(PathBuf::from)
        });
        let Some(directory) = directory else {
            return false;
        };
        if controllers(n).iter().any(|c| !(*(*c)).pmr.dev.is_null())
            || namespaces(n)
                .iter()
                .any(|ns| !matches!((*(*ns)).csi, 0 | 3 | 4))
        {
            return false;
        }
        let identity = key(n);
        let members = controllers(n)
            .into_iter()
            .map(|controller| controller as usize)
            .collect::<Vec<_>>();
        let mut records = RECORDS.lock().unwrap();
        if let Some(record) = records.iter_mut().find(|r| r.key == identity) {
            record.controllers = members;
            (*n).id_ctrl.sanicap = CAP.to_le();
            return true;
        }
        let serial = CStr::from_ptr((*n).params.serial).to_bytes();
        let name = serial
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let path = directory.join(format!("{name}.state"));
        let mut state = State::idle();
        let loaded =
            fs::create_dir_all(directory).and_then(|()| fs::read(&path));
        match loaded {
            Ok(bytes) => match State::load(&bytes) {
                Ok(value) => state = value,
                Err(_) => {
                    state.status = 3;
                    state.failure = 1;
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                state.status = 3;
                state.failure = 1;
            }
        }
        let resume = state.active();
        records.push(Record {
            key: identity,
            path,
            state,
            controllers: members,
            job: 0,
            writers: Vec::new(),
            restore_erased: false,
        });
        (*n).id_ctrl.sanicap = CAP.to_le();
        drop(records);
        if resume {
            launch(n, state, ptr::null_mut());
        }
        true
    }
}

/// Initialize the subsystem log before the controller reports readiness.
/// A peer shares the existing operation, including process-recovery work.
#[no_mangle]
pub unsafe extern "C" fn nvme_start_ctrl(n: *mut NvmeCtrl) -> i32 {
    unsafe {
        let status = nvme_start_ctrl_native(n);
        if status == 0 {
            if crate::errors::prepare(n).is_err() {
                return -1;
            }
            prepare(n);
        }
        status
    }
}

unsafe fn allowed(req: *mut NvmeRequest) -> bool {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        if (*(*req).sq).sqid != 0 {
            return (*cmd).opcode == 0;
        }
        match (*cmd).opcode {
            0 | 1 | 4 | 5 | 6 | 8 | 0x0a | 0x0c | 0x18 | 0x1d | 0x1e => true,
            9 => !matches!(dispatch::word(cmd, 40) & 255, 0x84 | 0x22),
            2 => matches!(
                dispatch::word(cmd, 40) & 255,
                1 | 2 | 4 | 0x0c | 0x0d | 0x15 | 0x25 | 0x27 | 0x81
            ),
            _ => false,
        }
    }
}

pub(crate) unsafe fn gate(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let records = RECORDS.lock().unwrap();
        let Some(record) = records.iter().find(|r| r.key == key(n)) else {
            return 0;
        };
        if !record.state.active() && record.state.failure == 0 {
            return 0;
        }
        if allowed(req) {
            return 0;
        }
        if (*(*req).sq).sqid == 0 && (*req).cmd.opcode == 0x84 {
            return 0;
        }
        if record.state.failure != 0 && (*(*req).sq).sqid != 0 {
            FAILED
        } else {
            IN_PROGRESS
        }
    }
}

pub(crate) unsafe fn command(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        if !prepare(n) {
            return 1 | (1 << 14);
        }
        let cmd = ptr::addr_of!((*req).cmd);
        let fields = dispatch::word(cmd, 40);
        let action = fields & 7;
        let mut records = RECORDS.lock().unwrap();
        let record = records.iter_mut().find(|r| r.key == key(n)).unwrap();
        if record.state.active() {
            return IN_PROGRESS;
        }
        if (*cmd).flags & 3 != 0
            || !matches!(action, 1 | 2 | 3)
            || fields & (1 << 10) != 0
        {
            return INVALID_FIELD;
        }
        if record.state.failure == 1 && (action == 1 || fields & 8 != 0) {
            return FAILED;
        }
        if action == 1 {
            let mut state = record.state;
            state.failure = 0;
            if record.save(state).is_err() {
                return INTERNAL;
            }
            record.state = state;
            return 0;
        }
        let state = State {
            status: 2,
            progress: 0,
            command: fields,
            pattern: dispatch::word(cmd, 44),
            failure: 0,
        };
        if record.save(state).is_err() {
            return INTERNAL;
        }
        record.state = state;
        record.writers.clear();
        record.restore_erased = false;
        drop(records);
        for controller in controllers(n) {
            nvme_clear_events_native(controller, 6);
        }
        launch(n, state, req);
        0
    }
}

pub(crate) unsafe fn log(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        if !prepare(n) {
            return INVALID_FIELD;
        }
        let cmd = ptr::addr_of!((*req).cmd);
        let nsid = dispatch::word(cmd, 4);
        let dw10 = dispatch::word(cmd, 40);
        let offset = u64::from(dispatch::word(cmd, 48))
            | u64::from(dispatch::word(cmd, 52)) << 32;
        if nsid != 0 && nsid != u32::MAX {
            return 0xb | (1 << 14);
        }
        if (*cmd).flags & 3 != 0
            || (*cmd).flags >> 6 != 0
            || offset & 3 != 0
            || offset >= 512
            || dispatch::word(cmd, 56) & (1 << 23) != 0
        {
            return INVALID_FIELD;
        }
        let length = ((u64::from(dispatch::word(cmd, 44) & 0xffff) << 16
            | u64::from(dw10 >> 16))
            + 1)
            * 4;
        let length = match dispatch::payload_limit(n, length) {
            Ok(n) => n,
            Err(s) => return s,
        };
        let mut page = [0; 512];
        {
            let records = RECORDS.lock().unwrap();
            let state = records.iter().find(|r| r.key == key(n)).unwrap().state;
            page[..2].copy_from_slice(&state.progress.to_le_bytes());
            page[2..4].copy_from_slice(&state.status.to_le_bytes());
            page[4..8].copy_from_slice(&state.command.to_le_bytes());
            page[8..32].fill(255);
        }
        let mut bytes = vec![0; length];
        let count = length.min(page.len() - offset as usize);
        bytes[..count]
            .copy_from_slice(&page[offset as usize..offset as usize + count]);
        let status = dispatch::to_host(n, req, &mut bytes);
        if status == 0 && dw10 & (1 << 15) == 0 {
            nvme_clear_events_native(n, 6);
        }
        status
    }
}

struct Target {
    ns: *mut NvmeNamespace,
    block: *mut ffi::BlockBackend,
    length: i64,
}

impl Drop for Target {
    fn drop(&mut self) {
        // SAFETY: Job construction retained both owners and the drain count.
        unsafe {
            ffi::blk_dec_in_flight(self.block);
            ffi::blk_unref(self.block);
            ffi::object_unref(self.ns.cast());
        }
    }
}

struct Job {
    key: usize,
    controller: *mut NvmeCtrl,
    origin: *mut NvmeCtrl,
    targets: Vec<Target>,
    state: State,
    index: usize,
    offset: i64,
    pass: u16,
    passes: u16,
    total: u128,
    done: u128,
    pending: i64,
    buffer: Vec<u8>,
    iov: ffi::QEMUIOVector,
    bh: *mut ffi::QEMUBH,
    waiting: bool,
    flushing: bool,
}

impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: The final callback releases the job's unique allocations.
        unsafe {
            ffi::qemu_bh_delete(self.bh);
            ffi::qemu_iovec_destroy(&mut self.iov);
            for byte in &mut self.buffer {
                ptr::write_volatile(byte, 0);
            }
            ffi::object_unref(self.controller.cast());
        }
    }
}

unsafe fn outstanding(
    n: *mut NvmeCtrl,
    skip: *mut NvmeRequest,
    cancel: bool,
) -> bool {
    unsafe {
        let mut found = false;
        for controller in controllers(n) {
            if (*controller).sq.is_null() {
                continue;
            }
            for id in 0..=(*controller).conf_ioqpairs as usize {
                let sq = *(*controller).sq.add(id);
                if sq.is_null() {
                    continue;
                }
                let mut req = (*sq).out_req_list.tqh_first;
                while !req.is_null() {
                    let next = (*req).entry.tqe_next;
                    if req != skip && !allowed(req) {
                        found = true;
                        if cancel {
                            (*req).status = IN_PROGRESS;
                            if !(*req).aiocb.is_null() {
                                ffi::blk_aio_cancel_async((*req).aiocb);
                            }
                        }
                    }
                    req = next;
                }
            }
        }
        found
    }
}

unsafe fn launch(n: *mut NvmeCtrl, state: State, command: *mut NvmeRequest) {
    unsafe {
        let passes = if state.command & 7 == 3 {
            let value = (state.command >> 4) & 15;
            if value == 0 {
                16
            } else {
                value as u16
            }
        } else {
            1
        };
        let mut targets = Vec::new();
        for ns in namespaces(n) {
            let block = (*ns).blkconf.blk;
            ffi::object_ref(ns.cast());
            ffi::blk_ref(block);
            ffi::blk_inc_in_flight(block);
            targets.push(Target {
                ns,
                block,
                length: ffi::blk_getlength(block),
            });
        }
        let total = targets
            .iter()
            .filter(|t| (*t.ns).csi == 0)
            .map(|t| t.length.max(0) as u128)
            .sum::<u128>()
            * u128::from(passes);
        ffi::object_ref(n.cast());
        let mut job = Box::new(Job {
            key: key(n),
            controller: n,
            origin: if command.is_null() {
                ptr::null_mut()
            } else {
                n
            },
            targets,
            state,
            index: 0,
            offset: 0,
            pass: 0,
            passes,
            total: total.max(1),
            done: 0,
            pending: 0,
            buffer: vec![0; CHUNK],
            iov: mem::zeroed(),
            bh: ptr::null_mut(),
            waiting: true,
            flushing: false,
        });
        ffi::qemu_iovec_init(&mut job.iov, 1);
        let raw = Box::into_raw(job);
        (*raw).bh = ffi::qemu_bh_new_full(
            Some(step),
            raw.cast(),
            c"sigbpf_sanitize".as_ptr(),
            ptr::null_mut(),
        );
        RECORDS
            .lock()
            .unwrap()
            .iter_mut()
            .find(|r| r.key == (*raw).key)
            .unwrap()
            .job = raw as usize;
        outstanding(n, command, true);
        ffi::qemu_bh_schedule((*raw).bh);
    }
}

unsafe fn finish(raw: *mut Job, success: bool) {
    unsafe {
        let job = Box::from_raw(raw);
        let origin = job.origin;
        {
            let mut records = RECORDS.lock().unwrap();
            let record = records.iter_mut().find(|r| r.key == job.key).unwrap();
            let mut state = record.state;
            state.status = if success {
                1 | (1 << 8)
                    | if state.command & 7 == 3 {
                        job.passes << 3
                    } else {
                        0
                    }
            } else {
                3 | (state.status & 0xf8)
            };
            state.progress = u16::MAX;
            state.failure = if success {
                0
            } else if state.command & 8 == 0 {
                1
            } else {
                2
            };
            if record.save(state).is_err() {
                state.status = 3;
                state.failure = 1;
            }
            record.state = state;
            record.job = 0;
        }
        if !origin.is_null() {
            nvme_enqueue_event_native(origin, 6, 1, 0x81);
        }
        drop(job);
    }
}

unsafe extern "C" fn completed(opaque: *mut c_void, status: i32) {
    unsafe {
        let raw = opaque.cast::<Job>();
        if status < 0 {
            finish(raw, false);
            return;
        }
        let job = &mut *raw;
        if job.flushing {
            job.flushing = false;
            job.index += 1;
            job.offset = 0;
        } else {
            job.offset += job.pending;
            job.done += job.pending as u128;
            let mut records = RECORDS.lock().unwrap();
            let record = records.iter_mut().find(|r| r.key == job.key).unwrap();
            record.state.progress =
                ((job.done * 65536 / job.total).min(65534)) as u16;
        }
        ffi::qemu_bh_schedule(job.bh);
    }
}

unsafe extern "C" fn step(opaque: *mut c_void) {
    unsafe {
        let raw = opaque.cast::<Job>();
        let job = &mut *raw;
        if job.waiting {
            if outstanding(job.controller, ptr::null_mut(), false) {
                ffi::qemu_bh_schedule_idle(job.bh);
                return;
            }
            job.waiting = false;
        }
        while job.index < job.targets.len() {
            let target = &job.targets[job.index];
            if (*target.ns).csi != 0 {
                job.index += 1;
                continue;
            }
            if target.length < 0 {
                finish(raw, false);
                return;
            }
            if job.offset == target.length {
                job.flushing = true;
                ffi::blk_aio_flush(target.block, Some(completed), opaque);
                return;
            }
            job.pending = (target.length - job.offset).min(CHUNK as i64);
            if job.state.command & 7 == 2 {
                let flags = if job.state.command & (1 << 9) == 0 {
                    4
                } else {
                    0
                };
                ffi::blk_aio_pwrite_zeroes(
                    target.block,
                    job.offset,
                    job.pending,
                    flags,
                    Some(completed),
                    opaque,
                );
            } else {
                let invert =
                    job.state.command & (1 << 8) != 0 && job.pass & 1 != 0;
                let pattern = if invert {
                    !job.state.pattern
                } else {
                    job.state.pattern
                }
                .to_le_bytes();
                for (i, byte) in
                    job.buffer[..job.pending as usize].iter_mut().enumerate()
                {
                    *byte = pattern[i & 3];
                }
                ffi::qemu_iovec_reset(&mut job.iov);
                ffi::qemu_iovec_add(
                    &mut job.iov,
                    job.buffer.as_mut_ptr().cast(),
                    job.pending as usize,
                );
                ffi::blk_aio_pwritev(
                    target.block,
                    job.offset,
                    &mut job.iov,
                    0,
                    Some(completed),
                    opaque,
                );
            }
            return;
        }
        job.pass += 1;
        if job.state.command & 7 == 3 {
            RECORDS
                .lock()
                .unwrap()
                .iter_mut()
                .find(|r| r.key == job.key)
                .unwrap()
                .state
                .status = 2 | job.pass << 3;
        }
        if job.pass < job.passes {
            job.index = 0;
            ffi::qemu_bh_schedule(job.bh);
            return;
        }
        for target in &job.targets {
            if (*target.ns).sigbpf.is_null() {
                continue;
            }
            let endpoint = &mut *(*target.ns).sigbpf.cast::<Endpoint>();
            if !endpoint.memory.is_null() {
                let bytes = ffi::memory_region_size(endpoint.memory);
                ptr::write_bytes(
                    ffi::memory_region_get_ram_ptr(endpoint.memory)
                        .cast::<u8>(),
                    0,
                    bytes as usize,
                );
            }
            if endpoint.sanitize.unwrap()(endpoint.endpoint) != 0 {
                finish(raw, false);
                return;
            }
        }
        finish(raw, true);
    }
}

unsafe fn changed(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> bool {
    unsafe {
        let cmd: *const NvmeCmd = ptr::addr_of!((*req).cmd);
        if (*(*req).sq).sqid == 0 {
            return (*cmd).opcode == 0x85
                && dispatch::word(cmd, 40) & (1 << 24) == 0;
        }
        let ns = dispatch::namespace(n, dispatch::word(cmd, 4));
        if ns.is_null() {
            return false;
        }
        match (*ns).csi {
            0 | 2 => matches!((*cmd).opcode, 1 | 8 | 9 | 0x19 | 0x7d),
            3 => matches!((*cmd).opcode, 1 | 4 | 5),
            4 => (*cmd).opcode == 1,
            _ => false,
        }
    }
}

/// Retain the data-erased transition before a command can modify media.
/// Completed admission errors restore it; interrupted writes retain the
/// conservative dirty state across a restart.
pub(crate) unsafe fn begin_write(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
) -> u16 {
    unsafe {
        if !changed(n, req) {
            return 0;
        }
        let mut records = RECORDS.lock().unwrap();
        let Some(record) = records.iter_mut().find(|r| r.key == key(n)) else {
            return 0;
        };
        if record.state.status & (1 << 8) != 0 {
            let mut state = record.state;
            state.status &= !(1 << 8);
            if record.save(state).is_err() {
                return INTERNAL;
            }
            record.state = state;
            record.restore_erased = true;
        }
        if record.restore_erased && !record.writers.contains(&(req as usize)) {
            record.writers.push(req as usize);
        }
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_enqueue_req_completion(
    cq: *mut ffi::NvmeCQueue,
    req: *mut NvmeRequest,
) {
    unsafe {
        let n = (*cq).ctrl;
        let status = gate(n, req);
        if status != 0 {
            (*req).status = status;
        }
        {
            let mut records = RECORDS.lock().unwrap();
            if let Some(record) = records.iter_mut().find(|r| r.key == key(n)) {
                if let Some(index) =
                    record.writers.iter().position(|r| *r == req as usize)
                {
                    record.writers.swap_remove(index);
                    // These statuses precede payload execution in each
                    // supported command path. Transfer and runtime failures
                    // may follow partial writes and retain the dirty state.
                    if !matches!(
                        (*req).status & 0x7ff,
                        1 | 2 | 0xb | 0x80 | 0x196 | 0x198
                    ) {
                        record.restore_erased = false;
                    }
                }
                if record.writers.is_empty() && record.restore_erased {
                    let mut state = record.state;
                    state.status |= 1 << 8;
                    if record.save(state).is_err() {
                        (*req).status = INTERNAL;
                        state.failure = 1;
                        state.status = 3;
                    }
                    record.state = state;
                    record.restore_erased = false;
                }
            }
        }
        crate::errors::completion(n, req);
        nvme_enqueue_req_completion_native(cq, req);
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_enqueue_event(
    n: *mut NvmeCtrl,
    kind: u8,
    info: u8,
    log: u8,
) {
    unsafe {
        if kind == 0 {
            crate::errors::event(n, info);
        }
        if kind == 2 {
            crate::events::enqueue(n, info, log);
        } else {
            nvme_enqueue_event_native(n, kind, info, log);
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_clear_events(n: *mut NvmeCtrl, kind: u8) {
    unsafe {
        // Notice clearing follows the successful log transfer in dispatch.
        if kind != 2 {
            nvme_clear_events_native(n, kind);
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_exit(device: *mut ffi::PCIDevice) {
    unsafe {
        let n: *mut NvmeCtrl = device.cast();
        let identity = key(n);
        let blocks = {
            let mut records = RECORDS.lock().unwrap();
            if let Some(record) = records.iter_mut().find(|r| r.key == identity)
            {
                record.controllers.retain(|c| *c != n as usize);
                if record.job != 0 {
                    let job = &mut *(record.job as *mut Job);
                    if job.origin == n {
                        job.origin = ptr::null_mut();
                    }
                    job.targets
                        .iter()
                        .map(|t| {
                            ffi::blk_ref(t.block);
                            t.block
                        })
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            }
        };
        for block in blocks {
            ffi::blk_drain(block);
            ffi::blk_unref(block);
        }
        crate::events::reset(n);
        nvme_exit_native(device);
        crate::errors::close(n);
        RECORDS.lock().unwrap().retain(|r| {
            r.key != identity || !r.controllers.is_empty() || r.job != 0
        });
    }
}
