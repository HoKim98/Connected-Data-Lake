// SPDX-License-Identifier: GPL-2.0-or-later
//! Subsystem sanitization for the file-backed NVMe and RAM-backed endpoints.
//!
//! QEMU's device context serializes this state machine. Each asynchronous job
//! retains its namespace and block owners until the final flush completes.
//! An operator-selected state directory retains command state across process
//! restarts; an interrupted operation starts again before data is accessible.

use std::{
    ffi::{c_void, CStr},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    mem,
    path::PathBuf,
    ptr,
    sync::{Mutex, OnceLock},
};

use crate::{dispatch, ffi, Endpoint, INVALID_FIELD, NAMESPACES};
use ffi::{NvmeCmd, NvmeCtrl, NvmeNamespace, NvmeRequest};

const INTERNAL: u16 = 6;
const IN_PROGRESS: u16 = 0x1d;
const FAILED: u16 = 0x1c;
const CHUNK: usize = 1024 * 1024;
const CAP: u32 = (1 << 30) | 7;
const NS_IN_PROGRESS: u16 = 0x2c;
const NS_FAILED: u16 = 0x2b;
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

#[derive(Copy, Clone)]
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
            || state.active() && !matches!(state.command & 7, 2 | 3 | 4)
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
    nsid: u32,
    path: PathBuf,
    state: State,
    controllers: Vec<usize>,
    job: usize,
    writers: Vec<usize>,
    restore_erased: bool,
    lists: [Vec<u32>; 2],
    generations: [u64; 2],
}

impl Record {
    fn erased_bit(&self) -> u16 {
        if self.nsid == 0 {
            1 << 8
        } else {
            1 << 10
        }
    }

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

fn refresh_lists(records: &mut [Record], key: usize) {
    let mut lists: [Vec<u32>; 2] = Default::default();
    for record in records.iter().filter(|r| r.key == key && r.nsid != 0) {
        if record.state.active() || record.state.failure != 0 {
            lists[0].push(record.nsid);
        } else if record.state.status & (1 << 10) != 0 {
            lists[1].push(record.nsid);
        }
    }
    let Some(global) = records.iter_mut().find(|r| r.key == key && r.nsid == 0)
    else {
        return;
    };
    for (index, list) in lists.iter_mut().enumerate() {
        list.sort_unstable();
        if global.lists[index] != *list {
            global.generations[index] =
                global.generations[index].wrapping_add(1);
            global.lists[index] = mem::take(list);
        }
    }
}

/// Namespace operations share the same erase engine as subsystem operations.
/// Its medium is the virtual namespace address space. Unencrypted block data
/// is erased and volatile endpoint storage is overwritten as required by the
/// Base specification's Crypto Erase rules for unencrypted data. Encrypted or
/// snapshot block graphs require their own key and backing-store lifecycle.
unsafe fn plain_media(n: *mut NvmeCtrl) -> bool {
    unsafe {
        namespaces(n).into_iter().all(|ns| {
            let mut bs = ffi::blk_bs((*ns).blkconf.blk);
            while !bs.is_null() {
                let format = CStr::from_ptr(ffi::bdrv_get_format_name(bs));
                // The error-injection filter forwards to its sole child and
                // keeps no independent copy or snapshot of namespace data.
                if !matches!(
                    format.to_bytes(),
                    b"raw" | b"file" | b"throttle" | b"blkdebug"
                ) {
                    return false;
                }
                let child = ffi::bdrv_primary_child(bs);
                bs = if child.is_null() {
                    ptr::null_mut()
                } else {
                    (*child).bs
                };
            }
            true
        })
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
            || !plain_media(n)
        {
            return false;
        }
        let identity = key(n);
        let members = controllers(n)
            .into_iter()
            .map(|controller| controller as usize)
            .collect::<Vec<_>>();
        let mut records = RECORDS.lock().unwrap();
        let serial = CStr::from_ptr((*n).params.serial).to_bytes();
        let name = serial
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let base = records
            .iter()
            .find(|r| r.key == identity && r.nsid == 0)
            .map_or_else(
                || directory.join(format!("{name}.state")),
                |r| r.path.clone(),
            );
        let ids = std::iter::once(0)
            .chain(namespaces(n).into_iter().map(|ns| (*ns).params.nsid))
            .collect::<Vec<_>>();
        let mut resumes = Vec::new();
        for nsid in ids {
            if let Some(record) = records
                .iter_mut()
                .find(|r| r.key == identity && r.nsid == nsid)
            {
                record.controllers = members.clone();
                continue;
            }
            let path = if nsid == 0 {
                base.clone()
            } else {
                base.with_extension(format!("ns{nsid}.state"))
            };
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
            if state.active() {
                resumes.push((nsid, state));
            }
            records.push(Record {
                key: identity,
                nsid,
                path,
                state,
                controllers: members.clone(),
                job: 0,
                writers: Vec::new(),
                restore_erased: false,
                lists: Default::default(),
                generations: [0; 2],
            });
        }
        refresh_lists(&mut records, identity);
        (*n).id_ctrl.sanicap = CAP.to_le();
        drop(records);
        for (nsid, state) in resumes {
            launch(n, nsid, state, ptr::null_mut());
        }
        true
    }
}

/// Initialize the subsystem log before the controller reports readiness.
/// A peer shares the existing operation, including process-recovery work.
#[no_mangle]
pub unsafe extern "C" fn nvme_start_ctrl(n: *mut NvmeCtrl) -> i32 {
    unsafe {
        if !crate::arbitration::supported(n) {
            return -1;
        }
        let status = nvme_start_ctrl_native(n);
        if status == 0 {
            if crate::arbitration::prepare(n).is_err() {
                return -1;
            }
            if crate::power::prepare(n).is_err() {
                return -1;
            }
            if crate::namespace::prepare(n).is_err() {
                return -1;
            }
            if crate::crypto::restore(n).is_err() {
                return -1;
            }
            if crate::firmware::prepare(n).is_err() {
                return -1;
            }
            if crate::errors::prepare(n).is_err() {
                return -1;
            }
            if crate::diagnostic::prepare(n).is_err() {
                return -1;
            }
            if crate::telemetry::prepare(n).is_err() {
                return -1;
            }
            prepare(n);
            if crate::persistent::prepare(n).is_err() {
                return -1;
            }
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
                1 | 2 | 4 | 0x0c | 0x0d | 0x15 | 0x25 | 0x27 | 0x7f | 0x81
            ),
            _ => false,
        }
    }
}

unsafe fn affects(req: *mut NvmeRequest, nsid: u32) -> bool {
    unsafe {
        if nsid == 0 {
            return !allowed(req);
        }
        let cmd = ptr::addr_of!((*req).cmd);
        let target = dispatch::word(cmd, 4);
        let selected = target == nsid || target == u32::MAX;
        if (*(*req).sq).sqid != 0 {
            return (selected && (*cmd).opcode != 0)
                || crate::copy::touches(req, nsid)
                || crate::execution::touches(req, nsid);
        }
        match (*cmd).opcode {
            0 | 1 | 4 | 5 | 6 | 8 | 0x0c | 0x18 | 0x1d | 0x1e | 0x8c => false,
            2 => target == nsid && dispatch::word(cmd, 40) & 255 != 0x81,
            9 => dispatch::word(cmd, 40) & 255 == 0x22 || selected,
            0x0a => selected,
            0x0d => selected && dispatch::word(cmd, 40) & 15 == 2,
            0x10 | 0x11 | 0x20 | 0x24 | 0x28 | 0x31 | 0x41 | 0x42 | 0x84 => {
                true
            }
            _ => selected,
        }
    }
}

pub(crate) unsafe fn namespace_status(n: *mut NvmeCtrl, nsid: u32) -> u16 {
    unsafe {
        let records = RECORDS.lock().unwrap();
        records
            .iter()
            .find(|r| r.key == key(n) && r.nsid == nsid)
            .map_or(0, |r| {
                if r.state.active() {
                    NS_IN_PROGRESS
                } else if r.state.failure != 0 {
                    NS_FAILED
                } else {
                    0
                }
            })
    }
}

pub(crate) unsafe fn active(n: *mut NvmeCtrl) -> bool {
    unsafe {
        RECORDS
            .lock()
            .unwrap()
            .iter()
            .any(|record| record.key == key(n) && record.state.active())
    }
}

pub(crate) unsafe fn gate(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let records = RECORDS.lock().unwrap();
        if (*(*req).sq).sqid == 0 && matches!((*req).cmd.opcode, 0x84 | 0x8c) {
            return 0;
        }
        for record in records.iter().filter(|r| r.key == key(n)) {
            if (record.state.active() || record.state.failure != 0)
                && affects(req, record.nsid)
            {
                return match (record.nsid == 0, record.state.failure != 0) {
                    (true, true) if (*(*req).sq).sqid != 0 => FAILED,
                    (true, _) => IN_PROGRESS,
                    (false, true) if (*(*req).sq).sqid != 0 => NS_FAILED,
                    (false, _) => NS_IN_PROGRESS,
                };
            }
        }
        0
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
        let nsid = if (*cmd).opcode == 0x8c {
            dispatch::word(cmd, 4)
        } else {
            0
        };
        if (*cmd).opcode == 0x8c {
            let ns = dispatch::namespace(n, nsid);
            if nsid == 0 || nsid == u32::MAX || ns.is_null() {
                return 0xb | (1 << 14);
            }
            if !ffi::blk_is_writable((*ns).blkconf.blk) {
                return 0x20;
            }
        }
        let mut records = RECORDS.lock().unwrap();
        let global = records
            .iter()
            .find(|r| r.key == key(n) && r.nsid == 0)
            .unwrap();
        if nsid != 0 && global.state.failure != 0 {
            return FAILED;
        }
        if global.state.active() {
            return IN_PROGRESS;
        }
        if records.iter().any(|r| {
            r.key == key(n) && r.nsid != 0 && r.state.active() && r.nsid != nsid
        }) {
            return if nsid == 0 { NS_IN_PROGRESS } else { 0x112 };
        }
        let record = records
            .iter_mut()
            .find(|r| r.key == key(n) && r.nsid == nsid)
            .unwrap();
        if record.state.active() {
            return if nsid == 0 {
                IN_PROGRESS
            } else {
                NS_IN_PROGRESS
            };
        }
        if (*cmd).flags & 3 != 0
            || !(if nsid == 0 {
                matches!(action, 1 | 2 | 3 | 4)
            } else {
                matches!(action, 1 | 4)
            })
            || fields & (1 << 10) != 0
        {
            return INVALID_FIELD;
        }
        if record.state.failure == 1 && (action == 1 || fields & 8 != 0) {
            return if nsid == 0 { FAILED } else { NS_FAILED };
        }
        if action == 1 {
            let mut state = record.state;
            state.failure = 0;
            if record.save(state).is_err() {
                return INTERNAL;
            }
            record.state = state;
            refresh_lists(&mut records, key(n));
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
        refresh_lists(&mut records, key(n));
        drop(records);
        for controller in controllers(n) {
            nvme_clear_events_native(controller, 6);
            crate::events::clear_sanitize(controller, nsid);
        }
        crate::persistent::sanitize_start(n, nsid, fields, state.pattern);
        launch(n, nsid, state, req);
        0
    }
}

pub(crate) unsafe fn log(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        if !prepare(n) {
            return INVALID_FIELD;
        }
        let cmd = ptr::addr_of!((*req).cmd);
        let requested = dispatch::word(cmd, 4);
        let nsid = if requested == u32::MAX { 0 } else { requested };
        let dw10 = dispatch::word(cmd, 40);
        let list = dw10 & 255 == 0x7f;
        let offset = u64::from(dispatch::word(cmd, 48))
            | u64::from(dispatch::word(cmd, 52)) << 32;
        if list && nsid != 0
            || nsid != 0
                && !namespaces(n)
                    .into_iter()
                    .any(|ns| (*ns).params.nsid == nsid)
        {
            return 0xb | (1 << 14);
        }
        if (*cmd).flags & 3 != 0
            || (*cmd).flags >> 6 != 0
            || offset & 3 != 0
            || offset
                >= if list {
                    (16 + 4 * NAMESPACES) as u64
                } else {
                    512
                }
            || list && dw10 & 0x7e00 != 0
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
        let mut page = vec![0; if list { 16 + 4 * NAMESPACES } else { 512 }];
        {
            let records = RECORDS.lock().unwrap();
            let global = records
                .iter()
                .find(|r| r.key == key(n) && r.nsid == 0)
                .unwrap();
            if nsid != 0 && global.state.active() {
                return IN_PROGRESS;
            }
            if nsid != 0 && global.state.failure != 0 {
                return FAILED;
            }
            if list {
                let index = ((dw10 >> 8) & 1) as usize;
                page[..8]
                    .copy_from_slice(&global.generations[index].to_le_bytes());
                page[8..16].copy_from_slice(
                    &(global.lists[index].len() as u64).to_le_bytes(),
                );
                for (index, id) in global.lists[index].iter().enumerate() {
                    page[16 + index * 4..20 + index * 4]
                        .copy_from_slice(&id.to_le_bytes());
                }
            } else {
                let state = records
                    .iter()
                    .find(|r| r.key == key(n) && r.nsid == nsid)
                    .unwrap()
                    .state;
                page[..2].copy_from_slice(&state.progress.to_le_bytes());
                let status = state.status | (global.state.status & (1 << 8));
                page[2..4].copy_from_slice(&status.to_le_bytes());
                page[4..8].copy_from_slice(&state.command.to_le_bytes());
                page[8..32].fill(255);
                page[40..44].copy_from_slice(
                    &(if nsid == 0 { 1_u32 } else { u32::MAX }).to_le_bytes(),
                );
                page[44..48].copy_from_slice(&nsid.to_le_bytes());
            }
        }
        let mut bytes = vec![0; length];
        let count = length.min(page.len() - offset as usize);
        bytes[..count]
            .copy_from_slice(&page[offset as usize..offset as usize + count]);
        let status = dispatch::to_host(n, req, &mut bytes);
        if status == 0 && dw10 & (1 << 15) == 0 && !list {
            nvme_clear_events_native(n, 6);
            crate::events::clear_sanitize(n, nsid);
        }
        status
    }
}

struct Target {
    ns: *mut NvmeNamespace,
    block: *mut ffi::BlockBackend,
    length: i64,
    in_flight: bool,
}

impl Drop for Target {
    fn drop(&mut self) {
        // SAFETY: Job construction retained both owners and the drain count.
        unsafe {
            if self.in_flight {
                ffi::blk_dec_in_flight(self.block);
            }
            ffi::blk_unref(self.block);
            ffi::object_unref(self.ns.cast());
        }
    }
}

struct Job {
    key: usize,
    nsid: u32,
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
    paused: bool,
}

pub(crate) struct Paused(Vec<usize>);

/// A controller reset drains native I/O. Pause the next erase chunk across
/// that drain while each currently submitted chunk keeps its native owner.
/// Namespace and block references remain held; the durable job resumes after
/// queue destruction without waiting for a new guest command.
pub(crate) unsafe fn pause(n: *mut NvmeCtrl) -> Paused {
    unsafe {
        let records = RECORDS.lock().unwrap();
        let mut paused = Vec::new();
        for record in records.iter().filter(|r| r.key == key(n) && r.job != 0) {
            let job = &mut *(record.job as *mut Job);
            if job.paused {
                continue;
            }
            job.paused = true;
            for target in &mut job.targets {
                ffi::blk_dec_in_flight(target.block);
                target.in_flight = false;
            }
            paused.push(record.job);
        }
        Paused(paused)
    }
}

impl Drop for Paused {
    fn drop(&mut self) {
        // SAFETY: BQL serializes reset and callbacks. Failed callbacks may have
        // retired a paused job; only jobs still registered here are resumed.
        unsafe {
            let records = RECORDS.lock().unwrap();
            for &raw in &self.0 {
                if !records.iter().any(|record| record.job == raw) {
                    continue;
                }
                let job = &mut *(raw as *mut Job);
                if !job.paused {
                    continue;
                }
                for target in &mut job.targets {
                    ffi::blk_inc_in_flight(target.block);
                    target.in_flight = true;
                }
                job.paused = false;
                ffi::qemu_bh_schedule(job.bh);
            }
        }
    }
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
    nsid: u32,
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
                    if req != skip && affects(req, nsid) {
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

unsafe fn launch(
    n: *mut NvmeCtrl,
    nsid: u32,
    state: State,
    command: *mut NvmeRequest,
) {
    unsafe {
        for controller in controllers(n) {
            crate::diagnostic::abort(controller, None, 9);
        }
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
            if nsid != 0 && (*ns).params.nsid != nsid {
                continue;
            }
            let block = (*ns).blkconf.blk;
            ffi::object_ref(ns.cast());
            ffi::blk_ref(block);
            ffi::blk_inc_in_flight(block);
            targets.push(Target {
                ns,
                block,
                length: ffi::blk_getlength(block),
                in_flight: true,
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
            nsid,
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
            paused: false,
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
            .find(|r| r.key == (*raw).key && r.nsid == nsid)
            .unwrap()
            .job = raw as usize;
        outstanding(n, nsid, command, true);
        ffi::qemu_bh_schedule((*raw).bh);
    }
}

unsafe fn finish(raw: *mut Job, success: bool) {
    unsafe {
        let job = Box::from_raw(raw);
        let origin = job.origin;
        let final_state;
        {
            let mut records = RECORDS.lock().unwrap();
            let record = records
                .iter_mut()
                .find(|r| r.key == job.key && r.nsid == job.nsid)
                .unwrap();
            let mut state = record.state;
            state.status = if success {
                1 | record.erased_bit()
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
            final_state = state;
            record.job = 0;
            if job.nsid == 0 {
                for record in records
                    .iter_mut()
                    .filter(|r| r.key == job.key && r.nsid != 0)
                {
                    let mut state = State::idle();
                    if success {
                        state.status |= 1 << 10;
                    }
                    if record.save(state).is_err() {
                        state.status = 3;
                        state.failure = 1;
                    }
                    record.state = state;
                    record.writers.clear();
                    record.restore_erased = false;
                }
            }
            refresh_lists(&mut records, job.key);
        }
        if !origin.is_null() {
            crate::persistent::sanitize_end(
                origin,
                job.nsid,
                final_state.progress,
                final_state.status,
            );
            crate::events::sanitize(origin, job.nsid);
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
            let record = records
                .iter_mut()
                .find(|r| r.key == job.key && r.nsid == job.nsid)
                .unwrap();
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
        if job.paused {
            return;
        }
        if job.waiting {
            if outstanding(job.controller, job.nsid, ptr::null_mut(), false) {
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
            if matches!(job.state.command & 7, 2 | 4) {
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
                .find(|r| r.key == job.key && r.nsid == job.nsid)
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
            // Execute Program writes the admitted SLM ranges, independently
            // of the compute namespace named in its SQE.
            4 => false,
            _ => false,
        }
    }
}

/// Retain the data-erased transition before a command modifies media.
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
        let nsid = dispatch::word(ptr::addr_of!((*req).cmd), 4);
        begin_access(n, req, &[nsid])
    }
}

pub(crate) unsafe fn begin_access(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    namespaces: &[u32],
) -> u16 {
    if namespaces.is_empty() {
        return 0;
    }
    unsafe {
        let mut records = RECORDS.lock().unwrap();
        for record in records.iter_mut().filter(|r| {
            r.key == key(n)
                && (r.nsid == 0
                    || namespaces.contains(&r.nsid)
                    || namespaces.contains(&u32::MAX))
        }) {
            if record.state.status & record.erased_bit() != 0 {
                let mut state = record.state;
                state.status &= !record.erased_bit();
                if record.save(state).is_err() {
                    return INTERNAL;
                }
                record.state = state;
                record.restore_erased = true;
            }
            if record.restore_erased
                && !record.writers.contains(&(req as usize))
            {
                record.writers.push(req as usize);
            }
        }
        refresh_lists(&mut records, key(n));
        0
    }
}

/// Joined workers report mutable loans before the native completion releases
/// their request. Unused ranges recover their prior erased state; any possible
/// partial write keeps its durable dirty state regardless of completion status.
pub(crate) unsafe fn finish_access(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
    written: &[u32],
) {
    unsafe {
        let mut records = RECORDS.lock().unwrap();
        for record in records.iter_mut().filter(|r| r.key == key(n)) {
            let Some(index) =
                record.writers.iter().position(|r| *r == req as usize)
            else {
                continue;
            };
            record.writers.swap_remove(index);
            if if record.nsid == 0 {
                !written.is_empty()
            } else {
                written.contains(&record.nsid)
            } {
                record.restore_erased = false;
            }
            restore_idle(record, req);
        }
        refresh_lists(&mut records, key(n));
    }
}

unsafe fn restore_idle(record: &mut Record, req: *mut NvmeRequest) {
    if record.writers.is_empty() && record.restore_erased {
        let mut state = record.state;
        state.status |= record.erased_bit();
        if record.save(state).is_err() {
            unsafe { (*req).status = INTERNAL };
            state.failure = 1;
            state.status = 3;
        }
        record.state = state;
        record.restore_erased = false;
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
            for record in records.iter_mut().filter(|r| r.key == key(n)) {
                if let Some(index) =
                    record.writers.iter().position(|r| *r == req as usize)
                {
                    record.writers.swap_remove(index);
                    // These statuses precede payload execution in each
                    // supported command path. Transfer and runtime failures
                    // that follow partial writes retain the dirty state.
                    if !matches!(
                        (*req).status & 0x7ff,
                        1 | 2 | 0xb | 0x80 | 0x196 | 0x198
                    ) {
                        record.restore_erased = false;
                    }
                }
                restore_idle(record, req);
            }
            refresh_lists(&mut records, key(n));
        }
        crate::crypto::completion(n, req);
        crate::namespace::completion(n, req);
        crate::errors::completion(n, req);
        crate::telemetry::completion(n, req);
        crate::persistent::completion(n, req);
        crate::interrupts::completion(cq, req);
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
        crate::arbitration::close(n);
        crate::power::close(n);
        crate::interrupts::close(n);
        crate::firmware::close(n);
        crate::namespace::close(n);
        crate::persistent::close(n);
        crate::diagnostic::close(n);
        let identity = key(n);
        while RECORDS
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.key == identity && r.job != 0)
        {
            ffi::aio_poll(ffi::qemu_get_aio_context(), true);
        }
        let blocks = {
            let mut records = RECORDS.lock().unwrap();
            let mut blocks = Vec::new();
            for record in records.iter_mut().filter(|r| r.key == identity) {
                record.controllers.retain(|c| *c != n as usize);
                if record.job != 0 {
                    let job = &mut *(record.job as *mut Job);
                    if job.origin == n {
                        job.origin = ptr::null_mut();
                    }
                    blocks.extend(job.targets.iter().map(|t| {
                        ffi::blk_ref(t.block);
                        t.block
                    }));
                }
            }
            blocks
        };
        for block in blocks {
            ffi::blk_drain(block);
            ffi::blk_unref(block);
        }
        crate::events::reset(n);
        nvme_exit_native(device);
        crate::errors::close(n);
        crate::telemetry::close(n);
        RECORDS.lock().unwrap().retain(|r| {
            r.key != identity || !r.controllers.is_empty() || r.job != 0
        });
    }
}
