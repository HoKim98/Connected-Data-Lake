// SPDX-License-Identifier: GPL-2.0-or-later
//! Controller diagnostics with background media reads and durable NVMe results.

use std::{
    ffi::{c_void, CStr},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    mem,
    path::PathBuf,
    ptr,
    sync::Mutex,
};

use crate::{dispatch, ffi, Endpoint, INVALID_FIELD, NAMESPACES};
use ffi::{NvmeCtrl, NvmeNamespace, NvmeRequest};

const CHUNK: usize = 1 << 20;
const SHORT_BYTES: i64 = 16 << 20;
const LOG_BYTES: usize = 564;
static CONTROLLERS: Mutex<Vec<Controller>> = Mutex::new(Vec::new());

#[derive(Clone)]
struct State {
    code: u8,
    percent: u8,
    scope: u32,
    namespaces: Vec<u32>,
    entries: [[u8; 28]; 20],
}

impl State {
    fn new() -> Self {
        let mut entries = [[0; 28]; 20];
        for entry in &mut entries {
            entry[0] = 15;
        }
        Self {
            code: 0,
            percent: 0,
            scope: 0,
            namespaces: Vec::new(),
            entries,
        }
    }

    fn load(bytes: &[u8]) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "controller diagnostic state",
            )
        };
        if bytes.len() < 580
            || &bytes[..8] != b"SIGBDST1"
            || bytes[8] > 2
            || bytes[9] > 99
        {
            return Err(invalid());
        }
        let count =
            u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
        if count > NAMESPACES || bytes.len() != 580 + count * 4 {
            return Err(invalid());
        }
        let mut state = Self::new();
        state.code = bytes[8];
        state.percent = bytes[9];
        state.scope = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        for (entry, source) in state
            .entries
            .iter_mut()
            .zip(bytes[20..580].chunks_exact(28))
        {
            entry.copy_from_slice(source);
        }
        for source in bytes[580..].chunks_exact(4) {
            let id = u32::from_le_bytes(source.try_into().unwrap());
            if !(1..=NAMESPACES as u32).contains(&id)
                || state.namespaces.last().is_some_and(|last| *last >= id)
            {
                return Err(invalid());
            }
            state.namespaces.push(id);
        }
        if (state.code == 0 && !state.namespaces.is_empty())
            || (state.scope == 0 && !state.namespaces.is_empty())
            || (state.code != 0
                && state.scope != 0
                && state.scope != u32::MAX
                && state.namespaces.as_slice() != [state.scope])
        {
            return Err(invalid());
        }
        Ok(state)
    }

    fn complete(&mut self, mut entry: [u8; 28]) {
        entry[0] |= self.code << 4;
        self.entries.copy_within(0..19, 1);
        self.entries[0] = entry;
        self.code = 0;
        self.percent = 0;
        self.namespaces.clear();
    }
}

struct Controller {
    address: usize,
    path: PathBuf,
    state: State,
    job: usize,
    migration: usize,
    shutdown: usize,
}

impl Drop for Controller {
    fn drop(&mut self) {
        unsafe {
            if self.shutdown != 0 {
                let mut owner = Box::from_raw(self.shutdown as *mut Shutdown);
                ffi::notifier_remove(&mut owner.notifier);
            }
            let mut reason = self.migration as *mut ffi::Error;
            ffi::migrate_del_blocker(&mut reason);
        }
    }
}

#[repr(C)]
struct Shutdown {
    notifier: ffi::Notifier,
    controller: *mut NvmeCtrl,
}

unsafe extern "C" fn shutting_down(
    notifier: *mut ffi::Notifier,
    _data: *mut c_void,
) {
    // SAFETY: Notification precedes QEMU's block graph teardown. Retire the
    // owned native read while its backend still admits cancellation callbacks.
    unsafe {
        retire((*notifier.cast::<Shutdown>()).controller);
    }
}

impl Controller {
    fn save(&self, state: &State) -> io::Result<()> {
        let mut bytes = vec![0; 580 + state.namespaces.len() * 4];
        bytes[..8].copy_from_slice(b"SIGBDST1");
        bytes[8] = state.code;
        bytes[9] = state.percent;
        bytes[12..16].copy_from_slice(&state.scope.to_le_bytes());
        bytes[16..20]
            .copy_from_slice(&(state.namespaces.len() as u32).to_le_bytes());
        for (target, entry) in
            bytes[20..580].chunks_exact_mut(28).zip(state.entries)
        {
            target.copy_from_slice(&entry);
        }
        for (target, id) in
            bytes[580..].chunks_exact_mut(4).zip(&state.namespaces)
        {
            target.copy_from_slice(&id.to_le_bytes());
        }
        let pending = self.path.with_extension("pending");
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&pending)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(pending, &self.path)?;
        File::open(self.path.parent().unwrap())?.sync_all()
    }
}

unsafe fn result(n: *mut NvmeCtrl, reason: u8) -> [u8; 28] {
    unsafe {
        let mut entry = [0; 28];
        entry[0] = reason;
        let milliseconds = (ffi::qemu_clock_get_ns(1).max(0) as u64
            / 1_000_000)
            .saturating_sub((*n).starttime_ms);
        entry[4..12].copy_from_slice(&(milliseconds / 3_600_000).to_le_bytes());
        entry
    }
}

unsafe fn fatal(n: *mut NvmeCtrl) {
    unsafe {
        let csts = ptr::addr_of_mut!((*n).bar.csts);
        csts.write_unaligned((u32::from_le(csts.read_unaligned()) | 2).to_le());
    }
}

pub(crate) unsafe fn prepare(n: *mut NvmeCtrl) -> io::Result<()> {
    // SAFETY: Controller start and all callbacks execute under QEMU's BQL.
    unsafe {
        let existing = {
            let mut states = CONTROLLERS.lock().unwrap();
            if let Some(controller) =
                states.iter_mut().find(|c| c.address == n as usize)
            {
                if controller.state.code == 2
                    && controller.job == 0
                    && crate::sanitize::active(n)
                {
                    let mut state = controller.state.clone();
                    state.complete(result(n, 9));
                    controller.save(&state)?;
                    controller.state = state;
                }
                Some(controller.state.code == 2 && controller.job == 0)
            } else {
                None
            }
        };
        if let Some(resume) = existing {
            if resume {
                launch(n);
            }
            return Ok(());
        }
        let Some(directory) = std::env::var_os("SIGBPF_DIAGNOSTIC_STATE_DIR")
        else {
            return Ok(());
        };
        let serial = CStr::from_ptr((*n).params.serial)
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let path = PathBuf::from(directory)
            .join(format!("{serial}-{}.diagnostic", (*n).cntlid));
        fs::create_dir_all(path.parent().unwrap())?;
        let state = match fs::read(&path) {
            Ok(bytes) => State::load(&bytes)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                State::new()
            }
            Err(error) => return Err(error),
        };
        let mut controller = Controller {
            address: n as usize,
            path,
            state,
            job: 0,
            migration: 0,
            shutdown: 0,
        };
        if controller.state.code == 1
            || (controller.state.code == 2 && crate::sanitize::active(n))
        {
            let reason = if controller.state.code == 1 { 2 } else { 9 };
            controller.state.complete(result(n, reason));
            controller.save(&controller.state)?;
        }
        let mut reason = ptr::null_mut();
        crate::error(
            &mut reason,
            c"NVMe diagnostic state belongs to this VM host",
        );
        let mut error = ptr::null_mut();
        if ffi::migrate_add_blocker(&mut reason, &mut error) != 0 {
            ffi::error_free(error);
            return Err(io::Error::other(
                "controller diagnostic migration ownership",
            ));
        }
        controller.migration = reason as usize;
        let mut shutdown = Box::new(Shutdown {
            notifier: mem::zeroed(),
            controller: n,
        });
        shutdown.notifier.notify = Some(shutting_down);
        let shutdown = Box::into_raw(shutdown);
        ffi::qemu_register_shutdown_notifier(&mut (*shutdown).notifier);
        controller.shutdown = shutdown as usize;
        let resume = controller.state.code == 2;
        CONTROLLERS.lock().unwrap().push(controller);
        (*n).id_ctrl.oacs =
            (u16::from_le((*n).id_ctrl.oacs) | (1 << 4)).to_le();
        (*n).id_ctrl.dsto &= !1;
        // Conservative nominal scan estimate at one MiB/s; host I/O may extend
        // it.
        let mut bytes = 0u64;
        for id in 1..=NAMESPACES as u32 {
            let ns = dispatch::namespace(n, id);
            if !ns.is_null() && matches!((*ns).csi, 0 | 2) {
                bytes = bytes.saturating_add(
                    ffi::blk_getlength((*ns).blkconf.blk).max(0) as u64,
                );
            }
        }
        (*n).id_ctrl.edstt =
            bytes.div_ceil(60 << 20).clamp(1, u16::MAX as u64) as u16;
        (*n).id_ctrl.edstt = (*n).id_ctrl.edstt.to_le();
        (*n).cse.acs[0x14] = 1u32.to_le();
        if resume {
            launch(n);
        }
        Ok(())
    }
}

struct Target {
    ns: *mut NvmeNamespace,
    block: *mut ffi::BlockBackend,
    length: i64,
}

impl Drop for Target {
    fn drop(&mut self) {
        unsafe {
            ffi::blk_unref(self.block);
            ffi::object_unref(self.ns.cast());
        }
    }
}

struct Job {
    controller: *mut NvmeCtrl,
    targets: Vec<Target>,
    index: usize,
    offset: i64,
    done: u128,
    total: u128,
    pending: usize,
    cancel: Option<u8>,
    paused: bool,
    preserve: bool,
    buffer: Vec<u8>,
    iov: ffi::QEMUIOVector,
    bh: *mut ffi::QEMUBH,
    acb: *mut ffi::BlockAIOCB,
}

impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            ffi::qemu_bh_delete(self.bh);
            ffi::qemu_iovec_destroy(&mut self.iov);
            ffi::object_unref(self.controller.cast());
        }
    }
}

unsafe fn launch(n: *mut NvmeCtrl) {
    unsafe {
        let mut states = CONTROLLERS.lock().unwrap();
        let controller =
            states.iter_mut().find(|c| c.address == n as usize).unwrap();
        let mut targets = Vec::new();
        for &id in &controller.state.namespaces {
            let ns = dispatch::namespace(n, id);
            if ns.is_null() {
                controller.state.complete(result(n, 3));
                if controller.save(&controller.state).is_err() {
                    fatal(n);
                }
                return;
            }
            let block = (*ns).blkconf.blk;
            let length = if matches!((*ns).csi, 0 | 2) {
                ffi::blk_getlength(block)
            } else {
                0
            };
            let length = if controller.state.code == 1 {
                length.min(SHORT_BYTES)
            } else {
                length
            };
            ffi::object_ref(ns.cast());
            ffi::blk_ref(block);
            targets.push(Target { ns, block, length });
        }
        let total = targets
            .iter()
            .map(|t| t.length.max(1) as u128)
            .sum::<u128>()
            .max(1);
        ffi::object_ref(n.cast());
        let raw = Box::into_raw(Box::new(Job {
            controller: n,
            targets,
            index: 0,
            offset: 0,
            done: 0,
            total,
            pending: 0,
            cancel: None,
            paused: false,
            preserve: false,
            buffer: vec![0; CHUNK],
            iov: mem::zeroed(),
            bh: ptr::null_mut(),
            acb: ptr::null_mut(),
        }));
        ffi::qemu_iovec_init(ptr::addr_of_mut!((*raw).iov), 1);
        (*raw).bh = ffi::qemu_bh_new_full(
            Some(step),
            raw.cast(),
            b"nvme-diagnostic\0".as_ptr().cast(),
            ptr::null_mut(),
        );
        controller.job = raw as usize;
        ffi::qemu_bh_schedule((*raw).bh);
    }
}

unsafe fn finish(raw: *mut Job, entry: [u8; 28]) {
    unsafe {
        let job = Box::from_raw(raw);
        let mut states = CONTROLLERS.lock().unwrap();
        let controller = states
            .iter_mut()
            .find(|c| c.address == job.controller as usize)
            .unwrap();
        if !job.preserve {
            let mut state = controller.state.clone();
            state.complete(entry);
            if controller.save(&state).is_err() {
                fatal(job.controller);
            }
            controller.state = state;
        }
        controller.job = 0;
        drop(states);
        drop(job);
    }
}

unsafe extern "C" fn completed(opaque: *mut c_void, status: i32) {
    unsafe {
        let raw = opaque.cast::<Job>();
        (*raw).acb = ptr::null_mut();
        if let Some(reason) = (*raw).cancel {
            finish(raw, result((*raw).controller, reason));
            return;
        }
        if status < 0 {
            let job = &*raw;
            let target = &job.targets[job.index];
            let mut entry = result(job.controller, 7);
            entry[1] = 2;
            entry[2] = 1 | 4 | 8;
            entry[12..16]
                .copy_from_slice(&(*target.ns).params.nsid.to_le_bytes());
            let lbads = (*target.ns).lbaf.ds;
            let lba = (job.offset as u64)
                .checked_shr(u32::from(lbads))
                .unwrap_or(u64::MAX);
            if lba < u64::from_le((*target.ns).id_ns.nsze) {
                entry[2] |= 2;
                entry[16..24].copy_from_slice(&lba.to_le_bytes());
            }
            entry[24] = 2;
            entry[25] = 0x81;
            finish(raw, entry);
            return;
        }
        (*raw).offset += (*raw).pending as i64;
        (*raw).done += (*raw).pending as u128;
        ffi::qemu_bh_schedule((*raw).bh);
    }
}

unsafe extern "C" fn step(opaque: *mut c_void) {
    unsafe {
        let raw = opaque.cast::<Job>();
        if let Some(reason) = (*raw).cancel {
            if (*raw).acb.is_null() {
                finish(raw, result((*raw).controller, reason));
            }
            return;
        }
        if (*raw).paused || !(*raw).acb.is_null() {
            return;
        }
        let job = &mut *raw;
        if job.done == 0 && job.index == 0 && job.offset == 0 {
            // Reserved scratch RAM belongs exclusively to this operation.
            for pattern in [0xa5, 0x5a] {
                for byte in &mut job.buffer {
                    ptr::write_volatile(byte, pattern);
                }
                if job
                    .buffer
                    .iter()
                    .any(|byte| ptr::read_volatile(byte) != pattern)
                {
                    let mut entry = result(job.controller, 7);
                    entry[1] = 1;
                    finish(raw, entry);
                    return;
                }
            }
        }
        {
            let mut states = CONTROLLERS.lock().unwrap();
            let controller = states
                .iter_mut()
                .find(|c| c.address == job.controller as usize)
                .unwrap();
            controller.state.percent = (u128::from(job.done) * 100
                / u128::from(job.total))
            .min(99) as u8;
        }
        while job.index < job.targets.len() {
            let target = &job.targets[job.index];
            if target.length < 0 {
                finish(raw, result(job.controller, 5));
                return;
            }
            if !matches!((*target.ns).csi, 0 | 2) {
                let endpoint = (*target.ns).sigbpf.cast::<Endpoint>();
                if endpoint.is_null()
                    || (*endpoint).endpoint.is_null()
                    || (*endpoint).command.is_none()
                    || ((*target.ns).csi == 3
                        && ((*endpoint).memory.is_null()
                            || ffi::memory_region_size((*endpoint).memory)
                                == 0))
                {
                    let mut entry = result(job.controller, 7);
                    entry[1] = 3;
                    finish(raw, entry);
                    return;
                }
            }
            if job.offset == target.length {
                if target.length == 0 {
                    job.done += 1;
                }
                job.index += 1;
                job.offset = 0;
                continue;
            }
            job.pending =
                (target.length - job.offset).min(CHUNK as i64) as usize;
            ffi::qemu_iovec_reset(&mut job.iov);
            ffi::qemu_iovec_add(
                &mut job.iov,
                job.buffer.as_mut_ptr().cast(),
                job.pending,
            );
            job.acb = ffi::blk_aio_preadv(
                target.block,
                job.offset,
                &mut job.iov,
                0,
                Some(completed),
                opaque,
            );
            return;
        }
        finish(raw, result(job.controller, 0));
    }
}

/// Retire the outstanding native read before exposing the final result.
pub(crate) unsafe fn abort(n: *mut NvmeCtrl, nsid: Option<u32>, reason: u8) {
    unsafe {
        let raw = {
            let states = CONTROLLERS.lock().unwrap();
            let Some(controller) = states
                .iter()
                .find(|c| c.address == n as usize && c.job != 0)
            else {
                return;
            };
            if nsid.is_some_and(|id| !controller.state.namespaces.contains(&id))
            {
                return;
            }
            controller.job as *mut Job
        };
        (*raw).cancel = Some(reason);
        if !(*raw).acb.is_null() {
            ffi::blk_aio_cancel_async((*raw).acb);
        } else {
            ffi::qemu_bh_schedule((*raw).bh);
        }
        while CONTROLLERS
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.address == n as usize && c.job != 0)
        {
            ffi::aio_poll(ffi::qemu_get_aio_context(), true);
        }
    }
}

pub(crate) struct Paused(usize);

pub(crate) unsafe fn pause(n: *mut NvmeCtrl) -> Paused {
    unsafe {
        let current = CONTROLLERS
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.address == n as usize && c.job != 0)
            .map(|c| (c.state.code, c.job));
        match current {
            Some((1, _)) => {
                abort(n, None, 2);
                Paused(0)
            }
            Some((_, job)) => {
                (*(job as *mut Job)).paused = true;
                Paused(job)
            }
            None => Paused(0),
        }
    }
}

impl Drop for Paused {
    fn drop(&mut self) {
        unsafe {
            if self.0 != 0
                && CONTROLLERS.lock().unwrap().iter().any(|c| c.job == self.0)
            {
                let job = &mut *(self.0 as *mut Job);
                job.paused = false;
                ffi::qemu_bh_schedule(job.bh);
            }
        }
    }
}

unsafe fn retire(n: *mut NvmeCtrl) {
    unsafe {
        if let Some(raw) = CONTROLLERS
            .lock()
            .unwrap()
            .iter()
            .find(|c| {
                c.address == n as usize && c.state.code == 2 && c.job != 0
            })
            .map(|c| c.job)
        {
            (*(raw as *mut Job)).preserve = true;
        }
        abort(n, None, 2);
    }
}

pub(crate) unsafe fn close(n: *mut NvmeCtrl) {
    unsafe {
        retire(n);
        CONTROLLERS
            .lock()
            .unwrap()
            .retain(|c| c.address != n as usize);
    }
}

pub(crate) unsafe fn command(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let nsid = dispatch::word(cmd, 4);
        let code = dispatch::word(cmd, 40);
        let mut states = CONTROLLERS.lock().unwrap();
        let Some(controller) =
            states.iter_mut().find(|c| c.address == n as usize)
        else {
            return 1 | (1 << 14);
        };
        if (*cmd).flags & 3 != 0
            || !matches!(code, 1 | 2 | 15)
            || (44..64).step_by(4).any(|at| dispatch::word(cmd, at) != 0)
        {
            return INVALID_FIELD;
        }
        if code == 15 {
            drop(states);
            abort(n, None, 1);
            return 0;
        }
        if controller.state.code != 0 {
            return 0x11d;
        }
        let mut ids = Vec::new();
        if nsid == u32::MAX {
            for id in 1..=NAMESPACES as u32 {
                if !dispatch::namespace(n, id).is_null() {
                    ids.push(id);
                }
            }
        } else if nsid != 0 {
            if nsid > NAMESPACES as u32 {
                return 0xb | (1 << 14);
            }
            if dispatch::namespace(n, nsid).is_null() {
                return if !(*n).subsys.is_null()
                    && !(*(*n).subsys).namespaces[nsid as usize].is_null()
                {
                    INVALID_FIELD
                } else {
                    0xb | (1 << 14)
                };
            }
            ids.push(nsid);
        }
        let mut state = controller.state.clone();
        state.code = code as u8;
        state.percent = 0;
        state.scope = nsid;
        state.namespaces = ids;
        if controller.save(&state).is_err() {
            return 6;
        }
        controller.state = state;
        drop(states);
        launch(n);
        0
    }
}

pub(crate) unsafe fn log(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let dw10 = dispatch::word(cmd, 40);
        let dw11 = dispatch::word(cmd, 44);
        let offset = (u64::from(dispatch::word(cmd, 52)) << 32)
            | u64::from(dispatch::word(cmd, 48));
        if (*cmd).flags & 3 != 0
            || dw10 & 0x7f00 != 0
            || dw11 >> 16 != 0
            || dispatch::word(cmd, 56) != 0
            || offset & 3 != 0
            || offset >= LOG_BYTES as u64
        {
            return INVALID_FIELD;
        }
        let length =
            ((((u64::from(dw11) & 0xffff) << 16) | u64::from(dw10 >> 16)) + 1)
                * 4;
        let length = match dispatch::payload_limit(n, length) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let mut bytes = [0; LOG_BYTES];
        {
            let states = CONTROLLERS.lock().unwrap();
            let Some(controller) =
                states.iter().find(|c| c.address == n as usize)
            else {
                return 0x109 | (1 << 14);
            };
            bytes[0] = controller.state.code;
            bytes[1] = controller.state.percent;
            for (target, entry) in bytes[4..]
                .chunks_exact_mut(28)
                .zip(controller.state.entries)
            {
                target.copy_from_slice(&entry);
            }
        }
        let mut response = vec![0; length];
        let count = length.min(LOG_BYTES - offset as usize);
        response[..count]
            .copy_from_slice(&bytes[offset as usize..offset as usize + count]);
        dispatch::to_host(n, req, &mut response)
    }
}
