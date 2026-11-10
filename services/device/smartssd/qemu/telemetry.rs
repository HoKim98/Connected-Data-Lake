// SPDX-License-Identifier: GPL-2.0-or-later
//! Controller-scoped telemetry snapshots and durable media-error captures.

use std::{
    ffi::CStr,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::PathBuf,
    ptr,
    sync::Mutex,
};

use crate::{dispatch, ffi, INVALID_FIELD, NAMESPACES};
use ffi::{NvmeCtrl, NvmeRequest};

const BLOCK: usize = 512;
const MAX_LOG: usize = 4 << 20;
const INTERNAL: u16 = 6 | (1 << 14);
static CONTROLLERS: Mutex<Vec<Controller>> = Mutex::new(Vec::new());

struct Controller {
    address: usize,
    path: PathBuf,
    host: Vec<u8>,
    device: Vec<u8>,
    migration: usize,
}

impl Drop for Controller {
    fn drop(&mut self) {
        // SAFETY: Device exit still owns the migration blocker.
        unsafe {
            let mut reason = self.migration as *mut ffi::Error;
            ffi::migrate_del_blocker(&mut reason);
        }
    }
}

impl Controller {
    fn save(&self, bytes: &[u8]) -> io::Result<()> {
        let pending = self.path.with_extension("telemetry-pending");
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&pending)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(pending, &self.path)?;
        File::open(self.path.parent().unwrap())?.sync_all()
    }
}

fn empty(lid: u8, revision: u32) -> Vec<u8> {
    let mut bytes = vec![0; BLOCK];
    bytes[0] = lid;
    if revision > 0x0002_0000 {
        bytes[if lid == 7 { 380 } else { 381 }] = 1;
    }
    bytes
}

fn load(path: &PathBuf, revision: u32) -> io::Result<Vec<u8>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(empty(8, revision));
        }
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take((MAX_LOG + 1) as u64).read_to_end(&mut bytes)?;
    let invalid = || io::Error::other("controller telemetry state");
    if bytes.len() < BLOCK
        || bytes.len() > MAX_LOG
        || bytes.len() % BLOCK != 0
        || bytes[0] != 8
        || bytes[382] > 1
    {
        return Err(invalid());
    }
    let end = |at| u16::from_le_bytes([bytes[at], bytes[at + 1]]) as usize;
    if end(8) > end(10)
        || end(10) > end(12)
        || (end(12) + 1) * BLOCK != bytes.len()
        || (bytes[382] == 1 && end(8) == 0)
        || (end(8) != 0 && &bytes[BLOCK..BLOCK + 8] != b"SIGBTLM1")
    {
        return Err(invalid());
    }
    Ok(bytes)
}

pub(crate) unsafe fn prepare(n: *mut NvmeCtrl) -> io::Result<()> {
    // SAFETY: Controller start owns the QOM object under BQL.
    unsafe {
        let mut states = CONTROLLERS.lock().unwrap();
        if states.iter().any(|state| state.address == n as usize) {
            (*n).id_ctrl.lpa |= 1 << 3;
            return Ok(());
        }
        let Some(directory) = std::env::var_os("SIGBPF_TELEMETRY_STATE_DIR")
        else {
            return Ok(());
        };
        let serial = CStr::from_ptr((*n).params.serial)
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let path = PathBuf::from(directory)
            .join(format!("{serial}-{}.telemetry", (*n).cntlid));
        fs::create_dir_all(path.parent().unwrap())?;
        let revision = u32::from_le((*n).id_ctrl.ver);
        let device = load(&path, revision)?;
        let mut reason = ptr::null_mut();
        crate::error(
            &mut reason,
            c"NVMe telemetry state belongs to this VM host",
        );
        let mut error = ptr::null_mut();
        if ffi::migrate_add_blocker(&mut reason, &mut error) != 0 {
            ffi::error_free(error);
            return Err(io::Error::other(
                "controller telemetry migration ownership",
            ));
        }
        states.push(Controller {
            address: n as usize,
            path,
            host: empty(7, revision),
            device,
            migration: reason as usize,
        });
        (*n).id_ctrl.lpa |= 1 << 3;
        Ok(())
    }
}

/// Data areas describe controller registers, attached namespaces and queues.
/// They contain numeric state only; guest payloads and host pointers stay
/// private.
unsafe fn snapshot(n: *mut NvmeCtrl, lid: u8, reason: &[u8; 32]) -> Vec<u8> {
    unsafe {
        let mut bytes = empty(lid, u32::from_le((*n).id_ctrl.ver));
        bytes[384..416].copy_from_slice(reason);
        bytes.resize(2 * BLOCK, 0);
        let area = &mut bytes[BLOCK..];
        area[..8].copy_from_slice(b"SIGBTLM1");
        area[8..12].copy_from_slice(&1u32.to_le_bytes());
        area[12..14].copy_from_slice(&(*n).cntlid.to_le_bytes());
        area[14..16].copy_from_slice(&(*n).temperature.to_le_bytes());
        area[16..24].copy_from_slice(&(*n).starttime_ms.to_le_bytes());
        area[24..32].copy_from_slice(&(*n).sigbpf_change_count.to_le_bytes());
        area[32..52].copy_from_slice(&(*n).id_ctrl.sn);
        area[52..92].copy_from_slice(&(*n).id_ctrl.mn);
        area[92..100].copy_from_slice(&(*n).id_ctrl.fr);
        area[100..104]
            .copy_from_slice(&(*n).features.async_config.to_le_bytes());
        area[104] = (*n).outstanding_aers;
        area[105] = (*n).aer_mask;
        area[112..120].copy_from_slice(
            &ptr::addr_of!((*n).bar.cap).read_unaligned().to_ne_bytes(),
        );
        area[120..124].copy_from_slice(
            &ptr::addr_of!((*n).bar.cc).read_unaligned().to_ne_bytes(),
        );
        area[124..128].copy_from_slice(
            &ptr::addr_of!((*n).bar.csts).read_unaligned().to_ne_bytes(),
        );
        bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
        let mut namespaces = 0u32;
        for id in 1..=NAMESPACES as u32 {
            let ns = dispatch::namespace(n, id);
            if ns.is_null() {
                continue;
            }
            let mut entry = [0; 32];
            entry[..4].copy_from_slice(&id.to_le_bytes());
            entry[4] = (*ns).csi;
            let format = ((*ns).id_ns.flbas & 15) as usize;
            entry[5] = (*ns).id_ns.lbaf[format].ds;
            entry[6..8]
                .copy_from_slice(&(*ns).id_ns.lbaf[format].ms.to_ne_bytes());
            entry[8..16].copy_from_slice(&(*ns).id_ns.nsze.to_ne_bytes());
            entry[16..24].copy_from_slice(&(*ns).id_ns.ncap.to_ne_bytes());
            entry[24..32].copy_from_slice(&(*ns).id_ns.nuse.to_ne_bytes());
            bytes.extend_from_slice(&entry);
            namespaces += 1;
        }
        bytes.resize(bytes.len().div_ceil(BLOCK) * BLOCK, 0);
        let area2 = (bytes.len() / BLOCK - 1) as u16;
        bytes[10..12].copy_from_slice(&area2.to_le_bytes());
        let mut queues = 0u32;
        for id in 0..(*n).num_queues as usize {
            let sq = *(*n).sq.add(id);
            let cq = *(*n).cq.add(id);
            for completion in [false, true] {
                let mut entry = [0; 20];
                entry[0] = u8::from(completion);
                if completion {
                    if cq.is_null() {
                        continue;
                    }
                    entry[1] = (*cq).phase;
                    entry[2..4].copy_from_slice(&(*cq).cqid.to_le_bytes());
                    entry[4..8].copy_from_slice(&(*cq).head.to_le_bytes());
                    entry[8..12].copy_from_slice(&(*cq).tail.to_le_bytes());
                    entry[12..16].copy_from_slice(&(*cq).size.to_le_bytes());
                    entry[16..20].copy_from_slice(&(*cq).vector.to_le_bytes());
                } else {
                    if sq.is_null() {
                        continue;
                    }
                    entry[2..4].copy_from_slice(&(*sq).sqid.to_le_bytes());
                    entry[4..8].copy_from_slice(&(*sq).head.to_le_bytes());
                    entry[8..12].copy_from_slice(&(*sq).tail.to_le_bytes());
                    entry[12..16].copy_from_slice(&(*sq).size.to_le_bytes());
                    entry[16..18].copy_from_slice(&(*sq).cqid.to_le_bytes());
                }
                bytes.extend_from_slice(&entry);
                queues += 1;
            }
        }
        bytes.resize(bytes.len().div_ceil(BLOCK) * BLOCK, 0);
        let area3 = (bytes.len() / BLOCK - 1) as u16;
        bytes[12..14].copy_from_slice(&area3.to_le_bytes());
        bytes[BLOCK + 128..BLOCK + 132]
            .copy_from_slice(&namespaces.to_le_bytes());
        bytes[BLOCK + 132..BLOCK + 136].copy_from_slice(&queues.to_le_bytes());
        bytes
    }
}

pub(crate) unsafe fn notify(n: *mut NvmeCtrl) {
    unsafe {
        if (*n).features.async_config & (1 << 10) == 0 {
            return;
        }
        let available =
            CONTROLLERS.lock().unwrap().iter().any(|state| {
                state.address == n as usize && state.device[382] == 1
            });
        if available {
            crate::events::enqueue(n, 2, 8);
        }
    }
}

pub(crate) unsafe fn completion(n: *mut NvmeCtrl, req: *mut NvmeRequest) {
    // SAFETY: The completion hook still owns the request and its queue.
    unsafe {
        let status = (*req).status & 0x7ff;
        if status != 6 && status >> 8 != 2 {
            return;
        }
        let mut states = CONTROLLERS.lock().unwrap();
        let Some(state) = states.iter_mut().find(|s| s.address == n as usize)
        else {
            return;
        };
        // Keep the first outstanding capture stable through host collection.
        if state.device[382] != 0 {
            return;
        }
        let cmd = ptr::addr_of!((*req).cmd);
        if (*(*req).sq).sqid == 0 && (*cmd).opcode == 2 {
            return;
        }
        let mut reason = [0; 32];
        reason[..8].copy_from_slice(b"SIGBERR1");
        reason[8..10].copy_from_slice(&status.to_le_bytes());
        reason[10] = (*cmd).opcode;
        reason[12..14].copy_from_slice(&(*(*req).sq).sqid.to_le_bytes());
        reason[16..20].copy_from_slice(&dispatch::word(cmd, 4).to_le_bytes());
        reason[20..24].copy_from_slice(&dispatch::word(cmd, 40).to_le_bytes());
        reason[24..28].copy_from_slice(&dispatch::word(cmd, 44).to_le_bytes());
        let mut bytes = snapshot(n, 8, &reason);
        bytes[382] = 1;
        bytes[383] = state.device[383].wrapping_add(1);
        if state.save(&bytes).is_err() {
            let csts = ptr::addr_of_mut!((*n).bar.csts);
            csts.write_unaligned(
                (u32::from_le(csts.read_unaligned()) | 2).to_le(),
            );
            return;
        }
        state.device = bytes;
        let created = state.device[..BLOCK].to_vec();
        drop(states);
        crate::persistent::event(n, 12, 1, &created);
        notify(n);
    }
}

pub(crate) unsafe fn log(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let dw10 = dispatch::word(cmd, 40);
        let dw11 = dispatch::word(cmd, 44);
        let lid = dw10 as u8;
        let offset = u64::from(dispatch::word(cmd, 48))
            | u64::from(dispatch::word(cmd, 52)) << 32;
        let length =
            (((u64::from(dw11 & 0xffff) << 16) | u64::from(dw10 >> 16)) + 1)
                * 4;
        if (*cmd).flags != 0
            || !matches!(dispatch::word(cmd, 4), 0 | u32::MAX)
            || (lid == 7 && dw10 & 0x7000 != 0)
            || (lid == 8 && dw10 & 0x7f00 != 0)
            || dw11 >> 16 != 0
            || dispatch::word(cmd, 56) & 0x00ff_ffff != 0
            || dispatch::word(cmd, 60) != 0
            || offset % BLOCK as u64 != 0
            || length % BLOCK as u64 != 0
            || offset.checked_add(length).is_none()
        {
            return INVALID_FIELD;
        }
        let length = match dispatch::payload_limit(n, length) {
            Ok(length) => length,
            Err(status) => return status,
        };
        let mut response = vec![0; length];
        {
            let mut states = CONTROLLERS.lock().unwrap();
            let Some(state) =
                states.iter_mut().find(|s| s.address == n as usize)
            else {
                return INVALID_FIELD;
            };
            if lid == 7 && dw10 & (1 << 8) != 0 {
                let mut reason = [0; 32];
                reason[..8].copy_from_slice(b"SIGBHOST");
                let mut bytes = snapshot(n, 7, &reason);
                bytes[381] = state.host[381].wrapping_add(1);
                state.host = bytes;
                crate::persistent::event(n, 12, 1, &state.host[..BLOCK]);
            }
            state.host[382..384].copy_from_slice(&state.device[382..384]);
            let source = if lid == 7 { &state.host } else { &state.device };
            if offset < source.len() as u64 {
                let start = offset as usize;
                let size = length.min(source.len() - start);
                response[..size].copy_from_slice(&source[start..start + size]);
            }
        }
        let status = dispatch::to_host(n, req, &mut response);
        if status == 0 && lid == 8 && dw10 & (1 << 15) == 0 {
            {
                let mut states = CONTROLLERS.lock().unwrap();
                let state = states
                    .iter_mut()
                    .find(|s| s.address == n as usize)
                    .unwrap();
                let revision = u32::from_le((*n).id_ctrl.ver);
                let mut bytes = if revision >= 0x0002_0400 {
                    state.device.clone()
                } else {
                    // Up to Base 2.3, TCDA=0 reports a header-only log.
                    let mut bytes = empty(8, revision);
                    bytes[383] = state.device[383];
                    bytes
                };
                bytes[382] = 0;
                if state.save(&bytes).is_err() {
                    return INTERNAL;
                }
                state.device = bytes;
            }
            crate::events::clear(n, 8);
        }
        status
    }
}

pub(crate) fn close(n: *mut NvmeCtrl) {
    CONTROLLERS
        .lock()
        .unwrap()
        .retain(|state| state.address != n as usize);
}
