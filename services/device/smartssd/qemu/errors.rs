// SPDX-License-Identifier: GPL-2.0-or-later
//! Error Information entries and persistent controller error counters.

use std::{
    collections::VecDeque,
    ffi::{c_void, CStr},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::PathBuf,
    ptr,
    sync::Mutex,
};

use crate::{dispatch, ffi, INVALID_FIELD};
use ffi::{NvmeCtrl, NvmeRequest};

const ENTRIES: usize = 64;
const MORE: u16 = 1 << 13;
static CONTROLLERS: Mutex<Vec<Controller>> = Mutex::new(Vec::new());

/// SQE byte and bit position for an error in a Computational Programs field.
/// Payload errors and limits determined by controller resources retain FFFFh.
fn program_location(opcode: u8, admin: bool, status: u16) -> u16 {
    match (admin, opcode, status) {
        (true, 0x85 | 0x88, 0x18f | 0x196 | 0x199) => 40,
        (true, 0x85, 0x190) => 42,
        (true, 0x85, 0x19a) => 40,
        (true, 0x85, 0x19b) => 44,
        (true, 0x89, 0x18d | 0x195) => 42,
        (true, 0x89, 0x191) => 44,
        (false, 1, 0x18f | 0x196 | 0x198) => 8,
        (false, 1, 0x18d) => 10,
        (false, 1, 0x191) => 12,
        _ => u16::MAX,
    }
}

struct Controller {
    address: usize,
    path: Option<PathBuf>,
    count: u64,
    total: u128,
    entries: VecDeque<[u8; 64]>,
}

impl Controller {
    fn advance(&mut self) -> io::Result<u64> {
        let count = self.count.wrapping_add(1).max(1);
        let total = self.total.saturating_add(1);
        if let Some(path) = &self.path {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(b"SIGBERR1");
            bytes[8..16].copy_from_slice(&count.to_le_bytes());
            bytes[16..].copy_from_slice(&total.to_le_bytes());
            let pending = path.with_extension("pending");
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&pending)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(pending, path)?;
            File::open(path.parent().unwrap())?.sync_all()?;
        }
        self.count = count;
        self.total = total;
        Ok(count)
    }

    fn push(&mut self, mut entry: [u8; 64]) -> io::Result<()> {
        entry[..8].copy_from_slice(&self.advance()?.to_le_bytes());
        entry[63] = 1;
        if self.entries.len() == ENTRIES {
            self.entries.pop_back();
        }
        self.entries.push_front(entry);
        Ok(())
    }
}

pub(crate) unsafe fn prepare(n: *mut NvmeCtrl) -> io::Result<()> {
    // SAFETY: The start callback owns the controller and its serial string.
    unsafe {
        let mut states = CONTROLLERS.lock().unwrap();
        if states.iter().any(|s| s.address == n as usize) {
            return Ok(());
        }
        let directory = std::env::var_os("SIGBPF_ERROR_STATE_DIR")
            .or_else(|| std::env::var_os("SIGBPF_SANITIZE_STATE_DIR"));
        let path = directory.map(|directory| {
            let serial = CStr::from_ptr((*n).params.serial).to_bytes();
            let name = serial
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            PathBuf::from(directory)
                .join(format!("{name}-{}.errors", (*n).cntlid))
        });
        let mut count = 0;
        let mut total = 0;
        if let Some(path) = &path {
            fs::create_dir_all(path.parent().unwrap())?;
            match fs::read(path) {
                Ok(bytes) => {
                    if bytes.len() != 32 || &bytes[..8] != b"SIGBERR1" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "error counter state",
                        ));
                    }
                    count =
                        u64::from_le_bytes(bytes[8..16].try_into().unwrap());
                    total =
                        u128::from_le_bytes(bytes[16..].try_into().unwrap());
                    if (count == 0) != (total == 0) || u128::from(count) > total
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "error counter values",
                        ));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        states.push(Controller {
            address: n as usize,
            path,
            count,
            total,
            entries: VecDeque::new(),
        });
        (*n).id_ctrl.elpe = (ENTRIES - 1) as u8;
        Ok(())
    }
}

unsafe fn failed(n: *mut NvmeCtrl) {
    unsafe {
        let status = ptr::addr_of_mut!((*n).bar.csts);
        status.write_unaligned(
            (u32::from_le(status.read_unaligned()) | 2).to_le(),
        );
    }
}

pub(crate) unsafe fn completion(n: *mut NvmeCtrl, req: *mut NvmeRequest) {
    // SAFETY: Called once with the final command status, before CQ ownership
    // transfer. The queue and command remain owned throughout this callback.
    unsafe {
        if (*req).status & 0x7ff == 0 {
            return;
        }
        let mut states = CONTROLLERS.lock().unwrap();
        let Some(state) = states.iter_mut().find(|s| s.address == n as usize)
        else {
            return;
        };
        let cmd = ptr::addr_of!((*req).cmd);
        let sqid = (*(*req).sq).sqid;
        let nsid = dispatch::word(cmd, 4);
        let ns = dispatch::namespace(n, nsid);
        let mut entry = [0; 64];
        entry[8..10].copy_from_slice(&sqid.to_le_bytes());
        entry[10..12].copy_from_slice(&(*cmd).cid.to_ne_bytes());
        let status = (*req).status | MORE;
        entry[12..14].copy_from_slice(&(status << 1).to_le_bytes());
        let location: u16 = match (*req).status & 0x7ff {
            1 => 0,
            0xb => 4,
            code if !ns.is_null() && (*ns).csi == 4 => {
                program_location((*cmd).opcode, sqid == 0, code)
            }
            _ => u16::MAX,
        };
        entry[14..16].copy_from_slice(&location.to_le_bytes());
        entry[24..28].copy_from_slice(&nsid.to_le_bytes());
        if !ns.is_null() {
            entry[30] = (*ns).csi;
            if sqid != 0 && (*ns).csi == 0 && matches!((*cmd).opcode, 1 | 2 | 5)
            {
                let lba = u64::from(dispatch::word(cmd, 40))
                    | (u64::from(dispatch::word(cmd, 44)) << 32);
                entry[16..24].copy_from_slice(&lba.to_le_bytes());
            }
        }
        entry[31] = (*cmd).opcode;
        if let Some(capacity) = crate::namespace::capacity_error(req) {
            entry[32..40].copy_from_slice(&capacity.to_le_bytes());
        }
        if state.push(entry).is_ok() {
            (*req).status = status;
        } else {
            failed(n);
            (*req).status = 6 | (1 << 14);
        }
    }
}

pub(crate) unsafe fn event(n: *mut NvmeCtrl, info: u8) {
    unsafe {
        let mut states = CONTROLLERS.lock().unwrap();
        if let Some(state) = states.iter_mut().find(|s| s.address == n as usize)
        {
            let mut entry = [0; 64];
            entry[8..12].fill(0xff);
            let status: u16 = if info <= 1 { 2 } else { 6 };
            entry[12..14].copy_from_slice(&(status << 1).to_le_bytes());
            entry[14..16].fill(0xff);
            if state.push(entry).is_err() {
                failed(n);
            }
        }
    }
}

pub(crate) fn reset(n: *mut NvmeCtrl) {
    if let Some(state) = CONTROLLERS
        .lock()
        .unwrap()
        .iter_mut()
        .find(|s| s.address == n as usize)
    {
        state.entries.clear();
    }
}

pub(crate) fn close(n: *mut NvmeCtrl) {
    CONTROLLERS
        .lock()
        .unwrap()
        .retain(|s| s.address != n as usize);
}

pub(crate) unsafe fn log(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let dw10 = dispatch::word(cmd, 40);
        let dw11 = dispatch::word(cmd, 44);
        let offset = u64::from(dispatch::word(cmd, 48))
            | (u64::from(dispatch::word(cmd, 52)) << 32);
        if (*cmd).flags != 0
            || !matches!(dispatch::word(cmd, 4), 0 | u32::MAX)
            || dw10 & 0x7f00 != 0
            || dw11 >> 16 != 0
            || dispatch::word(cmd, 56) & (1 << 23) != 0
            || offset & 3 != 0
            || offset >= (ENTRIES * 64) as u64
        {
            return INVALID_FIELD;
        }
        let length =
            ((u64::from(dw11 & 0xffff) << 16) | u64::from(dw10 >> 16)) + 1;
        let length = match dispatch::payload_limit(n, length * 4) {
            Ok(value) => value,
            Err(status) => return status,
        };
        let mut response = vec![0; length];
        {
            let states = CONTROLLERS.lock().unwrap();
            if let Some(state) = states.iter().find(|s| s.address == n as usize)
            {
                for (index, entry) in state.entries.iter().enumerate() {
                    let start = (index * 64).max(offset as usize);
                    let end = (index * 64 + 64).min(offset as usize + length);
                    if start < end {
                        response
                            [start - offset as usize..end - offset as usize]
                            .copy_from_slice(
                                &entry[start - index * 64..end - index * 64],
                            );
                    }
                }
            }
        }
        let status = dispatch::to_host(n, req, &mut response);
        if status == 0 && dw10 & (1 << 15) == 0 {
            crate::sanitize::nvme_clear_events(n, 0);
        }
        status
    }
}

extern "C" {
    fn nvme_c2h_native(
        n: *mut NvmeCtrl,
        data: *mut c_void,
        length: u32,
        req: *mut NvmeRequest,
    ) -> u16;
}

#[no_mangle]
pub unsafe extern "C" fn nvme_c2h(
    n: *mut NvmeCtrl,
    data: *mut c_void,
    length: u32,
    req: *mut NvmeRequest,
) -> u16 {
    // SAFETY: Native callers supply a writable response slice for the whole
    // synchronous transfer. Only the SMART counter's overlapping bytes change.
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        if (*(*req).sq).sqid == 0
            && (*cmd).opcode == 2
            && dispatch::word(cmd, 40) & 255 == 2
        {
            let offset = u64::from(dispatch::word(cmd, 48))
                | (u64::from(dispatch::word(cmd, 52)) << 32);
            let states = CONTROLLERS.lock().unwrap();
            if let Some(state) = states.iter().find(|s| s.address == n as usize)
            {
                let count = state.total.to_le_bytes();
                let start = offset.max(176);
                let end = offset.saturating_add(u64::from(length)).min(192);
                if start < end {
                    ptr::copy_nonoverlapping(
                        count.as_ptr().add((start - 176) as usize),
                        data.cast::<u8>().add((start - offset) as usize),
                        (end - start) as usize,
                    );
                }
            }
        }
        if crate::persistent::capture(req, data, length) {
            return 0;
        }
        nvme_c2h_native(n, data, length, req)
    }
}
