// SPDX-License-Identifier: GPL-2.0-or-later
//! Subsystem-owned persistent events and immutable host reporting contexts.

use std::{
    cell::RefCell,
    collections::VecDeque,
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    mem,
    path::PathBuf,
    ptr,
    sync::Mutex,
};

use crate::{dispatch, ffi, INVALID_FIELD};
use ffi::{NvmeCtrl, NvmeRequest};

const MAX_LOG: usize = 80 * 65536;
const DAY: i64 = 86_400_000_000_000;
const INTERNAL: u16 = 6 | (1 << 14);
const SEQUENCE: u16 = 12 | (1 << 14);
static STORES: Mutex<Vec<Store>> = Mutex::new(Vec::new());
thread_local! {
    static CAPTURE: RefCell<Option<(usize, [u8; 512])>> = const { RefCell::new(None) };
}

struct Controller {
    address: usize,
    timer: usize,
    started: u64,
    formats: Vec<(usize, bool)>,
    reset_format: bool,
}

impl Drop for Controller {
    fn drop(&mut self) {
        // SAFETY: BQL serializes timer callbacks and controller removal.
        unsafe {
            let timer = self.timer as *mut ffi::QEMUTimer;
            ffi::timer_del(timer);
            drop(Box::from_raw(timer));
        }
    }
}

struct Store {
    key: usize,
    path: PathBuf,
    _owner: File,
    events: VecDeque<Vec<u8>>,
    size: usize,
    elapsed: u64,
    clock: u64,
    cycles: u64,
    serial: u64,
    reported: u64,
    generation: u16,
    context: Option<(u16, Vec<u8>)>,
    controllers: Vec<Controller>,
    migration: usize,
}

impl Drop for Store {
    fn drop(&mut self) {
        unsafe {
            let mut reason = self.migration as *mut ffi::Error;
            ffi::migrate_del_blocker(&mut reason);
        }
    }
}

fn clock() -> u64 {
    unsafe { ffi::qemu_clock_get_ns(1).max(0) as u64 / 1_000_000 }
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

unsafe fn timestamp(n: *mut NvmeCtrl) -> u64 {
    unsafe {
        let value = (*n).host_timestamp;
        let elapsed =
            clock().saturating_sub((*n).timestamp_set_qemu_clock_ms as u64);
        (value.wrapping_add(elapsed) & ((1 << 48) - 1))
            | (u64::from(value != 0) << 49)
    }
}

impl Store {
    fn load(key: usize, path: PathBuf) -> io::Result<Self> {
        let owner = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("pel-owner"))?;
        owner
            .try_lock()
            .map_err(|error| io::Error::other(error.to_string()))?;
        let mut state = Self {
            key,
            path,
            _owner: owner,
            events: VecDeque::new(),
            size: 512,
            elapsed: 0,
            clock: clock(),
            cycles: 0,
            serial: 0,
            reported: 0,
            generation: 0,
            context: None,
            controllers: Vec::new(),
            migration: 0,
        };
        let file = match File::open(&state.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(state)
            }
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take((MAX_LOG + 1) as u64).read_to_end(&mut bytes)?;
        let invalid = || io::Error::other("persistent NVMe event journal");
        if bytes.len() < 64
            || bytes.len() > MAX_LOG
            || &bytes[..8] != b"SIGBPEL1"
        {
            return Err(invalid());
        }
        let number =
            |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        state.elapsed = number(8);
        state.cycles = number(16);
        state.serial = number(24);
        state.reported = number(32);
        state.generation =
            u16::from_le_bytes(bytes[40..42].try_into().unwrap());
        let count =
            u32::from_le_bytes(bytes[44..48].try_into().unwrap()) as usize;
        let mut at = 64;
        while at < bytes.len() {
            if bytes.len() - at < 24 || bytes[at + 2] != 21 {
                return Err(invalid());
            }
            let length =
                u16::from_le_bytes(bytes[at + 22..at + 24].try_into().unwrap())
                    as usize;
            let end = at + 24 + length;
            if end > bytes.len() {
                return Err(invalid());
            }
            state.size += end - at;
            state.events.push_back(bytes[at..end].to_vec());
            at = end;
        }
        if state.events.len() != count || state.size > MAX_LOG {
            return Err(invalid());
        }
        Ok(state)
    }

    fn save(&mut self) -> io::Result<()> {
        let now = clock();
        self.elapsed =
            self.elapsed.saturating_add(now.saturating_sub(self.clock));
        self.clock = now;
        let mut bytes = vec![0; 64];
        bytes[..8].copy_from_slice(b"SIGBPEL1");
        for (at, value) in [
            (8, self.elapsed),
            (16, self.cycles),
            (24, self.serial),
            (32, self.reported),
        ] {
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes[40..42].copy_from_slice(&self.generation.to_le_bytes());
        bytes[44..48]
            .copy_from_slice(&(self.events.len() as u32).to_le_bytes());
        for event in &self.events {
            bytes.extend_from_slice(event);
        }
        let pending = self.path.with_extension("pel-pending");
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

    fn append(&mut self, event: Vec<u8>) {
        self.size += event.len();
        self.events.push_front(event);
        while self.size > MAX_LOG {
            self.size -= self.events.pop_back().unwrap().len();
        }
        self.serial = self.serial.wrapping_add(1);
    }

    unsafe fn fatal(&self) {
        unsafe {
            for owner in &self.controllers {
                let n = owner.address as *mut NvmeCtrl;
                let csts = ptr::addr_of_mut!((*n).bar.csts);
                csts.write_unaligned(
                    (u32::from_le(csts.read_unaligned()) | 2).to_le(),
                );
            }
        }
    }
}

pub(crate) unsafe fn event(
    n: *mut NvmeCtrl,
    kind: u8,
    revision: u8,
    data: &[u8],
) {
    unsafe {
        let mut stores = STORES.lock().unwrap();
        let Some(store) = stores.iter_mut().find(|s| s.key == key(n)) else {
            return;
        };
        let mut bytes = vec![0; 24];
        bytes[0] = kind;
        bytes[1] = revision;
        bytes[2] = 21;
        bytes[3] = 1;
        bytes[4..6].copy_from_slice(&(*n).cntlid.to_le_bytes());
        bytes[6..14].copy_from_slice(&timestamp(n).to_le_bytes());
        bytes[14..16].copy_from_slice(
            &ptr::addr_of!((*n).pri_ctrl_cap.portid)
                .read_unaligned()
                .to_ne_bytes(),
        );
        bytes[22..24].copy_from_slice(&(data.len() as u16).to_le_bytes());
        bytes.extend_from_slice(data);
        store.append(bytes);
        if store.save().is_err() {
            store.fatal();
        }
    }
}

/// Only the synchronous native SMART request owned by this module is
/// redirected.
pub(crate) unsafe fn capture(
    req: *mut NvmeRequest,
    data: *mut c_void,
    length: u32,
) -> bool {
    CAPTURE.with(|capture| {
        let mut capture = capture.borrow_mut();
        if let Some((address, bytes)) = capture.as_mut() {
            if *address == req as usize && length == 512 {
                unsafe {
                    ptr::copy_nonoverlapping(
                        data.cast(),
                        bytes.as_mut_ptr(),
                        512,
                    );
                }
                return true;
            }
        }
        false
    })
}

extern "C" {
    fn nvme_smart_info_native(
        n: *mut NvmeCtrl,
        rae: u8,
        length: u32,
        offset: u64,
        req: *mut NvmeRequest,
    ) -> u16;
    fn nvme_smart_event_native(n: *mut NvmeCtrl, event: u8);
    fn nvme_format_ns_cb_native(opaque: *mut c_void, ret: i32);
}

unsafe fn smart(n: *mut NvmeCtrl) -> Option<[u8; 512]> {
    unsafe {
        let mut sq: ffi::NvmeSQueue = mem::zeroed();
        sq.ctrl = n;
        let mut req: NvmeRequest = mem::zeroed();
        req.sq = &mut sq;
        req.cmd.opcode = 2;
        req.cmd.nsid = u32::MAX;
        req.cmd.cdw10 = 2u32.to_le();
        CAPTURE.with(|c| {
            *c.borrow_mut() =
                Some((&mut req as *mut NvmeRequest as usize, [0; 512]))
        });
        let status = nvme_smart_info_native(n, 1, 512, 0, &mut req);
        let bytes = CAPTURE.with(|c| c.borrow_mut().take().unwrap().1);
        (status == 0).then_some(bytes)
    }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_smart_info(
    n: *mut NvmeCtrl,
    rae: u8,
    length: u32,
    offset: u64,
    req: *mut NvmeRequest,
) -> u16 {
    unsafe { nvme_smart_info_native(n, rae, length, offset, req) }
}

#[no_mangle]
pub unsafe extern "C" fn nvme_smart_event(n: *mut NvmeCtrl, warning: u8) {
    unsafe {
        if let Some(bytes) = smart(n) {
            event(n, 5, 2, &[6, 0, 0, 0, bytes[0]]);
        }
        nvme_smart_event_native(n, warning);
    }
}

unsafe extern "C" fn periodic(opaque: *mut c_void) {
    unsafe {
        let n = opaque.cast::<NvmeCtrl>();
        if let Some(bytes) = smart(n) {
            event(n, 1, 1, &bytes);
        }
        let stores = STORES.lock().unwrap();
        if let Some(owner) = stores
            .iter()
            .flat_map(|s| &s.controllers)
            .find(|c| c.address == n as usize)
        {
            ffi::timer_mod_ns(
                owner.timer as *mut ffi::QEMUTimer,
                ffi::qemu_clock_get_ns(1).saturating_add(DAY),
            );
        }
    }
}

pub(crate) unsafe fn prepare(n: *mut NvmeCtrl) -> io::Result<()> {
    unsafe {
        let Some(directory) = std::env::var_os("SIGBPF_PERSISTENT_STATE_DIR")
        else {
            return Ok(());
        };
        let mut stores = STORES.lock().unwrap();
        let identity = key(n);
        if !stores.iter().any(|s| s.key == identity) {
            let name = &(*n).id_ctrl.subnqn;
            let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
            let mut path = PathBuf::from(directory);
            for part in name[..end].chunks(48) {
                path.push(
                    part.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                );
            }
            fs::create_dir_all(&path)?;
            let mut store = Store::load(identity, path.join("events.pel"))?;
            store.cycles = store.cycles.saturating_add(1);
            let mut reason = ptr::null_mut();
            crate::error(
                &mut reason,
                c"NVMe persistent event state belongs to this VM host",
            );
            let mut error = ptr::null_mut();
            if ffi::migrate_add_blocker(&mut reason, &mut error) != 0 {
                ffi::error_free(error);
                return Err(io::Error::other(
                    "persistent event migration ownership",
                ));
            }
            store.migration = reason as usize;
            store.save()?;
            stores.push(store);
        }
        let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
        if !store.controllers.iter().any(|c| c.address == n as usize) {
            let mut timer = Box::new(mem::zeroed::<ffi::QEMUTimer>());
            ffi::timer_init_full(
                &mut *timer,
                ptr::null_mut(),
                1,
                1,
                0,
                Some(periodic),
                n.cast(),
            );
            store.controllers.push(Controller {
                address: n as usize,
                timer: Box::into_raw(timer) as usize,
                started: clock(),
                formats: Vec::new(),
                reset_format: false,
            });
        }
        let owner = store
            .controllers
            .iter_mut()
            .find(|c| c.address == n as usize)
            .unwrap();
        owner.started = clock();
        ffi::timer_mod_ns(
            owner.timer as *mut ffi::QEMUTimer,
            ffi::qemu_clock_get_ns(1).saturating_add(DAY),
        );
        (*n).id_ctrl.lpa |= 1 << 4;
        (&mut (*n).id_ctrl.rsvd342)[10..14]
            .copy_from_slice(&80u32.to_le_bytes());
        let peers = if (*n).subsys.is_null() {
            vec![n]
        } else {
            (*(*n).subsys)
                .ctrls
                .iter()
                .copied()
                .filter(|p| {
                    !p.is_null()
                        && *p as usize != 0xffff
                        && (**p).parent_obj.sriov_pf.is_null()
                        && (**p).parent_obj.exp.sriov_vf.pf.is_null()
                })
                .collect()
        };
        let mut data = (*n).id_ctrl.fr.to_vec();
        for peer in peers {
            let mut descriptor = [0; 36];
            descriptor[..2].copy_from_slice(&(*peer).cntlid.to_le_bytes());
            descriptor[3] = u8::from(
                store
                    .controllers
                    .iter()
                    .find(|c| c.address == peer as usize)
                    .is_some_and(|c| c.reset_format || !c.formats.is_empty()),
            );
            descriptor[16..20].copy_from_slice(
                &(store.cycles.min(u32::MAX as u64) as u32).to_le_bytes(),
            );
            descriptor[20..28].copy_from_slice(&store.elapsed.to_le_bytes());
            descriptor[28..36].copy_from_slice(&timestamp(peer).to_le_bytes());
            data.extend_from_slice(&descriptor);
        }
        store
            .controllers
            .iter_mut()
            .find(|c| c.address == n as usize)
            .unwrap()
            .reset_format = false;
        drop(stores);
        event(n, 4, 1, &data);
        if let Some(bytes) = smart(n) {
            event(n, 1, 1, &bytes);
        }
        Ok(())
    }
}

pub(crate) fn reset(n: *mut NvmeCtrl) {
    let mut stores = STORES.lock().unwrap();
    for store in &mut *stores {
        if let Some(owner) = store
            .controllers
            .iter_mut()
            .find(|c| c.address == n as usize)
        {
            unsafe {
                ffi::timer_del(owner.timer as *mut ffi::QEMUTimer);
            }
            owner.reset_format |= !owner.formats.is_empty();
            owner.formats.clear();
            store.context = None;
            if store.save().is_err() {
                unsafe {
                    store.fatal();
                }
            }
        }
    }
}

pub(crate) fn close(n: *mut NvmeCtrl) {
    reset(n);
    let mut stores = STORES.lock().unwrap();
    for store in &mut *stores {
        store.controllers.retain(|c| c.address != n as usize);
    }
    stores.retain(|s| !s.controllers.is_empty());
}

pub(crate) unsafe fn before_timestamp(n: *mut NvmeCtrl) -> u64 {
    unsafe { timestamp(n) }
}

pub(crate) unsafe fn changed_timestamp(n: *mut NvmeCtrl, previous: u64) {
    let stores = STORES.lock().unwrap();
    let Some(owner) = stores
        .iter()
        .flat_map(|s| &s.controllers)
        .find(|c| c.address == n as usize)
    else {
        return;
    };
    let mut data = [0; 16];
    data[..8].copy_from_slice(&previous.to_le_bytes());
    data[8..]
        .copy_from_slice(&clock().saturating_sub(owner.started).to_le_bytes());
    drop(stores);
    unsafe {
        event(n, 3, 1, &data);
    }
}

// Layout of QEMU's native format callback object, including BlockAIOCB.
#[repr(C)]
struct Format {
    common: ffi::BlockAIOCB,
    aiocb: *mut ffi::BlockAIOCB,
    req: *mut NvmeRequest,
    ret: i32,
    ns: *mut ffi::NvmeNamespace,
    nsid: u32,
    broadcast: bool,
    offset: i64,
    lbaf: u8,
    mset: u8,
    pi: u8,
    pil: u8,
}

#[no_mangle]
pub unsafe extern "C" fn nvme_format_ns_cb(opaque: *mut c_void, ret: i32) {
    unsafe {
        let format = &mut *opaque.cast::<Format>();
        let req = format.req;
        let n = (*(*req).sq).ctrl;
        if ret >= 0 && format.ret >= 0 && !format.ns.is_null() {
            let mut stores = STORES.lock().unwrap();
            if let Some(owner) = stores
                .iter_mut()
                .flat_map(|s| &mut s.controllers)
                .find(|c| c.address == n as usize)
            {
                let first =
                    !owner.formats.iter().any(|(r, _)| *r == req as usize);
                if first {
                    owner.formats.push((req as usize, false));
                }
                if format.offset > 0 {
                    owner
                        .formats
                        .iter_mut()
                        .find(|(r, _)| *r == req as usize)
                        .unwrap()
                        .1 = true;
                }
                if first {
                    let cmd = ptr::addr_of!((*req).cmd);
                    let mut data = [0; 12];
                    data[..4]
                        .copy_from_slice(&dispatch::word(cmd, 4).to_le_bytes());
                    data[4] = (*n).id_ctrl.fna;
                    data[8..12].copy_from_slice(
                        &dispatch::word(cmd, 40).to_le_bytes(),
                    );
                    drop(stores);
                    event(n, 7, 1, &data);
                }
            }
        }
        nvme_format_ns_cb_native(opaque, ret);
    }
}

pub(crate) fn format_track(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> bool {
    let mut stores = STORES.lock().unwrap();
    let Some(owner) = stores
        .iter_mut()
        .flat_map(|s| &mut s.controllers)
        .find(|c| c.address == n as usize)
    else {
        return false;
    };
    if !owner.formats.iter().any(|(r, _)| *r == req as usize) {
        owner.formats.push((req as usize, true));
    }
    true
}

pub(crate) unsafe fn format_begin(n: *mut NvmeCtrl, req: *mut NvmeRequest) {
    unsafe {
        if !format_track(n, req) {
            return;
        }
        let cmd = ptr::addr_of!((*req).cmd);
        let mut data = [0; 12];
        data[..4].copy_from_slice(&dispatch::word(cmd, 4).to_le_bytes());
        data[4] = (*n).id_ctrl.fna;
        data[8..12].copy_from_slice(&dispatch::word(cmd, 40).to_le_bytes());
        event(n, 7, 1, &data);
    }
}

unsafe fn format_end(n: *mut NvmeCtrl, req: *mut NvmeRequest) {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let mut data = [0; 12];
        data[..4].copy_from_slice(&dispatch::word(cmd, 4).to_le_bytes());
        data[5] = if (*req).status == 0 { 0 } else { 3 };
        data[8..10].copy_from_slice(&((*req).status << 1).to_le_bytes());
        event(n, 8, 2, &data);
    }
}

pub(crate) unsafe fn completion(n: *mut NvmeCtrl, req: *mut NvmeRequest) {
    unsafe {
        if (*(*req).sq).sqid != 0 {
            return;
        }
        let cmd = ptr::addr_of!((*req).cmd);
        if (*cmd).opcode == 0x10 {
            let mut data = [0; 22];
            data[..8].copy_from_slice(&(*n).id_ctrl.fr);
            data[8..16].copy_from_slice(&(*n).id_ctrl.fr);
            data[16] = ((dispatch::word(cmd, 40) >> 3) & 7) as u8;
            data[17] = (dispatch::word(cmd, 40) & 7) as u8;
            data[18] = ((*req).status >> 8 & 7) as u8;
            data[19] = (*req).status as u8;
            if let Some(record) = crate::firmware::completion(n, req) {
                data = record;
            }
            event(n, 2, 1, &data);
        }
        if (*cmd).opcode == 0x80 {
            let mut stores = STORES.lock().unwrap();
            let Some(owner) = stores
                .iter_mut()
                .flat_map(|s| &mut s.controllers)
                .find(|c| c.address == n as usize)
            else {
                return;
            };
            let Some(index) =
                owner.formats.iter().position(|(r, _)| *r == req as usize)
            else {
                return;
            };
            let (_, modified) = owner.formats.swap_remove(index);
            drop(stores);
            if modified {
                format_end(n, req);
            }
        }
    }
}

pub(crate) unsafe fn sanitize_start(
    n: *mut NvmeCtrl,
    nsid: u32,
    command: u32,
    pattern: u32,
) {
    unsafe {
        let mut data = [0; 16];
        data[..4].copy_from_slice(&(*n).id_ctrl.sanicap.to_ne_bytes());
        data[4..8].copy_from_slice(&command.to_le_bytes());
        data[8..12].copy_from_slice(&pattern.to_le_bytes());
        data[12..16].copy_from_slice(
            &if nsid == 0 { u32::MAX } else { nsid }.to_le_bytes(),
        );
        event(n, 9, 2, &data);
    }
}

pub(crate) unsafe fn sanitize_end(
    n: *mut NvmeCtrl,
    nsid: u32,
    progress: u16,
    status: u16,
) {
    let mut data = [0; 12];
    data[..2].copy_from_slice(&progress.to_le_bytes());
    data[2..4].copy_from_slice(&status.to_le_bytes());
    data[8..12].copy_from_slice(
        &if nsid == 0 { u32::MAX } else { nsid }.to_le_bytes(),
    );
    unsafe {
        event(n, 10, 2, &data);
    }
}

unsafe fn header(n: *mut NvmeCtrl, store: &Store) -> Vec<u8> {
    unsafe {
        let mut bytes = vec![0; 512];
        bytes[0] = 13;
        bytes[4..8].copy_from_slice(&(store.events.len() as u32).to_le_bytes());
        bytes[8..16].copy_from_slice(&(store.size as u64).to_le_bytes());
        bytes[16] = 3;
        bytes[18..20].copy_from_slice(&492u16.to_le_bytes());
        bytes[20..28].copy_from_slice(&timestamp(n).to_le_bytes());
        bytes[28..36]
            .copy_from_slice(&(store.elapsed / 3_600_000).to_le_bytes());
        bytes[44..52].copy_from_slice(&store.cycles.to_le_bytes());
        bytes[52..54].copy_from_slice(&(*n).id_ctrl.vid.to_ne_bytes());
        bytes[54..56].copy_from_slice(&(*n).id_ctrl.ssvid.to_ne_bytes());
        bytes[56..76].copy_from_slice(&(*n).id_ctrl.sn);
        bytes[76..116].copy_from_slice(&(*n).id_ctrl.mn);
        bytes[116..372].copy_from_slice(&(*n).id_ctrl.subnqn);
        bytes[372..374].copy_from_slice(&store.generation.to_le_bytes());
        let mut supported = 0x3eu16;
        if crate::namespace::enabled(n) {
            supported |= 1 << 6;
        }
        if u16::from_le((*n).id_ctrl.oacs) & 2 != 0 {
            supported |= 0x180;
        }
        if u32::from_le((*n).id_ctrl.sanicap) & 7 != 0 {
            supported |= 0x600;
        }
        if (*n).id_ctrl.lpa & 8 != 0 {
            supported |= 1 << 12;
        }
        bytes[480..482].copy_from_slice(&supported.to_le_bytes());
        for event in &store.events {
            bytes.extend_from_slice(event);
        }
        bytes
    }
}

pub(crate) unsafe fn supported(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let dw10 = dispatch::word(cmd, 40);
        let dw11 = dispatch::word(cmd, 44);
        let offset = u64::from(dispatch::word(cmd, 48))
            | u64::from(dispatch::word(cmd, 52)) << 32;
        let length =
            (((u64::from(dw11 & 0xffff) << 16) | u64::from(dw10 >> 16)) + 1)
                * 4;
        if (*cmd).flags != 0
            || dw10 & 0x7f00 != 0
            || dw11 >> 16 != 0
            || dispatch::word(cmd, 56) & 0x00ff_ffff != 0
            || dispatch::word(cmd, 60) != 0
            || offset & 3 != 0
            || offset.checked_add(length).is_none()
        {
            return INVALID_FIELD;
        }
        let length = match dispatch::payload_limit(n, length) {
            Ok(v) => v,
            Err(s) => return s,
        };
        let mut page = [0u8; 1024];
        for lid in [0, 1, 2, 3, 4, 5, 13] {
            page[lid * 4] = 1;
        }
        page[13 * 4 + 2] = 1; // Establish Context and Read 512-byte Header.
        if u16::from_le((*n).id_ctrl.oacs) & 16 != 0 {
            page[6 * 4] = 1;
        }
        if (*n).id_ctrl.lpa & 8 != 0 {
            page[7 * 4] = 1;
            page[8 * 4] = 1;
        }
        if !(*n).subsys.is_null() {
            for lid in [9, 0x20, 0x21, 0x22, 0x23] {
                page[lid * 4] = 1;
            }
        }
        if (*n).id_ctrl.sanicap != 0 {
            page[0x7f * 4] = 1;
            page[0x81 * 4] = 1;
        }
        if crate::nvme_sigbpf_present(n) {
            for lid in [0x82, 0x83, 0x84] {
                page[lid * 4] = 1;
            }
        }
        if (*n).params.ocp {
            page[0xc0 * 4] = 1;
        }
        let mut bytes = vec![0; length];
        if offset < page.len() as u64 {
            let size = length.min(page.len() - offset as usize);
            bytes[..size].copy_from_slice(
                &page[offset as usize..offset as usize + size],
            );
        }
        dispatch::to_host(n, req, &mut bytes)
    }
}

pub(crate) unsafe fn log(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let dw10 = dispatch::word(cmd, 40);
        let dw11 = dispatch::word(cmd, 44);
        let action = (dw10 >> 8) & 3;
        if (*cmd).flags != 0
            || !matches!(dispatch::word(cmd, 4), 0 | u32::MAX)
            || dw10 & 0x7c00 != 0
            || dw11 >> 16 != 0
            || dispatch::word(cmd, 56) & 0x00ff_ffff != 0
            || dispatch::word(cmd, 60) != 0
        {
            return INVALID_FIELD;
        }
        let mut offset = u64::from(dispatch::word(cmd, 48))
            | u64::from(dispatch::word(cmd, 52)) << 32;
        let mut length =
            (((u64::from(dw11 & 0xffff) << 16) | u64::from(dw10 >> 16)) + 1)
                * 4;
        if action < 2
            && (offset & 3 != 0 || offset.checked_add(length).is_none())
        {
            return INVALID_FIELD;
        }
        if action == 3 {
            offset = 0;
            length = 512;
        }
        if action == 2 {
            length = 0;
        }
        let length = match dispatch::payload_limit(n, length) {
            Ok(length) => length,
            Err(status) => return status,
        };
        let mut stores = STORES.lock().unwrap();
        let Some(store) = stores.iter_mut().find(|s| s.key == key(n)) else {
            return INVALID_FIELD;
        };
        if action == 2 {
            store.context = None;
            return 0;
        }
        let existed = store.context.is_some();
        if (action == 0 && !existed) || (action == 1 && existed) {
            return SEQUENCE;
        }
        if !existed {
            if store.serial != store.reported {
                store.generation = store.generation.wrapping_add(1);
                store.reported = store.serial;
            }
            if store.save().is_err() {
                return INTERNAL;
            }
            let port = u16::from_le(
                ptr::addr_of!((*n).pri_ctrl_cap.portid).read_unaligned(),
            );
            store.context = Some((port, header(n, store)));
        }
        let (port, bytes) = store.context.as_ref().unwrap();
        let mut response = vec![0; length];
        if offset < bytes.len() as u64 {
            let count = length.min(bytes.len() - offset as usize);
            response[..count].copy_from_slice(
                &bytes[offset as usize..offset as usize + count],
            );
        }
        if existed {
            let info = ((1 << 18) | (1 << 16) | u32::from(*port)).to_le_bytes();
            let start = offset.max(374);
            let end = (offset + length as u64).min(378);
            if start < end {
                response[(start - offset) as usize..(end - offset) as usize]
                    .copy_from_slice(
                        &info[(start - 374) as usize..(end - 374) as usize],
                    );
            }
        }
        drop(stores);
        dispatch::to_host(n, req, &mut response)
    }
}
