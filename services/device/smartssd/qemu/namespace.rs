// SPDX-License-Identifier: GPL-2.0-or-later
//! Durable namespace allocation and controller attachment under QEMU's BQL.

use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    ptr,
    sync::Mutex,
};

use crate::{dispatch, ffi, INVALID_FIELD, NAMESPACES};
use ffi::{NvmeCtrl, NvmeNamespace, NvmeRequest};

const INTERNAL: u16 = 0x4006;
const INVALID_NSID: u16 = 0x400b;
const INVALID_FORMAT: u16 = 0x410a;
const CAPACITY: u16 = 0x4115;
const RECORD: usize = 576;
static STORES: Mutex<Vec<Store>> = Mutex::new(Vec::new());
static CAPACITY_ERRORS: Mutex<Vec<(usize, u64)>> = Mutex::new(Vec::new());

extern "C" {
    fn nvme_ns_init_format(ns: *mut NvmeNamespace);
}

#[derive(Clone)]
struct Entry {
    id: u32,
    csi: u8,
    flbas: u8,
    dps: u8,
    shared: bool,
    bytes: u64,
    image: u64,
    uuid: [u8; 16],
    eui: u64,
    controllers: BTreeSet<u16>,
}

struct Store {
    key: usize,
    path: PathBuf,
    _owner: File,
    capacity: u64,
    serial: u64,
    bases: Vec<(u32, u64)>,
    entries: Vec<Entry>,
    controllers: Vec<usize>,
    migration: usize,
    busy: bool,
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: BQL owns the migration blocker through its last controller.
        unsafe {
            let mut reason = self.migration as *mut ffi::Error;
            ffi::migrate_del_blocker(&mut reason);
        }
    }
}

fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "namespace allocation state")
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn layout(flbas: u8, dps: u8) -> Result<(u32, u16), u16> {
    let index = flbas & !16;
    if index >= 8 || dps & !15 != 0 || dps & 7 > 3 {
        return Err(INVALID_FORMAT);
    }
    let data = if index < 4 { 512 } else { 4096 };
    let metadata = [0, 8, 16, 64][(index & 3) as usize];
    if dps & 7 != 0 && metadata < 8 {
        return Err(INVALID_FORMAT);
    }
    Ok((data, metadata))
}

impl Store {
    fn allocated(&self) -> u64 {
        self.entries
            .iter()
            .filter(|entry| matches!(entry.csi, 0 | 2))
            .map(|entry| entry.bytes)
            .sum()
    }

    fn image(&self, serial: u64) -> PathBuf {
        self.path.join(format!("namespace-{serial}.raw"))
    }

    fn save(&self) -> io::Result<()> {
        let mut bytes = vec![0; 64];
        bytes[..8].copy_from_slice(b"SIGBNSM1");
        bytes[8..16].copy_from_slice(&self.capacity.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.serial.to_le_bytes());
        bytes[24..28].copy_from_slice(&(self.bases.len() as u32).to_le_bytes());
        bytes[28..32]
            .copy_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for &(id, size) in &self.bases {
            bytes.extend_from_slice(&id.to_le_bytes());
            bytes.extend_from_slice(&[0; 4]);
            bytes.extend_from_slice(&size.to_le_bytes());
        }
        for entry in &self.entries {
            let mut row = [0; RECORD];
            row[..4].copy_from_slice(&entry.id.to_le_bytes());
            row[4] = entry.csi;
            row[5] = entry.flbas;
            row[6] = entry.dps;
            row[7] = u8::from(entry.shared);
            row[8..16].copy_from_slice(&entry.bytes.to_le_bytes());
            row[16..24].copy_from_slice(&entry.image.to_le_bytes());
            row[24..40].copy_from_slice(&entry.uuid);
            row[40..48].copy_from_slice(&entry.eui.to_le_bytes());
            row[48..50].copy_from_slice(
                &(entry.controllers.len() as u16).to_le_bytes(),
            );
            for (index, id) in entry.controllers.iter().enumerate() {
                row[64 + index * 2..66 + index * 2]
                    .copy_from_slice(&id.to_le_bytes());
            }
            bytes.extend_from_slice(&row);
        }
        let pending = self.path.join("allocation.pending");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&pending)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(pending, self.path.join("allocation.bin"))?;
        File::open(&self.path)?.sync_all()
    }

    fn read(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() < 64 || &bytes[..8] != b"SIGBNSM1" {
            return Err(bad());
        }
        let bases = u32_at(bytes, 24) as usize;
        let entries = u32_at(bytes, 28) as usize;
        if bases > NAMESPACES
            || entries > NAMESPACES
            || bytes.len() != 64 + bases * 16 + entries * RECORD
        {
            return Err(bad());
        }
        self.capacity = u64_at(bytes, 8);
        self.serial = u64_at(bytes, 16);
        let mut ids = BTreeSet::new();
        for index in 0..bases {
            let at = 64 + index * 16;
            let id = u32_at(bytes, at);
            let size = u64_at(bytes, at + 8);
            if !(1..=NAMESPACES as u32).contains(&id)
                || !ids.insert(id)
                || size == 0
                || size > i64::MAX as u64
            {
                return Err(bad());
            }
            self.bases.push((id, size));
        }
        ids.clear();
        let mut images = BTreeSet::new();
        let mut allocated = 0u64;
        for row in bytes[64 + bases * 16..].chunks_exact(RECORD) {
            let id = u32_at(row, 0);
            let size = u64_at(row, 8);
            let image = u64_at(row, 16);
            let count = u16_at(row, 48) as usize;
            if !(1..=NAMESPACES as u32).contains(&id)
                || !ids.insert(id)
                || size == 0
                || size > i64::MAX as u64
                || count > 256
                || row[7] > 1
                || !matches!(row[4], 0 | 2 | 3 | 4)
                || (row[7] == 0 && count > 1)
                || (image == 0 && !self.bases.contains(&(id, size)))
                || (image != 0
                    && (image > self.serial
                        || !images.insert(image)
                        || row[4] != 0))
                || (row[4] == 0 && layout(row[5], row[6]).is_err())
            {
                return Err(bad());
            }
            let mut controllers = BTreeSet::new();
            for index in 0..count {
                let controller = u16_at(row, 64 + index * 2);
                if controller >= 256 || !controllers.insert(controller) {
                    return Err(bad());
                }
            }
            if matches!(row[4], 0 | 2) {
                allocated = allocated.checked_add(size).ok_or_else(bad)?;
            }
            self.entries.push(Entry {
                id,
                csi: row[4],
                flbas: row[5],
                dps: row[6],
                shared: row[7] != 0,
                bytes: size,
                image,
                uuid: row[24..40].try_into().unwrap(),
                eui: u64_at(row, 40),
                controllers,
            });
        }
        if allocated > self.capacity || self.capacity > i64::MAX as u64 {
            return Err(bad());
        }
        Ok(())
    }
}

unsafe fn key(n: *mut NvmeCtrl) -> usize {
    unsafe { (*n).subsys as usize }
}

unsafe fn peers(n: *mut NvmeCtrl) -> Vec<*mut NvmeCtrl> {
    unsafe {
        (*(*n).subsys)
            .ctrls
            .iter()
            .copied()
            .filter(|p| !p.is_null() && *p as usize != 0xffff)
            .collect()
    }
}

pub(crate) unsafe fn enabled(n: *mut NvmeCtrl) -> bool {
    unsafe { STORES.lock().unwrap().iter().any(|s| s.key == key(n)) }
}

pub(crate) unsafe fn gate(n: *mut NvmeCtrl) -> bool {
    unsafe {
        STORES
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.key == key(n) && s.busy)
    }
}

pub(crate) unsafe fn fixed_namespace(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
) -> bool {
    // SAFETY: BQL retains allocated namespaces, including detached endpoints.
    // CP and SLM define their topology at initialization. Their command-set
    // rules reject Namespace Management while permitting Namespace Attachment.
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        if matches!(dispatch::word(cmd, 44) >> 24, 3 | 4) {
            return true;
        }
        if dispatch::word(cmd, 40) & 15 != 1 {
            return false;
        }
        let id = dispatch::word(cmd, 4);
        let namespaces = if (*n).subsys.is_null() {
            &(*n).namespaces
        } else {
            &(*(*n).subsys).namespaces
        };
        namespaces.iter().copied().any(|ns| {
            !ns.is_null()
                && matches!((*ns).csi, 3 | 4)
                && (id == u32::MAX || (*ns).params.nsid == id)
        })
    }
}

unsafe fn changed(n: *mut NvmeCtrl, id: u32) {
    unsafe {
        let width = std::ffi::c_ulong::BITS as usize;
        let slot = &mut (*n).changed_nsids[id as usize / width];
        let bit = 1 << (id as usize % width);
        if *slot & bit == 0 {
            *slot |= bit;
            crate::sanitize::nvme_enqueue_event(n, 2, 0, 4);
        }
        dispatch::nvme_update_dsm_limits(n, ptr::null_mut());
    }
}

unsafe fn remove(n: *mut NvmeCtrl, ns: *mut NvmeNamespace) {
    // SAFETY: Set admission before draining. All native, copy and execution
    // owners pin the backend until completion; QOM stays pinned through detach.
    unsafe {
        let id = (*ns).params.nsid;
        (*ns).status = 0x82;
        for peer in peers(n) {
            crate::diagnostic::abort(peer, Some(id), 3);
        }
        crate::copy::nvme_ns_drain(ns);
        for peer in peers(n) {
            if (*peer).namespaces[id as usize] == ns {
                dispatch::nvme_detach_ns(peer, ns);
                changed(peer, id);
            }
        }
        ffi::object_ref(ns.cast());
        ffi::qdev_unrealize(ns.cast());
        ffi::object_unparent(ns.cast());
        ffi::object_unref(ns.cast());
    }
}

unsafe fn materialize(
    n: *mut NvmeCtrl,
    path: &PathBuf,
    entry: &Entry,
) -> io::Result<()> {
    // SAFETY: Every new object remains locally referenced until QOM realization
    // succeeds. The drive property owns the backend after the temporary ref.
    unsafe {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() || metadata.len() != entry.bytes {
            return Err(bad());
        }
        let name =
            CString::new(path.as_os_str().as_bytes()).map_err(|_| bad())?;
        let options = ffi::qdict_new();
        ffi::qdict_put_str(options, c"driver".as_ptr(), c"raw".as_ptr());
        let mut error = ptr::null_mut();
        let block = ffi::blk_new_open(
            name.as_ptr(),
            ptr::null(),
            options,
            2,
            &mut error,
        );
        if block.is_null() {
            ffi::error_free(error);
            return Err(io::Error::other("namespace backing open"));
        }
        let device = ffi::qdev_new(c"nvme-ns".as_ptr());
        let ns = device.cast::<NvmeNamespace>();
        let (data, metadata) =
            layout(entry.flbas, entry.dps).map_err(|_| bad())?;
        (*ns).params.nsid = entry.id;
        (*ns).params.detached = true;
        (*ns).params.shared = entry.shared;
        (*ns).params.ms = metadata;
        (*ns).params.mset = u8::from(entry.flbas & 16 != 0);
        (*ns).params.pi = entry.dps & 7;
        (*ns).params.pil = u8::from(entry.dps & 8 != 0);
        (*ns).params.uuid.__bindgen_anon_1.data = entry.uuid;
        (*ns).params.eui64 = entry.eui;
        (*ns).params.eui64_default = false;
        (*ns).blkconf.logical_block_size = data;
        (*ns).blkconf.physical_block_size = data;
        let drive = ffi::qdev_prop_set_drive_err(
            device,
            c"drive".as_ptr(),
            block,
            &mut error,
        );
        ffi::blk_unref(block);
        let ready = drive
            && ffi::qdev_realize(
                device,
                ptr::addr_of_mut!((*n).bus.parent_bus),
                &mut error,
            );
        if !ready {
            ffi::error_free(error);
            ffi::object_unparent(device.cast());
        } else {
            (*ns).id_ns_ind.nstat = 1;
            (*ns).id_ns_ind.endgrpid = (*ns).id_ns.endgid;
        }
        ffi::object_unref(device.cast());
        if ready {
            Ok(())
        } else {
            Err(io::Error::other("namespace realization"))
        }
    }
}

pub(crate) unsafe fn refresh(n: *mut NvmeCtrl) {
    // SAFETY: Identify buffers and the subsystem topology share BQL ownership.
    unsafe {
        let stores = STORES.lock().unwrap();
        let Some(store) = stores.iter().find(|s| s.key == key(n)) else {
            return;
        };
        let free = store.capacity - store.allocated();
        for peer in peers(n) {
            let id = ptr::addr_of_mut!((*peer).id_ctrl).cast::<u8>();
            ptr::copy_nonoverlapping(
                (store.capacity as u128).to_le_bytes().as_ptr(),
                id.add(280),
                16,
            );
            ptr::copy_nonoverlapping(
                (free as u128).to_le_bytes().as_ptr(),
                id.add(296),
                16,
            );
            (*peer).id_ctrl.oacs =
                (u16::from_le((*peer).id_ctrl.oacs) | 8).to_le();
        }
        for entry in &store.entries {
            let ns = (*(*n).subsys).namespaces[entry.id as usize];
            if !ns.is_null() && (*ns).csi == 0 {
                (*ns).id_ns.nvmcap = (entry.bytes as u128).to_le_bytes();
            }
        }
    }
}

pub(crate) unsafe fn common(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    let mut page = [0; 4096];
    page[25] = 7;
    page[27] = 3;
    page[28] = 31;
    page[30] = 1;
    for index in 0..8 {
        page[128 + index * 4..130 + index * 4]
            .copy_from_slice(&[0u16, 8, 16, 64][index % 4].to_le_bytes());
        page[130 + index * 4] = if index < 4 { 9 } else { 12 };
    }
    unsafe { dispatch::to_host(n, req, &mut page) }
}

pub(crate) unsafe fn prepare(n: *mut NvmeCtrl) -> io::Result<()> {
    unsafe {
        let Some(directory) = std::env::var_os("SIGBPF_NAMESPACE_STATE_DIR")
        else {
            return Ok(());
        };
        if (*n).subsys.is_null() {
            return Err(bad());
        }
        let identity = key(n);
        let fresh = !enabled(n);
        if fresh {
            let mut path = PathBuf::from(directory);
            let name = &(*n).id_ctrl.subnqn;
            let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
            for part in name[..end].chunks(48) {
                path.push(
                    part.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                );
            }
            fs::create_dir_all(&path)?;
            let owner = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path.join("allocation.owner"))?;
            owner.try_lock().map_err(io::Error::other)?;
            let mut store = Store {
                key: identity,
                path,
                _owner: owner,
                capacity: 0,
                serial: 0,
                bases: Vec::new(),
                entries: Vec::new(),
                controllers: Vec::new(),
                migration: 0,
                busy: true,
            };
            match File::open(store.path.join("allocation.bin")) {
                Ok(file) => {
                    let mut bytes = Vec::new();
                    file.take(1 << 20).read_to_end(&mut bytes)?;
                    store.read(&bytes)?;
                    let present: Vec<_> = (*(*n).subsys)
                        .namespaces
                        .iter()
                        .copied()
                        .filter(|ns| !ns.is_null())
                        .map(|ns| ((*ns).params.nsid, (*ns).size as u64))
                        .collect();
                    if present != store.bases {
                        return Err(bad());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    store.capacity =
                        std::env::var("SIGBPF_NAMESPACE_CAPACITY_BYTES")
                            .unwrap_or_else(|_| "0".into())
                            .parse()
                            .map_err(|_| bad())?;
                    for ns in (*(*n).subsys)
                        .namespaces
                        .iter()
                        .copied()
                        .filter(|ns| !ns.is_null())
                    {
                        let size =
                            u64::try_from((*ns).size).map_err(|_| bad())?;
                        if size == 0
                            || ((*ns).csi == 0
                                && layout((*ns).id_ns.flbas, (*ns).id_ns.dps)
                                    .is_err())
                        {
                            return Err(bad());
                        }
                        if matches!((*ns).csi, 0 | 2) {
                            store.capacity = store
                                .capacity
                                .checked_add(size)
                                .ok_or_else(bad)?;
                        }
                        store.bases.push(((*ns).params.nsid, size));
                        let controllers = peers(n)
                            .into_iter()
                            .filter(|p| {
                                !(*ns).params.detached
                                    && ((*ns).params.shared || (*ns).ctrl == *p)
                            })
                            .map(|p| (*p).cntlid)
                            .collect();
                        store.entries.push(Entry {
                            id: (*ns).params.nsid,
                            csi: (*ns).csi,
                            flbas: (*ns).id_ns.flbas,
                            dps: (*ns).id_ns.dps,
                            shared: (*ns).params.shared,
                            bytes: size,
                            image: 0,
                            uuid: (*ns).params.uuid.__bindgen_anon_1.data,
                            eui: (*ns).params.eui64,
                            controllers,
                        });
                    }
                    if store.capacity > i64::MAX as u64 {
                        return Err(bad());
                    }
                    store.save()?;
                }
                Err(error) => return Err(error),
            }
            let mut reason = ptr::null_mut();
            crate::error(
                &mut reason,
                c"NVMe namespace allocation belongs to this VM host",
            );
            let mut error = ptr::null_mut();
            if ffi::migrate_add_blocker(&mut reason, &mut error) != 0 {
                ffi::error_free(error);
                return Err(io::Error::other("namespace migration ownership"));
            }
            store.migration = reason as usize;
            STORES.lock().unwrap().push(store);
        }
        let (entries, bases, path) = {
            let mut stores = STORES.lock().unwrap();
            let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
            if !fresh && store.busy {
                return Err(io::Error::other("namespace operation active"));
            }
            if !store.controllers.contains(&(n as usize)) {
                store.controllers.push(n as usize);
            }
            (
                store.entries.clone(),
                store.bases.clone(),
                store.path.clone(),
            )
        };
        if fresh {
            for file in fs::read_dir(&path)? {
                let file = file?;
                let name = file.file_name();
                let Some(serial) = name
                    .to_str()
                    .and_then(|s| s.strip_prefix("namespace-"))
                    .and_then(|s| s.strip_suffix(".raw"))
                    .and_then(|s| s.parse::<u64>().ok())
                else {
                    continue;
                };
                if !entries.iter().any(|e| e.image == serial && serial != 0) {
                    fs::remove_file(file.path())?;
                }
            }
            File::open(&path)?.sync_all()?;
            for (id, _) in bases {
                if !entries.iter().any(|e| e.id == id && e.image == 0) {
                    let ns = (*(*n).subsys).namespaces[id as usize];
                    remove(n, ns);
                }
            }
            for entry in &entries {
                if entry.image != 0 {
                    materialize(
                        n,
                        &path.join(format!("namespace-{}.raw", entry.image)),
                        entry,
                    )?;
                }
                let ns = (*(*n).subsys).namespaces[entry.id as usize];
                (*ns).params.detached = true;
                if entry.csi == 0 {
                    (*ns).id_ns.flbas = entry.flbas;
                    (*ns).id_ns.dps = entry.dps;
                    (*ns).id_ns_ind.nstat = 1;
                    (*ns).id_ns_ind.endgrpid = (*ns).id_ns.endgid;
                    nvme_ns_init_format(ns);
                }
            }
        }
        for entry in &entries {
            let ns = (*(*n).subsys).namespaces[entry.id as usize];
            let attached = (*n).namespaces[entry.id as usize] == ns;
            let wanted = entry.controllers.contains(&(*n).cntlid)
                && dispatch::nvme_csi_supported(n, entry.csi);
            if attached && !wanted {
                dispatch::nvme_detach_ns(n, ns);
            }
            if wanted && !attached {
                dispatch::nvme_attach_ns(n, ns);
            }
        }
        STORES
            .lock()
            .unwrap()
            .iter_mut()
            .find(|s| s.key == identity)
            .unwrap()
            .busy = false;
        dispatch::nvme_update_dsm_limits(n, ptr::null_mut());
        refresh(n);
        Ok(())
    }
}

unsafe fn fatal(n: *mut NvmeCtrl) -> u16 {
    unsafe {
        for peer in peers(n) {
            (*peer).bar.csts = (u32::from_le((*peer).bar.csts) | 2).to_le();
        }
    }
    INTERNAL
}

unsafe fn event(n: *mut NvmeCtrl, select: u32, id: u32, data: Option<&[u8]>) {
    let mut event = [0u8; 48];
    event[..4].copy_from_slice(&select.to_le_bytes());
    event[44..48].copy_from_slice(&id.to_le_bytes());
    if let Some(data) = data {
        event[8..16].copy_from_slice(&data[..8]);
        event[24..32].copy_from_slice(&data[8..16]);
        event[32] = data[26];
        event[33] = data[29];
        event[34] = data[30];
        event[40..44].copy_from_slice(&data[100..104]);
    }
    unsafe {
        crate::persistent::event(n, 6, 2, &event);
    }
}

pub(crate) unsafe fn command(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    // SAFETY: BQL serializes the catalog and QOM. Files belong exclusively to
    // the configured state directory; host-configured backing files stay owned
    // by their original BlockBackends when a namespace is deleted.
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let select = dispatch::word(cmd, 40);
        let csi = dispatch::word(cmd, 44);
        let id = dispatch::word(cmd, 4);
        if (*cmd).flags != 0
            || select > 1
            || csi & 0xffffff != 0
            || [48, 52, 56, 60]
                .iter()
                .any(|at| dispatch::word(cmd, *at) != 0)
            || (select == 1 && csi != 0)
            || (select == 0 && id != 0)
        {
            return INVALID_FIELD;
        }
        if select == 0 && csi != 0 {
            return 0x4129;
        }
        let identity = key(n);
        if select == 1 {
            if id != u32::MAX && !(1..=NAMESPACES as u32).contains(&id) {
                return INVALID_NSID;
            }
            let mut stores = STORES.lock().unwrap();
            let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
            let deleting: Vec<_> = store
                .entries
                .iter()
                .filter(|e| id == u32::MAX || e.id == id)
                .cloned()
                .collect();
            if id != u32::MAX && deleting.is_empty() {
                return INVALID_NSID;
            }
            let page = if id != u32::MAX {
                let ns = (*(*n).subsys).namespaces[id as usize];
                Some(
                    std::slice::from_raw_parts(
                        ptr::addr_of!((*ns).id_ns).cast::<u8>(),
                        4096,
                    )
                    .to_vec(),
                )
            } else {
                None
            };
            store.entries.retain(|e| id != u32::MAX && e.id != id);
            store.busy = true;
            if store.save().is_err() {
                drop(stores);
                return fatal(n);
            }
            let files: Vec<_> = deleting
                .iter()
                .filter(|e| e.image != 0)
                .map(|e| store.image(e.image))
                .collect();
            let directory = store.path.clone();
            drop(stores);
            for entry in &deleting {
                let ns = (*(*n).subsys).namespaces[entry.id as usize];
                if !ns.is_null() {
                    remove(n, ns);
                }
            }
            for file in files {
                if fs::remove_file(file).is_err() {
                    return fatal(n);
                }
            }
            if File::open(directory).and_then(|f| f.sync_all()).is_err() {
                return fatal(n);
            }
            STORES
                .lock()
                .unwrap()
                .iter_mut()
                .find(|s| s.key == identity)
                .unwrap()
                .busy = false;
            event(n, select, id, page.as_deref());
            refresh(n);
            return 0;
        }
        let mut data = [0u8; 4096];
        let status = dispatch::from_host(n, req, &mut data);
        if status != 0 {
            return status;
        }
        let size = u64_at(&data, 0);
        let capacity = u64_at(&data, 8);
        if size == 0 || capacity == 0 || capacity > size || data[30] & !1 != 0 {
            return INVALID_FIELD;
        }
        if capacity != size {
            return 0x411b;
        }
        let (block, metadata) = match layout(data[26], data[29]) {
            Ok(v) => v,
            Err(s) => return s,
        };
        if u32_at(&data, 92) != 0 {
            return 0x4124;
        }
        if u16_at(&data, 102) > 1 || u64_at(&data, 384) != 0 {
            return INVALID_FIELD;
        }
        let bytes = size
            .checked_mul(u64::from(block) + u64::from(metadata))
            .unwrap_or(u64::MAX);
        let mut stores = STORES.lock().unwrap();
        let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
        if bytes > store.capacity - store.allocated() {
            CAPACITY_ERRORS.lock().unwrap().push((req as usize, bytes));
            return CAPACITY;
        }
        let Some(id) = (1..=NAMESPACES as u32)
            .find(|id| (*(*n).subsys).namespaces[*id as usize].is_null())
        else {
            return 0x4116;
        };
        let Some(serial) = store.serial.checked_add(1) else {
            drop(stores);
            return fatal(n);
        };
        let mut uuid = [0; 16];
        if File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut uuid))
            .is_err()
        {
            return INTERNAL;
        }
        uuid[6] = (uuid[6] & 15) | 64;
        uuid[8] = (uuid[8] & 63) | 128;
        let entry = Entry {
            id,
            csi: 0,
            flbas: data[26],
            dps: data[29],
            shared: data[30] & 1 != 0,
            bytes,
            image: serial,
            uuid,
            eui: 0,
            controllers: BTreeSet::new(),
        };
        let path = store.image(serial);
        let backing = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|file| {
                file.set_len(bytes)?;
                file.sync_all()
            });
        if backing.is_err() {
            return INTERNAL;
        }
        store.busy = true;
        drop(stores);
        if materialize(n, &path, &entry).is_err() {
            if let Err(error) = fs::remove_file(path) {
                if dispatch::tracing() {
                    ffi::qemu_log(
                        c"pci_nvme_sigbpf_namespace event=remove errno=%d\n".as_ptr(),
                        error.raw_os_error().unwrap_or(0),
                    );
                }
            }
            STORES
                .lock()
                .unwrap()
                .iter_mut()
                .find(|s| s.key == identity)
                .unwrap()
                .busy = false;
            return INTERNAL;
        }
        let mut stores = STORES.lock().unwrap();
        let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
        store.serial = serial;
        store.entries.push(entry);
        if store.save().is_err() {
            drop(stores);
            return fatal(n);
        }
        store.busy = false;
        drop(stores);
        (*req).cqe.result = id.to_le();
        event(n, 0, id, Some(&data));
        refresh(n);
        0
    }
}

pub(crate) unsafe fn attachment(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let id = dispatch::word(cmd, 4);
        let select = dispatch::word(cmd, 40);
        if (*cmd).flags != 0
            || select > 1
            || [44, 48, 52, 56, 60]
                .iter()
                .any(|at| dispatch::word(cmd, *at) != 0)
        {
            return INVALID_FIELD;
        }
        if !(1..=NAMESPACES as u32).contains(&id) {
            return INVALID_NSID;
        }
        let ns = (*(*n).subsys).namespaces[id as usize];
        if ns.is_null() {
            return INVALID_NSID;
        }
        let mut data = [0; 4096];
        let status = dispatch::from_host(n, req, &mut data);
        if status != 0 {
            return status;
        }
        let count = u16_at(&data, 0) as usize;
        if count == 0 || count > 256 {
            return 0x411c;
        }
        let mut ids = BTreeSet::new();
        for index in 0..count {
            let id = u16_at(&data, 2 + index * 2);
            if id >= 256 || !ids.insert(id) {
                return 0x411c;
            }
        }
        let targets: Vec<_> = peers(n)
            .into_iter()
            .filter(|p| ids.contains(&(**p).cntlid))
            .collect();
        if targets.len() != count {
            return 0x411c;
        }
        let identity = key(n);
        let mut stores = STORES.lock().unwrap();
        let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
        let Some(entry) = store.entries.iter_mut().find(|e| e.id == id) else {
            return INVALID_NSID;
        };
        if select == 0 {
            if ids.iter().any(|id| entry.controllers.contains(id)) {
                return 0x4118;
            }
            if !entry.shared && entry.controllers.len() + count > 1 {
                return 0x4119;
            }
            if targets
                .iter()
                .any(|p| !dispatch::nvme_csi_supported(*p, entry.csi))
            {
                return 0x4129;
            }
            entry.controllers.extend(ids);
        } else {
            if ids.iter().any(|id| !entry.controllers.contains(id)) {
                return 0x411a;
            }
            entry.controllers.retain(|id| !ids.contains(id));
        }
        store.busy = true;
        if store.save().is_err() {
            drop(stores);
            return fatal(n);
        }
        drop(stores);
        if select == 1 {
            for peer in &targets {
                crate::diagnostic::abort(*peer, Some(id), 3);
            }
            crate::copy::nvme_ns_drain(ns);
        }
        for peer in targets {
            if select == 0 {
                dispatch::nvme_attach_ns(peer, ns);
            } else if (*peer).namespaces[id as usize] == ns {
                dispatch::nvme_detach_ns(peer, ns);
            }
            changed(peer, id);
        }
        STORES
            .lock()
            .unwrap()
            .iter_mut()
            .find(|s| s.key == identity)
            .unwrap()
            .busy = false;
        0
    }
}

pub(crate) fn capacity_error(req: *mut NvmeRequest) -> Option<u64> {
    let mut errors = CAPACITY_ERRORS.lock().unwrap();
    let index = errors.iter().position(|(r, _)| *r == req as usize)?;
    Some(errors.swap_remove(index).1)
}

pub(crate) unsafe fn completion(n: *mut NvmeCtrl, req: *mut NvmeRequest) {
    unsafe {
        if (*(*req).sq).sqid != 0 || (*req).cmd.opcode != 0x80 {
            return;
        }
        let mut stores = STORES.lock().unwrap();
        let Some(store) = stores.iter_mut().find(|s| s.key == key(n)) else {
            return;
        };
        if store.busy {
            return;
        }
        for entry in &mut store.entries {
            let ns = (*(*n).subsys).namespaces[entry.id as usize];
            if !ns.is_null() && entry.csi == 0 {
                entry.flbas = (*ns).id_ns.flbas;
                entry.dps = (*ns).id_ns.dps;
            }
        }
        if store.save().is_err() {
            drop(stores);
            (*req).status = fatal(n);
        }
    }
}

pub(crate) fn close(n: *mut NvmeCtrl) {
    let mut stores = STORES.lock().unwrap();
    for store in &mut *stores {
        store.controllers.retain(|p| *p != n as usize);
    }
    stores.retain(|s| !s.controllers.is_empty());
}
