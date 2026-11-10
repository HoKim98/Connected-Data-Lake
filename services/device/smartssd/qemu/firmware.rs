// SPDX-License-Identifier: GPL-2.0-or-later
//! Durable firmware slots for admitted device-defined sigBPF compute microcode.

use std::{
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    ops::Range,
    path::PathBuf,
    ptr,
    sync::Mutex,
};

use crate::{dispatch, ffi, Endpoint, INVALID_FIELD};
use ffi::{NvmeCtrl, NvmeNamespace, NvmeRequest};

const MAX_IMAGE: usize = 16 << 20;
const SLOT: u16 = 0x4106;
const IMAGE: u16 = 0x4107;
const SEQUENCE: u16 = 0x400c;
const INTERNAL: u16 = 6;

#[derive(Default)]
struct Download {
    bytes: Vec<u8>,
    ranges: Vec<Range<usize>>,
    overlap: bool,
}

struct Controller {
    address: usize,
    download: Download,
}

struct Store {
    key: usize,
    directory: PathBuf,
    _owner: File,
    migration: usize,
    factory: [u8; 8],
    slots: [Vec<u8>; 3],
    active: u8,
    running: [u8; 8],
    pending: u8,
    busy: bool,
    controllers: Vec<Controller>,
    completions: Vec<(usize, [u8; 22])>,
}

impl Drop for Store {
    fn drop(&mut self) {
        unsafe {
            let mut reason = self.migration as *mut ffi::Error;
            ffi::migrate_del_blocker(&mut reason);
        }
    }
}

fn revision(image: &[u8]) -> Result<[u8; 8], u16> {
    if image.len() < 64
        || image.len() > MAX_IMAGE
        || &image[..8] != b"SIGBFW01"
        || u32::from_le_bytes(image[16..20].try_into().unwrap()) as usize
            != image.len()
        || !image[8..16].iter().all(|b| (0x20..=0x7e).contains(b))
    {
        return Err(IMAGE);
    }
    Ok(image[8..16].try_into().unwrap())
}

impl Store {
    fn image(&self, slot: u8) -> &[u8] {
        if slot == 1 {
            &[]
        } else {
            &self.slots[slot as usize - 2]
        }
    }

    fn revision(&self, slot: u8) -> [u8; 8] {
        if slot == 1 {
            self.factory
        } else {
            revision(self.image(slot)).unwrap_or([0; 8])
        }
    }

    fn save(&self) -> io::Result<()> {
        let mut bytes = vec![0; 64];
        bytes[..8].copy_from_slice(b"SIGBFWS1");
        bytes[8..16].copy_from_slice(&self.factory);
        bytes[16] = self.active;
        bytes[17] = self.pending;
        for (index, image) in self.slots.iter().enumerate() {
            bytes[20 + index * 4..24 + index * 4]
                .copy_from_slice(&(image.len() as u32).to_le_bytes());
            bytes.extend_from_slice(image);
        }
        let pending = self.directory.join("firmware.pending");
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&pending)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(pending, self.directory.join("firmware.bin"))?;
        File::open(&self.directory)?.sync_all()
    }

    fn load(&mut self) -> io::Result<()> {
        let path = self.directory.join("firmware.bin");
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return self.save()
            }
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        (&mut file)
            .take((3 * MAX_IMAGE + 65) as u64)
            .read_to_end(&mut bytes)?;
        let bad = || io::Error::other("firmware slot state");
        if bytes.len() < 64
            || bytes.len() > 3 * MAX_IMAGE + 64
            || &bytes[..8] != b"SIGBFWS1"
            || !(1..=4).contains(&bytes[16])
            || bytes[17] > 4
            || bytes[18..20] != [0; 2]
            || bytes[32..64].iter().any(|b| *b != 0)
        {
            return Err(bad());
        }
        self.factory.copy_from_slice(&bytes[8..16]);
        self.active = bytes[16];
        self.pending = bytes[17];
        let mut at = 64;
        for index in 0..3 {
            let length = u32::from_le_bytes(
                bytes[20 + index * 4..24 + index * 4].try_into().unwrap(),
            ) as usize;
            if length > MAX_IMAGE || at + length > bytes.len() {
                return Err(bad());
            }
            self.slots[index] = bytes[at..at + length].to_vec();
            if length != 0 {
                revision(&self.slots[index]).map_err(|_| bad())?;
            }
            at += length;
        }
        if at != bytes.len()
            || (self.active > 1 && self.image(self.active).is_empty())
            || (self.pending > 1 && self.image(self.pending).is_empty())
        {
            return Err(bad());
        }
        Ok(())
    }
}

static STORES: Mutex<Vec<Store>> = Mutex::new(Vec::new());

unsafe fn key(n: *mut NvmeCtrl) -> usize {
    unsafe {
        if (*n).subsys.is_null() {
            n as usize
        } else {
            (*n).subsys as usize
        }
    }
}

unsafe fn peers(n: *mut NvmeCtrl) -> Vec<*mut NvmeCtrl> {
    unsafe {
        if (*n).subsys.is_null() {
            vec![n]
        } else {
            (*(*n).subsys)
                .ctrls
                .iter()
                .copied()
                .filter(|p| !p.is_null() && *p as usize != 0xffff)
                .collect()
        }
    }
}

unsafe fn namespaces(n: *mut NvmeCtrl) -> Vec<*mut NvmeNamespace> {
    unsafe {
        let slots = if (*n).subsys.is_null() {
            &(*n).namespaces
        } else {
            &(*(*n).subsys).namespaces
        };
        slots
            .iter()
            .copied()
            .filter(|p| {
                !p.is_null() && (**p).csi == 4 && !(**p).sigbpf.is_null()
            })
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

struct Staged {
    namespace: *mut NvmeNamespace,
    endpoint: *mut Endpoint,
    image: *mut c_void,
}

impl Drop for Staged {
    fn drop(&mut self) {
        unsafe {
            if !self.image.is_null() {
                ((*self.endpoint).firmware_release.unwrap())(self.image);
            }
            ffi::object_unref(self.namespace.cast());
        }
    }
}

unsafe fn stage(n: *mut NvmeCtrl, bytes: &[u8]) -> Result<Vec<Staged>, u16> {
    unsafe {
        let targets = namespaces(n);
        let ids: Vec<_> = targets.iter().map(|p| (**p).params.nsid).collect();
        if targets.is_empty() {
            return Err(IMAGE);
        }
        let mut staged = Vec::new();
        for ns in targets {
            let endpoint = (*ns).sigbpf.cast::<Endpoint>();
            let mut image = ptr::null_mut();
            let status = ((*endpoint).firmware_prepare.unwrap())(
                (*endpoint).endpoint,
                bytes.as_ptr(),
                bytes.len(),
                ids.as_ptr(),
                ids.len(),
                &mut image,
            );
            if status != 0 {
                return Err(if status & 0x3fff == 6 {
                    INTERNAL
                } else {
                    IMAGE
                });
            }
            ffi::object_ref(ns.cast());
            staged.push(Staged {
                namespace: ns,
                endpoint,
                image,
            });
        }
        Ok(staged)
    }
}

unsafe fn install(n: *mut NvmeCtrl, staged: &mut [Staged], notify: bool) {
    unsafe {
        for peer in peers(n) {
            (*peer).bar.csts |= 1 << 5;
            if notify
                && u32::from_le((*peer).features.async_config) & (1 << 9) != 0
            {
                crate::sanitize::nvme_enqueue_event(peer, 2, 1, 3);
            }
        }
        // Every CP job pins its namespace backend through completion. Drain
        // with admission closed before exchanging any device program table.
        for item in staged.iter() {
            crate::copy::nvme_ns_drain(item.namespace);
        }
        for item in staged {
            ((*item.endpoint).firmware_install.unwrap())(
                (*item.endpoint).endpoint,
                item.image,
            );
            item.image = ptr::null_mut();
        }
        for peer in peers(n) {
            (*peer).bar.csts &= !(1 << 5);
        }
    }
}

unsafe fn refresh(n: *mut NvmeCtrl) {
    unsafe {
        let stores = STORES.lock().unwrap();
        let Some(store) = stores.iter().find(|s| s.key == key(n)) else {
            return;
        };
        for peer in peers(n) {
            (*peer).id_ctrl.fr = store.running;
            (*peer).id_ctrl.frmw = 1 | (4 << 1) | (1 << 4);
            (*peer).id_ctrl.oacs =
                (u16::from_le((*peer).id_ctrl.oacs) | (1 << 2)).to_le();
            (*peer).id_ctrl.oaes =
                (u32::from_le((*peer).id_ctrl.oaes) | (1 << 9)).to_le();
            ptr::addr_of_mut!((*peer).id_ctrl)
                .cast::<u8>()
                .add(319)
                .write(0xff);
        }
    }
}

pub(crate) unsafe fn prepare(n: *mut NvmeCtrl) -> io::Result<()> {
    unsafe {
        let Some(directory) = std::env::var_os("SIGBPF_FIRMWARE_STATE_DIR")
        else {
            return Ok(());
        };
        if namespaces(n).is_empty() {
            return Err(io::Error::other(
                "firmware requires compute namespaces",
            ));
        }
        let identity = key(n);
        let mut stores = STORES.lock().unwrap();
        let fresh = !stores.iter().any(|s| s.key == identity);
        if fresh {
            let name = &(*n).id_ctrl.subnqn;
            let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
            let mut path = PathBuf::from(directory);
            for part in name[..end].chunks(48) {
                path.push(
                    part.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                );
            }
            fs::create_dir_all(&path)?;
            let owner = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path.join("firmware.owner"))?;
            owner
                .try_lock()
                .map_err(|_| io::Error::other("firmware ownership"))?;
            let mut store = Store {
                key: identity,
                directory: path,
                _owner: owner,
                migration: 0,
                factory: (*n).id_ctrl.fr,
                slots: Default::default(),
                active: 1,
                running: (*n).id_ctrl.fr,
                pending: 0,
                busy: true,
                controllers: Vec::new(),
                completions: Vec::new(),
            };
            store.load()?;
            let mut reason = ptr::null_mut();
            crate::error(
                &mut reason,
                c"NVMe firmware slots belong to this VM host",
            );
            let mut error = ptr::null_mut();
            if ffi::migrate_add_blocker(&mut reason, &mut error) != 0 {
                ffi::error_free(error);
                return Err(io::Error::other("firmware migration ownership"));
            }
            store.migration = reason as usize;
            stores.push(store);
        }
        let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
        if !fresh && store.busy {
            return Err(io::Error::other(
                "firmware transaction requires process recovery",
            ));
        }
        if !store.controllers.iter().any(|c| c.address == n as usize) {
            store.controllers.push(Controller {
                address: n as usize,
                download: Download::default(),
            });
        }
        let selected = if store.pending == 0 {
            store.active
        } else {
            store.pending
        };
        let image = if fresh {
            store.image(selected).to_vec()
        } else {
            Vec::new()
        };
        drop(stores);
        if fresh {
            let (slot, mut staged) = match stage(n, &image) {
                Ok(staged) => (selected, staged),
                Err(_) => {
                    crate::sanitize::nvme_enqueue_event(n, 0, 5, 3);
                    (
                        1,
                        stage(n, &[]).map_err(|_| {
                            io::Error::other("factory microcode admission")
                        })?,
                    )
                }
            };
            let mut stores = STORES.lock().unwrap();
            let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
            store.active = slot;
            store.running = store.revision(slot);
            store.pending = 0;
            store.save()?;
            drop(stores);
            install(n, &mut staged, false);
            STORES
                .lock()
                .unwrap()
                .iter_mut()
                .find(|s| s.key == identity)
                .unwrap()
                .busy = false;
        }
        refresh(n);
        Ok(())
    }
}

unsafe fn download(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let length = (u64::from(dispatch::word(cmd, 40)) + 1) * 4;
        let offset = u64::from(dispatch::word(cmd, 44)) * 4;
        let length = match dispatch::payload_limit(n, length) {
            Ok(l) => l,
            Err(s) => return s,
        };
        if offset + length as u64 > MAX_IMAGE as u64 {
            return INVALID_FIELD;
        }
        let mut bytes = vec![0; length];
        let status = dispatch::from_host(n, req, &mut bytes);
        if status != 0 {
            return status;
        }
        let mut stores = STORES.lock().unwrap();
        let store = stores.iter_mut().find(|s| s.key == key(n)).unwrap();
        let total: usize = store
            .controllers
            .iter()
            .map(|c| c.download.bytes.len())
            .sum();
        let download = &mut store
            .controllers
            .iter_mut()
            .find(|c| c.address == n as usize)
            .unwrap()
            .download;
        let range = offset as usize..offset as usize + length;
        if download
            .ranges
            .iter()
            .any(|r| r.start < range.end && range.start < r.end)
        {
            download.overlap = true;
            return 0x4114;
        }
        if download.ranges.len() == 65536
            || total + range.end.saturating_sub(download.bytes.len()) > 64 << 20
        {
            return INTERNAL;
        }
        download
            .bytes
            .resize(download.bytes.len().max(range.end), 0);
        download.bytes[range.clone()].copy_from_slice(&bytes);
        download.ranges.push(range);
        0
    }
}

unsafe fn commit(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let identity = key(n);
        let field = dispatch::word(ptr::addr_of!((*req).cmd), 40);
        let action = (field >> 3) & 7;
        let mut slot = (field & 7) as u8;
        let mut stores = STORES.lock().unwrap();
        let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
        let mut download = std::mem::take(
            &mut store
                .controllers
                .iter_mut()
                .find(|c| c.address == n as usize)
                .unwrap()
                .download,
        );
        if field & !63 != 0 || action > 3 {
            return INVALID_FIELD;
        }
        let replace = action < 2 || action == 3 && !download.bytes.is_empty();
        if slot == 0 {
            slot = if replace {
                (2..=4).find(|s| *s != store.active).unwrap()
            } else {
                store.active
            };
        }
        if slot > 4 || replace && slot == 1 {
            return SLOT;
        }
        if replace && slot == store.active && action == 0 {
            return SEQUENCE;
        }
        let image = if replace {
            download.ranges.sort_unstable_by_key(|r| r.start);
            let mut end = 0;
            for range in &download.ranges {
                if range.start != end {
                    return IMAGE;
                }
                end = range.end;
            }
            if download.overlap
                || end == 0
                || revision(&download.bytes).is_err()
            {
                return IMAGE;
            }
            download.bytes
        } else {
            if slot != 1 && store.image(slot).is_empty() {
                return IMAGE;
            }
            store.image(slot).to_vec()
        };
        store.busy = true;
        drop(stores);
        let staged = stage(n, &image);
        let mut stores = STORES.lock().unwrap();
        let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
        let mut staged = match staged {
            Ok(s) => s,
            Err(status) => {
                store.busy = false;
                return status;
            }
        };
        let previous = (store.active, store.pending);
        let previous_image = if replace {
            Some(std::mem::replace(
                &mut store.slots[slot as usize - 2],
                image,
            ))
        } else {
            None
        };
        if action == 3 {
            store.active = slot;
            store.pending = 0;
        } else if action != 0 {
            store.pending = slot;
        }
        if store.save().is_err() {
            (store.active, store.pending) = previous;
            if let Some(image) = previous_image {
                store.slots[slot as usize - 2] = image;
            }
            // A directory sync failure can follow the durable rename. Keep
            // admission closed until startup reads the committed slot state.
            for peer in peers(n) {
                (*peer).bar.csts |= 2;
            }
            return INTERNAL;
        }
        let old = (*n).id_ctrl.fr;
        let new = store.revision(slot);
        if action == 3 {
            store.running = new;
        }
        let mut event = [0; 22];
        event[..8].copy_from_slice(&old);
        event[8..16].copy_from_slice(&new);
        event[16] = action as u8;
        event[17] = slot;
        store.completions.push((req as usize, event));
        drop(stores);
        if action == 3 {
            install(n, &mut staged, true);
        }
        STORES
            .lock()
            .unwrap()
            .iter_mut()
            .find(|s| s.key == identity)
            .unwrap()
            .busy = false;
        refresh(n);
        0
    }
}

pub(crate) unsafe fn command(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        if (*req).cmd.flags & 3 != 0 || (*req).cmd.flags >> 6 != 0 {
            return INVALID_FIELD;
        }
        if (*req).cmd.opcode == 0x11 {
            download(n, req)
        } else {
            commit(n, req)
        }
    }
}

pub(crate) unsafe fn log(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        let field = dispatch::word(cmd, 40);
        let offset = u64::from(dispatch::word(cmd, 48))
            | (u64::from(dispatch::word(cmd, 52)) << 32);
        let length = ((((u64::from(dispatch::word(cmd, 44) & 0xffff)) << 16)
            | u64::from(field >> 16))
            + 1)
            * 4;
        if offset & 3 != 0
            || offset >= 512
            || dispatch::word(cmd, 56) & (1 << 23) != 0
            || field & 0x7f00 != 0
            || (*cmd).flags & 0xc3 != 0
        {
            return INVALID_FIELD;
        }
        let length = match dispatch::payload_limit(n, length) {
            Ok(l) => l,
            Err(s) => return s,
        };
        let mut bytes = vec![0; length];
        let mut page = [0; 512];
        {
            let stores = STORES.lock().unwrap();
            let store = stores.iter().find(|s| s.key == key(n)).unwrap();
            page[0] = store.active | (store.pending << 4);
            for slot in 1..=4 {
                page[slot as usize * 8..slot as usize * 8 + 8]
                    .copy_from_slice(&store.revision(slot));
            }
        }
        let count = length.min(512 - offset as usize);
        bytes[..count]
            .copy_from_slice(&page[offset as usize..offset as usize + count]);
        let status = dispatch::to_host(n, req, &mut bytes);
        if status == 0 && field & (1 << 15) == 0 {
            crate::events::clear(n, 3);
        }
        status
    }
}

pub(crate) unsafe fn reset(n: *mut NvmeCtrl) {
    unsafe {
        let identity = key(n);
        let mut stores = STORES.lock().unwrap();
        let Some(store) = stores.iter_mut().find(|s| s.key == identity) else {
            return;
        };
        if let Some(ctrl) = store
            .controllers
            .iter_mut()
            .find(|c| c.address == n as usize)
        {
            ctrl.download = Download::default();
        }
        if store.pending == 0 || store.busy {
            return;
        }
        let slot = store.pending;
        let image = store.image(slot).to_vec();
        store.busy = true;
        drop(stores);
        let staged = stage(n, &image);
        let mut stores = STORES.lock().unwrap();
        let store = stores.iter_mut().find(|s| s.key == identity).unwrap();
        let old = store.active;
        store.pending = 0;
        if staged.is_ok() {
            store.active = slot;
        }
        if store.save().is_err() {
            store.active = old;
            store.pending = slot;
            for peer in peers(n) {
                (*peer).bar.csts |= 2;
            }
            return;
        }
        if staged.is_ok() {
            store.running = store.revision(store.active);
        }
        drop(stores);
        if let Ok(mut staged) = staged {
            install(n, &mut staged, false);
        } else {
            crate::sanitize::nvme_enqueue_event(n, 0, 5, 3);
        }
        STORES
            .lock()
            .unwrap()
            .iter_mut()
            .find(|s| s.key == identity)
            .unwrap()
            .busy = false;
        refresh(n);
    }
}

pub(crate) unsafe fn completion(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
) -> Option<[u8; 22]> {
    unsafe {
        let mut stores = STORES.lock().unwrap();
        let store = stores.iter_mut().find(|s| s.key == key(n))?;
        let index = store
            .completions
            .iter()
            .position(|(r, _)| *r == req as usize)?;
        Some(store.completions.swap_remove(index).1)
    }
}

pub(crate) fn close(n: *mut NvmeCtrl) {
    let mut stores = STORES.lock().unwrap();
    for store in &mut *stores {
        store.controllers.retain(|c| c.address != n as usize);
    }
    stores.retain(|s| !s.controllers.is_empty());
}
