// SPDX-License-Identifier: GPL-2.0-or-later
//! Format NVM key retirement for an exclusively owned LUKS namespace.

use crate::{dispatch, ffi, INVALID_FIELD};
use ffi::{NvmeCtrl, NvmeNamespace, NvmeRequest};
use std::{
    ffi::{c_char, c_void, CStr, OsStr},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    mem,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    ptr,
    sync::Mutex,
};

// Generate the private block-driver layout from the same QEMU translation
// unit that implements it. The Rust device never guesses its field offsets.
#[allow(
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code
)]
mod block {
    include!("sigbpf-crypto-bindings.rs");
}

const INVALID_FORMAT: u16 = 0x410a;
const INTERNAL: u16 = 0x4006;
const IN_PROGRESS: u16 = 0x84;
const NOT_READY: u16 = 0x82;
const MAX_HEADER: usize = 16 << 20;
static BUSY: Mutex<Vec<usize>> = Mutex::new(Vec::new());

struct Graph(bool);

impl Graph {
    unsafe fn read() -> Self {
        unsafe {
            let coroutine = block::qemu_in_coroutine();
            if coroutine {
                block::bdrv_graph_co_rdlock();
            } else {
                block::bdrv_graph_rdlock_main_loop();
            }
            Self(coroutine)
        }
    }
}

impl Drop for Graph {
    fn drop(&mut self) {
        unsafe {
            if self.0 {
                block::bdrv_graph_co_rdunlock();
            } else {
                block::bdrv_graph_rdunlock_main_loop();
            }
        }
    }
}

extern "C" {
    fn nvme_ns_init_format(ns: *mut NvmeNamespace);
    fn nvme_misc_cb_native(opaque: *mut c_void, ret: i32);
    fn __real_qcrypto_block_open(
        options: *mut block::QCryptoBlockOpenOptions,
        prefix: *const c_char,
        read: block::QCryptoBlockReadFunc,
        opaque: *mut c_void,
        flags: u32,
        errp: *mut *mut block::Error,
    ) -> *mut block::QCryptoBlock;
}

fn damaged() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "NVMe encryption state")
}

fn appended(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

// The intent contains only the replacement header. Its durable rename precedes
// the first media write; the completion record drops that wrapped key material.
// The image and its adjacent record form one host-managed storage unit.
struct Journal {
    image: PathBuf,
    pending: bool,
    flbas: u8,
    dps: u8,
    nsid: u32,
    device: u64,
    inode: u64,
    length: u64,
    offset: u64,
    old_uuid: [u8; 40],
    uuid: [u8; 40],
    header: Vec<u8>,
}

unsafe fn image_path(bs: *mut block::BlockDriverState) -> io::Result<PathBuf> {
    unsafe {
        if (*bs).file.is_null() {
            return Err(damaged());
        }
        let child = block::bdrv_skip_filters((*(*bs).file).bs);
        if child.is_null()
            || CStr::from_ptr(ffi::bdrv_get_format_name(child.cast()))
                .to_bytes()
                != b"file"
        {
            return Err(damaged());
        }
        let name =
            block::qdict_get_try_str((*child).options, c"filename".as_ptr());
        if name.is_null() {
            return Err(damaged());
        }
        fs::canonicalize(OsStr::from_bytes(CStr::from_ptr(name).to_bytes()))
    }
}

impl Journal {
    fn identity(&self) -> io::Result<()> {
        let meta = fs::metadata(&self.image)?;
        if !meta.is_file()
            || meta.dev() != self.device
            || meta.ino() != self.inode
            || meta.len() != self.length
            || !(512..=MAX_HEADER as u64).contains(&self.offset)
            || self.offset >= self.length
        {
            return Err(damaged());
        }
        Ok(())
    }

    fn read(image: PathBuf) -> io::Result<Option<Self>> {
        let path = appended(&image, ".sigbpf-format");
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(block::O_NOFOLLOW as i32)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        Self::owner(&file)?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take((MAX_HEADER + 129) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() < 128
            || &bytes[..8] != b"SIGBCE01"
            || bytes[8] > 1
            || bytes[11] != 0
        {
            return Err(damaged());
        }
        let word =
            |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        let entry = Self {
            image,
            pending: bytes[8] == 1,
            flbas: bytes[9],
            dps: bytes[10],
            nsid: u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
            device: word(16),
            inode: word(24),
            length: word(32),
            offset: word(40),
            old_uuid: bytes[48..88].try_into().unwrap(),
            uuid: bytes[88..128].try_into().unwrap(),
            header: bytes[128..].to_vec(),
        };
        entry.identity()?;
        if entry.header.len()
            != if entry.pending {
                entry.offset as usize
            } else {
                0
            }
            || (entry.pending
                && (&entry.header[..8] != b"LUKS\xba\xbe\0\x01"
                    || entry.header[168..208] != entry.uuid
                    || u32::from_be_bytes(
                        entry.header[104..108].try_into().unwrap(),
                    ) as u64
                        * 512
                        != entry.offset))
        {
            return Err(damaged());
        }
        Ok(Some(entry))
    }

    fn owner(file: &File) -> io::Result<()> {
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.mode() & 0o077 != 0
            || meta.uid() != unsafe { block::geteuid() }
        {
            return Err(damaged());
        }
        Ok(())
    }

    fn save(&self) -> io::Result<()> {
        self.identity()?;
        let path = appended(&self.image, ".sigbpf-format");
        let pending = appended(&path, ".pending");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(block::O_NOFOLLOW as i32)
            .open(&pending)?;
        Self::owner(&file)?;
        file.set_len(0)?;
        let mut bytes = Vec::with_capacity(128 + self.header.len());
        bytes.extend_from_slice(b"SIGBCE01");
        bytes.extend_from_slice(&[
            u8::from(self.pending),
            self.flbas,
            self.dps,
            0,
        ]);
        bytes.extend_from_slice(&self.nsid.to_le_bytes());
        for word in [self.device, self.inode, self.length, self.offset] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(&self.old_uuid);
        bytes.extend_from_slice(&self.uuid);
        bytes.extend_from_slice(&self.header);
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(pending, path)?;
        File::open(self.image.parent().ok_or_else(damaged)?)?.sync_all()
    }
}

unsafe extern "C" fn read_header(
    _: *mut block::QCryptoBlock,
    offset: usize,
    bytes: *mut u8,
    length: usize,
    opaque: *mut c_void,
    _: *mut *mut block::Error,
) -> i32 {
    let header = unsafe { &*opaque.cast::<Vec<u8>>() };
    let Some(end) = offset.checked_add(length) else {
        return -22;
    };
    let Some(source) = header.get(offset..end) else {
        return -22;
    };
    unsafe {
        ptr::copy_nonoverlapping(source.as_ptr(), bytes, length);
    }
    0
}

// Link only the system executable through this entry. QEMU's image tools and
// every caller outside an inline LUKS block node keep their original dispatch.
#[no_mangle]
unsafe extern "C" fn __wrap_qcrypto_block_open(
    options: *mut block::QCryptoBlockOpenOptions,
    prefix: *const c_char,
    read: block::QCryptoBlockReadFunc,
    opaque: *mut c_void,
    flags: u32,
    errp: *mut *mut block::Error,
) -> *mut block::QCryptoBlock {
    unsafe {
        let original = || {
            __real_qcrypto_block_open(
                options, prefix, read, opaque, flags, errp,
            )
        };
        if !block::qemu_in_main_thread()
            || (*options).format
                != block::QCryptoBlockFormat_QCRYPTO_BLOCK_FORMAT_LUKS
            || flags & 2 != 0
        {
            return original();
        }
        // Other crypto callers own different opaque types. Compare addresses
        // with QEMU's live node list before reading any block-driver fields.
        let mut bs = block::bdrv_next_all_states(ptr::null_mut());
        while !bs.is_null() && bs.cast::<c_void>() != opaque {
            bs = block::bdrv_next_all_states(bs);
        }
        if bs.is_null()
            || CStr::from_ptr(ffi::bdrv_get_format_name(bs.cast())).to_bytes()
                != b"luks"
        {
            return original();
        }
        let fail = || {
            crate::error(errp.cast(), c"NVMe encryption record requires its owned image and recovery key");
            ptr::null_mut()
        };
        let image = match image_path(bs) {
            Ok(path) => path,
            Err(_) => return original(),
        };
        let mut journal = match Journal::read(image) {
            Ok(Some(journal)) => journal,
            Ok(None) => return original(),
            Err(_) => return fail(),
        };
        let mut media = [0u8; 208];
        if File::open(&journal.image)
            .and_then(|mut f| f.read_exact(&mut media))
            .is_err()
        {
            return fail();
        }
        if !journal.pending {
            return if media[168..208] == journal.uuid {
                original()
            } else {
                fail()
            };
        }
        if flags & 1 != 0
            || block::bdrv_is_read_only(bs)
            || (&media[..8] == b"LUKS\xba\xbe\0\x01"
                && media[168..208] != journal.old_uuid
                && media[168..208] != journal.uuid)
        {
            return fail();
        }
        let cipher = __real_qcrypto_block_open(
            options,
            prefix,
            Some(read_header),
            ptr::addr_of_mut!(journal.header).cast(),
            flags,
            errp,
        );
        if cipher.is_null() {
            return cipher;
        }
        if block::qcrypto_block_get_payload_offset(cipher) != journal.offset {
            release(cipher);
            return fail();
        }
        let crypto = (*bs).opaque.cast::<block::BlockCrypto>();
        (*crypto).updating_keys = true;
        let mut error = ptr::null_mut();
        let access =
            block::bdrv_child_refresh_perms(bs, (*bs).file, &mut error);
        let written = if access < 0 {
            access
        } else {
            block::bdrv_pwrite_sync(
                (*bs).file,
                0,
                journal.header.len() as i64,
                journal.header.as_ptr().cast(),
                0,
            )
        };
        (*crypto).updating_keys = false;
        let mut restore_error = ptr::null_mut();
        let restored =
            block::bdrv_child_refresh_perms(bs, (*bs).file, &mut restore_error);
        block::error_free(error);
        block::error_free(restore_error);
        if written < 0 || restored < 0 {
            release(cipher);
            return fail();
        }
        // Keep the pending intent: the interrupted command has no CQ result.
        // Namespace I/O remains closed until an explicit successful format.
        cipher
    }
}

pub(crate) unsafe fn restore(n: *mut NvmeCtrl) -> io::Result<()> {
    unsafe {
        if gate(n) {
            return Ok(());
        }
        for ns in (*n).namespaces.iter().copied().filter(|p| !p.is_null()) {
            let Some(bs) = backend(ns) else {
                continue;
            };
            block::bdrv_graph_rdlock_main_loop();
            let path = image_path(bs);
            block::bdrv_graph_rdunlock_main_loop();
            let Some(journal) = Journal::read(path?)? else {
                continue;
            };
            let lbaf = (journal.flbas & 15) | ((journal.flbas >> 5) << 4);
            if journal.nsid != (*ns).params.nsid
                || lbaf > (*ns).id_ns.nlbaf
                || journal.dps & 7 > 3
                || journal.dps & !15 != 0
                || (journal.dps & 7 != 0
                    && u16::from_le((*ns).id_ns.lbaf[lbaf as usize].ms) < 8)
            {
                return Err(damaged());
            }
            if journal.pending {
                (*ns).status = NOT_READY;
            } else {
                (*ns).id_ns.flbas = journal.flbas;
                (*ns).id_ns.dps = journal.dps;
                nvme_ns_init_format(ns);
                (*ns).status = 0;
            }
        }
        Ok(())
    }
}

pub(crate) unsafe fn format_gate(
    n: *mut NvmeCtrl,
    req: *mut NvmeRequest,
) -> u16 {
    unsafe {
        let ns = dispatch::namespace(
            n,
            dispatch::word(ptr::addr_of!((*req).cmd), 4),
        );
        if !ns.is_null() && (*ns).status == NOT_READY && backend(ns).is_some() {
            NOT_READY
        } else {
            0
        }
    }
}

pub(crate) unsafe fn completion(n: *mut NvmeCtrl, req: *mut NvmeRequest) {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        if (*(*req).sq).sqid != 0
            || (*cmd).opcode != 0x80
            || (*req).status != 0
            || (dispatch::word(cmd, 40) >> 9) & 7 == 2
        {
            return;
        }
        let ns = dispatch::namespace(n, dispatch::word(cmd, 4));
        if ns.is_null() {
            return;
        }
        let Some(bs) = backend(ns) else {
            return;
        };
        let path = {
            let _graph = Graph::read();
            image_path(bs)
        };
        let save = || -> io::Result<()> {
            let Some(mut journal) = Journal::read(path?)? else {
                return Ok(());
            };
            if journal.pending {
                return Err(damaged());
            }
            journal.flbas = (*ns).id_ns.flbas;
            journal.dps = (*ns).id_ns.dps;
            journal.save()
        };
        if save().is_err() {
            (*req).status = INTERNAL;
            (*ns).status = NOT_READY;
        }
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

pub(crate) unsafe fn gate(n: *mut NvmeCtrl) -> bool {
    unsafe { BUSY.lock().unwrap().contains(&key(n)) }
}

unsafe fn backend(
    ns: *mut NvmeNamespace,
) -> Option<*mut block::BlockDriverState> {
    unsafe {
        if (*ns).csi != 0 || (*ns).params.zoned {
            return None;
        }
        let bs = ffi::blk_bs((*ns).blkconf.blk);
        if bs.is_null()
            || CStr::from_ptr(ffi::bdrv_get_format_name(bs)).to_bytes()
                != b"luks"
        {
            return None;
        }
        let bs = bs.cast::<block::BlockDriverState>();
        let crypto = (*bs).opaque.cast::<block::BlockCrypto>();
        if crypto.is_null()
            || (*crypto).block.is_null()
            || !(*crypto).header.is_null()
            || (*crypto).updating_keys
            || (*bs).file.is_null()
        {
            return None;
        }
        // Transparent block filters retain the child's byte addressing and
        // let QEMU manage throttling and error injection on the same media.
        let _graph = Graph::read();
        let child = block::bdrv_skip_filters((*(*bs).file).bs);
        if CStr::from_ptr(ffi::bdrv_get_format_name(child.cast())).to_bytes()
            != b"file"
        {
            return None;
        }
        Some(bs)
    }
}

pub(crate) unsafe fn refresh(n: *mut NvmeCtrl) {
    unsafe {
        let slots = if (*n).subsys.is_null() {
            &(*n).namespaces
        } else {
            &(*(*n).subsys).namespaces
        };
        if slots.iter().copied().any(|ns| {
            !ns.is_null()
                && ffi::blk_is_writable((*ns).blkconf.blk)
                && backend(ns).is_some()
        }) {
            // Per-namespace erase preserves the keys of peer namespaces.
            (*n).id_ctrl.fna = ((*n).id_ctrl.fna & !3) | 12;
        }
    }
}

struct Header {
    bytes: Vec<u8>,
    limit: usize,
}

unsafe extern "C" fn reserve(
    _: *mut block::QCryptoBlock,
    length: usize,
    opaque: *mut c_void,
    _: *mut *mut block::Error,
) -> i32 {
    let header = unsafe { &mut *opaque.cast::<Header>() };
    if length > header.limit || length < 512 {
        return -22;
    }
    // All previous key slots and header padding are overwritten, including
    // disabled slots that may still contain wrapped copies of the old key.
    header.bytes.resize(header.limit, 0);
    0
}

unsafe extern "C" fn capture(
    _: *mut block::QCryptoBlock,
    offset: usize,
    bytes: *const u8,
    length: usize,
    opaque: *mut c_void,
    _: *mut *mut block::Error,
) -> i32 {
    let header = unsafe { &mut *opaque.cast::<Header>() };
    let Some(end) = offset.checked_add(length) else {
        return -22;
    };
    let Some(target) = header.bytes.get_mut(offset..end) else {
        return -22;
    };
    unsafe {
        ptr::copy_nonoverlapping(bytes, target.as_mut_ptr(), length);
    }
    0
}

unsafe fn release(cipher: *mut block::QCryptoBlock) {
    unsafe {
        if cipher.is_null() {
            return;
        }
        // Retire the retained master-key copy before the crypto backend
        // destroys its cipher contexts. Plain64 keeps no key in its IV state.
        for at in 0..(*cipher).nkey {
            ptr::write_volatile((*cipher).key.add(at), 0);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        block::qcrypto_block_free(cipher);
    }
}

struct State {
    bs: *mut block::BlockDriverState,
    fresh: *mut block::QCryptoBlock,
    header: Header,
    reason: *mut ffi::Error,
    permissions: bool,
    quiesced: bool,
    changed: bool,
    status: u16,
    flbas: u8,
    dps: u8,
    previous: u16,
    nsid: u32,
    journal: Option<Journal>,
}

impl Drop for State {
    fn drop(&mut self) {
        unsafe {
            release(self.fresh);
        }
    }
}

#[repr(C)]
struct Operation {
    common: ffi::BlockAIOCB,
    n: *mut NvmeCtrl,
    ns: *mut NvmeNamespace,
    req: *mut NvmeRequest,
    bh: *mut ffi::QEMUBH,
    state: *mut State,
    canceled: bool,
    running: bool,
    finished: bool,
}

static INFO: ffi::AIOCBInfo = ffi::AIOCBInfo {
    aiocb_size: mem::size_of::<Operation>(),
    cancel_async: Some(cancel),
};

unsafe fn trace(op: *mut Operation, event: &CStr) {
    unsafe {
        if ffi::qemu_loglevel & ffi::LOG_TRACE != 0 {
            ffi::qemu_log(c"pci_nvme_sigbpf_crypto event=%s nsid=%u canceled=%u changed=%u status=%u cid=%u\n".as_ptr(),
                event.as_ptr(), (*(*op).ns).params.nsid, u32::from((*op).canceled),
                u32::from((*(*op).state).changed), u32::from((*(*op).state).status),
                u32::from(u16::from_le(ptr::read_unaligned(ptr::addr_of!((*(*op).req).cqe.cid)))));
        }
    }
}

pub(crate) unsafe fn owns(acb: *mut ffi::BlockAIOCB) -> bool {
    unsafe { ptr::eq((*acb).aiocb_info, &INFO) }
}

unsafe extern "C" fn cancel(acb: *mut ffi::BlockAIOCB) {
    unsafe {
        let op = acb.cast::<Operation>();
        (*op).canceled = true;
        trace(op, c"cancel");
        // Once a header write begins, its flush and key exchange finish before
        // cancellation releases the namespace. Queue reset drains this owner.
        if !(*op).running {
            ffi::qemu_bh_schedule((*op).bh);
        }
    }
}

unsafe fn prepare(state: &mut State) -> Result<(), u16> {
    unsafe {
        let crypto = (*state.bs).opaque.cast::<block::BlockCrypto>();
        let old = (*crypto).block;
        let mut error = ptr::null_mut();
        let info = block::qcrypto_block_get_info(old, &mut error);
        if info.is_null() {
            block::error_free(error);
            return Err(INTERNAL);
        }
        let luks = &(*info).u.luks;
        // AES-XTS and plain64 avoid key-bearing IV-generator state. The
        // generated image retains the existing cipher and KDF algorithms.
        let supported = luks.cipher_mode
            == block::QCryptoCipherMode_QCRYPTO_CIPHER_MODE_XTS
            && matches!(
                luks.cipher_alg,
                block::QCryptoCipherAlgo_QCRYPTO_CIPHER_ALGO_AES_128
                    | block::QCryptoCipherAlgo_QCRYPTO_CIPHER_ALGO_AES_256
            )
            && luks.ivgen_alg
                == block::QCryptoIVGenAlgo_QCRYPTO_IV_GEN_ALGO_PLAIN64;
        let secret = block::qdict_get_try_str(
            (*state.bs).options,
            c"key-secret".as_ptr(),
        );
        if !supported || secret.is_null() || luks.detached_header {
            block::qapi_free_QCryptoBlockInfo(info);
            return Err(INVALID_FORMAT);
        }
        let mut options: block::QCryptoBlockCreateOptions = mem::zeroed();
        options.format = block::QCryptoBlockFormat_QCRYPTO_BLOCK_FORMAT_LUKS;
        let target = &mut options.u.luks;
        target.key_secret = secret.cast_mut();
        target.has_cipher_alg = true;
        target.cipher_alg = luks.cipher_alg;
        target.has_cipher_mode = true;
        target.cipher_mode = luks.cipher_mode;
        target.has_ivgen_alg = true;
        target.ivgen_alg = luks.ivgen_alg;
        target.has_hash_alg = true;
        target.hash_alg = luks.hash_alg;
        block::qapi_free_QCryptoBlockInfo(info);
        state.fresh = block::qcrypto_block_create(
            &mut options,
            ptr::null(),
            Some(reserve),
            Some(capture),
            ptr::addr_of_mut!(state.header).cast(),
            0,
            &mut error,
        );
        if state.fresh.is_null() {
            block::error_free(error);
            return Err(INTERNAL);
        }
        if block::qcrypto_block_get_payload_offset(state.fresh)
            != state.header.limit as u64
        {
            return Err(INVALID_FORMAT);
        }
        (*crypto).updating_keys = true;
        block::bdrv_graph_rdlock_main_loop();
        let ret = block::bdrv_child_refresh_perms(
            state.bs,
            (*state.bs).file,
            &mut error,
        );
        block::bdrv_graph_rdunlock_main_loop();
        if ret < 0 {
            (*crypto).updating_keys = false;
            block::error_free(error);
            return Err(INTERNAL);
        }
        state.permissions = true;
        block::bdrv_graph_rdlock_main_loop();
        let path = image_path(state.bs);
        block::bdrv_graph_rdunlock_main_loop();
        let image = path.map_err(|_| INTERNAL)?;
        let metadata = fs::metadata(&image).map_err(|_| INTERNAL)?;
        let mut old_header = [0u8; 208];
        File::open(&image)
            .and_then(|mut file| file.read_exact(&mut old_header))
            .map_err(|_| INTERNAL)?;
        let journal = Journal {
            image,
            pending: true,
            flbas: state.flbas,
            dps: state.dps,
            nsid: state.nsid,
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            offset: state.header.limit as u64,
            old_uuid: old_header[168..208].try_into().unwrap(),
            uuid: state.header.bytes[168..208].try_into().unwrap(),
            header: state.header.bytes.clone(),
        };
        // Once the intent is durable, any interruption closes admission even
        // if a subsequent file-system error precedes the first media write.
        state.journal = Some(journal);
        state
            .journal
            .as_ref()
            .unwrap()
            .save()
            .map_err(|_| INTERNAL)?;
        Ok(())
    }
}

unsafe extern "C" fn write_header(opaque: *mut c_void) {
    unsafe {
        let op = opaque.cast::<Operation>();
        let state = &mut *(*op).state;
        block::bdrv_graph_co_rdlock();
        let child = (*state.bs).file;
        state.changed = true;
        trace(op, c"header_write");
        let mut vector = mem::zeroed();
        ffi::qemu_iovec_init(&mut vector, 1);
        ffi::qemu_iovec_add(
            &mut vector,
            state.header.bytes.as_mut_ptr().cast(),
            state.header.bytes.len(),
        );
        let ret = block::bdrv_co_pwritev(
            child,
            0,
            state.header.bytes.len() as i64,
            ptr::addr_of_mut!(vector).cast(),
            0,
        );
        ffi::qemu_iovec_destroy(&mut vector);
        let flushed = if ret == 0 {
            block::bdrv_co_flush((*child).bs)
        } else {
            ret
        };
        if flushed == 0 {
            let crypto = (*state.bs).opaque.cast::<block::BlockCrypto>();
            let retired = mem::replace(&mut (*crypto).block, state.fresh);
            state.fresh = ptr::null_mut();
            release(retired);
            let journal = state.journal.as_mut().unwrap();
            journal.pending = false;
            journal.header.clear();
            if journal.save().is_err() {
                state.status = INTERNAL;
            }
        } else {
            // A partial header write closes namespace I/O until another
            // successful format; it never resumes reads with a stale key.
            state.status = INTERNAL;
        }
        block::bdrv_graph_co_rdunlock();
        (*op).finished = true;
        ffi::qemu_bh_schedule((*op).bh);
    }
}

unsafe extern "C" fn progress(opaque: *mut c_void) {
    unsafe {
        let op = opaque.cast::<Operation>();
        let state = &mut *(*op).state;
        let blk = (*(*op).ns).blkconf.blk;
        if !(*op).running && !(*op).canceled {
            // The synchronous poll cannot yield. Temporarily subtract this
            // owner so every earlier DMA, CP invocation and shared-controller
            // request must finish before its encryption context is replaced.
            block::bdrv_do_drained_begin_quiesce(state.bs, ptr::null_mut());
            ffi::blk_dec_in_flight(blk);
            block::bdrv_graph_rdlock_main_loop();
            let busy = block::bdrv_drain_poll(state.bs, ptr::null_mut(), false);
            block::bdrv_graph_rdunlock_main_loop();
            ffi::blk_inc_in_flight(blk);
            if busy {
                // Release quiescence between polls so a previously admitted
                // multi-part copy can submit its remaining child requests.
                block::bdrv_drained_end(state.bs);
                ffi::qemu_bh_schedule_idle((*op).bh);
                return;
            }
            state.quiesced = true;
            match prepare(state) {
                Ok(()) => {
                    (*op).running = true;
                    crate::persistent::format_begin((*op).n, (*op).req);
                    let co = block::qemu_coroutine_create(
                        Some(write_header),
                        opaque,
                    );
                    block::qemu_coroutine_enter(co);
                    return;
                }
                Err(status) => state.status = status,
            }
        }
        if (*op).running && !(*op).finished {
            return;
        }
        ffi::qemu_bh_delete((*op).bh);
        if state.permissions {
            let crypto = (*state.bs).opaque.cast::<block::BlockCrypto>();
            (*crypto).updating_keys = false;
            let mut error = ptr::null_mut();
            block::bdrv_graph_rdlock_main_loop();
            if block::bdrv_child_refresh_perms(
                state.bs,
                (*state.bs).file,
                &mut error,
            ) < 0
            {
                state.status = INTERNAL;
                block::error_free(error);
            }
            block::bdrv_graph_rdunlock_main_loop();
        }
        let ns = (*op).ns;
        if state.changed && state.status == 0 {
            (*ns).id_ns.flbas = state.flbas;
            (*ns).id_ns.dps = state.dps;
            nvme_ns_init_format(ns);
            (*ns).status = 0;
            crate::diagnostic::abort((*op).n, Some((*ns).params.nsid), 4);
        } else if state.journal.is_some() {
            (*ns).status = NOT_READY;
        } else if !state.changed {
            (*ns).status = state.previous;
        }
        let req = (*op).req;
        (*req).aiocb = ptr::null_mut();
        (*req).status = if (*op).canceled { 7 } else { state.status };
        let changed = state.changed;
        trace(op, c"complete");
        block::bdrv_op_unblock_all(state.bs, state.reason.cast());
        if state.quiesced {
            block::bdrv_drained_end(state.bs);
        }
        ffi::migrate_del_blocker(&mut state.reason);
        BUSY.lock().unwrap().retain(|&owner| owner != key((*op).n));
        drop(Box::from_raw((*op).state));
        if changed {
            // Reset may have cleared its controller record while draining
            // this owner. Keep the end event on the common completion path,
            // after Error Information has assigned the final CQ status.
            crate::persistent::format_track((*op).n, req);
        }
        nvme_misc_cb_native(req.cast(), 0);
        ffi::blk_dec_in_flight(blk);
        ffi::blk_unref(blk);
        ffi::object_unref(ns.cast());
        ffi::qemu_aio_unref(op.cast());
    }
}

pub(crate) unsafe fn start(n: *mut NvmeCtrl, req: *mut NvmeRequest) -> u16 {
    unsafe {
        let cmd = ptr::addr_of!((*req).cmd);
        if (*cmd).flags & 3 != 0 {
            return INVALID_FIELD;
        }
        let nsid = dispatch::word(cmd, 4);
        if nsid == u32::MAX {
            return INVALID_FIELD;
        }
        if nsid == 0 || nsid > u32::from_le((*n).id_ctrl.nn) {
            return 0x400b;
        }
        let ns = dispatch::namespace(n, nsid);
        if ns.is_null() {
            return INVALID_FIELD;
        }
        if (*ns).csi == 4 {
            return 0x400b;
        }
        if !ffi::blk_is_writable((*ns).blkconf.blk) {
            return INVALID_FORMAT;
        }
        let Some(bs) = backend(ns) else {
            return INVALID_FORMAT;
        };
        let dw10 = dispatch::word(cmd, 40);
        let lbaf = (dw10 & 15)
            | if (*n).features.hbs.lbafee != 0 {
                (dw10 >> 8) & 0x30
            } else {
                0
            };
        let pi = (dw10 >> 5) & 7;
        if lbaf > u32::from((*ns).id_ns.nlbaf)
            || (pi != 0 && u16::from_le((*ns).id_ns.lbaf[lbaf as usize].ms) < 8)
        {
            return INVALID_FORMAT;
        }
        if pi > 3 {
            return INVALID_FIELD;
        }
        let old = (*(*bs).opaque.cast::<block::BlockCrypto>()).block;
        let length = block::qcrypto_block_get_payload_offset(old);
        if !(512..=MAX_HEADER as u64).contains(&length) {
            return INVALID_FORMAT;
        }
        let mut reason = ptr::null_mut();
        crate::error(
            &mut reason,
            c"NVMe cryptographic format owns its encryption header",
        );
        if ffi::migrate_add_blocker(&mut reason, ptr::null_mut()) < 0 {
            ffi::error_free(reason);
            return INTERNAL;
        }
        block::bdrv_op_block_all(bs, reason.cast());
        let state = Box::new(State {
            bs,
            fresh: ptr::null_mut(),
            header: Header {
                bytes: Vec::new(),
                limit: length as usize,
            },
            reason,
            permissions: false,
            quiesced: false,
            changed: false,
            status: 0,
            flbas: (lbaf as u8 & 15)
                | ((lbaf as u8 >> 4) << 5)
                | (dw10 as u8 & 16),
            dps: ((dw10 >> 5) as u8) & 15,
            previous: (*ns).status,
            nsid,
            journal: None,
        });
        let op = ffi::qemu_aio_get(
            &INFO,
            ptr::null_mut(),
            Some(nvme_misc_cb_native),
            req.cast(),
        )
        .cast::<Operation>();
        (*op).n = n;
        (*op).ns = ns;
        (*op).req = req;
        (*op).state = Box::into_raw(state);
        (*op).canceled = false;
        (*op).running = false;
        (*op).finished = false;
        (*op).bh = ffi::qemu_bh_new_full(
            Some(progress),
            op.cast(),
            c"nvme-crypto-format".as_ptr(),
            ptr::null_mut(),
        );
        BUSY.lock().unwrap().push(key(n));
        ffi::object_ref(ns.cast());
        ffi::blk_ref((*ns).blkconf.blk);
        ffi::blk_inc_in_flight((*ns).blkconf.blk);
        (*ns).status = IN_PROGRESS;
        (*req).aiocb = op.cast();
        ffi::qemu_bh_schedule((*op).bh);
        0xffff
    }
}
