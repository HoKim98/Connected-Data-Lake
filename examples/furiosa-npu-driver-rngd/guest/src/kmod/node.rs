// SPDX-License-Identifier: GPL-2.0
//! The kernel half of the node stream.
//!
//! This stream owns the `/dev/rngd` directory and every character device
//! inside it: the management node, the three BAR nodes, the sixteen channel
//! nodes, the mapping node, the peer-memory node and the processing-element
//! nodes including the fusion nodes. It owns their open, their release
//! and their mmap, and the ioctl framing each node checks.
//!
//! An open of a processing-element node claims what that node covers and its
//! release frees it. This stream's own element bitmap admits one opener of
//! every element the node covers, which is what fails a second opener of
//! `npu{N}pe0` and what fails `npu{N}pe0-1` while `npu{N}pe0` stands open.
//! The manage stream's holder table carries the same elements, which is what
//! `pe_occupancy` and `pe_holders` publish, and this stream is that table's
//! caller: [`node_open`] calls `crate::manage::sweep` and then
//! `crate::manage::claim_node`, and [`node_release`] calls
//! `crate::manage::release_node`.
//!
//! One element is one fact, and it has one record. Both halves of that record
//! follow the open file: the bitmap takes the node's bits in [`node_open`]
//! and gives them back in [`node_release`], which the kernel runs when the
//! last descriptor for that file closes, and the holder table is told those
//! same two moments and no other. An element therefore stands held while any
//! process carries a descriptor for it, including one inherited from the
//! process that opened the node, and the row in the holder table names that
//! opening process as the label on the holding file. `crate::manage::reap`
//! reads [`held`] to keep the two in step: a row whose process has left is
//! freed at the next look, unless this stream's bitmap says a file still
//! carries it. The vendor keeps exactly this one record, `npu_pe_ncdev_open`
//! setting `mctrl->pe_data[pe_id].ncdev_in_use` at `npu_pe_ncdev.c:213` and
//! `npu_pe_ncdev_release` clearing it at `:322`, which `pe_occupancy_show`
//! renders at `npu_mgmt_ncdev.c:833`.
//!
//! The directory is a side effect of the device name. `rngd!npu0mgmt` reaches
//! `/dev` as `rngd/npu0mgmt` and sysfs as `rngd!npu0mgmt`, which is why the
//! node sits at `/dev/rngd/npu0mgmt`. Creating the first such device creates
//! the directory, so this stream owes no directory of its own.
//!
//! Two classes and two character-device regions carry the nodes, as the
//! vendor driver splits them: `rngd_mgmt` carries management, BAR, mapping,
//! peer-memory and element nodes, while `rngd_pdma` carries channel nodes.
//! The management stream owns the `rngd_mgmt` class, and this stream reuses
//! it for its character devices. The management node's cdev is created here;
//! the management stream publishes its class device with that same device
//! number and the sysfs attribute group. This yields one class device with
//! both `/dev/rngd/npu{N}mgmt` and the vendor sysfs surface.
//!
//! The nodes carry no `flock` file operation, and that omission is the
//! interface. The reservation this tree's runtime takes is
//! `flock(fd, LOCK_EX | LOCK_NB)` on `/dev/rngd/npu{N}dmar`, which the vendor
//! driver neither provides nor consults: its open is an `atomic_inc` that
//! admits every opener, and the exclusion lives entirely in the generic
//! file-locking layer on the node's inode. Leaving `flock` unset is therefore
//! the faithful implementation, and it is what makes a second opener see
//! exactly what the vendor driver makes it see: the `open` succeeds and the
//! `flock` answers `EWOULDBLOCK`.
//!
//! The stream owns its whole lifetime without reaching into another stream's
//! file. The module root calls [`stop`] from `Drop for FuriosaRngd`, and that
//! call withdraws every device and releases both classes as the module
//! leaves, so no character device outlives the code its file operations point
//! at. This stream registers no module notifier: a `MODULE_STATE_GOING`
//! callback runs while the kernel holds the module notifier chain's rwsem for
//! read, and `unregister_module_notifier` takes that same rwsem for write, so
//! a notifier that released itself blocked the unloading task on itself.

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

use kernel::alloc::KVVec;
use kernel::bindings;
use kernel::ffi::{c_int, c_long, c_uint, c_ulong, c_void};
use kernel::prelude::*;

use crate::consts::node::{
    AGAIN, CLASS_CHANNEL, HBM_BASE, HBM_USABLE, INLINE_BYTES, MINOR_BITS,
    NAME_BYTES, NO_ACCESS, NO_ADDRESS, NO_MEMORY, NO_OPERATION, NODES, OUTSIDE,
    PF_HBM_OFFSET, REGION_MANAGEMENT, ROLE_CHANNEL, ROLE_ELEMENT,
    ROLE_MANAGEMENT, ROLE_MAPPING, ROLE_PEER_MEMORY, ROLE_REMOTE_CHANNEL,
    ROLE_WINDOW, STRIPE_BYTES, STRIPES, TABLE_MANAGEMENT, UNCACHED, UNSERVED,
    URING_CANCEL, URING_IOPOLL, URING_NONBLOCK, URING_QUEUED, URING_UNLOCKED,
};

// Linux 7.0 `include/linux/io_uring/cmd.h` and
// `include/uapi/linux/io_uring.h` define these exact C layouts. The kernel's
// generated Rust binding makes io_uring_cmd opaque, so the callback casts
// it only after checking the same layout at build time.
#[repr(C)]
struct UringCmdView {
    file: *mut bindings::file,
    sqe: *const u8,
    cmd_op: u32,
    flags: u32,
    pdu: [u8; 32],
    unused: [u8; 8],
}

#[repr(C)]
struct PeIpcDesc {
    buf: u64,
    buf_len: u16,
    in_len: u16,
    reserved: u32,
}

// Installed npu_pdma_uapi.h: the command carries a packed 16-byte header
// pointing to `count` packed 24-byte scatter descriptors in user memory.
#[repr(C)]
struct PdmaScatterIo {
    count: u64,
    desc_addr: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct PdmaScatterDesc {
    src: u64,
    dst: u64,
    len: u64,
}

#[repr(C)]
struct PdmaDmabufIo {
    fd: i32,
    count: u32,
    desc_addr: u64,
}

#[repr(C)]
struct IoTwReq {
    request: *mut c_void,
}

#[repr(C)]
struct IoTwState {
    cancel: bool,
}

/// Keeps every DMA address and its owning channel alive through STOP.
struct ChannelRequest {
    command: *mut bindings::io_uring_cmd,
    issue_flags: u32,
    chip: u32,
    opcode: u32,
    total: u64,
    direction: u32,
    iopoll: bool,
    _snapshot: KVVec<PdmaScatterDesc>,
    _parts: KVVec<crate::transfer::SgPart>,
    users: KVVec<crate::transfer::UserRegion>,
    /// The element address and the bytes of each user region, in order.
    spans: KVVec<(u64, u64)>,
    /// The user address of each user region, in order.
    hosts: KVVec<u64>,
    mapping: Option<DmaBufMap>,
    chain: Option<crate::transfer::SgChain>,
    lease: Option<crate::admin::BridgeLease>,
    /// The further channels a large transfer runs on beside `lease`, each
    /// with the chain of its contiguous run of the parts.
    stripes: KVVec<Stripe>,
}

/// One further channel of a striped transfer and its chain.
struct Stripe {
    lease: crate::admin::BridgeLease,
    chain: Option<crate::transfer::SgChain>,
}

/// Names the ownership operation that returns an admission error.
struct AdmissionProgress {
    stage: &'static str,
    descriptor: usize,
    region_bytes: usize,
    parts: usize,
    total: u64,
}

/// Pins an exported DMA-BUF for the entire PLDA operation. Its attachment
/// stays mapped through every completion and is released in reverse order.
struct DmaBufMap {
    buffer: *mut bindings::dma_buf,
    attachment: *mut bindings::dma_buf_attachment,
    table: *mut bindings::sg_table,
    direction: bindings::dma_data_direction,
}

impl DmaBufMap {
    unsafe fn acquire(
        fd: i32,
        function: *mut bindings::pci_dev,
        direction: bindings::dma_data_direction,
    ) -> Result<Self, i32> {
        if function.is_null() {
            return Err(NO_OPERATION);
        }
        let buffer = pointer_result(unsafe { bindings::dma_buf_get(fd) })?;
        let attachment = match pointer_result(unsafe {
            bindings::dma_buf_attach(buffer, &raw mut (*function).dev)
        }) {
            Ok(value) => value,
            Err(code) => {
                unsafe { bindings::dma_buf_put(buffer) };
                return Err(code);
            }
        };
        let table = match pointer_result(unsafe {
            bindings::dma_buf_map_attachment(attachment, direction)
        }) {
            Ok(value) => value,
            Err(code) => {
                unsafe {
                    bindings::dma_buf_detach(buffer, attachment);
                    bindings::dma_buf_put(buffer);
                }
                return Err(code);
            }
        };
        Ok(Self {
            buffer,
            attachment,
            table,
            direction,
        })
    }
}

impl Drop for DmaBufMap {
    fn drop(&mut self) {
        // SAFETY: acquire completed all three ownership steps and DMA has
        // completed or quiesced before this value reaches Drop.
        unsafe {
            bindings::dma_buf_unmap_attachment(
                self.attachment,
                self.table,
                self.direction,
            );
            bindings::dma_buf_detach(self.buffer, self.attachment);
            bindings::dma_buf_put(self.buffer);
        }
    }
}

fn pointer_result<T>(value: *mut T) -> Result<*mut T, i32> {
    let code = value as isize;
    if (-4095..0).contains(&code) {
        Err(code as i32)
    } else if value.is_null() {
        Err(NO_MEMORY)
    } else {
        Ok(value)
    }
}

unsafe fn next_scatter(
    entry: *mut bindings::scatterlist,
) -> *mut bindings::scatterlist {
    if unsafe { (*entry).page_link & 1 } != 0 {
        return ptr::null_mut();
    }
    let next = unsafe { entry.add(1) };
    if unsafe { (*next).page_link & 2 } != 0 {
        ptr::with_exposed_provenance_mut(unsafe { (*next).page_link & !3usize })
    } else {
        next
    }
}

static CHANNEL_URING_LOGS: AtomicU32 = AtomicU32::new(0);

extern "C" {
    fn rngd_node_count(chip: u32) -> i32;
    fn rngd_node_name(
        chip: u32,
        index: usize,
        buffer: *mut u8,
        capacity: usize,
    ) -> i32;
    fn rngd_node_class(index: usize, buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_node_role(index: usize) -> i32;
    fn rngd_node_bar(index: usize) -> i32;
    fn rngd_node_elements(index: usize) -> i32;
    fn rngd_node_minors() -> u32;
    fn rngd_node_publish(chip: u32) -> i32;
    fn rngd_node_withdraw(chip: u32) -> i32;
    fn rngd_node_open(chip: u32, index: usize, nonblocking: i32) -> i32;
    fn rngd_node_release(chip: u32, index: usize) -> i32;
    fn rngd_node_occupancy(chip: u32) -> i32;
    fn rngd_node_window(
        index: usize,
        extent: u64,
        offset: u64,
        length: u64,
    ) -> i64;
    fn rngd_node_control(index: usize, request: u32) -> i32;
}

unsafe extern "C" {
    fn furiosa_bar_export_dmabuf(
        function: *mut bindings::pci_dev,
        bar: i32,
        argument: c_ulong,
    ) -> c_long;
    fn __io_uring_cmd_done(
        command: *mut bindings::io_uring_cmd,
        result: i32,
        result2: u64,
        issue_flags: u32,
        cqe32: bool,
    );
    fn __io_uring_cmd_do_in_task(
        command: *mut bindings::io_uring_cmd,
        callback: Option<unsafe extern "C" fn(IoTwReq, IoTwState)>,
        flags: u32,
    );
    fn furiosa_pdma_work_create(
        owner: *mut c_void,
        complete: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> *mut c_void;
    fn furiosa_pdma_work_schedule(work: *mut c_void);
    fn furiosa_pdma_work_free(work: *mut c_void);
}

/// One published character device.
///
/// `cdev` is the first field, so the pointer the kernel hands back in
/// `inode->i_cdev` is this structure's own address and the container lookup
/// is a cast. `fops` lives here too, because `cdev_init` keeps the pointer it
/// is given and this is the allocation whose lifetime matches the device.
#[repr(C)]
struct Device {
    cdev: bindings::cdev,
    fops: bindings::file_operations,
    chip: u32,
    index: usize,
    role: i32,
    bar: i32,
    /// The processing elements this node covers, as a bitmap, which is the
    /// set [`node_open`] claims from the manage stream and [`node_release`]
    /// frees. Zero for a node that covers none.
    elements: u32,
    devt: bindings::dev_t,
    class: *mut bindings::class,
    function: *mut bindings::pci_dev,
    status: *mut bindings::page,
    /// Live coherent host CQ and PE initialization owned by this open.
    pe: *mut crate::pe::Running,
    gate: bindings::mutex,
    removed: AtomicBool,
    remote_ats: AtomicBool,
    open_files: AtomicU32,
    retired_next: *mut Device,
}

struct DeviceGuard<'a>(&'a Device);

impl Drop for DeviceGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: registration initialized this mutex before publishing the
        // character device, and the guard owns its matching lock acquisition.
        unsafe { bindings::mutex_unlock((&raw const self.0.gate).cast_mut()) };
    }
}

/// Serializes a node operation with PCI removal. The kernel mutex parks
/// concurrent io_uring workers until the current request releases this node.
/// Device allocations remain in the module's retired list until module exit,
/// so an in-flight VFS open reaches this gate safely after `cdev_del`.
unsafe fn lock_device(device: *mut Device) -> DeviceGuard<'static> {
    let value = unsafe { &*device };
    // SAFETY: VFS operations and PCI teardown enter in sleepable context;
    // the mutex lives in the retired Device allocation through module exit.
    unsafe { bindings::mutex_lock((&raw const value.gate).cast_mut()) };
    DeviceGuard(value)
}

/// Takes the node gate when it stands free, for a submission that answers
/// `-EAGAIN` instead of waiting.
unsafe fn try_lock_device(device: *mut Device) -> Option<DeviceGuard<'static>> {
    let value = unsafe { &*device };
    // SAFETY: as for `lock_device`; a trylock answers at once.
    (unsafe { bindings::mutex_trylock((&raw const value.gate).cast_mut()) }
        != 0)
        .then_some(DeviceGuard(value))
}

/// One class and the character-device region its devices take minors from.
struct Registration {
    class: AtomicPtr<bindings::class>,
    region: AtomicU32,
    minor: AtomicU32,
}

impl Registration {
    const fn new() -> Self {
        Self {
            class: AtomicPtr::new(ptr::null_mut()),
            region: AtomicU32::new(0),
            minor: AtomicU32::new(0),
        }
    }
}

static MANAGEMENT: Registration = Registration::new();
static CHANNEL: Registration = Registration::new();

/// Every published device, by function and by node index.
static PUBLISHED: crate::table::Table<[AtomicPtr<Device>; NODES]> =
    crate::table::Table::new(|| {
        [const { AtomicPtr::new(ptr::null_mut()) }; NODES]
    });

/// Detached `cdev` allocations stay live through the module's file lifetime.
/// The module owner reference makes its unload path run after the final file
/// callback, where `stop` reclaims this list.
static RETIRED: AtomicPtr<Device> = AtomicPtr::new(ptr::null_mut());

unsafe fn retire(device: *mut Device) {
    let mut head = RETIRED.load(Ordering::Acquire);
    loop {
        unsafe { (*device).retired_next = head };
        match RETIRED.compare_exchange_weak(
            head,
            device,
            Ordering::Release,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(actual) => head = actual,
        }
    }
}

/// Widens one error number to the width an ioctl answers in.
fn long(code: c_int) -> c_long {
    c_long::try_from(code).unwrap_or(-1)
}

/// Reports whether a pointer the kernel answered names an error.
fn failed<T>(pointer: *const T) -> bool {
    pointer.is_null() || pointer.addr() > usize::MAX - 4096
}

/// The processing elements this stream's own bitmap holds, bit `n` naming
/// element `n`.
///
/// Every bit set here belongs to a file that stands open, because the bitmap
/// takes a node's bits in [`node_open`] and gives them back in
/// [`node_release`], which the kernel runs when the last descriptor for that
/// file closes. `crate::manage::reap` reads this to tell an element whose
/// holder has left and whose descriptors are all closed, which it frees, from
/// one whose holder has left and whose descriptor another process still
/// carries, which stays held.
///
/// A function this stream carries no state for answers a negative code, and
/// that answers no element held: such a function publishes no node, so every
/// file of its stays closed.
pub(crate) fn held(chip: u32) -> u32 {
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file, it takes one plain integer and reads no memory the
    // caller owns.
    let bitmap = unsafe { rngd_node_occupancy(chip) };
    u32::try_from(bitmap).unwrap_or(0)
}

/// Admits one opener, applying the rule the node's class carries and claiming
/// the processing elements the node covers.
///
/// A processing-element node admits one opener of every element it covers,
/// which this stream's own bitmap settles, and that opener becomes the holder
/// the manage stream publishes: `crate::manage::claim_node` reserves every
/// covered element for the opening process, so `pe_occupancy` carries a `1`
/// for each of them and `pe_holders` carries the row naming that process
/// while the file stands open. Both are what the vendor driver does from this
/// one handler, `npu_pe_ncdev_open` marking `mctrl->pe_data[pe_id].
/// ncdev_in_use` under `mctrl->pe_data_lock` for every bit of the node's
/// `pe_ids`.
///
/// `crate::manage::sweep` runs before this stream's own admission, and it
/// runs there rather than inside the claim because of what it reads. It frees
/// the rows of holders that have left and it leaves alone every element this
/// stream's bitmap carries, a bit there being a file that stands open. Taken
/// first, it clears a row left by a process that claimed through `pe_holders`
/// and died holding no file, which is a row that would otherwise fail this
/// open for good; taken after the admission, it would meet this open's own
/// bit and leave that row standing.
///
/// The claim runs after this stream's own admission and answers to userspace
/// unchanged, and an open the claim fails takes nothing: it returns this
/// stream's admission before it answers, so a failed open leaves neither
/// record holding the node.
///
/// # Safety
///
/// The kernel calls this with an inode this module's `cdev` is embedded in
/// and the file it is opening.
unsafe extern "C" fn node_open(
    inode: *mut bindings::inode,
    file: *mut bindings::file,
) -> c_int {
    if inode.is_null() || file.is_null() {
        return NO_ADDRESS;
    }
    // SAFETY: the kernel supplies a live inode whose `i_cdev` is the first
    // field of the `Device` this module allocated, and a live file.
    unsafe {
        let cdev = (*inode).__bindgen_anon_5.i_cdev;
        if cdev.is_null() {
            return NO_ADDRESS;
        }
        let device = cdev.cast::<Device>();
        let _gate = lock_device(device);
        if (*device).removed.load(Ordering::Acquire) {
            return NO_OPERATION;
        }
        if (*device).role == ROLE_ELEMENT {
            crate::manage::sweep((*device).chip);
        }
        let nonblocking =
            i32::from((*file).f_flags & bindings::O_NONBLOCK != 0);
        let code = rngd_node_open((*device).chip, (*device).index, nonblocking);
        if code < 0 {
            return code;
        }
        if (*device).role == ROLE_REMOTE_CHANNEL {
            (*device).remote_ats.store(false, Ordering::Release);
        }
        if (*device).role == ROLE_ELEMENT {
            let chip = (*device).chip;
            let claimed = crate::manage::claim_node(chip, (*device).elements);
            if claimed < 0 {
                rngd_node_release((*device).chip, (*device).index);
                return claimed;
            }
        }
        if (*device).role == ROLE_ELEMENT && (*device).status.is_null() {
            let page = bindings::alloc_pages(
                bindings::GFP_KERNEL | bindings::__GFP_ZERO,
                0,
            );
            if page.is_null() {
                crate::manage::release_node((*device).chip, (*device).elements);
                rngd_node_release((*device).chip, (*device).index);
                return NO_MEMORY;
            }
            (*device).status = page;
        }
        if (*device).role == ROLE_ELEMENT && !(*device).function.is_null() {
            if !(*device).pe.is_null() {
                if !(*device).status.is_null() {
                    bindings::__free_pages((*device).status, 0);
                    (*device).status = ptr::null_mut();
                }
                crate::manage::release_node((*device).chip, (*device).elements);
                rngd_node_release((*device).chip, (*device).index);
                return -16;
            }
            // SAFETY: the PCI function remains bound throughout this open,
            // and the element bitmap above owns this PE set exclusively.
            match crate::pe::start(
                (*device).chip,
                (*device).elements,
                (*device).function,
            ) {
                Ok(running) => (*device).pe = running,
                Err(code) => {
                    if !(*device).status.is_null() {
                        bindings::__free_pages((*device).status, 0);
                        (*device).status = ptr::null_mut();
                    }
                    crate::manage::release_node(
                        (*device).chip,
                        (*device).elements,
                    );
                    rngd_node_release((*device).chip, (*device).index);
                    return code;
                }
            }
        }
        (*device).open_files.fetch_add(1, Ordering::AcqRel);
        (*file).private_data = device.cast::<c_void>();
        0
    }
}

/// Releases one opener, including on abnormal process exit, and frees the
/// processing elements the node covers.
///
/// The kernel calls the release handler when the last reference to the open
/// file description goes, which a process that exits without closing reaches
/// too, whether it exits on its own, is killed or ends before its close.
/// An element a killed process held is therefore freed here, in both records:
/// this stream's own bitmap and the manage stream's holder table, which is the
/// pair `npu_pe_ncdev_release` frees when it clears `ncdev_in_use` for every
/// bit of the node's `pe_ids`.
///
/// This is the only place either record is freed while the node is open, and
/// it frees them together. A descriptor the holder passed on holds the last
/// reference just as the holder's own did, so this runs once the last of them
/// closes, and until then the element reads held in both:
/// `crate::manage::reap` fails to free a row [`held`] names.
///
/// The free names no process. This handler runs from `__fput`, which the
/// kernel runs on a worker or on the holder, so `crate::manage::
/// release_node` frees whoever the table records rather than whoever is
/// running, and it runs before this stream's own release so that no window
/// stands in which the node is free and its elements are still held.
///
/// # Safety
///
/// The kernel calls this with a file this module's `open` admitted.
unsafe extern "C" fn node_release(
    _inode: *mut bindings::inode,
    file: *mut bindings::file,
) -> c_int {
    // SAFETY: the caller states that `file` is one of this module's files.
    unsafe {
        let device = device_of(file);
        if device.is_null() {
            return NO_ADDRESS;
        }
        let _gate = lock_device(device);
        if (*device).removed.load(Ordering::Acquire) {
            if !(*device).status.is_null() {
                bindings::__free_pages((*device).status, 0);
                (*device).status = ptr::null_mut();
            }
            let previous = (*device).open_files.fetch_sub(1, Ordering::AcqRel);
            return if previous > 0 { 0 } else { OUTSIDE };
        }
        let pe_result =
            if (*device).role == ROLE_ELEMENT && !(*device).pe.is_null() {
                // SAFETY: this file owns the unique PE open and its CQ pointer.
                match crate::pe::stop((*device).pe) {
                    Ok(()) => {
                        (*device).pe = ptr::null_mut();
                        0
                    }
                    Err(code) => code,
                }
            } else {
                0
            };
        let freed = if (*device).role == ROLE_ELEMENT {
            crate::manage::release_node((*device).chip, (*device).elements)
        } else {
            0
        };
        let remaining = rngd_node_release((*device).chip, (*device).index);
        if (*device).role == ROLE_REMOTE_CHANNEL {
            (*device).remote_ats.store(false, Ordering::Release);
        }
        if remaining == 0 && (*device).role == ROLE_MAPPING {
            if let Err(code) = crate::peer::unset_group((*device).chip) {
                pr_warn!(
                    "node: npu{} kept its group: {code}\n",
                    (*device).chip
                );
            }
        }
        if (*device).role == ROLE_ELEMENT && pe_result == 0 {
            crate::peer::maybe_clear((*device).chip);
        }
        if remaining == 0 && !(*device).status.is_null() {
            bindings::__free_pages((*device).status, 0);
            (*device).status = ptr::null_mut();
        }
        (*device).open_files.fetch_sub(1, Ordering::AcqRel);
        if remaining < 0 {
            return remaining;
        }
        if pe_result < 0 {
            pe_result
        } else if freed < 0 {
            freed
        } else {
            0
        }
    }
}

/// Sends one synchronous PE IPC request from a userspace-backed writev.
/// The kernel's `iov_iter` copy helper advances the supplied iterator only
/// after the complete bounded request fits this driver-owned buffer.
unsafe extern "C" fn node_write_iter(
    kiocb: *mut bindings::kiocb,
    iter: *mut bindings::iov_iter,
) -> isize {
    if kiocb.is_null() || iter.is_null() {
        return NO_ADDRESS as isize;
    }
    // SAFETY: VFS supplies live structures for a file write operation.
    unsafe {
        let device = device_of((*kiocb).ki_filp);
        if device.is_null() {
            return NO_OPERATION as isize;
        }
        let _gate = lock_device(device);
        if (*device).removed.load(Ordering::Acquire)
            || (*device).role != ROLE_ELEMENT
            || (*device).pe.is_null()
        {
            return NO_OPERATION as isize;
        }
        // ITER_UBUF=0 and ITER_IOVEC=1 in this kernel's linux/uio.h.
        if (*iter).iter_type > 1 || !(*iter).data_source {
            return OUTSIDE as isize;
        }
        let view = (*iter).__bindgen_anon_1.__bindgen_anon_1.as_ref();
        let count = view.count;
        if count == 0 || count > 1000 {
            return OUTSIDE as isize;
        }
        let mut request = [0u8; 1000];
        let copied =
            bindings::_copy_from_iter(request.as_mut_ptr().cast(), count, iter);
        if copied != count {
            return NO_ACCESS as isize;
        }
        match crate::pe::send((*device).pe, &request[..count]) {
            Ok(size) => isize::try_from(size).unwrap_or(OUTSIDE as isize),
            Err(code) => code as isize,
        }
    }
}

/// Vendor local channel readv/writev interface (`npu_pdma.c:747-838`).
/// The file offset is an inward HBM address; the PF PLDA engine sees that
/// address plus the vendor's 256 MiB translation. VFS owns the iterator and
/// file-position update around the synchronous callback.
unsafe fn node_channel_iter(
    kiocb: *mut bindings::kiocb,
    iter: *mut bindings::iov_iter,
    direction: u32,
) -> isize {
    if kiocb.is_null() || iter.is_null() {
        return NO_ADDRESS as isize;
    }
    let device = unsafe { device_of((*kiocb).ki_filp) };
    if device.is_null() {
        return NO_OPERATION as isize;
    }
    let _gate = unsafe { lock_device(device) };
    if unsafe {
        (*device).removed.load(Ordering::Acquire)
            || (*device).role != ROLE_CHANNEL
    } {
        return NO_OPERATION as isize;
    }
    if unsafe {
        (*iter).iter_type > 1 || (*iter).data_source != (direction == 0)
    } {
        return OUTSIDE as isize;
    }
    let count =
        unsafe { (*iter).__bindgen_anon_1.__bindgen_anon_1.as_ref().count };
    if count >= (1usize << 32) {
        return -7;
    }
    if count == 0 {
        return 0;
    }
    let position = unsafe { (*kiocb).ki_pos };
    let Ok(address) = u64::try_from(position) else {
        return OUTSIDE as isize;
    };
    if address < HBM_BASE
        || address
            .checked_add(count as u64)
            .is_none_or(|end| end > HBM_BASE + HBM_USABLE)
    {
        return OUTSIDE as isize;
    }
    let Some(physical) = address.checked_add(PF_HBM_OFFSET) else {
        return OUTSIDE as isize;
    };
    let chip = unsafe { (*device).chip };
    let Some(channel) =
        unsafe { (*device).index }.checked_sub(4).filter(|n| *n < 8)
    else {
        return OUTSIDE as isize;
    };
    match crate::admin::with_bridge(chip, channel, |bridge| unsafe {
        bridge.copy_iter(channel, direction, iter, physical, count)
    }) {
        Ok(copied) => copied as isize,
        Err(code) => code as isize,
    }
}

unsafe extern "C" fn node_channel_write_iter(
    kiocb: *mut bindings::kiocb,
    iter: *mut bindings::iov_iter,
) -> isize {
    unsafe { node_channel_iter(kiocb, iter, 0) }
}

unsafe extern "C" fn node_channel_read_iter(
    kiocb: *mut bindings::kiocb,
    iter: *mut bindings::iov_iter,
) -> isize {
    unsafe { node_channel_iter(kiocb, iter, 1) }
}

/// Remote channel `readv` moves local HBM to peer BAR; `writev` moves peer
/// BAR into local HBM. The iovec base denotes a DMA IOVA in place of user
/// bytes.
unsafe fn node_remote_iter(
    kiocb: *mut bindings::kiocb,
    iter: *mut bindings::iov_iter,
    direction: u32,
) -> isize {
    if kiocb.is_null() || iter.is_null() {
        return NO_ADDRESS as isize;
    }
    let device = unsafe { device_of((*kiocb).ki_filp) };
    if device.is_null() {
        return NO_OPERATION as isize;
    }
    let _gate = unsafe { lock_device(device) };
    if unsafe {
        (*device).removed.load(Ordering::Acquire)
            || (*device).role != ROLE_REMOTE_CHANNEL
    } {
        return NO_OPERATION as isize;
    }
    if unsafe {
        (*iter).iter_type > 1
            || (*iter).data_source != (direction == 0)
            || (*iter).iov_offset != 0
    } {
        return OUTSIDE as isize;
    }
    let segments = unsafe { (*iter).__bindgen_anon_2.nr_segs as usize };
    if segments == 0 {
        return 0;
    }
    if segments > (1 << 20) {
        return -7;
    }
    let iov = if unsafe { (*iter).iter_type } == 0 {
        unsafe {
            (*iter).__bindgen_anon_1.__ubuf_iovec.as_ref()
                as *const bindings::iovec
        }
    } else {
        let view =
            unsafe { (*iter).__bindgen_anon_1.__bindgen_anon_1.as_ref() };
        unsafe { view.__bindgen_anon_1.__iov }
    };
    if iov.is_null() {
        return NO_ADDRESS as isize;
    }
    let position = unsafe { (*kiocb).ki_pos };
    let Ok(local_start) = u64::try_from(position) else {
        return OUTSIDE as isize;
    };
    let chip = unsafe { (*device).chip };
    if unsafe { (*device).index }
        .checked_sub(12)
        .filter(|n| *n < 8)
        .is_none()
    {
        return OUTSIDE as isize;
    }
    let ats = unsafe { (*device).remote_ats.load(Ordering::Acquire) };
    let mut total = 0u64;
    for pass in 0..2 {
        let mut offset = 0u64;
        for segment in 0..segments {
            let entry = unsafe { &*iov.add(segment) };
            let length = entry.iov_len as u64;
            if length == 0 {
                continue;
            }
            let Some(next) = offset.checked_add(length) else {
                return -7;
            };
            if next >= (1u64 << 32) {
                return -7;
            }
            let Some(local) = local_start.checked_add(offset) else {
                return OUTSIDE as isize;
            };
            if local < HBM_BASE
                || local
                    .checked_add(length)
                    .is_none_or(|end| end > HBM_BASE + HBM_USABLE)
            {
                return OUTSIDE as isize;
            }
            if pass == 1 {
                let Some(physical) = local.checked_add(PF_HBM_OFFSET) else {
                    return OUTSIDE as isize;
                };
                let peer = entry.iov_base as usize as u64;
                let result = if direction == 1 {
                    crate::peer::copy_peer(
                        chip,
                        1,
                        physical,
                        peer,
                        length as usize,
                        ats,
                    )
                } else {
                    crate::peer::copy_peer(
                        chip,
                        0,
                        peer,
                        physical,
                        length as usize,
                        ats,
                    )
                };
                match result {
                    Ok(done) if done == length as usize => {}
                    Ok(_) => return -5,
                    Err(code) => return code as isize,
                }
            }
            offset = next;
        }
        total = offset;
    }
    total as isize
}

unsafe extern "C" fn node_remote_write_iter(
    kiocb: *mut bindings::kiocb,
    iter: *mut bindings::iov_iter,
) -> isize {
    unsafe { node_remote_iter(kiocb, iter, 0) }
}

unsafe extern "C" fn node_remote_read_iter(
    kiocb: *mut bindings::kiocb,
    iter: *mut bindings::iov_iter,
) -> isize {
    unsafe { node_remote_iter(kiocb, iter, 1) }
}

/// The vendor local channel's SEEK_END rule is `48 GiB - off`, matching
/// `npu_pdma.c:380-402`; it accepts nonnegative positions outside HBM and
/// leaves transfer-time range checking to readv/writev.
unsafe extern "C" fn node_channel_llseek(
    file: *mut bindings::file,
    offset: i64,
    whence: c_int,
) -> i64 {
    if file.is_null() {
        return i64::from(NO_ADDRESS);
    }
    let device = unsafe { device_of(file) };
    if device.is_null() {
        return i64::from(NO_OPERATION);
    }
    let _gate = unsafe { lock_device(device) };
    if unsafe {
        (*device).removed.load(Ordering::Acquire)
            || (*device).role != ROLE_CHANNEL
    } {
        return i64::from(NO_OPERATION);
    }
    let position = match whence {
        0 => Some(offset),
        1 => unsafe { (*file).f_pos }.checked_add(offset),
        2 => (48i64 << 30).checked_sub(offset),
        _ => None,
    };
    let Some(position) = position.filter(|position| *position >= 0) else {
        return i64::from(OUTSIDE);
    };
    unsafe { (*file).f_pos = position };
    position
}

/// Handles PE IPC in the submitter task, then publishes the reply from the
/// PE completion worker. Channel DMA retains io-wq submission because its
/// transfer occupies the caller for up to the full DMA timeout.
unsafe extern "C" fn node_uring_cmd(
    command: *mut bindings::io_uring_cmd,
    issue_flags: c_uint,
) -> c_int {
    if command.is_null() {
        pr_err!("node: PE uring command pointer absent\n");
        return NO_ADDRESS;
    }
    if issue_flags & URING_CANCEL != 0 {
        // This callback leaves commands uncancelable, so the core re-enters
        // it for cancellation alone by exception. Preserve the command then.
        return 0;
    }
    // SAFETY: Linux 7.0 passes a live io_uring_cmd, whose C layout
    // `UringCmdView` mirrors, with SQE command data at byte offset 48.
    unsafe {
        let view = &*command.cast::<UringCmdView>();
        if view.sqe.is_null() || view.flags & !0x8000_0000 != 0 {
            pr_err!(
                "node: PE uring invalid cmd_op={} flags={:#x} sqe_null={} issue_flags={issue_flags:#x}\n",
                view.cmd_op,
                view.flags,
                view.sqe.is_null()
            );
            return OUTSIDE;
        }
        let device = device_of(view.file);
        if device.is_null() {
            pr_err!("node: PE uring file has no device\n");
            return NO_OPERATION;
        }
        if issue_flags & URING_NONBLOCK != 0
            && ((*device).role == ROLE_CHANNEL
                || (*device).role == ROLE_REMOTE_CHANNEL)
        {
            // A user-page transfer up to `INLINE_BYTES` starts on the
            // submitting thread when its node gate and a channel stand free,
            // which spares it the io-wq hand-off. Every other channel
            // command, and a held gate or a busy channel set, answers
            // -EAGAIN, and io-wq issues it again in blocking context.
            if (*device).role != ROLE_CHANNEL || !matches!(view.cmd_op, 0 | 1) {
                return AGAIN;
            }
            let Some(_gate) = try_lock_device(device) else {
                return AGAIN;
            };
            if (*device).removed.load(Ordering::Acquire) {
                return NO_OPERATION;
            }
            return channel_dma_async(device, view, command, issue_flags);
        }
        let _gate = lock_device(device);
        if (*device).removed.load(Ordering::Acquire) {
            return NO_OPERATION;
        }
        if (*device).role == ROLE_CHANNEL
            || (*device).role == ROLE_REMOTE_CHANNEL
        {
            if (*device).role == ROLE_CHANNEL
                && matches!(view.cmd_op, 0 | 1 | 3 | 4)
            {
                return channel_dma_async(device, view, command, issue_flags);
            }
            if issue_flags & URING_IOPOLL != 0 {
                return -95;
            }
            return channel_uring_cmd(device, view);
        }
        if (*device).role != ROLE_ELEMENT
            || (*device).pe.is_null()
            || view.cmd_op != 0
        {
            pr_err!(
                "node: PE uring npu{} unavailable removed={} role={} pe_null={}\n",
                (*device).chip,
                (*device).removed.load(Ordering::Acquire),
                (*device).role,
                (*device).pe.is_null()
            );
            return NO_OPERATION;
        }
        let desc = ptr::read_unaligned(view.sqe.add(48).cast::<PeIpcDesc>());
        let input_len = usize::from(desc.in_len);
        let output_len = usize::from(desc.buf_len);
        if desc.reserved != 0
            || input_len == 0
            || input_len > 1000
            || output_len < input_len
        {
            pr_err!(
                "node: PE uring npu{} invalid descriptor in_len={} buf_len={} reserved={:#x}\n",
                (*device).chip,
                input_len,
                output_len,
                desc.reserved
            );
            return OUTSIDE;
        }
        let mut input = [0u8; 1000];
        let user = ptr::with_exposed_provenance::<c_void>(desc.buf as usize);
        if bindings::copy_from_user(input.as_mut_ptr().cast(), user, input_len)
            != 0
        {
            pr_err!(
                "node: PE uring npu{} request copy_from_user failed in_len={}\n",
                (*device).chip,
                input_len
            );
            return NO_ACCESS;
        }
        let cap = output_len.min(crate::consts::pe::MAX_REPLY_BYTES);
        let request = &input[..input_len];
        crate::capture::record(
            (*device).chip,
            crate::consts::capture::REQUEST,
            0,
            u64::from((*device).elements),
            input_len as u64,
            |target| {
                target.copy_from_slice(request);
                Ok(())
            },
        );
        match crate::pe::send_uring_async(
            (*device).pe,
            &input[..input_len],
            command,
            desc.buf,
            cap,
        ) {
            Ok(queued) => queued,
            Err(code) => {
                pr_err!(
                    "node: PE uring npu{} enqueue returned {code} in_len={} cap={}\n",
                    (*device).chip,
                    input_len,
                    cap
                );
                code
            }
        }
    }
}

/// Publishes the DMA result after the owned request has released its IOVAs.
unsafe extern "C" fn node_uring_iopoll(
    command: *mut bindings::io_uring_cmd,
    _batch: *mut bindings::io_comp_batch,
    poll_flags: c_uint,
) -> c_int {
    if command.is_null() {
        return OUTSIDE;
    }
    unsafe {
        let view = &*command.cast::<UringCmdView>();
        if !matches!(view.cmd_op, 0 | 1 | 3 | 4) {
            return OUTSIDE;
        }
        let ready = &*command.cast::<u8>().add(28).cast::<AtomicU32>();
        if ready
            .compare_exchange(1, 2, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return 0;
        }
        let result = ptr::read_unaligned(view.pdu.as_ptr().cast::<i32>());
        __io_uring_cmd_done(command, result, 0, poll_flags, false);
    }
    1
}

/// Admits a complete local SG request and leaves hardware waiting to its queue.
///
/// The io-wq worker that issues the request returns at START, as the vendor
/// worker sleeps in `wait_for_completion_io` while its channel's work item
/// polls (`npu_pdma.c:414-438,700-720`). io-wq then issues the ring's next
/// queued command, which leases the next free channel, so a ring's transfers
/// run side by side on the function's channels; a worker held through the
/// hardware wait keeps io-wq from starting another and puts every transfer
/// of a ring on one channel in turn.
unsafe fn channel_dma_async(
    device: *mut Device,
    view: &UringCmdView,
    command: *mut bindings::io_uring_cmd,
    issue_flags: u32,
) -> c_int {
    let iopoll = issue_flags & URING_IOPOLL != 0;
    let mut progress = AdmissionProgress {
        stage: "header",
        descriptor: 0,
        region_bytes: 0,
        parts: 0,
        total: 0,
    };
    let request = match unsafe {
        channel_dma_prepare(
            device,
            view,
            command,
            issue_flags,
            iopoll,
            &mut progress,
        )
    } {
        Ok(Some(request)) => request,
        Ok(None) => return 0,
        Err(AGAIN) => return AGAIN,
        Err(code) => {
            pr_err!(
                "channel: npu{} async admission opcode={} stage={} descriptor={} region_bytes={} parts={} total={} result={code}\n",
                unsafe { (*device).chip },
                view.cmd_op,
                progress.stage,
                progress.descriptor,
                progress.region_bytes,
                progress.parts,
                progress.total
            );
            return code;
        }
    };
    if issue_flags & URING_NONBLOCK != 0 {
        // A small transfer on the submitting thread runs to its end there:
        // START, the STATUS poll of a few tens of microseconds, STOP and the
        // release, and the core posts its CQE with the issue's result, as
        // the vendor's io-wq worker returns a finished transfer.
        if let Err(code) = unsafe { channel_dma_start(&request) } {
            if code == -5 {
                let _ = KBox::into_raw(request);
            }
            return code;
        }
        return unsafe { channel_dma_finish(request) };
    }
    let raw = KBox::into_raw(request);
    let work = unsafe {
        furiosa_pdma_work_create(raw.cast(), Some(channel_dma_complete))
    };
    if work.is_null() {
        pr_err!(
            "channel: npu{} async admission opcode={} stage=work_alloc result={NO_MEMORY}\n",
            unsafe { (*device).chip },
            view.cmd_op
        );
        unsafe { drop(KBox::from_raw(raw)) };
        return NO_MEMORY;
    }
    unsafe {
        ptr::write(command.cast::<u8>().add(24).cast::<i32>(), 0);
        ptr::write(
            command.cast::<u8>().add(28).cast::<AtomicU32>(),
            AtomicU32::new(0),
        );
    }
    let request = unsafe { &*raw };
    if let Err(code) = unsafe { channel_dma_start(request) } {
        unsafe { furiosa_pdma_work_free(work) };
        if code == -5 {
            return code;
        }
        unsafe { drop(KBox::from_raw(raw)) };
        return code;
    }
    unsafe { furiosa_pdma_work_schedule(work) };
    URING_QUEUED
}

/// Starts the request's chain on its channel and each stripe's on its own.
/// A failed START stops every channel started so far and answers its code;
/// a STOP that fails keeps the request's DMA memory owned and answers -5.
unsafe fn channel_dma_start(request: &ChannelRequest) -> Result<(), i32> {
    let lease = request.lease.as_ref().unwrap();
    let mut failed = unsafe {
        lease.bridge().start_sg_chain(
            lease.channel(),
            request.direction,
            request.chain.as_ref().unwrap(),
        )
    }
    .err();
    let mut started = 0;
    for stripe in &request.stripes {
        if failed.is_some() {
            break;
        }
        failed = unsafe {
            stripe.lease.bridge().start_sg_chain(
                stripe.lease.channel(),
                request.direction,
                stripe.chain.as_ref().unwrap(),
            )
        }
        .err();
        started += 1;
    }
    let Some(code) = failed else {
        return Ok(());
    };
    let mut stopped =
        unsafe { lease.bridge().finish_sg_chain(lease.channel()) }.is_ok();
    for stripe in request.stripes.iter().take(started) {
        stopped &= unsafe {
            stripe
                .lease
                .bridge()
                .finish_sg_chain(stripe.lease.channel())
        }
        .is_ok();
    }
    if !stopped {
        pr_err!(
            "channel: npu{} owned SG retained after START/STOP code={code}\n",
            request.chip
        );
        return Err(-5);
    }
    Err(code)
}

unsafe fn channel_dma_prepare(
    device: *mut Device,
    view: &UringCmdView,
    command: *mut bindings::io_uring_cmd,
    issue_flags: u32,
    iopoll: bool,
    progress: &mut AdmissionProgress,
) -> Result<Option<KBox<ChannelRequest>>, i32> {
    let chip = unsafe { (*device).chip };
    let dmabuf = view.cmd_op == 3 || view.cmd_op == 4;
    let direction = if view.cmd_op == 0 || view.cmd_op == 3 {
        1
    } else {
        0
    };
    let (count, address, fd) = if dmabuf {
        let header = unsafe {
            ptr::read_unaligned(view.sqe.add(48).cast::<PdmaDmabufIo>())
        };
        (u64::from(header.count), header.desc_addr, header.fd)
    } else {
        let header = unsafe {
            ptr::read_unaligned(view.sqe.add(48).cast::<PdmaScatterIo>())
        };
        (header.count, header.desc_addr, -1)
    };
    if count == 0 || count > u64::from(u32::MAX) || address == 0 {
        return Err(OUTSIDE);
    }
    let bytes = count.checked_mul(24).ok_or(OUTSIDE)?;
    address.checked_add(bytes).ok_or(OUTSIDE)?;
    let count = usize::try_from(count).map_err(|_| -7)?;
    let bytes = usize::try_from(bytes).map_err(|_| -7)?;
    progress.stage = "snapshot_alloc";
    let mut snapshot =
        KVVec::with_capacity(count, GFP_KERNEL).map_err(|_| NO_MEMORY)?;
    for _ in 0..count {
        snapshot
            .push(
                PdmaScatterDesc {
                    src: 0,
                    dst: 0,
                    len: 0,
                },
                GFP_KERNEL,
            )
            .map_err(|_| NO_MEMORY)?;
    }
    progress.stage = "snapshot_copy";
    if unsafe {
        bindings::copy_from_user(
            snapshot.as_mut_ptr().cast(),
            ptr::with_exposed_provenance::<c_void>(address as usize),
            bytes,
        )
    } != 0
    {
        return Err(NO_ACCESS);
    }
    progress.stage = "total_bytes";
    let mut total = 0u64;
    for descriptor in &snapshot {
        total = total.checked_add(descriptor.len).ok_or(-7)?;
        if total >= (1u64 << 32) {
            return Err(-7);
        }
    }
    progress.total = total;
    // The installed scatter ABI completes an all-zero byte request directly.
    if total == 0 {
        return Ok(None);
    }
    // A submitting thread starts small transfers on a free channel alone.
    let nonblock = issue_flags & URING_NONBLOCK != 0;
    if nonblock && total > INLINE_BYTES {
        return Err(AGAIN);
    }
    progress.stage = "channel_lease";
    // Blocking io-wq admission waits for channel ownership; hardware timing
    // starts after START. The lease returns the published PCI removal error.
    let lease = if nonblock {
        crate::admin::try_bridge(chip)?.ok_or(AGAIN)?
    } else {
        crate::admin::lease_channel(chip)?
    };
    progress.stage = "dmabuf_map";
    let mut mapping = if dmabuf {
        let dma_direction = if direction == 0 {
            bindings::dma_data_direction_DMA_TO_DEVICE
        } else {
            bindings::dma_data_direction_DMA_FROM_DEVICE
        };
        Some(unsafe {
            DmaBufMap::acquire(fd, (*device).function, dma_direction)?
        })
    } else {
        None
    };
    let mut users = KVVec::new();
    let mut spans = KVVec::new();
    let mut hosts = KVVec::new();
    let mut parts = KVVec::new();
    let channel = lease.channel();
    let bridge = lease.bridge();
    for (ordinal, descriptor) in snapshot.iter().enumerate() {
        progress.descriptor = ordinal;
        progress.region_bytes = 0;
        progress.stage = "hbm_range";
        let length = descriptor.len;
        if length == 0 {
            continue;
        }
        let (local, host) = if direction == 0 {
            (descriptor.dst, descriptor.src)
        } else {
            (descriptor.src, descriptor.dst)
        };
        if local < HBM_BASE
            || local
                .checked_add(length)
                .is_none_or(|end| end > HBM_BASE + HBM_USABLE)
        {
            return Err(OUTSIDE);
        }
        let physical = local.checked_add(PF_HBM_OFFSET).ok_or(OUTSIDE)?;
        if let Some(mapping) = mapping.as_ref() {
            progress.stage = "dmabuf_range";
            if host.checked_add(length).is_none_or(|end| {
                end > unsafe { (*mapping.buffer).size as u64 }
            }) {
                return Err(OUTSIDE);
            }
            let table = unsafe { &*mapping.table };
            if table.nents == 0 || table.sgl.is_null() {
                return Err(OUTSIDE);
            }
            let mut cursor = 0u64;
            let mut copied = 0u64;
            let mut sg = table.sgl;
            for _ in 0..table.nents {
                if sg.is_null() {
                    return Err(-5);
                }
                let end = cursor
                    .checked_add(u64::from(unsafe { (*sg).dma_length }))
                    .ok_or(OUTSIDE)?;
                let start = host.max(cursor);
                let stop = host.checked_add(length).ok_or(OUTSIDE)?.min(end);
                if start < stop {
                    let bus = unsafe { (*sg).dma_address }
                        .checked_add(start - cursor)
                        .ok_or(OUTSIDE)?;
                    let target =
                        physical.checked_add(start - host).ok_or(OUTSIDE)?;
                    progress.stage = "sg_parts";
                    channel_sg_parts(&mut parts, bus, target, stop - start)?;
                    progress.parts = parts.len();
                    copied += stop - start;
                }
                cursor = end;
                sg = unsafe { next_scatter(sg) };
            }
            if copied != length {
                return Err(-5);
            }
        } else {
            progress.stage = "user_range";
            if host == 0 || host.checked_add(length).is_none() {
                return Err(OUTSIDE);
            }
            let mut offset = 0u64;
            while offset < length {
                let size = (length - offset).min(32 * 1024 * 1024) as usize;
                progress.region_bytes = size;
                let region = unsafe {
                    bridge.acquire_user_region(
                        channel,
                        direction,
                        host.checked_add(offset).ok_or(OUTSIDE)?,
                        size,
                        &mut progress.stage,
                    )?
                };
                let mut consumed = 0u64;
                for index in 0..region.count() {
                    progress.stage = "user_segment";
                    let (bus, count) = region.segment(index)?;
                    progress.stage = "sg_parts";
                    channel_sg_parts(
                        &mut parts,
                        bus,
                        physical
                            .checked_add(offset)
                            .and_then(|base| base.checked_add(consumed))
                            .ok_or(OUTSIDE)?,
                        u64::from(count),
                    )?;
                    progress.parts = parts.len();
                    consumed += u64::from(count);
                }
                progress.stage = "user_extent";
                if consumed != size as u64 {
                    return Err(-5);
                }
                progress.stage = "user_owner_alloc";
                users.push(region, GFP_KERNEL).map_err(|_| NO_MEMORY)?;
                hosts
                    .push(host.checked_add(offset).ok_or(OUTSIDE)?, GFP_KERNEL)
                    .map_err(|_| NO_MEMORY)?;
                spans
                    .push(
                        (
                            local.checked_add(offset).ok_or(OUTSIDE)?,
                            size as u64,
                        ),
                        GFP_KERNEL,
                    )
                    .map_err(|_| NO_MEMORY)?;
                offset += size as u64;
            }
        }
    }
    // A large transfer stripes across the channels free at its admission:
    // each channel takes a contiguous run of the parts of about equal
    // bytes, and the transfer completes when every run has.
    progress.stage = "stripe_lease";
    let mut leases = KVVec::new();
    if !nonblock && total >= STRIPE_BYTES {
        while leases.len() + 1 < STRIPES.min(parts.len()) {
            let Some(next) = crate::admin::try_bridge(chip)? else {
                break;
            };
            leases.push(next, GFP_KERNEL).map_err(|_| NO_MEMORY)?;
        }
    }
    let ways = leases.len() as u64 + 1;
    let mut bounds = KVVec::new();
    let mut sum = 0u64;
    for (index, part) in parts.iter().enumerate() {
        sum += u64::from(part.length);
        if (bounds.len() as u64 + 1) < ways
            && sum * ways >= total * (bounds.len() as u64 + 1)
            && index + 1 < parts.len()
        {
            bounds.push(index + 1, GFP_KERNEL).map_err(|_| NO_MEMORY)?;
        }
    }
    while leases.len() > bounds.len() {
        drop(leases.pop());
    }
    bounds
        .push(parts.len(), GFP_KERNEL)
        .map_err(|_| NO_MEMORY)?;
    progress.stage = "sg_chain";
    let chain = unsafe {
        bridge.prepare_sg_chain(
            channel,
            direction,
            &parts[..bounds[0]],
            &mut progress.stage,
        )?
    };
    let mut stripes = KVVec::new();
    for (index, lease) in leases.into_iter().enumerate() {
        let chain = unsafe {
            lease.bridge().prepare_sg_chain(
                lease.channel(),
                direction,
                &parts[bounds[index]..bounds[index + 1]],
                &mut progress.stage,
            )?
        };
        stripes
            .push(
                Stripe {
                    lease,
                    chain: Some(chain),
                },
                GFP_KERNEL,
            )
            .map_err(|_| NO_MEMORY)?;
    }
    progress.stage = "request_box";
    KBox::new(
        ChannelRequest {
            command,
            issue_flags,
            chip,
            opcode: view.cmd_op,
            total,
            direction,
            iopoll,
            _snapshot: snapshot,
            _parts: parts,
            users,
            spans,
            hosts,
            mapping: mapping.take(),
            chain: Some(chain),
            lease: Some(lease),
            stripes,
        },
        GFP_KERNEL,
    )
    .map(Some)
    .map_err(|_| NO_MEMORY)
}

fn channel_sg_parts(
    parts: &mut KVVec<crate::transfer::SgPart>,
    mut host: u64,
    mut device: u64,
    mut length: u64,
) -> Result<(), i32> {
    while length != 0 {
        let count = length.min(0x00ff_ffff) as u32;
        parts
            .push(
                crate::transfer::SgPart {
                    host,
                    device,
                    length: count,
                },
                GFP_KERNEL,
            )
            .map_err(|_| NO_MEMORY)?;
        host = host.checked_add(u64::from(count)).ok_or(OUTSIDE)?;
        device = device.checked_add(u64::from(count)).ok_or(OUTSIDE)?;
        length -= u64::from(count);
    }
    Ok(())
}

/// Terminal work releases DMA ownership before either task CQE or IOPOLL CQE.
unsafe extern "C" fn channel_dma_complete(owner: *mut c_void) {
    let owned = unsafe { KBox::from_raw(owner.cast::<ChannelRequest>()) };
    let command = owned.command;
    let issue_flags = owned.issue_flags;
    let iopoll = owned.iopoll;
    let result = unsafe { channel_dma_finish(owned) };
    unsafe { channel_dma_publish(command, issue_flags, iopoll, result) };
}

/// Completes hardware ownership before returning its result to the caller.
unsafe fn channel_dma_finish(mut owned: KBox<ChannelRequest>) -> i32 {
    let request = &mut *owned;
    let lease = request.lease.as_ref().unwrap();
    let mut result = unsafe {
        lease
            .bridge()
            .wait_sg_chain(lease.channel(), request.chain.as_ref().unwrap())
    }
    .err()
    .unwrap_or(0);
    for stripe in &request.stripes {
        let waited = unsafe {
            stripe.lease.bridge().wait_sg_chain(
                stripe.lease.channel(),
                stripe.chain.as_ref().unwrap(),
            )
        };
        if let (0, Err(code)) = (result, waited) {
            result = code;
        }
    }
    let mut stopped =
        unsafe { lease.bridge().finish_sg_chain(lease.channel()) }.is_ok();
    for stripe in &request.stripes {
        stopped &= unsafe {
            stripe
                .lease
                .bridge()
                .finish_sg_chain(stripe.lease.channel())
        }
        .is_ok();
    }
    if !stopped {
        pr_err!(
            "channel: npu{} owned SG retained after completion/STOP\n",
            request.chip
        );
        let _ = KBox::into_raw(owned);
        return -5;
    }
    if let Some(chain) = request.chain.take() {
        unsafe { lease.bridge().release_sg_chain(lease.channel(), chain) };
    }
    for stripe in &mut request.stripes {
        if let Some(chain) = stripe.chain.take() {
            unsafe {
                stripe
                    .lease
                    .bridge()
                    .release_sg_chain(stripe.lease.channel(), chain)
            };
        }
    }
    let recording = result == 0 && crate::capture::armed(request.chip);
    let (chip, direction) = (request.chip, request.direction);
    while let Some(region) = request.users.pop() {
        let span = request.spans.pop();
        let host = request.hosts.pop();
        let seen = |region: &crate::transfer::UserRegion| {
            let Some((device, bytes)) = span.filter(|_| recording) else {
                return;
            };
            crate::capture::record(
                chip,
                crate::consts::capture::TRANSFER,
                direction,
                device,
                bytes,
                |target| region.copy(0, target),
            );
        };
        // A completed transfer keeps its pinned regions for the process's
        // next request over the same ranges.
        let released = match (host, span) {
            (Some(user), Some((_, bytes))) if result == 0 => unsafe {
                lease.bridge().return_user_region(
                    region,
                    user,
                    bytes as usize,
                    direction,
                    seen,
                )
            },
            _ => unsafe {
                lease.bridge().release_user_region(
                    lease.channel(),
                    region,
                    seen,
                )
            },
        };
        if let Err(code) = released {
            if result == 0 {
                result = code;
            }
        }
    }
    request.mapping = None;
    request.lease = None;
    while let Some(stripe) = request.stripes.pop() {
        drop(stripe);
    }
    if result != 0 {
        pr_err!(
            "channel: npu{} async opcode={} bytes={} result={result}\n",
            request.chip,
            request.opcode,
            request.total
        );
    }
    drop(owned);
    result
}

unsafe fn channel_dma_publish(
    command: *mut bindings::io_uring_cmd,
    issue_flags: u32,
    iopoll: bool,
    result: i32,
) {
    // This workqueue has released SG, mappings, and the channel before
    // publication. Reuse the core's admission mask when it supplied an
    // unlocked request.
    if !iopoll && issue_flags & URING_UNLOCKED != 0 {
        unsafe { __io_uring_cmd_done(command, result, 0, issue_flags, false) };
        return;
    }
    unsafe { ptr::write(command.cast::<u8>().add(24).cast::<i32>(), result) };
    let ready = unsafe { &*command.cast::<u8>().add(28).cast::<AtomicU32>() };
    ready.store(1, Ordering::Release);
    if !iopoll {
        unsafe {
            __io_uring_cmd_do_in_task(
                command,
                Some(channel_dma_done_in_task),
                0,
            )
        };
    }
}

unsafe extern "C" fn channel_dma_done_in_task(tw: IoTwReq, _state: IoTwState) {
    let command = tw.request.cast::<bindings::io_uring_cmd>();
    if command.is_null() {
        return;
    }
    let ready = unsafe { &*command.cast::<u8>().add(28).cast::<AtomicU32>() };
    let _ = ready.load(Ordering::Acquire);
    let result =
        unsafe { ptr::read(command.cast::<u8>().add(24).cast::<i32>()) };
    unsafe { __io_uring_cmd_done(command, result, 0, 1, false) };
}

/// Implements the installed local and remote scatter `uring_cmd` ABI.
///
/// A complete descriptor pass checks the total before the first DMA. The
/// execution pass checks every user descriptor again immediately before use,
/// so every DMA address reached is a checked one under concurrent user edits.
unsafe fn channel_uring_cmd(device: *mut Device, view: &UringCmdView) -> c_int {
    let remote = unsafe { (*device).role == ROLE_REMOTE_CHANNEL };
    let chip = unsafe { (*device).chip };
    let slot = if remote {
        unsafe { (*device).index }.checked_sub(12)
    } else {
        unsafe { (*device).index }.checked_sub(4)
    };
    let Some(channel) = slot.filter(|slot| *slot < 8) else {
        return OUTSIDE;
    };
    let opcode = view.cmd_op;
    if (remote && opcode != 0) || (!remote && opcode > 2) {
        pr_err!(
            "channel: npu{chip} ch{channel} remote={remote} unsupported uring opcode={opcode}\n"
        );
        return -95; // EOPNOTSUPP: DMABUF operations need their own lifetime.
    }
    let header = unsafe {
        ptr::read_unaligned(view.sqe.add(48).cast::<PdmaScatterIo>())
    };
    if header.count == 0
        || header.count > u64::from(u32::MAX)
        || header.desc_addr == 0
    {
        return OUTSIDE;
    }
    let Some(descriptor_bytes) = header.count.checked_mul(24) else {
        return OUTSIDE;
    };
    if header.desc_addr.checked_add(descriptor_bytes).is_none() {
        return OUTSIDE;
    }
    let event = CHANNEL_URING_LOGS.fetch_add(1, Ordering::AcqRel);
    if event < 64 {
        pr_info!(
            "channel: npu{chip} ch{channel} remote={remote} uring opcode={opcode} count={} desc={:#x}\n",
            header.count,
            header.desc_addr
        );
    }
    let total = if remote {
        let ats = unsafe { (*device).remote_ats.load(Ordering::Acquire) };
        match unsafe { remote_sg_cmd(chip, &header, ats) } {
            Ok(total) => total,
            Err(code) => {
                pr_err!(
                    "channel: npu{chip} ch{channel} remote uring chain returned {code}\n"
                );
                return code;
            }
        }
    } else {
        let mut total = 0u64;
        for pass in 0..2 {
            for index in 0..header.count {
                let Some(at) = index
                    .checked_mul(24)
                    .and_then(|offset| header.desc_addr.checked_add(offset))
                else {
                    return OUTSIDE;
                };
                let mut bytes = [0u8; 24];
                let left = unsafe {
                    bindings::copy_from_user(
                        bytes.as_mut_ptr().cast(),
                        ptr::with_exposed_provenance::<c_void>(at as usize),
                        bytes.len(),
                    )
                };
                if left != 0 {
                    return NO_ACCESS;
                }
                let src =
                    u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]));
                let dst = u64::from_le_bytes(
                    bytes[8..16].try_into().unwrap_or([0; 8]),
                );
                let len = u64::from_le_bytes(
                    bytes[16..24].try_into().unwrap_or([0; 8]),
                );
                if len == 0 {
                    continue;
                }
                let device_addr =
                    if opcode == 0 || opcode == 2 { src } else { dst };
                if device_addr < HBM_BASE
                    || device_addr
                        .checked_add(len)
                        .is_none_or(|end| end > HBM_BASE + HBM_USABLE)
                {
                    pr_err!(
                        "channel: npu{chip} ch{channel} invalid HBM source or target op={opcode} address={device_addr:#x} size={len}\n"
                    );
                    return OUTSIDE;
                }
                if opcode == 2
                    && (dst < HBM_BASE
                        || dst
                            .checked_add(len)
                            .is_none_or(|end| end > HBM_BASE + HBM_USABLE))
                {
                    return OUTSIDE;
                }
                if pass == 0 {
                    let Some(next) = total.checked_add(len) else {
                        return -7;
                    };
                    if next >= (1u64 << 32) {
                        return -7;
                    } // E2BIG per PLDA.
                    total = next;
                    continue;
                }
                let count = match usize::try_from(len) {
                    Ok(count) => count,
                    Err(_) => return -7,
                };
                let translated = match device_addr.checked_add(PF_HBM_OFFSET) {
                    Some(address) => address,
                    None => return OUTSIDE,
                };
                // The first free channel serves the element at the H2D/D2H
                // admission rate; vendor `xfer_lock` waits in FIFO order.
                let lease = match crate::admin::lease_channel(chip) {
                    Ok(lease) => lease,
                    Err(code) => return code,
                };
                let engine = lease.channel();
                let result = if opcode == 2 {
                    let target = match dst.checked_add(PF_HBM_OFFSET) {
                        Some(address) => address,
                        None => return OUTSIDE,
                    };
                    unsafe {
                        lease
                            .bridge()
                            .copy_local(engine, translated, target, count)
                    }
                } else {
                    let (direction, user) =
                        if opcode == 0 { (1, dst) } else { (0, src) };
                    unsafe {
                        lease.bridge().copy_user(
                            engine, direction, user, translated, count,
                        )
                    }
                };
                drop(lease);
                match result {
                    Ok(done) if done == count => {}
                    Ok(done) => {
                        pr_err!(
                            "channel: npu{chip} ch{channel} uring short DMA expected={count} actual={done}\n"
                        );
                        return -5;
                    }
                    Err(code) => {
                        pr_err!(
                            "channel: npu{chip} ch{channel} uring DMA opcode={opcode} returned {code} size={len}\n"
                        );
                        return code;
                    }
                }
            }
        }
        total
    };
    if event < 64 {
        pr_info!(
            "channel: npu{chip} ch{channel} remote={remote} uring opcode={opcode} complete bytes={total}\n"
        );
    }
    0
}

/// Runs one remote scatter request (cmd_op 0 on `ch{N}r`) as one PLDA chain.
///
/// Vendor `npu_pdma_scattered_local_to_remote` copies the descriptor array
/// once, links every element into one descriptor chain and starts it once
/// (`npu_pdma_dma_d2d_io`, npu_pdma_remote.c:271-343). This request keeps
/// the same form: one snapshot, one peer IOVA admission for all elements,
/// one free channel, one START and one STOP. The SDK lowers a cross-chip
/// CopyScattered to this command, round-robin over its remote channel nodes.
unsafe fn remote_sg_cmd(
    chip: u32,
    header: &PdmaScatterIo,
    ats: bool,
) -> Result<u64, i32> {
    let count = usize::try_from(header.count).map_err(|_| -7)?;
    let bytes = count.checked_mul(24).ok_or(OUTSIDE)?;
    let mut snapshot =
        KVVec::with_capacity(count, GFP_KERNEL).map_err(|_| NO_MEMORY)?;
    for _ in 0..count {
        snapshot
            .push(
                PdmaScatterDesc {
                    src: 0,
                    dst: 0,
                    len: 0,
                },
                GFP_KERNEL,
            )
            .map_err(|_| NO_MEMORY)?;
    }
    if unsafe {
        bindings::copy_from_user(
            snapshot.as_mut_ptr().cast(),
            ptr::with_exposed_provenance::<c_void>(header.desc_addr as usize),
            bytes,
        )
    } != 0
    {
        return Err(NO_ACCESS);
    }
    let mut total = 0u64;
    let mut spans =
        KVVec::with_capacity(count, GFP_KERNEL).map_err(|_| NO_MEMORY)?;
    for descriptor in &snapshot {
        if descriptor.len == 0 {
            continue;
        }
        if descriptor.src < HBM_BASE
            || descriptor
                .src
                .checked_add(descriptor.len)
                .is_none_or(|end| end > HBM_BASE + HBM_USABLE)
        {
            pr_err!(
                "channel: npu{chip} remote HBM source outside range address={:#x} size={}\n",
                descriptor.src,
                descriptor.len
            );
            return Err(OUTSIDE);
        }
        total = total.checked_add(descriptor.len).ok_or(-7)?;
        if total >= (1u64 << 32) {
            return Err(-7);
        } // E2BIG per PLDA.
        spans
            .push((descriptor.dst, descriptor.len), GFP_KERNEL)
            .map_err(|_| NO_MEMORY)?;
    }
    if total == 0 {
        return Ok(0);
    }
    // The admission keeps every peer IOVA mapped until this request returns.
    let _mapping = crate::peer::admit_remote(chip, &spans)?;
    let mut parts = KVVec::new();
    for descriptor in &snapshot {
        if descriptor.len == 0 {
            continue;
        }
        let local = descriptor.src.checked_add(PF_HBM_OFFSET).ok_or(OUTSIDE)?;
        // Direction one reads local HBM and writes the peer IOVA on PCIe.
        channel_sg_parts(&mut parts, descriptor.dst, local, descriptor.len)?;
    }
    let lease = crate::admin::lease_channel(chip)?;
    let channel = lease.channel();
    let bridge = lease.bridge();
    let mut stage = "remote_chain";
    let chain =
        unsafe { bridge.prepare_sg_chain(channel, 1, &parts, &mut stage)? };
    let mut result =
        unsafe { bridge.start_sg_chain_as(channel, 1, &chain, ats, 2) };
    if result.is_ok() {
        result = unsafe { bridge.wait_sg_chain(channel, &chain) };
    }
    if unsafe { bridge.finish_sg_chain(channel) }.is_err() {
        // STOP left DMA ownership open: the chain pages and peer IOVAs stay.
        pr_err!(
            "channel: npu{chip} ch{channel} remote chain retained after STOP\n"
        );
        crate::peer::mark_uncertain(chip);
        core::mem::forget(chain);
        return Err(-5);
    }
    unsafe { bridge.release_sg_chain(channel, chain) };
    result.map(|()| total)
}

/// Maps the region a node addresses, at the extent that node admits.
///
/// # Safety
///
/// The kernel calls this with a file this module's `open` admitted and the
/// area it is mapping.
unsafe extern "C" fn node_mmap(
    file: *mut bindings::file,
    vma: *mut bindings::vm_area_struct,
) -> c_int {
    if vma.is_null() {
        return OUTSIDE;
    }
    // SAFETY: the caller states that `file` is one of this module's files and
    // that `vma` is the area the kernel is mapping.
    unsafe {
        let device = device_of(file);
        if device.is_null() {
            return NO_ADDRESS;
        }
        let _gate = lock_device(device);
        if (*device).removed.load(Ordering::Acquire) {
            return NO_OPERATION;
        }
        let start = (*vma).__bindgen_anon_1.__bindgen_anon_1.vm_start;
        let end = (*vma).__bindgen_anon_1.__bindgen_anon_1.vm_end;
        let Some(length) = end.checked_sub(start) else {
            return OUTSIDE;
        };
        let Some(offset) = u64::try_from((*vma).vm_pgoff)
            .ok()
            .and_then(|pages| pages.checked_shl(bindings::PAGE_SHIFT))
        else {
            return OUTSIDE;
        };
        // BAR4 length supplies the P2PMEM pool extent after the firmware
        // reservation. The peer-memory stream publishes that extent only
        // after the kernel has admitted and allocated a P2PDMA provider.
        let extent = if (*device).role == ROLE_WINDOW {
            match resource(device) {
                Some((_, length)) => length,
                None => return NO_ADDRESS,
            }
        } else if (*device).role == ROLE_PEER_MEMORY {
            crate::p2pmem::extent((*device).chip)
        } else {
            0
        };
        let Ok(length) = u64::try_from(length) else {
            return OUTSIDE;
        };
        let admitted =
            rngd_node_window((*device).index, extent, offset, length);
        if admitted < 0 {
            if (*device).role == ROLE_PEER_MEMORY {
                pr_info!(
                    "node: p2pmem mmap admission result={admitted} extent={extent} offset={offset} length={length}\n"
                );
            }
            return c_int::try_from(admitted).unwrap_or(OUTSIDE);
        }
        let Ok(admitted) = c_ulong::try_from(admitted) else {
            return OUTSIDE;
        };
        match (*device).role {
            ROLE_WINDOW => map_window(device, vma, start, offset, admitted),
            ROLE_ELEMENT => map_status(device, vma, start),
            ROLE_PEER_MEMORY => crate::p2pmem::mmap((*device).chip, vma),
            _ => NO_OPERATION,
        }
    }
}

/// Checks one ioctl request and answers the command it names.
///
/// Every request that survives the framing check belongs to an interface a
/// different stream of this driver owns, except the BAR information request,
/// which this stream serves because a BAR's start and end are node facts.
///
/// # Safety
///
/// The kernel calls this with a file this module's `open` admitted.
unsafe extern "C" fn node_ioctl(
    file: *mut bindings::file,
    request: c_uint,
    argument: c_ulong,
) -> c_long {
    // SAFETY: the caller states that `file` is one of this module's files.
    unsafe {
        let device = device_of(file);
        if device.is_null() {
            return long(NO_ADDRESS);
        }
        let _gate = lock_device(device);
        if (*device).removed.load(Ordering::Acquire) {
            return long(NO_OPERATION);
        }
        let number = rngd_node_control((*device).index, request);
        if number < 0 {
            return long(number);
        }
        if (*device).role == ROLE_WINDOW {
            return match number {
                0 => long(window_information(device, argument)),
                1 => furiosa_bar_export_dmabuf(
                    (*device).function,
                    (*device).bar,
                    argument,
                ),
                _ => long(NO_OPERATION),
            };
        }
        if (*device).role == ROLE_MANAGEMENT {
            return management_ioctl((*device).chip, number, argument);
        }
        if (*device).role == ROLE_CHANNEL {
            return channel_ioctl(
                (*device).chip,
                (*device).index,
                (*device).function,
                number,
                argument,
            );
        }
        if (*device).role == ROLE_REMOTE_CHANNEL && number == 1 {
            if argument == 0 {
                return long(NO_ACCESS);
            }
            let mut enabled = 0usize;
            if bindings::copy_from_user(
                (&raw mut enabled).cast(),
                ptr::with_exposed_provenance::<c_void>(argument as usize),
                core::mem::size_of::<usize>(),
            ) != 0
            {
                return long(NO_ACCESS);
            }
            if enabled > 1 {
                return long(OUTSIDE);
            }
            (*device).remote_ats.store(enabled == 1, Ordering::Release);
            return 0;
        }
        if (*device).role == ROLE_MAPPING {
            return mapping_ioctl((*device).chip, number, argument);
        }
        if (*device).role == ROLE_PEER_MEMORY {
            return crate::p2pmem::ioctl((*device).chip, number, argument);
        }
        if (*device).role == ROLE_ELEMENT && number == 0 {
            // NPU_PE_CAPS_URING_CMD is bit 1 in npu_mgmt_uapi.h. The
            // opcode-1 io_uring path returns a direct completion through
            // Linux's uring_cmd callback interface.
            return 1 << 1;
        }
        long(UNSERVED)
    }
}

/// Implements the packed, eight-byte dmar group header followed by up to
/// seven 24-byte peer descriptors from npu_mgmt_uapi.h. The remote list is
/// copied back only after its maps and management commands are established.
unsafe fn mapping_ioctl(chip: u32, number: i32, argument: c_ulong) -> c_long {
    if number == 6 {
        return match crate::peer::unset_group(chip) {
            Ok(()) => 0,
            Err(code) => long(code),
        };
    }
    if number != 5 {
        return long(UNSERVED);
    }
    if argument == 0 {
        return long(NO_ACCESS);
    }
    let mut header = [0u8; 8];
    let left = unsafe {
        bindings::copy_from_user(
            header.as_mut_ptr().cast::<c_void>(),
            ptr::with_exposed_provenance::<c_void>(argument),
            header.len(),
        )
    };
    if left != 0 {
        return long(NO_ACCESS);
    }
    let local = u32::from_le_bytes(header[0..4].try_into().unwrap_or([0; 4]));
    let ats = u16::from_le_bytes(header[4..6].try_into().unwrap_or([0; 2]));
    let remote_count =
        u16::from_le_bytes(header[6..8].try_into().unwrap_or([0; 2])) as usize;
    if remote_count > 7 {
        return long(OUTSIDE);
    }
    let Some(list_address) = (argument as usize).checked_add(header.len())
    else {
        return long(NO_ACCESS);
    };
    let mut remotes = [crate::peer::PeerDesc::EMPTY; 7];
    let bytes = remote_count * core::mem::size_of::<crate::peer::PeerDesc>();
    if bytes != 0 {
        let left = unsafe {
            bindings::copy_from_user(
                remotes.as_mut_ptr().cast::<c_void>(),
                ptr::with_exposed_provenance::<c_void>(list_address),
                bytes,
            )
        };
        if left != 0 {
            return long(NO_ACCESS);
        }
    }
    match crate::peer::set_group(chip, local, ats, &mut remotes[..remote_count])
    {
        Ok(()) => {}
        Err(code) => return long(code),
    }
    if bytes != 0 {
        let left = unsafe {
            bindings::copy_to_user(
                ptr::with_exposed_provenance_mut::<c_void>(list_address),
                remotes.as_ptr().cast::<c_void>(),
                bytes,
            )
        };
        if left != 0 {
            return long(NO_ACCESS);
        }
    }
    0
}

/// Serves local PDMA IO and the firmware upload descriptor on channel nodes.
unsafe fn channel_ioctl(
    chip: u32,
    index: usize,
    function: *mut bindings::pci_dev,
    number: i32,
    argument: c_ulong,
) -> c_long {
    let Some(channel) = index.checked_sub(4).filter(|channel| *channel < 8)
    else {
        if number == 4 {
            pr_err!(
                "channel: firmware upload npu{chip} invalid channel node index={index}\n"
            );
        }
        return long(OUTSIDE);
    };
    if argument == 0 {
        return long(NO_ACCESS);
    }
    if number == 2 || number == 3 {
        let mut bytes = [0u8; 24];
        // SAFETY: copy_from_user checks the caller's descriptor pointer.
        let left = unsafe {
            bindings::copy_from_user(
                bytes.as_mut_ptr().cast::<c_void>(),
                ptr::with_exposed_provenance::<c_void>(argument),
                bytes.len(),
            )
        };
        if left != 0 {
            return long(NO_ACCESS);
        }
        let source =
            u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
        let target =
            u64::from_le_bytes(bytes[8..16].try_into().unwrap_or([0; 8]));
        let size =
            u32::from_le_bytes(bytes[16..20].try_into().unwrap_or([0; 4]));
        let direction = if number == 2 { 0 } else { 1 };
        let (user, device) = if direction == 0 {
            (source, target)
        } else {
            (target, source)
        };
        return match crate::admin::with_bridge(chip, channel, |bridge| {
            // SAFETY: `with_bridge` holds the PCI function and its BAR mapping.
            unsafe {
                bridge.copy_user(
                    channel,
                    direction,
                    user,
                    device,
                    size as usize,
                )
            }
        }) {
            Ok(size) => c_long::try_from(size).unwrap_or(long(OUTSIDE)),
            Err(code) => long(code),
        };
    }
    if number == 4 {
        let mut bytes = [0u8; 16];
        // SAFETY: copy_from_user checks the caller's descriptor pointer.
        let left = unsafe {
            bindings::copy_from_user(
                bytes.as_mut_ptr().cast::<c_void>(),
                ptr::with_exposed_provenance::<c_void>(argument),
                bytes.len(),
            )
        };
        if left != 0 {
            return long(NO_ACCESS);
        }
        let packed_ids =
            u32::from_le_bytes(bytes[0..4].try_into().unwrap_or([0; 4]));
        let raw = packed_ids & 0x8000_0000 != 0;
        let prepare = packed_ids & 0x4000_0000 != 0;
        let pe_ids = packed_ids & 0xff;
        let size = u32::from_le_bytes(bytes[4..8].try_into().unwrap_or([0; 4]));
        let user =
            u64::from_le_bytes(bytes[8..16].try_into().unwrap_or([0; 8]));
        if pe_ids == 0 || packed_ids & !0xc000_00ff != 0 || (prepare && !raw) {
            pr_err!(
                "channel: firmware upload npu{chip} invalid PE mask {pe_ids:#x}\n"
            );
            return long(OUTSIDE);
        }
        if prepare {
            if size != 32 || user == 0 {
                return long(OUTSIDE);
            }
            let mut reserved = [0u32; 8];
            if let Err(code) =
                crate::native_boot::prepare(chip, pe_ids, &mut reserved)
            {
                pr_err!(
                    "channel: npu{chip} raw prepare mask={pe_ids:#x} returned {code}\n"
                );
                return long(code);
            }
            let destination =
                ptr::with_exposed_provenance_mut::<c_void>(user as usize);
            if unsafe {
                bindings::copy_to_user(
                    destination,
                    reserved.as_ptr().cast(),
                    size as usize,
                )
            } != 0
            {
                return long(NO_ACCESS);
            }
            return long(size as i32);
        }
        if raw {
            return match crate::pe::stage_raw(chip, pe_ids, size, || {
                // SAFETY: the channel node holds the PCI function during ioctl.
                unsafe {
                    crate::native_boot::stage(
                        chip, function, pe_ids, user, size,
                    )
                }
            }) {
                Ok(bytes) => c_long::try_from(bytes).unwrap_or(long(OUTSIDE)),
                Err(code) => {
                    pr_err!(
                        "channel: npu{chip} raw upload mask={pe_ids:#x} size={size} returned {code}\n"
                    );
                    long(code)
                }
            };
        }
        // CMD_ID_GET_SHMEM_INFO and RENEGADE_SHMEM_TYPE_PE_FW identify
        // firmware's shared staging region. The vendor fallback is used when
        // that admin command is unavailable.
        let (base, region_size) = match crate::admin::exchange(chip, 128, &[7])
        {
            Ok(reply) if reply.count == 3 => {
                let base =
                    u64::from(reply.data[0]) | (u64::from(reply.data[1]) << 32);
                (base, u64::from(reply.data[2]))
            }
            _ => (0x0e70_0000, 16 * 1024 * 1024),
        };
        if region_size == 0
            || region_size % 8 != 0
            || region_size > 16 * 1024 * 1024
            || base
                .checked_add(region_size)
                .is_none_or(|end| end > 512 * 1024 * 1024)
        {
            pr_err!(
                "channel: firmware upload npu{chip} invalid shared region base={base:#x} size={region_size}\n"
            );
            return long(OUTSIDE);
        }
        let per_pe = region_size / 8;
        if size == 0 || u64::from(size) > per_pe {
            pr_err!(
                "channel: firmware upload npu{chip} invalid image size={size} per_pe={per_pe}\n"
            );
            return long(OUTSIDE);
        }
        let first = pe_ids.trailing_zeros();
        let Some(destination) = (0xc0_0000_0000u64)
            .checked_add(base)
            .and_then(|address| address.checked_add(per_pe * u64::from(first)))
        else {
            pr_err!(
                "channel: firmware upload npu{chip} destination overflow base={base:#x} per_pe={per_pe} first={first}\n"
            );
            return long(OUTSIDE);
        };
        pr_info!(
            "channel: firmware upload npu{chip} accepted mask={pe_ids:#x} base={base:#x} region={region_size} size={size} destination={destination:#x}\n"
        );
        return match crate::pe::stage(chip, pe_ids, destination, size, || {
            crate::admin::with_bridge(chip, channel, |bridge| {
                // SAFETY: `with_bridge` holds the PCI function and BAR mapping.
                unsafe {
                    bridge.copy_user(
                        channel,
                        0,
                        user,
                        destination,
                        size as usize,
                    )
                }
            })
        }) {
            Ok(size) => c_long::try_from(size).unwrap_or(long(OUTSIDE)),
            Err(code) => {
                pr_err!(
                    "channel: firmware upload npu{chip} stage failed: {code}\n"
                );
                long(code)
            }
        };
    }
    long(UNSERVED)
}

/// Dispatches the three management ioctls in `npu_mgmt_adm_uapi.h`.
unsafe fn management_ioctl(
    chip: u32,
    number: i32,
    argument: c_ulong,
) -> c_long {
    if number == 4 {
        return c_long::try_from(chip).unwrap_or(long(OUTSIDE));
    }
    if argument == 0 {
        return long(NO_ACCESS);
    }
    if number == 2 {
        // SQE is 31 four-byte words, followed by a 31-word CQE. The kernel
        // reads only the SQE and writes only the CQE, as the vendor ABI does.
        let mut input = [0u32; 31];
        // SAFETY: copy_from_user checks this userspace address.
        let left = unsafe {
            bindings::copy_from_user(
                input.as_mut_ptr().cast::<c_void>(),
                ptr::with_exposed_provenance::<c_void>(argument),
                core::mem::size_of_val(&input),
            )
        };
        if left != 0 {
            return long(NO_ACCESS);
        }
        let count = input[1] as usize;
        if count > crate::consts::admin::PAYLOAD {
            return long(OUTSIDE);
        }
        let reply = match crate::admin::exchange_raw(
            chip,
            input[0],
            &input[2..2 + count],
        ) {
            Ok(reply) => reply,
            Err(code) => return long(code),
        };
        let mut output = [0u32; 31];
        output[0] = reply.raw;
        output[1] = reply.count as u32;
        output[2..2 + reply.count].copy_from_slice(&reply.data[..reply.count]);
        let Some(destination) = (argument as usize).checked_add(124) else {
            return long(NO_ACCESS);
        };
        // SAFETY: copy_to_user checks the caller's destination address.
        let left = unsafe {
            bindings::copy_to_user(
                ptr::with_exposed_provenance_mut::<c_void>(destination),
                output.as_ptr().cast::<c_void>(),
                core::mem::size_of_val(&output),
            )
        };
        return if left == 0 { 0 } else { long(NO_ACCESS) };
    }
    if number == 3 {
        let mut descriptor = [0u8; 18];
        // SAFETY: copy_from_user checks this userspace address.
        let left = unsafe {
            bindings::copy_from_user(
                descriptor.as_mut_ptr().cast::<c_void>(),
                ptr::with_exposed_provenance::<c_void>(argument),
                descriptor.len(),
            )
        };
        if left != 0 {
            return long(NO_ACCESS);
        }
        let kind = descriptor[0];
        let pe_ids = descriptor[1];
        let base =
            u64::from_le_bytes(descriptor[2..10].try_into().unwrap_or([0; 8]));
        let size =
            u64::from_le_bytes(descriptor[10..18].try_into().unwrap_or([0; 8]));
        let valid = kind == 0
            && pe_ids != 0
            && base >= 0xc0_2000_0000
            && base % 4096 == 0
            && size != 0
            && size % 4096 == 0
            && base
                .checked_add(size)
                .is_some_and(|end| end <= 0xcc_0000_0000)
            && base < (1u64 << 40)
            && size < (1u64 << 40);
        if !valid {
            return long(OUTSIDE);
        }
        // Firmware's packed 12-byte PE ATU descriptor has a one-byte type,
        // one-byte PE mask, and two contiguous 40-bit values.
        let mut packed = [0u8; 12];
        packed[0] = kind;
        packed[1] = pe_ids;
        packed[2..7].copy_from_slice(&base.to_le_bytes()[..5]);
        packed[7..12].copy_from_slice(&size.to_le_bytes()[..5]);
        let mut payload = [0u32; 3];
        for index in 0..3 {
            payload[index] = u32::from_le_bytes(
                packed[index * 4..index * 4 + 4]
                    .try_into()
                    .unwrap_or([0; 4]),
            );
        }
        return match crate::peer::program_atu(
            chip, pe_ids, base, size, &payload,
        ) {
            Ok(_) => 0,
            Err(code) => long(code),
        };
    }
    long(UNSERVED)
}

/// Resolves the device a file operation was called on.
///
/// # Safety
///
/// `file` is a file this module's file operations were installed on, so its
/// private data is the device pointer `open` stored.
unsafe fn device_of(file: *mut bindings::file) -> *mut Device {
    if file.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: the caller states that `file` is one of this module's files.
    unsafe { (*file).private_data.cast::<Device>() }
}

/// Maps one BAR region into the caller's area, uncached.
///
/// # Safety
///
/// `device` is a published BAR node with a bound function, and `vma` is the
/// area the kernel is mapping.
unsafe fn map_window(
    device: *mut Device,
    vma: *mut bindings::vm_area_struct,
    start: c_ulong,
    offset: u64,
    length: c_ulong,
) -> c_int {
    // SAFETY: the caller states that `device` is published with a bound
    // function and that `vma` is live.
    unsafe {
        let Some((base, _)) = resource(device) else {
            return NO_ADDRESS;
        };
        let Some(physical) = base.checked_add(offset) else {
            return OUTSIDE;
        };
        let Ok(frame) = c_ulong::try_from(physical >> bindings::PAGE_SHIFT)
        else {
            return OUTSIDE;
        };
        (*vma).vm_page_prot.pgprot |= bindings::cachemode2protval(UNCACHED);
        (*vma).__bindgen_anon_2.vm_flags |=
            bindings::VM_IO | bindings::VM_DONTEXPAND | bindings::VM_DONTDUMP;
        bindings::remap_pfn_range(
            vma,
            start,
            frame,
            length,
            (*vma).vm_page_prot,
        )
    }
}

/// Maps the allocation-status page into the caller's area.
///
/// # Safety
///
/// `device` is a published element node whose `open` allocated the page, and
/// `vma` is the area the kernel is mapping.
unsafe fn map_status(
    device: *mut Device,
    vma: *mut bindings::vm_area_struct,
    start: c_ulong,
) -> c_int {
    // SAFETY: the caller states that `device` is a published element node
    // whose page is allocated and that `vma` is live.
    unsafe {
        if (*device).status.is_null() {
            return NO_ADDRESS;
        }
        (*vma).__bindgen_anon_2.vm_flags |=
            bindings::VM_DONTEXPAND | bindings::VM_DONTDUMP;
        bindings::vm_insert_page(vma, start, (*device).status)
    }
}

/// The start and the length of the BAR a node addresses.
///
/// # Safety
///
/// `device` is a published node.
unsafe fn resource(device: *mut Device) -> Option<(u64, u64)> {
    // SAFETY: the caller states that `device` is published.
    unsafe {
        let function = (*device).function;
        if function.is_null() || (*device).bar < 0 {
            return None;
        }
        let bar = (*device).bar;
        let start = bindings::pci_resource_start(function, bar);
        let length = bindings::pci_resource_len(function, bar);
        if length == 0 {
            return None;
        }
        Some((start, length))
    }
}

/// Answers the BAR information request with the resource start and end.
///
/// # Safety
///
/// `device` is a published BAR node and `argument` is the caller's pointer.
unsafe fn window_information(device: *mut Device, argument: c_ulong) -> c_int {
    // SAFETY: the caller states that `device` is a published BAR node, and
    // `copy_to_user` checks the destination before writing it.
    unsafe {
        let Some((start, length)) = resource(device) else {
            return NO_ADDRESS;
        };
        let answer: [u64; 2] = [start, length];
        let bytes = core::mem::size_of::<[u64; 2]>();
        let left = bindings::copy_to_user(
            ptr::with_exposed_provenance_mut::<c_void>(argument),
            ptr::from_ref(&answer).cast::<c_void>(),
            bytes,
        );
        if left == 0 { 0 } else { NO_ACCESS }
    }
}

/// Registers the shared management class, the PDMA class and two regions.
///
/// The module root pairs this with [`stop`], which it calls from
/// `Drop for FuriosaRngd`.
fn register() -> c_int {
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file and it answers a plain integer.
    let minors = unsafe { rngd_node_minors() };
    for (name, registration) in
        [(REGION_MANAGEMENT, &MANAGEMENT), (CLASS_CHANNEL, &CHANNEL)]
    {
        // SAFETY: the name is a live nul-terminated string with static
        // storage, and `region` is a live local.
        let created = if core::ptr::eq(registration, &MANAGEMENT) {
            match crate::manage::class() {
                Ok(class) => class,
                Err(code) => return code,
            }
        } else {
            // SAFETY: the channel class name has static storage.
            let class = unsafe { bindings::class_create(name.as_ptr()) };
            if failed(class) {
                unregister();
                return NO_MEMORY;
            }
            class
        };
        let mut region: bindings::dev_t = 0;
        // SAFETY: as above.
        let code = unsafe {
            bindings::alloc_chrdev_region(
                &raw mut region,
                0,
                minors,
                name.as_ptr(),
            )
        };
        if code < 0 {
            if core::ptr::eq(registration, &CHANNEL) {
                // SAFETY: this stream owns the channel class.
                unsafe { bindings::class_destroy(created) };
            }
            unregister();
            return code;
        }
        registration.class.store(created, Ordering::Release);
        registration.region.store(region, Ordering::Release);
    }
    0
}

/// Releases both regions and the channel class. Management owns its class.
fn unregister() {
    // SAFETY: the symbol answers a plain integer.
    let minors = unsafe { rngd_node_minors() };
    for registration in [&MANAGEMENT, &CHANNEL] {
        let region = registration.region.swap(0, Ordering::AcqRel);
        if region != 0 {
            // SAFETY: `region` is the region this module allocated.
            unsafe { bindings::unregister_chrdev_region(region, minors) };
        }
        let class = registration.class.swap(ptr::null_mut(), Ordering::AcqRel);
        if !class.is_null() && core::ptr::eq(registration, &CHANNEL) {
            // SAFETY: this stream created the channel class.
            unsafe { bindings::class_destroy(class) };
        }
    }
}

/// Publishes every character device one function owns.
///
/// `function` is the PCI function the nodes address, or null for a function
/// whose nodes exist before a device is bound. A node with no function
/// answers `ENXIO` on every operation that needs a resource, and admits
/// `open`, `release` and the framing checks unchanged.
pub(crate) fn publish(chip: u32, function: *mut bindings::pci_dev) -> c_int {
    // SAFETY: the symbols are defined by the relocatable object kbuild links
    // beside this file, and they take and answer plain integers.
    let claimed = unsafe { rngd_node_publish(chip) };
    if claimed < 0 {
        return claimed;
    }
    let peer_memory = crate::p2pmem::attach(chip, function);
    if peer_memory < 0 {
        pr_warn!(
            "node: npu{chip} P2PMEM provider unavailable: {peer_memory}\n"
        );
    }
    // SAFETY: as above.
    let nodes = unsafe { rngd_node_count(chip) };
    let Ok(nodes) = usize::try_from(nodes) else {
        withdraw(chip);
        return NO_ADDRESS;
    };
    for index in 0..nodes.min(NODES) {
        let code = create(chip, index, function);
        if code < 0 {
            withdraw(chip);
            return code;
        }
    }
    0
}

/// Device number whose cdev backs the management sysfs device.
pub(crate) fn management_devt(chip: u32) -> bindings::dev_t {
    let Some(device) = PUBLISHED
        .get(chip)
        .and_then(|nodes| nodes.first())
        .map(|slot| slot.load(Ordering::Acquire))
    else {
        return 0;
    };
    if device.is_null() {
        return 0;
    }
    // SAFETY: a published cdev allocation remains live until module exit.
    unsafe { (*device).devt }
}

/// Withdraws every character device one function owns.
pub(crate) fn withdraw(chip: u32) {
    let Some(published) = PUBLISHED.get(chip) else {
        return;
    };
    for entry in published.iter().rev() {
        let device = entry.swap(ptr::null_mut(), Ordering::AcqRel);
        if device.is_null() {
            continue;
        }
        // SAFETY: `device` is an allocation this module made and published.
        // The gate waits for an active file callback before PE deinit or BAR
        // teardown; the allocation remains live until module unload.
        unsafe {
            let _gate = lock_device(device);
            (*device).removed.store(true, Ordering::Release);
            // The management attribute stream owns the class device for this
            // cdev; it unregisters it before the cdev is withdrawn.
            if (*device).role != ROLE_MANAGEMENT {
                bindings::device_destroy((*device).class, (*device).devt);
            }
            bindings::cdev_del(&raw mut (*device).cdev);
            if !(*device).pe.is_null() {
                // A failed deinit retains coherent CQ pages inside Running.
                // Neither a later release nor PCI teardown dereferences it.
                if let Err(code) = crate::pe::stop((*device).pe) {
                    pr_warn!(
                        "node: npu{} failed to stop its PE: {code}\n",
                        (*device).chip
                    );
                }
                (*device).pe = ptr::null_mut();
            }
            if (*device).open_files.load(Ordering::Acquire) == 0
                && !(*device).status.is_null()
            {
                bindings::__free_pages((*device).status, 0);
                (*device).status = ptr::null_mut();
            }
            retire(device);
        }
    }
    crate::pe::forget(chip);
    // SAFETY: the symbol answers a plain integer.
    unsafe { rngd_node_withdraw(chip) };
    crate::p2pmem::detach(chip);
}

/// Creates one character device and adds it to its class.
fn create(chip: u32, index: usize, function: *mut bindings::pci_dev) -> c_int {
    let mut name = [0u8; NAME_BYTES];
    // SAFETY: `name` holds `NAME_BYTES` writable bytes and the call writes no
    // more than the capacity it is given, leaving the last byte a terminator.
    let written = unsafe {
        rngd_node_name(chip, index, name.as_mut_ptr(), NAME_BYTES - 1)
    };
    if written < 0 {
        return written;
    }
    let mut class_name = [0u8; NAME_BYTES];
    // SAFETY: as above.
    let named = unsafe {
        rngd_node_class(index, class_name.as_mut_ptr(), NAME_BYTES - 1)
    };
    if named < 0 {
        return named;
    }
    // The management class is shared with the attribute publisher, matching
    // the vendor's class layout for all management-side nodes.
    let registration = if class_name.starts_with(TABLE_MANAGEMENT) {
        &MANAGEMENT
    } else {
        &CHANNEL
    };
    let class = registration.class.load(Ordering::Acquire);
    let region = registration.region.load(Ordering::Acquire);
    if class.is_null() || region == 0 {
        return NO_OPERATION;
    }
    let minor = registration.minor.fetch_add(1, Ordering::AcqRel);
    let devt = region | (minor & ((1 << MINOR_BITS) - 1));
    // SAFETY: the three symbols answer plain integers.
    let (role, bar, elements) = unsafe {
        (
            rngd_node_role(index),
            rngd_node_bar(index),
            rngd_node_elements(index),
        )
    };
    if role < 0 {
        return role;
    }
    // The bitmap is read once, here, so the open and the release of one node
    // claim and free the same elements however the table is read later.
    let Ok(elements) = u32::try_from(elements) else {
        return elements;
    };
    let Ok(device) = KBox::new(
        Device {
            // SAFETY: `cdev` and `file_operations` are plain data the kernel
            // initializes through `cdev_init`, and an all-zero value is the
            // state both start from.
            cdev: unsafe { core::mem::zeroed() },
            // SAFETY: as above.
            fops: unsafe { core::mem::zeroed() },
            chip,
            index,
            role,
            bar,
            elements,
            devt,
            class,
            function,
            status: ptr::null_mut(),
            pe: ptr::null_mut(),
            // SAFETY: the next step initializes this field before the cdev
            // becomes visible to any VFS operation.
            gate: unsafe { core::mem::zeroed() },
            removed: AtomicBool::new(false),
            remote_ats: AtomicBool::new(false),
            open_files: AtomicU32::new(0),
            retired_next: ptr::null_mut(),
        },
        GFP_KERNEL,
    ) else {
        return NO_MEMORY;
    };
    let device = KBox::into_raw(device);
    // SAFETY: this allocation is private until cdev publication below.
    unsafe { bindings::mutex_init_generic(&raw mut (*device).gate) };
    // SAFETY: `device` is the allocation just made and nothing else holds it.
    // The module pointer keeps this code mapped while a node is open, so the
    // unload path runs after every open file closes.
    unsafe {
        (*device).fops.owner = &raw mut bindings::__this_module;
        (*device).fops.open = Some(node_open);
        (*device).fops.release = Some(node_release);
        if role == ROLE_ELEMENT {
            (*device).fops.write_iter = Some(node_write_iter);
            (*device).fops.uring_cmd = Some(node_uring_cmd);
        } else if role == ROLE_CHANNEL || role == ROLE_REMOTE_CHANNEL {
            (*device).fops.uring_cmd = Some(node_uring_cmd);
            if role == ROLE_CHANNEL {
                (*device).fops.uring_cmd_iopoll = Some(node_uring_iopoll);
                (*device).fops.write_iter = Some(node_channel_write_iter);
                (*device).fops.read_iter = Some(node_channel_read_iter);
                (*device).fops.llseek = Some(node_channel_llseek);
            } else {
                (*device).fops.write_iter = Some(node_remote_write_iter);
                (*device).fops.read_iter = Some(node_remote_read_iter);
            }
        }
        (*device).fops.unlocked_ioctl = Some(node_ioctl);
        (*device).fops.compat_ioctl = Some(node_ioctl);
        (*device).fops.mmap = Some(node_mmap);
        // `flock` stays unset on purpose. The exclusion this tree's runtime
        // takes on the mapping node is the generic one, and a driver that
        // installed its own would change what a second opener sees.
        bindings::cdev_init(&raw mut (*device).cdev, &raw const (*device).fops);
        (*device).cdev.owner = &raw mut bindings::__this_module;
        let added = bindings::cdev_add(&raw mut (*device).cdev, devt, 1);
        if added < 0 {
            drop(KBox::from_raw(device));
            return added;
        }
        if role != ROLE_MANAGEMENT {
            let created = bindings::device_create(
                class,
                ptr::null_mut(),
                devt,
                ptr::null_mut(),
                c"%s".as_ptr().cast::<u8>(),
                name.as_ptr(),
            );
            if failed(created) {
                bindings::cdev_del(&raw mut (*device).cdev);
                drop(KBox::from_raw(device));
                return NO_MEMORY;
            }
        }
    }
    let Some(entry) = PUBLISHED
        .ensure(chip)
        .ok()
        .and_then(|slots| slots.get(index))
    else {
        return NO_ADDRESS;
    };
    entry.store(device, Ordering::Release);
    0
}

/// Reports what the freestanding half answers for this stream and registers
/// the two classes. The identity stream calls [`publish`] with the bound
/// function from its probe.
pub(crate) fn report() {
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file and it answers a plain integer.
    let nodes = unsafe { rngd_node_count(0) };
    pr_info!("node: /dev/rngd nodes={nodes}\n");
    let registered = register();
    if registered < 0 {
        pr_err!("node: class registration failed: {registered}\n");
        return;
    }
}

/// Withdraws every published function and releases both classes.
///
/// The module root calls this from `Drop for FuriosaRngd`, which the module
/// loader runs on the module's own exit path.
///
/// A module notifier calling this from its `MODULE_STATE_GOING` callback
/// deadlocks. The kernel delivers `MODULE_STATE_GOING` from
/// `blocking_notifier_call_chain`, which holds the module notifier chain's
/// rwsem for read across every callback it runs. Such a callback reaches
/// `unregister_module_notifier`, and its `blocking_notifier_chain_unregister`
/// takes that same rwsem for write. A task holding an rwsem for read waits
/// forever to take it for write, so the unloading task blocks on itself and
/// `rmmod` hangs. The exit path holds no lock this call takes.
pub(crate) fn stop() {
    PUBLISHED.each(|chip, _| withdraw(chip));
    unregister();
    // The .owner module reference holds code and retired allocations until
    // every open file and its VFS callback has finished. Module exit follows
    // those releases, so it reclaims the detached cdev objects here.
    let mut retired = RETIRED.swap(ptr::null_mut(), Ordering::AcqRel);
    while !retired.is_null() {
        // SAFETY: this list owns each allocation after withdraw, and module
        // exit guarantees no file callback still reaches one.
        unsafe {
            let next = (*retired).retired_next;
            if !(*retired).status.is_null() {
                bindings::__free_pages((*retired).status, 0);
            }
            drop(KBox::from_raw(retired));
            retired = next;
        }
    }
    // SAFETY: every function withdrew above and no file callback remains.
    unsafe { PUBLISHED.release() };
    pr_info!("node: /dev/rngd withdrawn\n");
}
