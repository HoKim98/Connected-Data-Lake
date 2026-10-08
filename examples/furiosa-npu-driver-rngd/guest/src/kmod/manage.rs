// SPDX-License-Identifier: GPL-2.0
//! The kernel half of the manage stream.
//!
//! This stream owns the management class `rngd_mgmt` and the attributes
//! `furiosa-smi` reads: `pe_occupancy`, one line of `0` or `1` per processing
//! element, `device_state`, where zero is a healthy device, and the holder
//! table that pairs a process with the elements it holds. It owns the release
//! that frees an element when its holder exits abnormally.
//!
//! One management device is created per RNGD function, named `rngd/npu{N}mgmt`.
//! The kernel replaces `/` with `!` inside a kobject name, so the device
//! appears at `/sys/class/rngd_mgmt/rngd!npu{N}mgmt`, which is the path
//! `contrib/polytime-machine-npu/src/arch/furiosa/rngd/runtime.rs` reads. The
//! device uses the device number of the node stream's management cdev. Its
//! sysfs attributes and `/dev/rngd/npu{N}mgmt` therefore share one class
//! device, as in the reference driver's `cdev_device_add` path.
//!
//! Every attribute answers from the freestanding half. This file maps a sysfs
//! `show` onto one `rngd_manage_*` call and adds nothing to the answer, so the
//! format a reader sees is the format the freestanding half renders and the
//! host tests check.
//!
//! The identity stream maps the PCI function's doorbell and hands its
//! hardware-error word at `0x3fc` and two heartbeat samples at `0x270` to
//! `rngd_manage_establish_doorbell` after attaching the management device.
//! An advancing heartbeat with a clear error word establishes state `0`.
//! A synthetic device and a function awaiting a reading answer state `1`.
//!
//! So the number never stands alone. [`report`] prints it beside `health=`
//! at load, [`health`] prints it again for each device as that device
//! attaches, naming what stands behind it, and [`detach`] forgets the
//! reading when the device goes, so a reading lives exactly as long as the
//! window it comes from.
//!
//! A holder comes from an open. Opening `/dev/rngd/npu{N}pe{M}`, or one of the
//! two fusion nodes, claims every element that node covers for the opening
//! process, and the close frees them: the node stream calls [`claim_node`]
//! from the open handler of a processing-element character device and
//! [`release_node`] from its release handler, which are the two places the
//! vendor driver marks and clears the same field. So `pe_occupancy` follows
//! the descriptor a process holds, `pe_holders` names that process and the
//! command it runs under, and an element whose holder was killed without
//! closing is freed by the release the kernel runs on its behalf.
//!
//! `pe_holders` is also the one attribute a writer may write, which is a
//! holder that comes from no node at all: `claim <element>` reserves that
//! element for the writing process, and `release <element>` frees it. The
//! process, the incarnation and the command name in the row come from the
//! thread group leader of `current` in the kernel, never from what the writer
//! wrote. This is this driver's own administrative surface, and it is the one
//! name this stream publishes that the card does not: `manage.rs` lists both
//! listings side by side, names this one as an addition and says what it
//! costs. `furiosa-smi ps` resolves a holder by walking `/proc` for the device
//! nodes each process has open, so a holder that reserved its element by
//! writing here holds no descriptor and that tool prints nothing for it: the
//! row this driver publishes is this driver's record. A holder that opened a
//! node does hold one, and that tool finds it.
//!
//! A holder that exits without releasing is freed by [`reap`], which every
//! read of `pe_occupancy`, every read and every write of `pe_holders` and
//! every claim runs first. That bounds how long a dead holder can stand at one
//! look: no reader ever sees an element held by a process that has gone.
//!
//! The same bound runs the other way, and it is the harder half. No reader
//! ever sees an element taken from a process that is still running. What a
//! claim records and what [`alive`] tests are read from one task, the thread
//! group leader, so a claim made by any thread of a group names the task the
//! test looks up; and what says the group has gone is the count of its
//! threads that have not yet exited, not the state of its leader thread, so a
//! process whose leader left while its workers run keeps what it holds.
//!
//! A function this stream serves prints `FUNCTION <name> OK` once it works
//! inside the guest, and the runner's report reads that marker. Every marker
//! here is printed from a path userspace drove: a `show` prints its marker when
//! a reader read the attribute, and a claim prints its marker when a process
//! claimed an element.
//!
//! This stream holds no reference on this module, and a module that attached
//! every function unloads. What has to be true at unload is that no kernel
//! record points into this module's memory: the class carries the name at
//! [`CLASS_NAME`], and every attribute carries a `show` inside this module's
//! text. [`stop`] removes every device and destroys the class, and the module
//! root calls it from `teardown` at `main.rs:121`, which
//! `Drop for FuriosaRngd` runs at `main.rs:92`, on the exit path the loader
//! takes before it frees this module. A `show` already running when the
//! removal starts finishes first: `device_unregister` withdraws the
//! attributes through kernfs, which drains the active readers of a node
//! before it returns, so no `show` runs after [`stop`] and no new one begins.
//! The node stream's character devices carry `fops.owner`, which is the
//! reference the kernel takes for each open file and returns when that file
//! closes.
//!
//! An earlier form of this stream took `try_module_get(__this_module)` at the
//! first attach and returned it inside [`stop`]. That reference made `rmmod`
//! answer `EAGAIN` for as long as one management device stood, and `stop` runs
//! from `Drop`, which the loader runs only after `rmmod` succeeds, so a module
//! that attached could never unload and the reference could never be returned.
//! It also guarded nothing [`stop`] does not guard, because it was returned
//! inside [`stop`] itself, before the teardown that called it returned.
// Two names this stream publishes stand without a caller in this tree, and
// this answers the lint for them: `rngd_manage_holder`, which the freestanding
// half exports and which [`release_element`] does not use because
// `rngd_manage_holder_identity` answers the incarnation beside the number, and
// [`release_process`], whose caller is a management node that frees every
// element one process holds and which no file operation here is. Every other
// name has its caller: the node stream calls [`sweep`], [`claim_node`] and
// [`release_node`] from the file operations of a processing-element node, a
// write of `pe_holders` reaches [`claim_current`] and [`release_current`], and
// the module root calls [`stop`] from `teardown` at `main.rs:121`.
#![allow(dead_code)]

use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, Ordering};

use kernel::bindings;
use kernel::ffi::{c_char, c_int, c_void};
use kernel::prelude::*;

extern "C" {
    fn rngd_manage_elements() -> i32;
    fn rngd_manage_functions() -> i32;
    fn rngd_manage_device_state(chip: u32, hardware: u32) -> i32;
    fn rngd_manage_occupancy(chip: u32, buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_manage_occupancy_fields(
        rendering: *const u8,
        length: i32,
        flags: *mut u8,
    ) -> i32;
    fn rngd_manage_holders(chip: u32, buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_manage_identifier(chip: u32, buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_manage_device_name(chip: u32, buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_manage_platform_type(buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_manage_device_type(buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_manage_version(buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_manage_claim_named(
        chip: u32,
        element: usize,
        process: u32,
        command: *const u8,
        length: usize,
    ) -> i32;
    fn rngd_manage_claim_identified(
        chip: u32,
        element: usize,
        process: u32,
        token: u64,
        command: *const u8,
        length: usize,
    ) -> i32;
    fn rngd_manage_release(chip: u32, element: usize, process: u32) -> i32;
    fn rngd_manage_release_identified(
        chip: u32,
        element: usize,
        process: u32,
        token: u64,
    ) -> i32;
    fn rngd_manage_holder_identity(
        chip: u32,
        element: usize,
        token: *mut u64,
    ) -> i64;
    fn rngd_manage_release_everywhere(process: u32) -> i32;
    fn rngd_manage_holder(chip: u32, element: usize) -> i64;
    fn rngd_manage_health_source(
        chip: u32,
        buffer: *mut u8,
        capacity: usize,
    ) -> i32;
    fn rngd_manage_forget_health(chip: u32) -> i32;
    fn rngd_page_size() -> usize;
}

/// The management class name, `NPU_MGMT_CLASS_NAME`.
///
/// This stream registers it, and it is the name
/// `contrib/polytime-machine-npu/src/arch/furiosa/rngd.rs:54` carries as
/// `MANAGEMENT_CLASS`, so `/sys/class/rngd_mgmt/rngd!npu{N}mgmt` is a
/// directory of this stream's attributes. The node stream reuses this class
/// for management-side character devices.
const CLASS_NAME: &[u8] = b"rngd_mgmt\0";

/// The format `device_create_with_groups` reads, which takes the whole name as
/// one argument so no number is promoted through the variadic boundary.
const NAME_FORMAT: &[u8] = b"%s\0";

/// The number of processing elements one function carries.
///
/// This is `manage::ELEMENTS`, and `rngd_manage_elements` answers the same
/// number at run time. [`report`] prints that answer beside the number of
/// fields a reading of `pe_occupancy` took, so a tree where the two ever
/// disagreed would say so in its first line.
const ELEMENTS: usize = 8;

/// The bytes one `pe_occupancy` rendering occupies.
///
/// This is `manage::OCCUPANCY_BYTES`: one digit and one newline per element.
const OCCUPANCY_BYTES: usize = ELEMENTS * 2;

/// The code a text that is not one whole `pe_occupancy` rendering answers.
///
/// This is `manage::MALFORMED`, `-EINVAL`.
const MALFORMED: i32 = -22;

/// The widest management device name, `rngd/npu7mgmt` and its terminator.
const NAME_BYTES: usize = 32;

/// The largest error the kernel encodes inside a pointer, `MAX_ERRNO`.
const MAX_ERRNO: usize = 4095;

/// The code an absent device answers, `-ENODEV`.
const ABSENT: c_int = -19;

/// The code an absent device answers a reader, `-ENODEV`.
///
/// A sysfs `show` answers a byte count or a negative code in the same width,
/// which is why this constant carries the code in that width.
const ABSENT_ANSWER: isize = -19;

/// The code `-EBUSY`, which a device that already exists answers and which
/// an element an open file holds answers a writer of `pe_holders`.
const PRESENT: c_int = -16;

/// The code a class name another registrar holds answers, `-EEXIST`.
const PRESENT_CLASS: c_int = -17;

/// The code a failed allocation answers, `-ENOMEM`.
const NO_MEMORY: c_int = -12;

/// The code a request this attribute does not carry answers, `-EINVAL`.
const INVALID: c_int = -22;

/// One newline, in the character type the kernel spells strings with.
const NEWLINE: c_char = 10;

/// The incarnation a holder recorded by its number alone carries.
///
/// This is `manage::UNIDENTIFIED`, the token the table answers to every
/// reader and every release. A caller whose `group_leader` is null is
/// recorded by it, because its own `tgid` is then all [`caller`] has to read.
/// A caller with no task record at all is recorded by nothing: [`caller`]
/// answers process zero for it, and the table refuses a claim in process
/// zero's name with `-EINVAL`.
const UNIDENTIFIED: u64 = 0;

/// The class this module registered, or null before it registered one.
static CLASS: AtomicPtr<bindings::class> = AtomicPtr::new(ptr::null_mut());

/// One function's management device, or null where none is attached, and
/// the PCI parent retained for `busname`; the published class device itself
/// is virtual, as in the vendor driver's `npu_mgmt_cdev_create`.
struct Managed {
    device: AtomicPtr<bindings::device>,
    parent: AtomicPtr<bindings::device>,
}

impl Managed {
    fn new() -> Self {
        Self { device: AtomicPtr::new(ptr::null_mut()), parent: AtomicPtr::new(ptr::null_mut()) }
    }
}

/// Every function's management device, by management index.
static MANAGED: crate::table::Table<Managed> = crate::table::Table::new(Managed::new);

/// The code the class registration answered, or zero before it answered one.
///
/// A registration that another registrar refused is refused for every function
/// this module carries, and the kernel prints a stack for each duplicate name
/// it is asked to create. Remembering the refusal asks once.
static CLASS_CODE: AtomicI32 = AtomicI32::new(0);

/// The number of management devices to create with no function behind them.
///
/// The kernel writes this while the module loads, from `functions=` on the
/// `insmod` command line. It exists because a guest that carries no RNGD
/// function still needs a way to read the management surface, and a guest is
/// where every load of this module happens. Each device it creates is removed
/// by [`stop`], as a bound function's device is. Every attribute a synthetic
/// device publishes is rendered by the same code a real function uses, and
/// every value it publishes comes from this driver's own table: a synthetic
/// device proves the class, the attribute and the format, and it proves
/// nothing about hardware.
static SYNTHETIC: Counter = Counter(UnsafeCell::new(0));

/// The name the module parameter carries.
const PARAMETER_NAME: &[u8] = b"functions\0";

/// The module parameter record the kernel reads while the module loads.
#[used]
#[link_section = "__param"]
static PARAMETER: Parameter = Parameter(bindings::kernel_param {
    name: PARAMETER_NAME.as_ptr().cast(),
    // The kernel reads this field only for a parameter with a sysfs
    // permission, and this one has none.
    mod_: ptr::null_mut(),
    ops: &raw const bindings::param_ops_uint,
    perm: 0,
    level: -1,
    flags: 0,
    __bindgen_anon_1: bindings::kernel_param__bindgen_ty_1 {
        arg: SYNTHETIC.0.get().cast::<c_void>(),
    },
});

/// A number the kernel writes once, while the module loads.
#[repr(transparent)]
struct Counter(UnsafeCell<u32>);

// SAFETY: the kernel writes this number once, from `parse_args` while the
// module loads, before any other code in this module runs, and every later
// access reads it.
unsafe impl Sync for Counter {}

/// A module parameter record.
#[repr(transparent)]
struct Parameter(bindings::kernel_param);

// SAFETY: the kernel reads this record while the module loads and never writes
// it, and every pointer inside it addresses a static this module owns for as
// long as the module is loaded.
unsafe impl Sync for Parameter {}

/// The shape of a sysfs `show`.
type Show = unsafe extern "C" fn(
    *mut bindings::device,
    *mut bindings::device_attribute,
    *mut c_char,
) -> isize;

/// The shape of a sysfs `store`.
type Store = unsafe extern "C" fn(
    *mut bindings::device,
    *mut bindings::device_attribute,
    *const c_char,
    usize,
) -> isize;

/// One read-only sysfs attribute of a management device.
#[repr(transparent)]
struct Attribute(bindings::device_attribute);

// SAFETY: the kernel reads this record and never writes it, and every pointer
// inside it addresses a static this module owns for as long as the module is
// loaded.
unsafe impl Sync for Attribute {}

impl Attribute {
    /// One attribute every reader may read and no writer may write.
    const fn read_only(name: &'static [u8], show: Show) -> Self {
        Self(bindings::device_attribute {
            attr: bindings::attribute {
                name: name.as_ptr().cast(),
                mode: 0o444,
            },
            show: Some(show),
            store: None,
        })
    }

    /// One attribute every reader may read and the owner may write.
    const fn read_write(
        name: &'static [u8],
        show: Show,
        store: Store,
    ) -> Self {
        Self(bindings::device_attribute {
            attr: bindings::attribute {
                name: name.as_ptr().cast(),
                mode: 0o644,
            },
            show: Some(show),
            store: Some(store),
        })
    }
}

/// The attribute list one management device publishes.
#[repr(transparent)]
struct Attributes([*const bindings::attribute; 21]);

// SAFETY: as for `Attribute`; the kernel reads this list and never writes it.
unsafe impl Sync for Attributes {}

/// The attribute group one management device publishes.
#[repr(transparent)]
struct Group(bindings::attribute_group);

// SAFETY: as for `Attribute`; the kernel reads this group and never writes it.
unsafe impl Sync for Group {}

/// The group list `device_create_with_groups` reads.
#[repr(transparent)]
struct Groups(UnsafeCell<[*const bindings::attribute_group; 2]>);

// SAFETY: the kernel takes this list by a mutable pointer because its
// signature is older than its behaviour: it reads the list and never writes it.
unsafe impl Sync for Groups {}

/// `pe_occupancy`, one line of `0` or `1` per processing element.
static PE_OCCUPANCY: Attribute = Attribute::read_only(b"pe_occupancy\0", show_occupancy);

/// `pe_holders`, this driver's own record of which process holds which
/// element, and the request a process makes to join it or leave it.
static PE_HOLDERS: Attribute =
    Attribute::read_write(b"pe_holders\0", show_holders, store_holders);

/// `device_state`, where zero is a healthy device.
static DEVICE_STATE: Attribute = Attribute::read_only(b"device_state\0", show_device_state);

/// `npu_id`, the function's own index.
static NPU_ID: Attribute = Attribute::read_only(b"npu_id\0", show_identifier);

/// `platform_type`, the platform this driver serves.
static PLATFORM_TYPE: Attribute = Attribute::read_only(b"platform_type\0", show_platform_type);

/// `device_type`, the device type this driver serves.
static DEVICE_TYPE: Attribute = Attribute::read_only(b"device_type\0", show_device_type);

/// `version`, this driver's own version and build name.
static VERSION: Attribute = Attribute::read_only(b"version\0", show_version);

/// `busname`, the name of the bus device behind this management device.
static BUSNAME: Attribute = Attribute::read_only(b"busname\0", show_busname);

/// Identity and telemetry fields consumed by the released `furiosa-smi`.
static DEVICE_SN: Attribute = Attribute::read_only(b"device_sn\0", show_device_sn);
static DEVICE_PN: Attribute = Attribute::read_only(b"device_pn\0", show_device_pn);
static DEVICE_UUID: Attribute = Attribute::read_only(b"device_uuid\0", show_device_uuid);
static FW_VERSION: Attribute = Attribute::read_only(b"fw_version\0", show_fw_version);
static NPU_CLOCKS: Attribute = Attribute::read_only(b"npu_clocks\0", show_npu_clocks);
static NPU_GOVERNOR: Attribute = Attribute::read_only(b"npu_governor\0", show_npu_governor);

/// The device record the compiler, the runtime and polylogy read: device
/// memory, element count, peer windows, the windows this module programmed
/// and the firmware call cells an image loader stores (`record.rs`).
static HBM_BYTES: Attribute = Attribute::read_only(b"hbm_bytes\0", show_hbm_bytes);
static PE_COUNT: Attribute = Attribute::read_only(b"pe_count\0", show_pe_count);
static PEER_WINDOWS: Attribute = Attribute::read_only(b"peer_windows\0", show_peer_windows);
static ATU_STATE: Attribute = Attribute::read_only(b"atu_state\0", show_atu_state);
static FIRMWARE_SLOTS: Attribute =
    Attribute::read_write(b"firmware_slots\0", show_firmware_slots, store_firmware_slots);

/// `boot_layout`, the release descriptor of the management firmware's PE
/// control tables an image loader writes (`native_boot.rs`).
static BOOT_LAYOUT: Attribute =
    Attribute::read_write(b"boot_layout\0", show_boot_layout, store_boot_layout);

/// One binary sysfs attribute of a management device.
#[repr(transparent)]
struct BinAttribute(bindings::bin_attribute);

// SAFETY: as for `Attribute`; the kernel reads this record and never writes it.
unsafe impl Sync for BinAttribute {}

/// The binary attribute list one management device publishes.
#[repr(transparent)]
struct BinAttributes([*const bindings::bin_attribute; 2]);

// SAFETY: as for `Attributes`.
unsafe impl Sync for BinAttributes {}

/// `capture`, the function's recording (`capture.rs`): `arm <bytes>` and
/// `disarm` written, records read from any offset.
static CAPTURE: BinAttribute = BinAttribute(bindings::bin_attribute {
    attr: bindings::attribute { name: b"capture\0".as_ptr().cast(), mode: 0o600 },
    size: 0,
    private: ptr::null_mut(),
    f_mapping: None,
    read: Some(read_capture),
    write: Some(write_capture),
    llseek: None,
    mmap: None,
});

/// The binary attributes, terminated by null.
static BIN_ATTRIBUTES: BinAttributes = BinAttributes([&CAPTURE.0, ptr::null()]);

/// The function a management device's kobject carries.
fn chip_of_object(object: *mut bindings::kobject) -> Option<u32> {
    if object.is_null() {
        return None;
    }
    // SAFETY: sysfs hands a binary attribute the kobject embedded in a live
    // device of this class.
    let device = unsafe { object.cast::<u8>().sub(core::mem::offset_of!(bindings::device, kobj)) };
    chip_of(device.cast())
}

/// Answers recorded bytes from `offset`.
///
/// # Safety
///
/// The kernel calls this with a live kobject and `count` writable bytes.
unsafe extern "C" fn read_capture(
    _file: *mut bindings::file,
    object: *mut bindings::kobject,
    _attribute: *const bindings::bin_attribute,
    buffer: *mut c_char,
    offset: bindings::loff_t,
    count: usize,
) -> isize {
    let (Some(chip), Ok(offset)) = (chip_of_object(object), usize::try_from(offset)) else {
        return ABSENT_ANSWER;
    };
    if buffer.is_null() {
        return ABSENT_ANSWER;
    }
    // SAFETY: the kernel states that `buffer` addresses `count` writable bytes.
    let target = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), count) };
    isize::try_from(crate::capture::read(chip, offset, target)).unwrap_or(ABSENT_ANSWER)
}

/// Carries one recorder request.
///
/// # Safety
///
/// The kernel calls this with a live kobject and `count` readable bytes.
unsafe extern "C" fn write_capture(
    _file: *mut bindings::file,
    object: *mut bindings::kobject,
    _attribute: *const bindings::bin_attribute,
    buffer: *mut c_char,
    _offset: bindings::loff_t,
    count: usize,
) -> isize {
    let Some(chip) = chip_of_object(object) else {
        return ABSENT_ANSWER;
    };
    if buffer.is_null() {
        return ABSENT_ANSWER;
    }
    // SAFETY: the kernel states that `buffer` addresses `count` readable bytes.
    let text = unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), count) };
    match crate::capture::command(chip, text) {
        Ok(()) => isize::try_from(count).unwrap_or(ABSENT_ANSWER),
        Err(code) => answer(code),
    }
}

/// Every attribute one management device publishes, terminated by null.
///
/// What this driver publishes and what a listing of the device's directory
/// answers are two different numbers. This list is the first one. The second
/// adds the three attributes sysfs carries on every device, `power`,
/// `subsystem` and `uevent`, and adds `dev` for a device that carries a
/// device number, which these devices leave at zero.
static ATTRIBUTES: Attributes = Attributes([
    &PE_OCCUPANCY.0.attr,
    &PE_HOLDERS.0.attr,
    &DEVICE_STATE.0.attr,
    &NPU_ID.0.attr,
    &PLATFORM_TYPE.0.attr,
    &DEVICE_TYPE.0.attr,
    &VERSION.0.attr,
    &BUSNAME.0.attr,
    &DEVICE_SN.0.attr,
    &DEVICE_PN.0.attr,
    &DEVICE_UUID.0.attr,
    &FW_VERSION.0.attr,
    &NPU_CLOCKS.0.attr,
    &NPU_GOVERNOR.0.attr,
    &HBM_BYTES.0.attr,
    &PE_COUNT.0.attr,
    &PEER_WINDOWS.0.attr,
    &ATU_STATE.0.attr,
    &FIRMWARE_SLOTS.0.attr,
    &BOOT_LAYOUT.0.attr,
    ptr::null(),
]);

/// The one group that carries every attribute.
static GROUP: Group = Group(bindings::attribute_group {
    name: ptr::null(),
    __bindgen_anon_1: bindings::attribute_group__bindgen_ty_1 { is_visible: None },
    is_bin_visible: None,
    bin_size: None,
    __bindgen_anon_2: bindings::attribute_group__bindgen_ty_2 {
        attrs_const: ATTRIBUTES.0.as_ptr(),
    },
    bin_attrs: BIN_ATTRIBUTES.0.as_ptr(),
});

/// The group list, terminated by null.
static GROUPS: Groups = Groups(UnsafeCell::new([&GROUP.0, ptr::null()]));

/// Whether each function's marker has been printed already.
static OCCUPANCY_MARKER: AtomicBool = AtomicBool::new(false);

/// Whether the holder-table marker has been printed already.
static HOLDERS_MARKER: AtomicBool = AtomicBool::new(false);

/// Whether the identifier marker has been printed already.
static IDENTIFIER_MARKER: AtomicBool = AtomicBool::new(false);

/// Whether the device-state marker has been printed already.
static STATE_MARKER: AtomicBool = AtomicBool::new(false);

/// Whether the claim marker has been printed already.
static CLAIM_MARKER: AtomicBool = AtomicBool::new(false);

/// Whether the release marker has been printed already.
static RELEASE_MARKER: AtomicBool = AtomicBool::new(false);

/// Whether one incarnation of one thread group still has a running thread.
///
/// `find_get_pid` answers a pid record while that number is allocated, and
/// `pid_task` with `PIDTYPE_PID` answers the task whose own pid is that
/// number, which is the thread group leader, while the RCU read section
/// stands. The number this reads is a thread group identifier taken from
/// `task_struct::tgid`, which is the initial namespace's number, and
/// `find_get_pid` looks in that same namespace. A number that answers no
/// record at all names a group the kernel has finished with.
///
/// The number alone answers for a holder only until the kernel gives it to a
/// new task, so `token` carries the moment the kernel started that leader and
/// the leader this finds answers for that holder only while it carries the
/// same moment. [`caller`] reads that moment from the same leader, so a claim
/// by any thread of the group carries the value this compares. A token of
/// [`UNIDENTIFIED`] names a holder recorded by number alone, which every task
/// of that number answers for.
///
/// What says the group is still running is `signal_struct::live`, the count
/// of its threads that have not yet entered `do_exit`, which every exiting
/// thread decrements and which reaches zero when the last of them leaves. The
/// leader's own `exit_state` says something narrower and answers this question
/// wrongly in both directions: a process whose leader called `pthread_exit`
/// while its other threads run leaves a leader in `EXIT_ZOMBIE` and a group
/// that is still working, and a group whose every thread has gone leaves the
/// leader in `EXIT_ZOMBIE` too until its parent waits on it. Only the count
/// tells those two apart, so only the count decides here, and `exit_state` is
/// read only for a task carrying no `signal` at all, which no live task is.
fn alive(process: u32, token: u64) -> bool {
    let Ok(number) = c_int::try_from(process) else {
        return false;
    };
    // SAFETY: the call takes a number and answers a pid record this call holds
    // a reference on, or null. The reference is returned below.
    let pid = unsafe { bindings::find_get_pid(number) };
    if pid.is_null() {
        return false;
    }
    // SAFETY: the section keeps live whatever task the record names, which is
    // what makes the pointer below safe to read.
    unsafe { bindings::rcu_read_lock() };
    let kind = bindings::pid_type_PIDTYPE_PID;
    // SAFETY: the record is one this call holds a reference on, and the read
    // section above stands until the unlock below.
    let task = unsafe { bindings::pid_task(pid, kind) };
    let living = if task.is_null() {
        false
    } else {
        // SAFETY: the RCU read section keeps this task record live, and
        // `start_boottime` and `signal` are plain fields inside it.
        let started = unsafe { (*task).start_boottime };
        // SAFETY: as above.
        let members = unsafe { (*task).signal };
        let running = if members.is_null() {
            // SAFETY: as above, with `exit_state` a plain word inside the
            // task record.
            unsafe { (*task).exit_state == 0 }
        } else {
            // SAFETY: the RCU read section keeps the task record live, and a
            // live task record keeps its `signal_struct` allocated, so this
            // addresses one `atomic_t` inside that record. The read is a
            // single volatile word, which is what `atomic_read` is.
            let counter = unsafe { &raw const (*members).live.counter };
            // SAFETY: as above.
            unsafe { ptr::read_volatile(counter) > 0 }
        };
        running && (token == UNIDENTIFIED || started == token)
    };
    // SAFETY: this call took the read section above.
    unsafe { bindings::rcu_read_unlock() };
    // SAFETY: this returns the reference `find_get_pid` took.
    unsafe { bindings::put_pid(pid) };
    living
}

/// Frees every element of one function whose holder has left and whose node
/// file is closed.
///
/// Nothing in the kernel calls a driver when a task dies, and a holder that
/// exits without releasing leaves its process standing in the table. This
/// walks the function's elements and frees each one whose thread group no
/// longer exists. Five calls run it first, and they are [`show_occupancy`],
/// [`show_holders`], [`store_holders`], [`claim_current`] and, through
/// [`sweep`], the node stream's open handler, so a dead holder stands only
/// until the next look: no reader ever sees an element held by a process that
/// has gone, and no claimant is refused by one.
///
/// An element `crate::node::held` names is left standing whatever its holder
/// did. That bit is a file that is still open: the node stream takes it in
/// its open handler and gives it back in its release handler, which the
/// kernel runs when the last descriptor for that file closes. A descriptor
/// the opening process passed to a child, or left to one, is one of those
/// descriptors, so the element stays held, `pe_occupancy` reads `1` for it
/// and `pe_holders` keeps its row, which is the answer the node stream is
/// already giving the next process that tries to open the node. One fact has
/// one record here because of this test: without it the table freed the row
/// at the next read while the node stream went on refusing every opener.
///
/// The release names the process the table records, so an element another
/// process claimed between the two calls is left to that process.
fn reap(chip: u32) {
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file, it takes no argument and reads no memory the caller
    // owns.
    let elements = unsafe { rngd_manage_elements() };
    let Ok(elements) = usize::try_from(elements) else {
        return;
    };
    let open = crate::node::held(chip);
    for element in 0..elements {
        if open & bit(element) != 0 {
            continue;
        }
        let mut token = 0u64;
        // SAFETY: as above, with two plain integers and a writable word on
        // this frame that no other thread reads or writes.
        let holder =
            unsafe { rngd_manage_holder_identity(chip, element, &raw mut token) };
        if holder <= 0 {
            continue;
        }
        let Ok(process) = u32::try_from(holder) else {
            continue;
        };
        if alive(process, token) {
            continue;
        }
        // SAFETY: as above.
        let answered =
            unsafe { rngd_manage_release_identified(chip, element, process, token) };
        if answered == 0 {
            pr_info!(
                "manage: npu{} element {} freed, holder {} left\n",
                chip,
                element,
                process
            );
            announce(&RELEASE_MARKER, "rngd_manage_release_identified");
        }
    }
}

/// Frees every element of one function whose holder has left, for the node
/// stream.
///
/// The node stream's open handler calls this before it admits an opener, and
/// that is the whole of this module's sweeping outside its own attributes.
/// The order is the point: a sweep taken after the admission would meet the
/// bit that admission has just set in the node stream's bitmap and would
/// leave standing the very row it was called to clear. `crate::node::
/// node_open` states the case that row comes from.
pub(crate) fn sweep(chip: u32) {
    reap(chip);
}

/// One request a writer makes of `pe_holders`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Request {
    /// Reserve this element for the writing process.
    Claim(usize),
    /// Free this element, which the writing process holds.
    Release(usize),
}

/// The request one written line carries, or none when it carries none.
///
/// A line is `claim <element>` or `release <element>`, with any run of
/// whitespace between the word and the number and any whitespace after it.
/// Nothing else is a request: a line this does not recognise changes nothing
/// and answers `-EINVAL`.
fn request(text: &[u8]) -> Option<Request> {
    if let Some(rest) = after(text, b"claim") {
        return number(rest).map(Request::Claim);
    }
    if let Some(rest) = after(text, b"release") {
        return number(rest).map(Request::Release);
    }
    None
}

/// The text after one word and the whitespace behind it.
fn after<'a>(text: &'a [u8], word: &[u8]) -> Option<&'a [u8]> {
    let mut rest = text.strip_prefix(word)?;
    let mut spaces = 0;
    while let Some((byte, tail)) = rest.split_first() {
        if !byte.is_ascii_whitespace() {
            break;
        }
        spaces += 1;
        rest = tail;
    }
    match spaces {
        0 => None,
        _ => Some(rest),
    }
}

/// The number one text carries, when it carries a number and nothing else.
fn number(text: &[u8]) -> Option<usize> {
    let mut value: usize = 0;
    let mut digits = 0;
    let mut index = 0;
    while let Some(byte) = text.get(index) {
        if !byte.is_ascii_digit() {
            break;
        }
        value = value.checked_mul(10)?;
        value = value.checked_add(usize::from(byte - b'0'))?;
        digits += 1;
        index += 1;
    }
    if digits == 0 {
        return None;
    }
    let rest = text.get(index..)?;
    match rest.iter().all(u8::is_ascii_whitespace) {
        true => Some(value),
        false => None,
    }
}

/// Prints one function's marker the first time that function works.
fn announce(printed: &AtomicBool, function: &str) {
    if !printed.swap(true, Ordering::AcqRel) {
        pr_info!("FUNCTION {} OK\n", function);
    }
}

/// The bytes a sysfs `show` may write, which is one page.
///
/// The page size is the one `wasm-direct-core` reports, carried across the
/// linker by the freestanding half.
fn page() -> usize {
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file, it takes no argument, answers a plain integer and reads
    // no memory the caller owns.
    unsafe { rngd_page_size() }
}

/// Whether one pointer carries an error rather than an address.
fn is_error<T>(pointer: *mut T) -> bool {
    pointer.is_null() || pointer.addr() >= usize::MAX - (MAX_ERRNO - 1)
}

/// The code one error pointer carries.
fn error_code<T>(pointer: *mut T) -> c_int {
    if pointer.is_null() {
        return NO_MEMORY;
    }
    let value = usize::MAX.wrapping_sub(pointer.addr()).wrapping_add(1);
    match i32::try_from(value) {
        Ok(code) => -code,
        Err(_) => NO_MEMORY,
    }
}

/// The function one management device carries: its driver data holds the
/// management index plus one, which [`attach`] wrote at creation.
fn chip_of(device: *mut bindings::device) -> Option<u32> {
    if device.is_null() {
        return None;
    }
    // SAFETY: sysfs hands a `show` or `store` a live device of this class.
    let data = unsafe { bindings::dev_get_drvdata(device) };
    let chip = u32::try_from(data.addr().checked_sub(1)?).ok()?;
    (MANAGED.get(chip)?.device.load(Ordering::Acquire) == device).then_some(chip)
}

/// The answer one `show` carries, as sysfs spells it.
fn answer(value: i32) -> isize {
    match isize::try_from(value) {
        Ok(value) => value,
        Err(_) => ABSENT_ANSWER,
    }
}

/// Renders one per-function attribute into the buffer sysfs supplied.
///
/// # Safety
///
/// `buffer` addresses one page of writable bytes, which is what sysfs hands a
/// `show`, and `render` writes no more than the capacity it is given.
unsafe fn show_chip(
    device: *mut bindings::device,
    buffer: *mut c_char,
    render: unsafe extern "C" fn(u32, *mut u8, usize) -> i32,
    printed: &AtomicBool,
    function: &str,
) -> isize {
    let Some(chip) = chip_of(device) else {
        return ABSENT_ANSWER;
    };
    if buffer.is_null() {
        return ABSENT_ANSWER;
    }
    // SAFETY: the caller states that `buffer` addresses one page of writable
    // bytes, and `render` writes no more than the capacity named here.
    let written = unsafe { render(chip, buffer.cast::<u8>(), page()) };
    if written >= 0 {
        announce(printed, function);
    }
    answer(written)
}

/// Renders one constant attribute into the buffer sysfs supplied.
///
/// # Safety
///
/// `buffer` addresses one page of writable bytes, which is what sysfs hands a
/// `show`, and `render` writes no more than the capacity it is given.
unsafe fn show_text(
    buffer: *mut c_char,
    render: unsafe extern "C" fn(*mut u8, usize) -> i32,
) -> isize {
    if buffer.is_null() {
        return ABSENT_ANSWER;
    }
    // SAFETY: the caller states that `buffer` addresses one page of writable
    // bytes, and `render` writes no more than the capacity named here.
    let written = unsafe { render(buffer.cast::<u8>(), page()) };
    answer(written)
}

/// Renders one device-record attribute into the page sysfs supplied.
///
/// # Safety
///
/// `buffer` addresses one page of writable bytes, which is what sysfs hands a
/// `show`.
unsafe fn show_record(
    device: *mut bindings::device,
    buffer: *mut c_char,
    render: fn(u32, &mut crate::record::Text<'_>) -> Result<(), i32>,
) -> isize {
    let Some(chip) = chip_of(device) else {
        return ABSENT_ANSWER;
    };
    if buffer.is_null() {
        return ABSENT_ANSWER;
    }
    // SAFETY: the caller states that `buffer` addresses one writable page.
    let bytes = unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), page()) };
    let mut text = crate::record::Text::new(bytes);
    match render(chip, &mut text) {
        Ok(()) => answer(i32::try_from(text.end()).unwrap_or(i32::MAX)),
        Err(code) => answer(code),
    }
}

/// Publishes `hbm_bytes`.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_hbm_bytes(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // SAFETY: the kernel states the buffer contract this call passes on.
    unsafe { show_record(device, buffer, crate::record::hbm_bytes) }
}

/// Publishes `pe_count`.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_pe_count(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // SAFETY: the kernel states the buffer contract this call passes on.
    unsafe { show_record(device, buffer, crate::record::pe_count) }
}

/// Publishes `peer_windows`.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_peer_windows(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // SAFETY: the kernel states the buffer contract this call passes on.
    unsafe { show_record(device, buffer, crate::record::peer_windows) }
}

/// Publishes `atu_state`.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_atu_state(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // SAFETY: the kernel states the buffer contract this call passes on.
    unsafe { show_record(device, buffer, crate::record::atu_state) }
}

/// Publishes `firmware_slots`.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_firmware_slots(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // SAFETY: the kernel states the buffer contract this call passes on.
    unsafe { show_record(device, buffer, crate::record::firmware_slots) }
}

/// Stores the `firmware_slots` line an image loader writes.
///
/// # Safety
///
/// The kernel calls this with a live device and `count` readable bytes at
/// `buffer`.
unsafe extern "C" fn store_firmware_slots(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *const c_char,
    count: usize,
) -> isize {
    let Some(chip) = chip_of(device) else {
        return ABSENT_ANSWER;
    };
    if buffer.is_null() {
        return ABSENT_ANSWER;
    }
    // SAFETY: the kernel states that `buffer` addresses `count` readable bytes.
    let text = unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), count) };
    match crate::record::store_firmware_slots(chip, text) {
        Ok(()) => isize::try_from(count).unwrap_or(ABSENT_ANSWER),
        Err(code) => answer(code),
    }
}

/// Publishes `boot_layout`.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_boot_layout(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // SAFETY: the kernel states the buffer contract this call passes on.
    unsafe { show_record(device, buffer, crate::native_boot::render_layout) }
}

/// Stores the `boot_layout` line an image loader writes.
///
/// # Safety
///
/// The kernel calls this with a live device and `count` readable bytes at
/// `buffer`.
unsafe extern "C" fn store_boot_layout(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *const c_char,
    count: usize,
) -> isize {
    let Some(chip) = chip_of(device) else {
        return ABSENT_ANSWER;
    };
    if buffer.is_null() {
        return ABSENT_ANSWER;
    }
    // SAFETY: the kernel states that `buffer` addresses `count` readable bytes.
    let text = unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), count) };
    match crate::native_boot::store_layout(chip, text) {
        Ok(()) => isize::try_from(count).unwrap_or(ABSENT_ANSWER),
        Err(code) => answer(code),
    }
}

/// Publishes `pe_occupancy`, after freeing every element whose holder left.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_occupancy(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    if let Some(chip) = chip_of(device) {
        reap(chip);
    }
    // SAFETY: the kernel states the buffer contract, which this call passes on
    // unchanged.
    unsafe {
        show_chip(
            device,
            buffer,
            rngd_manage_occupancy,
            &OCCUPANCY_MARKER,
            "rngd_manage_occupancy",
        )
    }
}

/// Publishes `pe_holders`, after freeing every element whose holder left.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_holders(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    if let Some(chip) = chip_of(device) {
        reap(chip);
    }
    // SAFETY: the kernel states the buffer contract, which this call passes on
    // unchanged.
    unsafe {
        show_chip(
            device,
            buffer,
            rngd_manage_holders,
            &HOLDERS_MARKER,
            "rngd_manage_holders",
        )
    }
}

/// Carries one request to the holder table, on behalf of the writing process.
///
/// The element and the verb come from the line the writer wrote. The process
/// and the command name come from `current`, so the row this produces names
/// the process that wrote and the name the kernel records for it, and a writer
/// cannot name another process or another name.
///
/// # Safety
///
/// The kernel calls this with a live device and `count` readable bytes at
/// `buffer`.
unsafe extern "C" fn store_holders(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *const c_char,
    count: usize,
) -> isize {
    let Some(chip) = chip_of(device) else {
        return ABSENT_ANSWER;
    };
    if buffer.is_null() {
        return ABSENT_ANSWER;
    }
    // SAFETY: the kernel states that `buffer` addresses `count` readable bytes
    // for the length of this call, and the null case answered above.
    let text =
        unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), count) };
    reap(chip);
    let answered = match request(text) {
        Some(Request::Claim(element)) => claim_current(chip, element),
        Some(Request::Release(element)) => release_current(chip, element),
        None => INVALID,
    };
    if answered < 0 {
        return answer(answered);
    }
    match isize::try_from(count) {
        Ok(count) => count,
        Err(_) => ABSENT_ANSWER,
    }
}

/// Publishes `npu_id`.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_identifier(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // SAFETY: the kernel states the buffer contract, which this call passes on
    // unchanged.
    unsafe {
        show_chip(
            device,
            buffer,
            rngd_manage_identifier,
            &IDENTIFIER_MARKER,
            "rngd_manage_identifier",
        )
    }
}

/// Publishes `device_state`.
///
/// A bound function answers from firmware's device-alive command. A synthetic
/// management function retains the freestanding health record.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_device_state(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    let Some(chip) = chip_of(device) else {
        return ABSENT_ANSWER;
    };
    if buffer.is_null() {
        return ABSENT_ANSWER;
    }
    let state = match crate::admin::exchange(chip, 108, &[]) {
        Ok(reply) if reply.count > 0 => i32::from(reply.data[0] != 1),
        Ok(_) => return answer(-5),
        Err(-19) => {
            // SAFETY: the freestanding helper owns synthetic health state.
            unsafe { rngd_manage_device_state(chip, 0) }
        }
        Err(code) => return answer(code),
    };
    if state < 0 {
        return answer(state);
    }
    let digit = match state {
        0 => b'0',
        _ => b'1',
    };
    // SAFETY: sysfs hands a `show` one page of writable bytes, and this writes
    // two of them.
    unsafe {
        *buffer = c_char::from_ne_bytes(digit.to_ne_bytes());
        *buffer.add(1) = NEWLINE;
    }
    announce(&STATE_MARKER, "rngd_manage_device_state");
    2
}

/// Copies the firmware's NUL-terminated response bytes to one sysfs line.
unsafe fn show_admin_text(
    device: *mut bindings::device,
    buffer: *mut c_char,
    command: u16,
    input: &[u32],
) -> isize {
    let Some(chip) = chip_of(device) else { return ABSENT_ANSWER };
    if buffer.is_null() { return ABSENT_ANSWER; }
    let reply = match crate::admin::exchange(chip, command, input) {
        Ok(reply) => reply,
        Err(code) => return answer(code),
    };
    let mut written = 0;
    for word in &reply.data[..reply.count] {
        for byte in word.to_le_bytes() {
            if byte == 0 {
                // SAFETY: a response has at most 116 bytes, within PAGE_SIZE.
                unsafe { *buffer.add(written) = NEWLINE };
                return (written + 1) as isize;
            }
            // SAFETY: as above.
            unsafe { *buffer.add(written) = byte as c_char };
            written += 1;
        }
    }
    if written == 0 { return answer(-5); }
    // SAFETY: at most 116 bytes precede this trailing newline.
    unsafe { *buffer.add(written) = NEWLINE };
    (written + 1) as isize
}

unsafe extern "C" fn show_device_sn(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // Mode 0 is MODE_DEVICE_SN in the firmware identifier command.
    unsafe { show_admin_text(device, buffer, 116, &[0]) }
}

unsafe extern "C" fn show_device_pn(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // Mode 1 is MODE_DEVICE_PN.
    unsafe { show_admin_text(device, buffer, 116, &[1]) }
}

unsafe extern "C" fn show_fw_version(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    unsafe { show_admin_text(device, buffer, 113, &[]) }
}

unsafe extern "C" fn show_device_uuid(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    let Some(chip) = chip_of(device) else { return ABSENT_ANSWER };
    if buffer.is_null() { return ABSENT_ANSWER; }
    let reply = match crate::admin::exchange(chip, 112, &[]) {
        Ok(reply) => reply,
        Err(code) => return answer(code),
    };
    if reply.count < 4 { return answer(-5); }
    let hex = b"0123456789ABCDEF";
    let mut written = 0;
    for index in 0..16 {
        if matches!(index, 4 | 6 | 8 | 10) {
            // SAFETY: UUID formatting writes 37 bytes within PAGE_SIZE.
            unsafe { *buffer.add(written) = b'-' as c_char };
            written += 1;
        }
        let byte = reply.data[index / 4].to_le_bytes()[index % 4];
        // SAFETY: as above.
        unsafe {
            *buffer.add(written) = hex[usize::from(byte >> 4)] as c_char;
            *buffer.add(written + 1) = hex[usize::from(byte & 15)] as c_char;
        }
        written += 2;
    }
    // SAFETY: written is exactly 36.
    unsafe { *buffer.add(written) = NEWLINE };
    37
}

/// Appends one unsigned decimal value and a newline to a sysfs buffer.
unsafe fn append_number(buffer: *mut c_char, position: &mut usize, number: u32) {
    let mut digits = [0u8; 10];
    let mut count = 0;
    let mut value = number;
    loop {
        digits[count] = b'0' + (value % 10) as u8;
        count += 1;
        value /= 10;
        if value == 0 { break; }
    }
    for digit in digits[..count].iter().rev() {
        // SAFETY: eight values of at most ten digits fit in one sysfs page.
        unsafe { *buffer.add(*position) = *digit as c_char };
        *position += 1;
    }
    // SAFETY: as above.
    unsafe { *buffer.add(*position) = NEWLINE };
    *position += 1;
}

unsafe extern "C" fn show_npu_clocks(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    let Some(chip) = chip_of(device) else { return ABSENT_ANSWER };
    if buffer.is_null() { return ABSENT_ANSWER; }
    // Two groups of four PE frequencies with a NoC word between them.
    const OFFSETS: [usize; 8] = [
        0x2f0, 0x2f4, 0x2f8, 0x2fc, 0x304, 0x308, 0x30c, 0x310,
    ];
    let mut written = 0;
    for offset in OFFSETS {
        let value = match crate::admin::memory_word(chip, offset) {
            Ok(value) => value,
            Err(code) => return answer(code),
        };
        let frequency = if (1_000_000..=2_000_000_000).contains(&value) {
            value
        } else {
            0
        };
        // SAFETY: eight values of at most ten digits fit in one sysfs page.
        unsafe { append_number(buffer, &mut written, frequency) };
    }
    written as isize
}

/// Renders eight PE governor names from management command 231.
unsafe extern "C" fn show_npu_governor(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    let Some(chip) = chip_of(device) else { return ABSENT_ANSWER };
    if buffer.is_null() { return ABSENT_ANSWER; }
    let mut written = 0;
    for cluster in 0..2u32 {
        for element in 0..4u32 {
            let reply = match crate::admin::exchange(chip, 231, &[cluster, element]) {
                Ok(reply) => reply,
                Err(code) => return answer(code),
            };
            if reply.count == 0 { return answer(-5); }
            let prefix = [b'p', b'e', b'0' + cluster as u8,
                b'0' + element as u8, b':', b' '];
            for byte in prefix {
                // SAFETY: eight rows of at most 23 bytes fit one sysfs page.
                unsafe { *buffer.add(written) = byte as c_char };
                written += 1;
            }
            let mut ended = false;
            for word in &reply.data[..reply.count.min(4)] {
                for byte in word.to_le_bytes() {
                    if byte == 0 { ended = true; break; }
                    // SAFETY: as above.
                    unsafe { *buffer.add(written) = byte as c_char };
                    written += 1;
                }
                if ended { break; }
            }
            // SAFETY: as above.
            unsafe { *buffer.add(written) = NEWLINE };
            written += 1;
        }
    }
    written as isize
}

/// Publishes `platform_type`.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_platform_type(
    _device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // SAFETY: the kernel states the buffer contract, which this call passes on
    // unchanged.
    unsafe { show_text(buffer, rngd_manage_platform_type) }
}

/// Publishes `device_type`.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_device_type(
    _device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // SAFETY: the kernel states the buffer contract, which this call passes on
    // unchanged.
    unsafe { show_text(buffer, rngd_manage_device_type) }
}

/// Publishes `version`.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_version(
    _device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    // SAFETY: the kernel states the buffer contract, which this call passes on
    // unchanged.
    unsafe { show_text(buffer, rngd_manage_version) }
}

/// Publishes `busname`, which is the name of the device behind this one.
///
/// A management device with no bus device behind it answers `-ENODEV`, which is
/// what a synthetic device answers.
///
/// # Safety
///
/// The kernel calls this with a live device and one page of writable bytes.
unsafe extern "C" fn show_busname(
    device: *mut bindings::device,
    _attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    if device.is_null() || buffer.is_null() {
        return ABSENT_ANSWER;
    }
    let Some(chip) = chip_of(device) else { return ABSENT_ANSWER };
    let Some(parent) = MANAGED.get(chip)
        .map(|slot| slot.parent.load(Ordering::Acquire)) else {
        return ABSENT_ANSWER;
    };
    if parent.is_null() {
        return ABSENT_ANSWER;
    }
    // SAFETY: a parent device outlives its child, so its name is readable here.
    let name = unsafe { (*parent).kobj.name };
    if name.is_null() {
        return ABSENT_ANSWER;
    }
    let limit = page();
    let mut written = 0;
    while written + 1 < limit {
        // SAFETY: a kobject name is a string the kernel terminates, and this
        // loop stops at that terminator.
        let byte = unsafe { *name.add(written) };
        if byte == 0 {
            break;
        }
        // SAFETY: sysfs hands a `show` `limit` writable bytes, and `written`
        // stays below that bound.
        unsafe { *buffer.add(written) = byte };
        written += 1;
    }
    if written + 1 < limit {
        // SAFETY: as above, with one byte of room checked.
        unsafe { *buffer.add(written) = NEWLINE };
        written += 1;
    }
    answer(i32::try_from(written).unwrap_or(ABSENT))
}

/// The process that called, the incarnation it is, and the command name it
/// runs under.
///
/// Every field here is read from one task: the thread group leader of the
/// task that called. `tgid` is the leader's own number, `start_boottime` is
/// the moment the kernel started the leader, and `comm` is the name the
/// leader runs under. The kernel gives no second task the same
/// `start_boottime`, so the number and that moment name one holder for as
/// long as that holder exists.
///
/// The leader is the task [`alive`] finds: that call takes the number this
/// one answers, and `find_get_pid` then `pid_task` with `PIDTYPE_PID` answer
/// the task whose own pid is that number, which is the leader. Reading the
/// token from the running task instead would give every claim made by a
/// thread that is not the leader a moment the leader never had, so the
/// liveness test would disagree with the claim forever and the next [`reap`]
/// would free the element of a process that is still running. The claim and
/// the liveness test name the same task because they read the same task.
///
/// `group_leader` is a pointer every live task carries to a record that
/// outlives it: the kernel leaves a thread group leader unreaped while any
/// thread of its group runs, so the record this reads is live for the length
/// of this call, which runs on one of that group's threads. A caller with no
/// leader to read is recorded by its number alone, which is [`UNIDENTIFIED`],
/// and the table answers that holder to every token.
fn caller() -> (u32, u64, [u8; 16]) {
    let mut command = [0u8; 16];
    // SAFETY: the helper answers the running task, which is the one this call
    // runs on, and that record is live for the length of this call.
    let task = unsafe { bindings::get_current() };
    if task.is_null() {
        return (0, UNIDENTIFIED, command);
    }
    // SAFETY: the running task's record is live for the length of this call,
    // and `group_leader` is a plain pointer inside it.
    let leader = unsafe { (*task).group_leader };
    if leader.is_null() {
        // SAFETY: as above, with `tgid` a plain word inside that record.
        let process = unsafe { (*task).tgid };
        return (u32::try_from(process).unwrap_or(0), UNIDENTIFIED, command);
    }
    // SAFETY: this call runs on a thread of the leader's group, so the kernel
    // holds that leader's record allocated for the length of this call, and
    // `tgid`, `start_boottime` and `comm` are plain fields inside it.
    let process = unsafe { (*leader).tgid };
    // SAFETY: as above.
    let token = unsafe { (*leader).start_boottime };
    for index in 0..command.len() {
        // SAFETY: `task_struct::comm` is sixteen bytes wide, and `index` stays
        // inside that width.
        let byte = unsafe { (*leader).comm[index] };
        command[index] = u8::from_ne_bytes(byte.to_ne_bytes());
    }
    (u32::try_from(process).unwrap_or(0), token, command)
}

/// Reserves one processing element for the calling process.
///
/// A processing-element character device calls this from its open handler,
/// which is where the vendor driver reserves an element: `npu_pe_ncdev_open`
/// refuses a second opener of any element its node covers. The answer is zero,
/// or a negative code the open handler answers to userspace unchanged.
pub(crate) fn claim_current(chip: u32, element: usize) -> c_int {
    reap(chip);
    let (process, token, command) = caller();
    // SAFETY: `command` addresses sixteen readable bytes on this frame, which
    // no other thread writes while this call runs.
    let answered = unsafe {
        rngd_manage_claim_identified(
            chip,
            element,
            process,
            token,
            command.as_ptr(),
            command.len(),
        )
    };
    if answered == 0 {
        announce(&CLAIM_MARKER, "rngd_manage_claim_identified");
    }
    answered
}

/// The bit one element occupies in a node's bitmap.
///
/// An element the bitmap has no room for occupies no bit, which is zero, so a
/// test against it names that element unclaimed and a bitmap never claims an
/// element it cannot name.
fn bit(element: usize) -> u32 {
    u32::try_from(element)
        .ok()
        .and_then(|index| 1u32.checked_shl(index))
        .unwrap_or(0)
}

/// The elements the holder table carries, or none when it answers no count.
fn width() -> Option<usize> {
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file, it takes no argument and reads no memory the caller
    // owns.
    let elements = unsafe { rngd_manage_elements() };
    usize::try_from(elements).ok()
}

/// The bitmap naming every element the holder table carries.
fn mask(width: usize) -> Option<u32> {
    let width = u32::try_from(width).ok()?;
    Some(match 1u32.checked_shl(width) {
        Some(above) => above - 1,
        None => u32::MAX,
    })
}

/// Frees the elements a refused claim had already taken.
fn unclaim(chip: u32, taken: u32, width: usize, process: u32, token: u64) {
    for element in 0..width {
        if taken & bit(element) == 0 {
            continue;
        }
        // SAFETY: the symbol is defined by the relocatable object kbuild links
        // beside this file, and it takes and answers plain integers.
        let answered = unsafe {
            rngd_manage_release_identified(chip, element, process, token)
        };
        if answered == 0 {
            announce(&RELEASE_MARKER, "rngd_manage_release_identified");
        }
    }
}

/// Reserves every processing element one node covers for the calling process,
/// all of them or none.
///
/// This is the claim the open handler of a processing-element character device
/// takes, and its answer is the answer that open gives userspace. The vendor
/// takes one lock for the whole of it: `npu_pe_ncdev_open` calls
/// `mutex_lock(&mctrl->pe_data_lock)` at `npu_pe_ncdev.c:204`, walks the
/// node's bitmap with `for_each_set_bit(pe_id, &ncdev->pe_ids,
/// mctrl->fn_conf->pe_num)` at `:205`, unlocks at `:207` and answers
/// `PE(%u) already in use` at `:208` when any covered element carries an
/// `ncdev_in_use` already, and otherwise walks the same bitmap again at `:212`
/// to mark every one of them before unlocking at `:215`. `pe_occupancy_show`
/// at `npu_mgmt_ncdev.c:824` renders that same field, one line per element,
/// which is why an open that claims nothing leaves an occupancy of zeros.
///
/// `covered` is the node's bitmap, bit `n` naming element `n`. This table has
/// no lock to take: each element is claimed on its own, in ascending order,
/// and a claim any one of them refuses frees the ones this call already took
/// before it answers that refusal, so a refused open leaves the table as it
/// found it. What the vendor's one lock buys beyond that is the order two
/// claimants of overlapping nodes see, and the node stream already settles
/// that: its own element bitmap admits one opener of any covered element, so
/// the only other claimant this call can meet is a writer of `pe_holders`.
///
/// A bitmap naming no element at all, or one naming an element this table does
/// not carry, is refused whole with `-EINVAL`: an open that claimed nothing
/// must not answer as one that claimed everything it covers.
///
/// The holder this records is the process that opened the node, and both
/// records answer a descriptor passed to another process the same way. The
/// node stream's own bitmap follows the open file description, so it keeps
/// refusing a second opener while any process holds a descriptor for it, and
/// [`reap`] leaves every element that bitmap carries alone, so the row this
/// takes stands for exactly as long as that refusal does. `pe_holders` names
/// a process and so it answers for one, which is what `furiosa-smi ps` reads
/// it as: the name on the row is the process that opened the node, and the
/// row lasts as long as the file that process opened.
///
/// [`reap`] does not run here. The node stream takes its sweep through
/// [`sweep`] before it admits the opener, because a sweep taken after that
/// admission would meet the bit this very open has just set.
pub(crate) fn claim_node(chip: u32, covered: u32) -> c_int {
    let Some(width) = width() else {
        return ABSENT;
    };
    let Some(carried) = mask(width) else {
        return ABSENT;
    };
    if covered == 0 || covered & !carried != 0 {
        return INVALID;
    }
    let (process, token, command) = caller();
    let mut taken = 0u32;
    for element in 0..width {
        if covered & bit(element) == 0 {
            continue;
        }
        // SAFETY: `command` addresses sixteen readable bytes on this frame,
        // which no other thread writes while this call runs.
        let answered = unsafe {
            rngd_manage_claim_identified(
                chip,
                element,
                process,
                token,
                command.as_ptr(),
                command.len(),
            )
        };
        if answered != 0 {
            unclaim(chip, taken, width, process, token);
            return answered;
        }
        taken |= bit(element);
        announce(&CLAIM_MARKER, "rngd_manage_claim_identified");
    }
    0
}

/// Frees every processing element one node covers, whoever holds them.
///
/// This is the release handler's half of [`claim_node`], and it names no
/// process for the same reason [`release_element`] names none: the kernel runs
/// a release handler from `__fput`, which may run on a worker rather than on
/// the holder. The vendor clears the same field from the same handler,
/// `npu_pe_ncdev_release` walking the node's bitmap under
/// `mctrl->pe_data_lock` at `npu_pe_ncdev.c:320` through `:328`, which is what
/// frees an element whose holder was killed without closing.
///
/// Every covered element is freed whatever the ones before it answered, and
/// the answer is the first refusal any of them gave, so one element the table
/// does not carry never leaves a second one held. An element [`reap`] has
/// already freed answers zero here, because a free element has no holder to
/// name and that is not a refusal.
pub(crate) fn release_node(chip: u32, covered: u32) -> c_int {
    let Some(width) = width() else {
        return ABSENT;
    };
    let mut refused = 0;
    for element in 0..width {
        if covered & bit(element) == 0 {
            continue;
        }
        let answered = release_element(chip, element);
        if answered != 0 && refused == 0 {
            refused = answered;
        }
    }
    refused
}

/// Frees one processing element, whoever holds it.
///
/// A processing-element character device calls this from its release handler.
/// The file that holds the element is the file being released, so the element
/// is freed without naming a process: the kernel runs a release handler from
/// `__fput`, which may run on a worker rather than on the holder, and an answer
/// that depended on `current` would be wrong there.
pub(crate) fn release_element(chip: u32, element: usize) -> c_int {
    let mut token = 0u64;
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file, it takes plain integers and one writable word on this
    // frame that no other thread reads or writes.
    let holder =
        unsafe { rngd_manage_holder_identity(chip, element, &raw mut token) };
    if holder <= 0 {
        return match i32::try_from(holder) {
            Ok(code) => code,
            Err(_) => ABSENT,
        };
    }
    let process = match u32::try_from(holder) {
        Ok(process) => process,
        Err(_) => return ABSENT,
    };
    // SAFETY: as above.
    let answered =
        unsafe { rngd_manage_release_identified(chip, element, process, token) };
    if answered == 0 {
        announce(&RELEASE_MARKER, "rngd_manage_release_identified");
    }
    answered
}

/// Frees one processing element the calling process holds.
///
/// This is the release a holder asks for, which is the ordinary end of a
/// claim. The release a holder never asks for is [`reap`], and the release a
/// character device's release handler asks for is [`release_element`].
///
/// An element the node stream holds is refused here with `-EBUSY`. That
/// element is held by an open file and not by a claim this table took on its
/// own, and the file's own release frees it. A writer allowed to take the row
/// out from under the file would leave `pe_occupancy` reading free while
/// every opener of the node was still refused, which is the one disagreement
/// this driver does not keep.
pub(crate) fn release_current(chip: u32, element: usize) -> c_int {
    if crate::node::held(chip) & bit(element) != 0 {
        return PRESENT;
    }
    let (process, token, _) = caller();
    if process == 0 {
        return ABSENT;
    }
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file, it takes and answers plain integers and reads no memory
    // the caller owns.
    let answered =
        unsafe { rngd_manage_release_identified(chip, element, process, token) };
    if answered == 0 {
        announce(&RELEASE_MARKER, "rngd_manage_release_identified");
    }
    answered
}

/// Frees every element one process holds, across every function.
///
/// A management node calls this when a process that opened it exits.
pub(crate) fn release_process(process: u32) -> c_int {
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file, it takes and answers plain integers and reads no memory
    // the caller owns.
    unsafe { rngd_manage_release_everywhere(process) }
}

/// Registers the management class, once.
///
/// [`report`] calls this as the module loads and [`attach`] calls it again for
/// the first function, and the second call answers the class the first
/// registered: the name is asked of the kernel once.
///
/// One name carries this class, and a kernel carries one class of a name. This
/// module asks for `rngd_mgmt` from here and from nowhere else: the node
/// stream reuses this class and separately registers `rngd_pdma`.
///
/// A registration that answers `-EEXIST` therefore says that a driver outside
/// this module holds `rngd_mgmt` already, such as the vendor driver on the
/// same guest, and that this stream publishes no attribute at all while it
/// does: the device a reader opens is the other registrar's, and it carries
/// the other registrar's files. The refusal names that here, where a reader of
/// the log meets it, rather than leaving a bare code beside an attach.
pub(crate) fn class() -> Result<*mut bindings::class, c_int> {
    let existing = CLASS.load(Ordering::Acquire);
    if !existing.is_null() {
        return Ok(existing);
    }
    let refused = CLASS_CODE.load(Ordering::Acquire);
    if refused != 0 {
        return Err(refused);
    }
    // SAFETY: the name is a string this module owns and terminates, and the
    // call answers a class or an error pointer.
    let created = unsafe { bindings::class_create(CLASS_NAME.as_ptr().cast()) };
    if is_error(created) {
        let code = error_code(created);
        CLASS_CODE.store(code, Ordering::Release);
        if code == PRESENT_CLASS {
            pr_err!(
                "manage: the class rngd_mgmt is registered by another \
                 driver, so this stream publishes no attribute\n"
            );
        }
        return Err(code);
    }
    match CLASS.compare_exchange(
        ptr::null_mut(),
        created,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Ok(created),
        Err(other) => {
            // SAFETY: this call created the class it destroys here, and no
            // device was ever added to it.
            unsafe { bindings::class_destroy(created) };
            Ok(other)
        }
    }
}

/// Creates the management device of one function.
///
/// `parent` is the device the function is behind, or null when no device is.
/// The device number is zero, so the device publishes sysfs and no node.
pub(crate) fn attach(chip: u32, parent: *mut bindings::device) -> c_int {
    let Ok(slot) = MANAGED.ensure(chip) else {
        return ABSENT;
    };
    let Some(data) = usize::try_from(chip).ok().and_then(|chip| chip.checked_add(1)) else {
        return ABSENT;
    };
    if !slot.device.load(Ordering::Acquire).is_null() {
        return PRESENT;
    }
    let class = match class() {
        Ok(class) => class,
        Err(code) => return code,
    };
    let devt = crate::node::management_devt(chip);
    if devt == 0 {
        return ABSENT;
    }
    let mut name = [0u8; NAME_BYTES];
    // SAFETY: `name` addresses `NAME_BYTES` writable bytes on this frame, and
    // one byte is held back for the terminator.
    let written = unsafe {
        rngd_manage_device_name(chip, name.as_mut_ptr(), NAME_BYTES - 1)
    };
    if written <= 0 {
        return ABSENT;
    }
    slot.parent.store(parent, Ordering::Release);
    let created = {
        // SAFETY: the class is one this module registered, the name is a string
        // this module owns and terminates, and the group list outlives every
        // device created from it.
        unsafe {
            bindings::device_create_with_groups(
                class,
                ptr::null_mut(),
                devt,
                ptr::without_provenance_mut(data),
                GROUPS.0.get().cast::<*const bindings::attribute_group>(),
                NAME_FORMAT.as_ptr().cast(),
                name.as_ptr(),
            )
        }
    };
    if is_error(created) {
        slot.parent.store(ptr::null_mut(), Ordering::Release);
        return error_code(created);
    }
    slot.device.store(created, Ordering::Release);
    health(chip, parent);
    0
}

/// How many attributes one management device publishes.
///
/// It is counted from [`ATTRIBUTES`], the list the kernel is handed, up to
/// the terminator that ends it, rather than remembered as a number beside it.
/// A listing of the device's directory answers more than this, because sysfs
/// adds attributes of its own to every device, and the two are different
/// statements about the same device.
fn published() -> usize {
    ATTRIBUTES
        .0
        .iter()
        .take_while(|entry| !entry.is_null())
        .count()
}

/// Prints what one management device answers for `device_state`, what
/// established that answer, and how many attributes it publishes.
///
/// The number is read from the same call the attribute's `show` makes, and
/// the reason beside it is the record's own rendering, so a reader of the log
/// sees the digit the attribute publishes and the reading it stands on at
/// once. `function=` names what is behind the device, because a device with
/// no function behind it is the one case where nothing can read a doorbell
/// window at all.
fn health(chip: u32, parent: *mut bindings::device) {
    // SAFETY: the symbols are defined by the relocatable object kbuild links
    // beside this file, they take and answer plain integers, and they read no
    // memory the caller owns.
    let state = unsafe { rngd_manage_device_state(chip, 0) };
    let mut source = [0u8; 64];
    // SAFETY: the symbol is defined by the same object, and `source`
    // addresses sixty-four writable bytes on this frame that no other thread
    // reads or writes while this call runs.
    let written = unsafe {
        rngd_manage_health_source(chip, source.as_mut_ptr(), source.len())
    };
    let behind = match parent.is_null() {
        true => "none",
        false => "bound",
    };
    pr_info!(
        "manage: npu{}mgmt device_state={} health={} function={} \
         attributes={}\n",
        chip,
        state,
        compact(&mut source, written),
        behind,
        published()
    );
}

/// Removes the management device of one function.
///
/// The health reading goes with the device. What established a function's
/// health is a reading of a doorbell window that a caller mapped, and a
/// function whose device is removed has no such caller left, so the record is
/// forgotten here rather than left to outlive what read it. The next reader
/// of a function that attaches again is then told `unestablished` until
/// something reads that function's window, which is what
/// `rngd_manage_forget_health` exists for.
pub(crate) fn detach(chip: u32) {
    let Some(slot) = MANAGED.get(chip) else {
        return;
    };
    let device = slot.device.swap(ptr::null_mut(), Ordering::AcqRel);
    if device.is_null() {
        return;
    }
    // SAFETY: this module created the device it removes here, and the swap
    // above makes this the only call that can remove it.
    unsafe { bindings::device_unregister(device) };
    slot.parent.store(ptr::null_mut(), Ordering::Release);
    crate::record::forget(chip);
    crate::native_boot::forget(chip);
    crate::capture::disarm(chip);
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file, it takes and answers plain integers and reads no
    // memory the caller owns.
    let forgotten = unsafe { rngd_manage_forget_health(chip) };
    pr_info!(
        "manage: npu{}mgmt removed, health forgotten={}\n",
        chip,
        forgotten
    );
}

/// Removes every management device and the class behind them.
///
/// The module root calls this from `teardown`, which `Drop for FuriosaRngd`
/// runs, at `main.rs:121`. It is the whole release this stream owes: after it
/// returns, no device carries a `show` inside this module's text and no class
/// carries [`CLASS_NAME`], which is what the module loader needs to be true
/// before it frees this module's memory.
///
/// It runs on the module's own exit path, which the loader takes after
/// `rmmod` answers, so nothing here asks the kernel to keep this module
/// loaded. A `show` that was running when `device_unregister` began keeps
/// running to its end: kernfs drains the active readers of a node before the
/// removal returns.
///
/// Calling it twice is calling it once: every swap below takes its pointer out
/// before it uses it, so the second call finds null and touches the kernel not
/// at all.
/// Removes every management device.
pub(crate) fn detach_all() {
    MANAGED.each(|chip, _| detach(chip));
}

pub(crate) fn stop() {
    detach_all();
    let class = CLASS.swap(ptr::null_mut(), Ordering::AcqRel);
    if !class.is_null() {
        // SAFETY: this module registered the class it destroys here, and every
        // device it carried was removed above.
        unsafe { bindings::class_destroy(class) };
    }
    crate::record::stop();
    // SAFETY: every management device left above.
    unsafe { MANAGED.release() };
}

/// The [`ELEMENTS`] flags one `pe_occupancy` rendering carries, or none.
///
/// `pe_occupancy` is eight fields separated by newlines and not one token, so
/// a reader that takes one line reads an idle function out of a function
/// holding seven elements. Every reader of that attribute inside this file
/// goes through here, which takes all eight or nothing: the freestanding half
/// answers the count it took, and a count that is not [`ELEMENTS`] is no
/// reading at all.
fn occupancy_flags(rendering: &[u8], written: i32) -> Option<[u8; ELEMENTS]> {
    let mut flags = [0u8; ELEMENTS];
    let length = usize::try_from(written).ok()?;
    if length > rendering.len() {
        return None;
    }
    // SAFETY: the symbol is defined by the relocatable object kbuild links
    // beside this file. `rendering` addresses `length` readable bytes on the
    // caller's frame, checked above, and `flags` addresses `ELEMENTS`
    // writable bytes on this frame, and no other thread touches either.
    let taken = unsafe {
        rngd_manage_occupancy_fields(
            rendering.as_ptr(),
            written,
            flags.as_mut_ptr(),
        )
    };
    match usize::try_from(taken) {
        Ok(count) if count == ELEMENTS => Some(flags),
        _ => None,
    }
}

/// One `pe_occupancy` rendering as a single line, taken whole.
///
/// The rendering is taken through [`occupancy_flags`] before any of it is
/// printed, so the text this answers is either all [`ELEMENTS`] fields or the
/// word that says there was no reading. A log line carrying the first field
/// of the attribute would read as the whole attribute, which is the reading
/// this refuses to produce.
fn compact_occupancy(buffer: &mut [u8], written: i32) -> &str {
    let whole = occupancy_flags(buffer, written).is_some();
    if !whole {
        return "refused";
    }
    compact(buffer, written)
}

/// One rendering as a single line, with each newline spelled as a comma.
///
/// A rendering may carry one line per element, and a log line carries one
/// line, so the newlines become commas before the rendering reaches the log. A
/// rendering that carries no newline at all, which is what the health source
/// answers, reaches the log unchanged.
fn compact(buffer: &mut [u8], written: i32) -> &str {
    let Ok(written) = usize::try_from(written) else {
        return "refused";
    };
    let Some(bytes) = buffer.get_mut(..written) else {
        return "refused";
    };
    let mut length = bytes.len();
    while length > 0 && bytes.get(length - 1) == Some(&b'\n') {
        length -= 1;
    }
    for byte in bytes.iter_mut() {
        if *byte == b'\n' {
            *byte = b',';
        }
    }
    match bytes.get(..length) {
        Some(bytes) => match core::str::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => "unreadable",
        },
        None => "refused",
    }
}

/// Reports what the freestanding half answers for this stream.
pub(crate) fn report() {
    // SAFETY: the symbols are defined by the relocatable object kbuild links
    // beside this file, they take and answer plain integers, and they read no
    // memory the caller owns.
    let elements = unsafe { rngd_manage_elements() };
    // SAFETY: as above.
    let functions = unsafe { rngd_manage_functions() };
    // SAFETY: as above.
    let state = unsafe { rngd_manage_device_state(0, 0) };
    let mut health = [0u8; 64];
    // SAFETY: as above, with a buffer addressing sixty-four writable bytes on
    // this frame that no other thread reads or writes while this call runs.
    let written = unsafe {
        rngd_manage_health_source(0, health.as_mut_ptr(), health.len())
    };
    let source = compact(&mut health, written);
    let mut rendering = [0u8; OCCUPANCY_BYTES];
    // SAFETY: as above, with a buffer addressing `OCCUPANCY_BYTES` writable
    // bytes on this frame that no other thread reads or writes.
    let rendered = unsafe {
        rngd_manage_occupancy(0, rendering.as_mut_ptr(), rendering.len())
    };
    let fields = match occupancy_flags(&rendering, rendered) {
        Some(_) => i32::try_from(ELEMENTS).unwrap_or(MALFORMED),
        None => MALFORMED,
    };
    pr_info!(
        "manage: elements={} functions={} device_state={} health={} \
         occupancy_fields={}\n",
        elements,
        functions,
        state,
        source,
        fields
    );
    // The class stands from the load, as `npu_mgmt_module_init:1132` stands
    // the vendor's, so `/sys/class/rngd_mgmt` is a directory a reader can
    // enumerate from the moment the module is in, empty while no function has
    // attached. [`stop`] destroys it.
    if let Err(code) = class() {
        pr_err!("manage: the class rngd_mgmt was refused: {}\n", code);
    }
    // SAFETY: the kernel wrote this number while the module loaded, before this
    // call, and nothing writes it again.
    let synthetic = unsafe { *SYNTHETIC.0.get() };
    if synthetic == 0 {
        pr_info!("manage: no management device, functions=0\n");
        return;
    }
    let mut attached = 0;
    for chip in 0..synthetic {
        let answered = attach(chip, ptr::null_mut());
        pr_info!("manage: attach npu{}mgmt={}\n", chip, answered);
        if answered == 0 {
            attached += 1;
        }
    }
    pr_info!(
        "manage: {} of {} management devices attached\n",
        attached,
        synthetic
    );
}
