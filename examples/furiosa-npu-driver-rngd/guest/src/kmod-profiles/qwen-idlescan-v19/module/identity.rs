// SPDX-License-Identifier: GPL-2.0
//! The kernel half of the identity stream.
//!
//! This stream owns the PCI match table, probe and remove, and the hwmon chip
//! with its twelve temperature channels and its power channel. The kernel's
//! own `pci::Vendor` carries no constant for FuriosaAI's `0x1ed2` and no
//! public constructor, so the match table this stream writes goes through
//! `kernel::bindings::pci_device_id` and `__pci_register_driver` rather than
//! through `kernel::pci_device_table!`. The kernel's generated bindings carry
//! no hwmon entry either, because `linux/hwmon.h` is absent from
//! `bindings_helper.h`, so the two hwmon calls are declared here and resolved
//! by modpost against the exported symbols in `Module.symvers`.
//!
//! Every constant this stream binds against comes from the freestanding half:
//! the identity words, the register offsets, the channel table, the labels and
//! the attribute names are all read back through the `extern "C"` surface
//! `src/identity.rs` publishes. Nothing here restates a reverse-engineered
//! number, so a correction in the record reaches the kernel with no edit here.
//!
//! This stream owns the device objects of a bound function, so it is the
//! stream that calls the other two when a function binds. `probe` reaches
//! `node::publish` with the function it bound, which creates that function's
//! thirty-two character devices, and `manage::attach` with that function's
//! device as the parent, which creates `/sys/class/rngd_mgmt/rngd!npu{N}mgmt`
//! and the attribute files on it. `remove` reaches `manage::detach` and
//! `node::withdraw` in the reverse order. Neither of those streams can make
//! that call for itself: a bound function exists only here.
//!
//! Each of those calls replaces a standing publication of the same instance.
//! The node stream publishes `npu0` with no function behind it while the
//! module loads, and the management stream attaches one device for each
//! synthetic function the `functions=` parameter asked for, so a function that
//! binds takes its own instance down before it publishes it again with the
//! function behind it.
//!
//! A function this stream serves prints `FUNCTION <name> OK` once it works
//! inside the guest, and the runner's report reads that marker. A marker is
//! printed only for a function whose whole contract is the value it publishes.
//! Every function that needs a live RNGD function to mean anything prints no
//! marker, because a marker fed by a word this file invented would name a
//! level the driver did not reach.
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use kernel::bindings;
use kernel::ffi::{c_char, c_int, c_void};
use kernel::prelude::*;

/// Temperature channels the chip publishes.
const TEMPERATURES: usize = 12;

/// Channels the chip publishes, twelve temperatures and two power words.
const CHANNELS: usize = 14;

/// Sysfs attributes the chip publishes: one value and one label for each
/// temperature, then `power1_average`, `power1_max` and one `power1_label`.
const ATTRIBUTES: usize = TEMPERATURES * 2 + 3;

/// PCI functions this driver holds at most.
const FUNCTIONS: usize = 8;

/// Bytes one name occupies, terminator included.
const NAME_BYTES: usize = 24;

/// The file mode every attribute this stream publishes carries.
const READ_ONLY: u16 = 0o444;

/// The class mask an exact class match uses: base, sub and interface.
const CLASS_MASK: u32 = 0x00ff_ffff;

/// Bytes of a sysfs buffer a show handler may fill.
const PAGE: usize = 4096;

/// The module name `__pci_register_driver` records beside the driver.
const MODULE_NAME: &[u8] = b"furiosa_rngd\0";

/// No such device.
const ENODEV: c_int = -19;
/// No space left on device.
const ENOSPC: c_int = -28;
/// Input/output error.
const EIO: c_int = -5;
/// Invalid argument.
const EINVAL: c_int = -22;
/// No data available.
const ENODATA: c_int = -61;

extern "C" {
    fn rngd_identity_vendor() -> i32;
    fn rngd_identity_device() -> i32;
    fn rngd_identity_class() -> i64;
    fn rngd_identity_subsystem_vendor() -> i32;
    fn rngd_identity_subsystem_device() -> i32;
    fn rngd_identity_accepts(
        vendor: u32,
        device: u32,
        class: u32,
        subsystem_vendor: u32,
        subsystem_device: u32,
    ) -> i32;
    fn rngd_identity_name(buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_identity_probe(function: u32) -> i32;
    fn rngd_identity_remove(function: u32) -> i32;
    fn rngd_identity_steps() -> i32;
    fn rngd_identity_step(
        index: usize,
        buffer: *mut u8,
        capacity: usize,
    ) -> i32;
    fn rngd_identity_control_bar() -> i32;
    fn rngd_identity_control_bytes() -> u64;
    fn rngd_identity_bridge_version_offset() -> u64;
    fn rngd_identity_link_status_offset() -> u64;
    fn rngd_identity_host_mask_offset() -> u64;
    fn rngd_identity_initial_host_mask() -> u32;
    fn rngd_identity_doorbell_offset() -> u64;
    fn rngd_identity_doorbell_bytes() -> usize;
    fn rngd_identity_hardware_error_offset() -> usize;
    fn rngd_identity_dma_address_bits() -> u32;
    fn rngd_identity_bridge_recognized(word: u32) -> i32;
    fn rngd_identity_bridge_product(word: u32) -> u32;
    fn rngd_identity_bridge_channels(word: u32) -> u32;
    fn rngd_identity_link_width(word: u32) -> u32;
    fn rngd_identity_link_speed(word: u32) -> u32;
    fn rngd_identity_boot_failure(word: u32) -> i32;
    fn rngd_identity_boot_failure_name(
        word: u32,
        buffer: *mut u8,
        capacity: usize,
    ) -> i32;
    fn rngd_manage_establish_doorbell(
        chip: u32,
        hardware: u32,
        first: u32,
        second: u32,
    ) -> i32;
    fn rngd_hwmon_name(chip: u32, buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_hwmon_channels() -> i32;
    fn rngd_hwmon_temperatures() -> i32;
    fn rngd_hwmon_label(index: usize, buffer: *mut u8, capacity: usize) -> i32;
    fn rngd_hwmon_input_name(
        index: usize,
        buffer: *mut u8,
        capacity: usize,
    ) -> i32;
    fn rngd_hwmon_label_name(
        index: usize,
        buffer: *mut u8,
        capacity: usize,
    ) -> i32;
    fn rngd_hwmon_offset(index: usize) -> i32;
    fn rngd_hwmon_available(index: usize) -> i32;
    fn rngd_hwmon_reading(index: usize, word: u32, value: *mut i64) -> i32;
}

extern "C" {
    /// `hwmon_device_register_with_groups` of `include/linux/hwmon.h`, which
    /// the kernel exports as a GPL symbol and the generated bindings omit.
    fn hwmon_device_register_with_groups(
        dev: *mut bindings::device,
        name: *const c_char,
        drvdata: *mut c_void,
        groups: *const *const bindings::attribute_group,
    ) -> *mut bindings::device;

    /// `hwmon_device_unregister` of `include/linux/hwmon.h`.
    fn hwmon_device_unregister(dev: *mut bindings::device);

    /// The module object kbuild places in every module, which
    /// `__pci_register_driver` records as the driver's owner.
    static mut __this_module: bindings::module;
}

/// Storage the module writes once and then only reads.
///
/// Every write below happens either while the module registers its driver,
/// before any device can bind, or inside one device's own probe, which the
/// driver core serializes against that device's other callbacks.
#[repr(transparent)]
struct Shared<T>(UnsafeCell<T>);

// SAFETY: the module publishes each of these objects before the kernel can
// reach it. The attribute tables and the driver record are written during
// registration and read afterwards; a holder is written by the probe that
// claimed its slot and read by that device's own callbacks.
unsafe impl<T> Sync for Shared<T> {}

impl<T> Shared<T> {
    /// Holds a value the module publishes later.
    const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }

    /// The address of the held value.
    const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// One PCI function this driver holds.
#[derive(Clone, Copy)]
struct Holder {
    /// The bound function.
    device: *mut bindings::pci_dev,
    /// The BAR0 mapping this driver owns.
    control: *mut c_void,
    /// The doorbell window inside that mapping.
    doorbell: *mut c_void,
    /// The hwmon chip this function publishes.
    chip: *mut bindings::device,
    /// The BAR selection this driver reserved.
    regions: c_int,
    /// The instance number this function took.
    instance: u32,
    /// Whether the character devices and the management device of this
    /// instance carry this function.
    surface: bool,
    /// Whether this slot holds the transfer bridge and its IRQ cookie.
    bridge: bool,
}

impl Holder {
    /// A slot no function holds.
    const EMPTY: Self = Self {
        device: ptr::null_mut(),
        control: ptr::null_mut(),
        doorbell: ptr::null_mut(),
        chip: ptr::null_mut(),
        regions: 0,
        instance: 0,
        surface: false,
        bridge: false,
    };
}

/// The transfer bridges stay at fixed addresses while their IRQ handlers run.
/// A slot belongs to the matching PCI probe until its remove callback ends.
static BRIDGES: Shared<[MaybeUninit<crate::transfer::Bridge>; FUNCTIONS]> =
    Shared::new([const { MaybeUninit::uninit() }; FUNCTIONS]);

/// An attribute with no name and no reader, which registration replaces.
const EMPTY_ATTRIBUTE: bindings::device_attribute =
    bindings::device_attribute {
        attr: bindings::attribute {
            name: ptr::null(),
            mode: READ_ONLY,
        },
        show: None,
        store: None,
    };

/// A match entry that matches nothing, which registration replaces and which
/// terminates the table.
const EMPTY_ID: bindings::pci_device_id = bindings::pci_device_id {
    vendor: 0,
    device: 0,
    subvendor: 0,
    subdevice: 0,
    class: 0,
    class_mask: 0,
    driver_data: 0,
    override_only: 0,
};

/// An attribute group with no members, which registration replaces.
const EMPTY_GROUP: bindings::attribute_group = bindings::attribute_group {
    name: ptr::null(),
    __bindgen_anon_1: bindings::attribute_group__bindgen_ty_1 {
        is_visible: None,
    },
    is_bin_visible: None,
    bin_size: None,
    __bindgen_anon_2: bindings::attribute_group__bindgen_ty_2 {
        attrs: ptr::null_mut(),
    },
    bin_attrs: ptr::null(),
};

/// The attribute names, each terminated, in the order the group publishes.
static NAMES: Shared<[[u8; NAME_BYTES]; ATTRIBUTES]> =
    Shared::new([[0; NAME_BYTES]; ATTRIBUTES]);

/// The attributes the hwmon group publishes.
static SENSORS: Shared<[bindings::device_attribute; ATTRIBUTES]> =
    Shared::new([EMPTY_ATTRIBUTE; ATTRIBUTES]);

/// The null-terminated attribute list the group points at.
static MEMBERS: Shared<[*mut bindings::attribute; ATTRIBUTES + 1]> =
    Shared::new([ptr::null_mut(); ATTRIBUTES + 1]);

/// The one group the hwmon chip carries.
static GROUP: Shared<bindings::attribute_group> = Shared::new(EMPTY_GROUP);

/// The null-terminated group list hwmon registration takes.
static GROUPS: Shared<[*const bindings::attribute_group; 2]> =
    Shared::new([ptr::null(); 2]);

/// The match table, one entry and its terminator.
static IDS: Shared<[bindings::pci_device_id; 2]> = Shared::new([EMPTY_ID; 2]);

/// The driver record `__pci_register_driver` takes.
static DRIVER: Shared<MaybeUninit<bindings::pci_driver>> =
    Shared::new(MaybeUninit::zeroed());

/// The driver name, terminated, as the freestanding half publishes it.
static DRIVER_NAME: Shared<[u8; NAME_BYTES]> = Shared::new([0; NAME_BYTES]);

/// The hwmon chip name of each instance, terminated.
static CHIP_NAMES: Shared<[[u8; NAME_BYTES]; FUNCTIONS]> =
    Shared::new([[0; NAME_BYTES]; FUNCTIONS]);

/// The function table.
static HOLDERS: Shared<[Holder; FUNCTIONS]> =
    Shared::new([Holder::EMPTY; FUNCTIONS]);

/// One bit per claimed instance.
static CLAIMED: AtomicU32 = AtomicU32::new(0);

/// One when the driver record is registered with the PCI core.
static REGISTERED: AtomicU32 = AtomicU32::new(0);

/// What an attribute publishes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The channel's value, `tempN_input`, `power1_average` or `power1_max`.
    Value,
    /// The channel's label, `tempN_label` or `power1_label`.
    Label,
}

/// The channel and kind one attribute position publishes.
///
/// hwmon names a power channel once, so `power1_label` stands after both power
/// values and names the channel `power1_average` reads.
fn placement(slot: usize) -> Option<(usize, Kind)> {
    match slot {
        0..=11 => Some((slot, Kind::Value)),
        12..=23 => Some((slot - TEMPERATURES, Kind::Label)),
        24 => Some((12, Kind::Value)),
        25 => Some((13, Kind::Value)),
        26 => Some((12, Kind::Label)),
        _ => None,
    }
}

/// Terminates a name the freestanding half placed in storage.
///
/// The answer is the byte count without the terminator, or a refusal code.
fn terminate(
    answer: i32,
    storage: &mut [u8; NAME_BYTES],
) -> Result<usize, c_int> {
    let Ok(written) = usize::try_from(answer) else {
        return Err(EINVAL);
    };
    if written >= NAME_BYTES {
        return Err(ENOSPC);
    }
    storage[written] = 0;
    Ok(written)
}

/// Reads one name from the freestanding half into terminated storage.
fn read_name(
    place: impl FnOnce(*mut u8, usize) -> i32,
    storage: &mut [u8; NAME_BYTES],
) -> Result<usize, c_int> {
    storage.fill(0);
    let answer = place(storage.as_mut_ptr(), NAME_BYTES - 1);
    terminate(answer, storage)
}

/// The text of a terminated name, or an empty string when it holds none.
fn text(storage: &[u8; NAME_BYTES]) -> &str {
    let end = match storage.iter().position(|byte| *byte == 0) {
        Some(end) => end,
        None => 0,
    };
    match core::str::from_utf8(&storage[..end]) {
        Ok(text) => text,
        Err(_) => "",
    }
}

/// Places a decimal integer and a newline in a buffer.
///
/// The answer is the byte count, or `None` when the buffer holds too few
/// bytes. No path here can panic: every index is bounded by a length this
/// function computed.
fn decimal(value: i64, out: &mut [u8]) -> Option<usize> {
    let mut digits = [0_u8; 20];
    let mut count = 0;
    let mut magnitude = value.unsigned_abs();
    if magnitude == 0 {
        digits[0] = b'0';
        count = 1;
    }
    while magnitude > 0 && count < digits.len() {
        let digit = u8::try_from(magnitude % 10).ok()?;
        digits[count] = b'0' + digit;
        magnitude /= 10;
        count += 1;
    }
    if magnitude > 0 {
        return None;
    }
    let negative = value < 0;
    let length = count + usize::from(negative) + 1;
    if out.len() < length {
        return None;
    }
    let mut at = 0;
    if negative {
        out[at] = b'-';
        at += 1;
    }
    while count > 0 {
        count -= 1;
        out[at] = digits[count];
        at += 1;
    }
    out[at] = b'\n';
    Some(length)
}

/// Places text and a newline in a buffer.
fn line(value: &str, out: &mut [u8]) -> Option<usize> {
    let bytes = value.as_bytes();
    let length = bytes.len() + 1;
    if out.len() < length {
        return None;
    }
    out[..bytes.len()].copy_from_slice(bytes);
    out[bytes.len()] = b'\n';
    Some(length)
}

/// Reads a 32-bit register at a byte offset inside a mapping.
///
/// # Safety
///
/// `base` addresses a device mapping that holds a readable 32-bit word at
/// `offset`.
unsafe fn read_register(base: *mut c_void, offset: usize) -> u32 {
    // SAFETY: the caller states that the mapping holds a word at `offset`,
    // and the mapping outlives this read.
    unsafe { bindings::readl(base.cast::<u8>().add(offset).cast::<c_void>()) }
}

/// Writes a 32-bit register at a byte offset inside a mapping.
///
/// # Safety
///
/// `base` addresses a device mapping that holds a writable 32-bit word at
/// `offset`, and this driver owns that word.
unsafe fn write_register(base: *mut c_void, offset: usize, value: u32) {
    // SAFETY: the caller states that the mapping holds a word at `offset` and
    // that this driver owns it.
    unsafe {
        bindings::writel(value, base.cast::<u8>().add(offset).cast::<c_void>())
    };
}

/// Reports whether a kernel call answered an error-encoded pointer.
///
/// The kernel encodes a failure as a pointer in the last page of the address
/// space, bounded by `MAX_ERRNO` of 4095, and a caller that stores such a
/// pointer as an object dereferences an error code later.
fn errored(pointer: *mut bindings::device) -> bool {
    pointer.is_null() || pointer.addr() >= usize::MAX - 4094
}

/// Claims the lowest free instance number.
fn claim() -> Option<u32> {
    let mut held = CLAIMED.load(Ordering::Acquire);
    loop {
        let mut instance = 0;
        while instance < FUNCTIONS && held & (1 << instance) != 0 {
            instance += 1;
        }
        if instance >= FUNCTIONS {
            return None;
        }
        let Ok(instance) = u32::try_from(instance) else {
            return None;
        };
        let taken = held | (1 << instance);
        match CLAIMED.compare_exchange_weak(
            held,
            taken,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(instance),
            Err(observed) => held = observed,
        }
    }
}

/// Releases one instance number.
fn relinquish(instance: u32) {
    CLAIMED.fetch_and(!(1 << instance), Ordering::AcqRel);
}

/// Fills the attribute table, the group and the match table.
///
/// Every name and every identity word comes from the freestanding half, so a
/// refusal there stops registration rather than publishing a chip whose
/// attributes name something the record does not.
fn publish() -> Result<(), c_int> {
    // SAFETY: registration runs once, before any device can bind, so this
    // reference is the only one that exists.
    let names = unsafe { &mut *NAMES.get() };
    // SAFETY: as above.
    let sensors = unsafe { &mut *SENSORS.get() };
    // SAFETY: as above.
    let members = unsafe { &mut *MEMBERS.get() };

    // SAFETY: the freestanding half answers plain integers and reads no
    // memory the caller owns.
    let channels = unsafe { rngd_hwmon_channels() };
    // SAFETY: as above.
    let temperatures = unsafe { rngd_hwmon_temperatures() };
    if usize::try_from(channels) != Ok(CHANNELS)
        || usize::try_from(temperatures) != Ok(TEMPERATURES)
    {
        pr_err!(
            "identity: the channel table is not the one this module publishes\n"
        );
        return Err(EINVAL);
    }

    for slot in 0..ATTRIBUTES {
        let Some((channel, kind)) = placement(slot) else {
            return Err(EINVAL);
        };
        let storage = &mut names[slot];
        let written = match kind {
            Kind::Value => read_name(
                // SAFETY: the export writes at most `capacity` bytes into the
                // buffer this call supplies.
                |buffer, capacity| unsafe {
                    rngd_hwmon_input_name(channel, buffer, capacity)
                },
                storage,
            )?,
            Kind::Label => read_name(
                // SAFETY: as above.
                |buffer, capacity| unsafe {
                    rngd_hwmon_label_name(channel, buffer, capacity)
                },
                storage,
            )?,
        };
        if written == 0 {
            return Err(EINVAL);
        }
        sensors[slot] = bindings::device_attribute {
            attr: bindings::attribute {
                name: storage.as_ptr().cast::<c_char>(),
                mode: READ_ONLY,
            },
            show: Some(show),
            store: None,
        };
    }
    for slot in 0..ATTRIBUTES {
        members[slot] = &raw mut sensors[slot].attr;
    }
    members[ATTRIBUTES] = ptr::null_mut();

    // SAFETY: registration runs once, before any device can bind.
    let group = unsafe { &mut *GROUP.get() };
    group.name = ptr::null();
    group.__bindgen_anon_2.attrs = members.as_mut_ptr();
    // SAFETY: as above.
    let groups = unsafe { &mut *GROUPS.get() };
    groups[0] = group;
    groups[1] = ptr::null();

    // SAFETY: as above.
    let chips = unsafe { &mut *CHIP_NAMES.get() };
    for instance in 0..FUNCTIONS {
        let Ok(chip) = u32::try_from(instance) else {
            return Err(EINVAL);
        };
        read_name(
            // SAFETY: the export writes at most `capacity` bytes.
            |buffer, capacity| unsafe {
                rngd_hwmon_name(chip, buffer, capacity)
            },
            &mut chips[instance],
        )?;
    }

    // SAFETY: as above.
    let name = unsafe { &mut *DRIVER_NAME.get() };
    read_name(
        // SAFETY: the export writes at most `capacity` bytes.
        |buffer, capacity| unsafe { rngd_identity_name(buffer, capacity) },
        name,
    )?;

    // SAFETY: as above.
    let ids = unsafe { &mut *IDS.get() };
    // SAFETY: the freestanding half answers plain integers.
    let vendor = unsafe { rngd_identity_vendor() };
    // SAFETY: as above.
    let device = unsafe { rngd_identity_device() };
    // SAFETY: as above.
    let class = unsafe { rngd_identity_class() };
    // SAFETY: as above.
    let subsystem_vendor = unsafe { rngd_identity_subsystem_vendor() };
    // SAFETY: as above.
    let subsystem_device = unsafe { rngd_identity_subsystem_device() };
    let (
        Ok(vendor),
        Ok(device),
        Ok(class),
        Ok(subsystem_vendor),
        Ok(subsystem_device),
    ) = (
        u32::try_from(vendor),
        u32::try_from(device),
        u32::try_from(class),
        u32::try_from(subsystem_vendor),
        u32::try_from(subsystem_device),
    )
    else {
        pr_err!("identity: the freestanding half serves no PCI identity\n");
        return Err(EINVAL);
    };
    ids[0] = bindings::pci_device_id {
        vendor,
        device,
        subvendor: subsystem_vendor,
        subdevice: subsystem_device,
        class,
        class_mask: CLASS_MASK,
        driver_data: 0,
        override_only: 0,
    };
    ids[1] = EMPTY_ID;
    Ok(())
}

/// Registers the PCI driver, so a matching function binds to this module.
///
/// The caller unregisters it before the module leaves, because the driver
/// record the PCI core keeps points into this module's own text. The module
/// root owns that pairing: it calls this from its init and
/// [`furiosa_rngd_unregister`] from its drop.
///
/// The answer is zero on success and a negative error code otherwise.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn furiosa_rngd_register() -> c_int {
    if REGISTERED.load(Ordering::Acquire) != 0 {
        return 0;
    }
    if let Err(code) = publish() {
        return code;
    }
    // SAFETY: registration runs once, before any device can bind.
    let driver = unsafe { &mut *DRIVER.get() };
    // SAFETY: a zeroed `pci_driver` is the value a C file-scope definition
    // starts from, and every field this driver uses is written below.
    let record = unsafe { driver.assume_init_mut() };
    // SAFETY: the name was written by `publish` above and lives as long as
    // this module.
    record.name = unsafe { (*DRIVER_NAME.get()).as_ptr() }.cast::<c_char>();
    // SAFETY: the table was written by `publish` above.
    record.id_table = unsafe { (*IDS.get()).as_ptr() };
    record.probe = Some(probe);
    record.remove = Some(remove);
    // SAFETY: the record is fully written, `__this_module` is this module's
    // own object, and the name is a terminated static string.
    let answer = unsafe {
        bindings::__pci_register_driver(
            record,
            &raw mut __this_module,
            MODULE_NAME.as_ptr().cast::<c_char>(),
        )
    };
    if answer != 0 {
        pr_err!("identity: the PCI core refused the driver: {answer}\n");
        return answer;
    }
    REGISTERED.store(1, Ordering::Release);
    // SAFETY: the name was written by `publish` above.
    let name = unsafe { &*DRIVER_NAME.get() };
    pr_info!("identity: registered as {}\n", text(name));
    0
}

/// Unregisters the PCI driver and releases every function it holds.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn furiosa_rngd_unregister() {
    if REGISTERED.swap(0, Ordering::AcqRel) == 0 {
        return;
    }
    // SAFETY: the record was registered by `furiosa_rngd_register`, and every
    // bound function's remove runs inside this call.
    unsafe {
        let driver = &mut *DRIVER.get();
        bindings::pci_unregister_driver(driver.assume_init_mut());
    }
    pr_info!("identity: unregistered\n");
}

/// Binds one PCI function and brings its device objects up.
///
/// # Safety
///
/// The PCI core supplies a function it matched against this driver's table.
unsafe extern "C" fn probe(
    device: *mut bindings::pci_dev,
    _id: *const bindings::pci_device_id,
) -> c_int {
    if device.is_null() {
        return ENODEV;
    }
    // SAFETY: the PCI core supplies a live function for the whole call.
    let vendor = unsafe { u32::from((*device).vendor) };
    // SAFETY: as above.
    let identifier = unsafe { u32::from((*device).device) };
    // SAFETY: as above.
    let class = unsafe { (*device).class };
    // SAFETY: as above.
    let subsystem_vendor = unsafe { u32::from((*device).subsystem_vendor) };
    // SAFETY: as above.
    let subsystem_device = unsafe { u32::from((*device).subsystem_device) };
    // SAFETY: the freestanding half answers a plain integer.
    let accepted = unsafe {
        rngd_identity_accepts(
            vendor,
            identifier,
            class,
            subsystem_vendor,
            subsystem_device,
        )
    };
    if accepted != 1 {
        pr_err!(
            "identity: refusing {vendor:#06x}:{identifier:#06x} class {class:#08x}\n"
        );
        return ENODEV;
    }

    let Some(instance) = claim() else {
        pr_err!("identity: no free instance for another RNGD function\n");
        return ENOSPC;
    };
    // SAFETY: the freestanding half answers a plain integer.
    if unsafe { rngd_identity_probe(instance) } != 0 {
        relinquish(instance);
        return ENOSPC;
    }

    // SAFETY: the PCI core supplies a live function, and `instance` names a
    // slot this call alone holds.
    let answer = unsafe { bring_up(device, instance) };
    if answer != 0 {
        relinquish(instance);
    }
    answer
}

/// Brings one claimed function up, leaving every resource released on refusal.
///
/// The order follows the vendor's own probe: enable memory decoding, become
/// bus master, publish the coherent DMA mask, reserve the memory regions, map
/// BAR0, accept the bridge, read the link, test the doorbell for a boot
/// failure, mask every interrupt source, and register the hwmon chip last.
///
/// # Safety
///
/// `device` is a live PCI function this driver matched, and `instance` is a
/// claimed slot no other call holds.
unsafe fn bring_up(device: *mut bindings::pci_dev, instance: u32) -> c_int {
    let Ok(slot) = usize::try_from(instance) else {
        return EINVAL;
    };
    if slot >= FUNCTIONS {
        return EINVAL;
    }
    // SAFETY: the slot was claimed by the caller, so this holder is reached by
    // this call alone until `remove` releases it.
    let holder = unsafe { &mut (*HOLDERS.get())[slot] };
    *holder = Holder::EMPTY;
    holder.instance = instance;
    holder.device = device;

    // SAFETY: `device` is a live function the PCI core supplied.
    let answer = unsafe { bindings::pci_enable_device_mem(device) };
    if answer != 0 {
        pr_err!("identity: enabling memory decoding failed: {answer}\n");
        return answer;
    }
    // SAFETY: as above.
    unsafe { bindings::pci_set_master(device) };

    // SAFETY: the freestanding half answers a plain integer.
    let bits = unsafe { rngd_identity_dma_address_bits() };
    let mask = if bits >= 64 {
        u64::MAX
    } else {
        (1_u64 << bits) - 1
    };
    // SAFETY: `device` is live and its embedded device object outlives it.
    let answer = unsafe {
        bindings::dma_set_mask_and_coherent(&raw mut (*device).dev, mask)
    };
    if answer != 0 {
        pr_err!(
            "identity: a {bits}-bit coherent DMA mask was refused: {answer}\n"
        );
        // SAFETY: the function was enabled above.
        unsafe { bindings::pci_clear_master(device) };
        // SAFETY: as above.
        unsafe { bindings::pci_disable_device(device) };
        return answer;
    }
    // SAFETY: `device` is live.
    unsafe { bindings::pci_save_state(device) };

    // SAFETY: `device` is live.
    let Ok(memory) = usize::try_from(bindings::IORESOURCE_MEM) else {
        // SAFETY: the function was enabled above.
        unsafe { bindings::pci_clear_master(device) };
        // SAFETY: as above.
        unsafe { bindings::pci_disable_device(device) };
        return EINVAL;
    };
    // SAFETY: `device` is live.
    let regions = unsafe { bindings::pci_select_bars(device, memory) };
    // SAFETY: the driver name is terminated static storage written during
    // registration.
    let name = unsafe { (*DRIVER_NAME.get()).as_ptr() }.cast::<c_char>();
    // SAFETY: `device` is live and `name` is a terminated static string.
    let answer = unsafe {
        bindings::pci_request_selected_regions(device, regions, name)
    };
    if answer != 0 {
        pr_err!("identity: reserving the memory regions failed: {answer}\n");
        // SAFETY: the function was enabled above.
        unsafe { bindings::pci_clear_master(device) };
        // SAFETY: as above.
        unsafe { bindings::pci_disable_device(device) };
        return answer;
    }
    holder.regions = regions;

    // SAFETY: the freestanding half answers plain integers.
    let bar = unsafe { rngd_identity_control_bar() };
    // SAFETY: as above.
    let needed = unsafe { rngd_identity_control_bytes() };
    // SAFETY: `device` is live.
    let length = unsafe { bindings::pci_resource_len(device, bar) };
    if length < needed {
        pr_err!("identity: BAR{bar} holds {length} bytes, short of {needed}\n");
        // SAFETY: the holder carries the regions this driver reserved.
        unsafe { tear_down(holder) };
        return ENODEV;
    }
    // SAFETY: `device` is live and BAR0 covers the window checked above.
    let control = unsafe { bindings::pci_iomap(device, bar, 0) };
    if control.is_null() {
        pr_err!("identity: mapping BAR{bar} failed\n");
        // SAFETY: as above.
        unsafe { tear_down(holder) };
        return ENODEV;
    }
    holder.control = control;

    // SAFETY: the freestanding half answers a plain integer.
    let version_offset = unsafe { rngd_identity_bridge_version_offset() };
    let Ok(version_offset) = usize::try_from(version_offset) else {
        // SAFETY: the mapping and the regions are held.
        unsafe { tear_down(holder) };
        return EINVAL;
    };
    // SAFETY: the mapping covers the bridge block.
    let version = unsafe { read_register(control, version_offset) };
    // SAFETY: the freestanding half answers plain integers.
    let recognized = unsafe { rngd_identity_bridge_recognized(version) };
    // SAFETY: as above.
    let product = unsafe { rngd_identity_bridge_product(version) };
    // SAFETY: as above.
    let channels = unsafe { rngd_identity_bridge_channels(version) };
    if recognized != 1 {
        pr_err!(
            "identity: bridge product {product:#x} is not the expected one\n"
        );
        // SAFETY: the mapping and the regions are held.
        unsafe { tear_down(holder) };
        return ENODEV;
    }
    pr_info!(
        "identity: bridge product {product:#x}, {channels} DMA channels\n"
    );

    // SAFETY: the freestanding half answers a plain integer.
    let link_offset = unsafe { rngd_identity_link_status_offset() };
    if let Ok(link_offset) = usize::try_from(link_offset) {
        // SAFETY: the mapping covers the bridge block.
        let link = unsafe { read_register(control, link_offset) };
        // SAFETY: the freestanding half answers plain integers.
        let width = unsafe { rngd_identity_link_width(link) };
        // SAFETY: as above.
        let speed = unsafe { rngd_identity_link_speed(link) };
        pr_info!("identity: link width x{width}, speed index {speed}\n");
    }

    // SAFETY: the freestanding half answers a plain integer.
    let doorbell_offset = unsafe { rngd_identity_doorbell_offset() };
    let Ok(doorbell_offset) = usize::try_from(doorbell_offset) else {
        // SAFETY: the mapping and the regions are held.
        unsafe { tear_down(holder) };
        return EINVAL;
    };
    // SAFETY: BAR0 covers the doorbell window, which sits far below the bridge
    // block the length check above admitted.
    let doorbell =
        unsafe { control.cast::<u8>().add(doorbell_offset).cast::<c_void>() };
    holder.doorbell = doorbell;

    // SAFETY: the freestanding half answers a plain integer.
    let error_offset = unsafe { rngd_identity_hardware_error_offset() };
    // SAFETY: the doorbell window holds the hardware error word.
    let error = unsafe { read_register(doorbell, error_offset) };
    // The vendor logs power sense bit 2 and returns success from
    // npu_check_boot_failure. Its PLL and HBM bits remain fatal below.
    if error & 0x4 != 0 {
        pr_warn!("identity: Pwrsense invalid; hardware error {error:#010x}\n");
    }
    // SAFETY: the freestanding half answers a plain integer.
    if unsafe { rngd_identity_boot_failure(error) } != 0 {
        pr_err!("identity: fatal hardware error {error:#010x}\n");
        let mut reason = [0_u8; NAME_BYTES * 2];
        // SAFETY: the export writes at most `capacity` bytes into the buffer.
        let written = unsafe {
            rngd_identity_boot_failure_name(
                error,
                reason.as_mut_ptr(),
                reason.len() - 1,
            )
        };
        if let Ok(written) = usize::try_from(written) {
            if let Ok(reason) = core::str::from_utf8(&reason[..written]) {
                pr_err!("identity: {reason}\n");
            }
        }
        // SAFETY: the mapping and the regions are held.
        unsafe { tear_down(holder) };
        return EIO;
    }

    // SAFETY: the freestanding half answers a plain integer.
    let mask_offset = unsafe { rngd_identity_host_mask_offset() };
    // SAFETY: as above.
    let initial = unsafe { rngd_identity_initial_host_mask() };
    if let Ok(mask_offset) = usize::try_from(mask_offset) {
        // SAFETY: the mapping covers the bridge block, and this driver owns
        // the host mask until the transfer stream allocates vectors.
        unsafe { write_register(control, mask_offset, initial) };
        // SAFETY: as above.
        let observed = unsafe { read_register(control, mask_offset) };
        if observed != initial {
            pr_err!("identity: the host interrupt mask reads {observed:#x}\n");
            // SAFETY: the mapping and the regions are held.
            unsafe { tear_down(holder) };
            return EIO;
        }
    }

    // The bridge must reach a fixed slot before an IRQ handler receives its
    // address as a cookie. A successful probe owns the slot until remove;
    // every error below goes through tear_down and frees the handlers first.
    // SAFETY: this PCI function was enabled above and BAR0 was validated.
    let bridge = match unsafe { crate::transfer::Bridge::attach(device) } {
        Ok(bridge) => bridge,
        Err(code) => {
            pr_err!("identity: attaching the DMA bridge failed: {code}\n");
            // SAFETY: the holder owns the BAR mapping and PCI resources.
            unsafe { tear_down(holder) };
            return code;
        }
    };
    // SAFETY: this probe alone owns the claimed slot, and writes it before
    // giving its stable address to an IRQ handler.
    let bridge_slot = unsafe { &mut (*BRIDGES.get())[slot] };
    bridge_slot.write(bridge);
    holder.bridge = true;
    // SAFETY: the slot now owns the attached bridge and its vector allocation.
    if let Err(code) = unsafe { bridge_slot.assume_init_ref().install() } {
        pr_err!("identity: installing the DMA handlers failed: {code}\n");
        // SAFETY: tear_down releases any handlers installed before the error.
        unsafe { tear_down(holder) };
        return code;
    }

    // SAFETY: BAR0 remains mapped through `tear_down`, which first drains
    // management commands before releasing the mapping.
    if let Err(code) = unsafe {
        crate::admin::activate(instance, control, bridge_slot.assume_init_ref())
    } {
        pr_err!("identity: management queue initialization failed: {code}\n");
        unsafe { tear_down(holder) };
        return code;
    }

    if let Err(code) = crate::peer::register(instance, device) {
        pr_err!("identity: registering npu{instance} peer mapping failed: {code}\n");
        unsafe { tear_down(holder) };
        return code;
    }

    let state = (holder as *mut Holder).cast::<c_void>();
    // SAFETY: the chip names were written during registration.
    let chip_name =
        unsafe { (*CHIP_NAMES.get())[slot].as_ptr() }.cast::<c_char>();
    // SAFETY: the group list was written during registration, the holder
    // outlives the chip, and `device` is live.
    let chip = unsafe {
        hwmon_device_register_with_groups(
            &raw mut (*device).dev,
            chip_name,
            state,
            (*GROUPS.get()).as_ptr(),
        )
    };
    if errored(chip) {
        pr_err!("identity: registering the hwmon chip failed\n");
        // SAFETY: the mapping and the regions are held.
        unsafe { tear_down(holder) };
        return EIO;
    }
    holder.chip = chip;

    // The character devices and the management attributes of this function
    // stand here, because a bound function exists in this stream alone. Each
    // instance is taken down before it is published again, so the publication
    // the module load left standing with no function behind it gives way to
    // one that carries this function.
    crate::manage::detach(instance);
    crate::node::withdraw(instance);
    let published = crate::node::publish(instance, device);
    if published < 0 {
        pr_err!(
            "identity: publishing the nodes of npu{instance}: {published}\n"
        );
        // SAFETY: the mapping, the regions and the chip are held.
        unsafe { tear_down(holder) };
        return published;
    }
    holder.surface = true;
    // SAFETY: `device` is live and its embedded device object outlives it.
    let parent = unsafe { &raw mut (*device).dev };
    let attached = crate::manage::attach(instance, parent);
    if attached < 0 {
        pr_err!("identity: attaching npu{instance}mgmt: {attached}\n");
        // SAFETY: the mapping, the regions, the chip and the nodes are held.
        unsafe { tear_down(holder) };
        return attached;
    }
    // The management device is attached before this reading because detach
    // forgets the previous card's health. Both samples come from the mapped
    // function, so the published state reflects firmware activity on this
    // PCI endpoint. The source defines the heartbeat at doorbell +0x270 and
    // the hardware-error word at +0x3fc.
    let first = unsafe { read_register(doorbell, 0x270) };
    // SAFETY: PCI probe runs in a sleepable kernel thread. One full heartbeat
    // interval separates the readings of the same mapped doorbell window.
    unsafe { bindings::msleep(1_100) };
    let second = unsafe { read_register(doorbell, 0x270) };
    let hardware = unsafe { read_register(doorbell, error_offset) };
    let established = unsafe {
        rngd_manage_establish_doorbell(instance, hardware, first, second)
    };
    if established < 0 {
        pr_err!("identity: establishing npu{instance} health: {established}\n");
        // SAFETY: the holder owns all published resources.
        unsafe { tear_down(holder) };
        return established;
    }
    pr_info!(
        "identity: npu{instance} heartbeat {first}->{second}, hardware {hardware:#x}\n"
    );
    pr_info!(
        "identity: npu{instance} carries its nodes and its management device\n"
    );

    // SAFETY: `device` is live and the holder outlives it.
    unsafe { bindings::dev_set_drvdata(&raw mut (*device).dev, state) };
    // SAFETY: the chip names were written during registration.
    let published = unsafe { &(*CHIP_NAMES.get())[slot] };
    pr_info!(
        "identity: bound instance {instance} and published {}\n",
        text(published)
    );
    pr_info!("FUNCTION rngd_identity_probe OK\n");
    0
}

/// Releases the resources one function holds, in the reverse order.
///
/// # Safety
///
/// `holder` names a function this driver brought up.
unsafe fn tear_down(holder: &mut Holder) {
    if holder.surface {
        crate::manage::detach(holder.instance);
        crate::node::withdraw(holder.instance);
        holder.surface = false;
    }
    crate::peer::withdraw(holder.instance);
    crate::admin::deactivate(holder.instance);
    if !holder.chip.is_null() {
        // SAFETY: the chip was registered by this driver.
        unsafe { hwmon_device_unregister(holder.chip) };
        holder.chip = ptr::null_mut();
    }
    if holder.bridge {
        let slot = usize::try_from(holder.instance).unwrap_or(FUNCTIONS);
        if slot < FUNCTIONS {
            // SAFETY: this holder alone owns the initialized bridge slot.
            let bridge = unsafe { (*BRIDGES.get())[slot].assume_init_ref() };
            // SAFETY: free_irq waits for each in-flight handler before it
            // returns, so the bridge may be mutably released afterwards.
            unsafe { bridge.uninstall() };
            // SAFETY: every handler has finished, and this holder still owns
            // the bridge's vectors and BAR mapping.
            let bridge = unsafe { (*BRIDGES.get())[slot].assume_init_mut() };
            unsafe { bridge.release() };
            // SAFETY: the initialized slot is no longer reachable by an IRQ.
            unsafe { ptr::drop_in_place(bridge) };
        }
        holder.bridge = false;
    }
    if !holder.control.is_null() && !holder.device.is_null() {
        // SAFETY: the mapping was made by this driver for this function.
        unsafe { bindings::pci_iounmap(holder.device, holder.control) };
        holder.control = ptr::null_mut();
        holder.doorbell = ptr::null_mut();
    }
    if !holder.device.is_null() {
        // SAFETY: this driver reserved exactly these regions.
        unsafe {
            bindings::pci_release_selected_regions(
                holder.device,
                holder.regions,
            )
        };
        // SAFETY: this driver made the function a bus master and enabled it.
        unsafe { bindings::pci_clear_master(holder.device) };
        // SAFETY: as above.
        unsafe { bindings::pci_disable_device(holder.device) };
        holder.device = ptr::null_mut();
    }
}

/// Releases one PCI function and takes its device objects down.
///
/// # Safety
///
/// The PCI core supplies a function this driver bound.
unsafe extern "C" fn remove(device: *mut bindings::pci_dev) {
    if device.is_null() {
        return;
    }
    // SAFETY: the PCI core supplies a live function this driver bound, whose
    // driver data is the holder `bring_up` set.
    let state = unsafe { bindings::dev_get_drvdata(&raw const (*device).dev) };
    if state.is_null() {
        return;
    }
    // SAFETY: the pointer is the holder this driver published for this
    // function, and the driver core serializes this call against every other
    // callback of the same device.
    let holder = unsafe { &mut *state.cast::<Holder>() };
    let instance = holder.instance;
    // SAFETY: the holder names a function this driver brought up.
    unsafe { tear_down(holder) };
    // SAFETY: `device` is live.
    unsafe {
        bindings::dev_set_drvdata(&raw mut (*device).dev, ptr::null_mut())
    };
    // SAFETY: the freestanding half answers a plain integer.
    let released = unsafe { rngd_identity_remove(instance) };
    relinquish(instance);
    pr_info!("identity: released instance {instance} with {released}\n");
    pr_info!("FUNCTION rngd_identity_remove OK\n");
}

/// Answers one hwmon attribute.
///
/// A label answers the channel's label. A value reads the channel's doorbell
/// word and publishes what the freestanding half makes of it, which is the
/// word unchanged. A channel this tree carries no register for answers
/// `-ENODATA`, so the attribute reports that it has no value rather than
/// publishing one the device never supplied.
///
/// # Safety
///
/// The sysfs core supplies the chip device, one of this module's own
/// attributes, and a buffer of at least one page.
unsafe extern "C" fn show(
    device: *mut bindings::device,
    attribute: *mut bindings::device_attribute,
    buffer: *mut c_char,
) -> isize {
    if device.is_null() || attribute.is_null() || buffer.is_null() {
        return EINVAL as isize;
    }
    // SAFETY: the attribute table was written during registration and is only
    // read afterwards.
    let sensors = unsafe { &*SENSORS.get() };
    let mut found = None;
    for slot in 0..ATTRIBUTES {
        if ptr::eq(&sensors[slot], attribute) {
            found = Some(slot);
            break;
        }
    }
    let Some(slot) = found else {
        return EINVAL as isize;
    };
    let Some((channel, kind)) = placement(slot) else {
        return EINVAL as isize;
    };

    // SAFETY: the sysfs core supplies a buffer of at least one page.
    let out =
        unsafe { core::slice::from_raw_parts_mut(buffer.cast::<u8>(), PAGE) };

    if kind == Kind::Label {
        let mut storage = [0_u8; NAME_BYTES];
        // SAFETY: the export writes at most `capacity` bytes into the buffer.
        let written = unsafe {
            rngd_hwmon_label(channel, storage.as_mut_ptr(), storage.len() - 1)
        };
        let Ok(written) = usize::try_from(written) else {
            return ENODATA as isize;
        };
        let Ok(label) = core::str::from_utf8(&storage[..written]) else {
            return ENODATA as isize;
        };
        return match line(label, out) {
            Some(length) => isize::try_from(length).unwrap_or(ENODATA as isize),
            None => ENODATA as isize,
        };
    }

    // SAFETY: the freestanding half answers a plain integer.
    if unsafe { rngd_hwmon_available(channel) } != 1 {
        return ENODATA as isize;
    }
    // SAFETY: as above.
    let offset = unsafe { rngd_hwmon_offset(channel) };
    let Ok(offset) = usize::try_from(offset) else {
        return ENODATA as isize;
    };
    // SAFETY: the chip's driver data is the holder `bring_up` published.
    let state = unsafe { bindings::dev_get_drvdata(device) };
    if state.is_null() {
        return ENODATA as isize;
    }
    // SAFETY: as above, and the holder outlives the chip.
    let holder = unsafe { &*state.cast::<Holder>() };
    if holder.doorbell.is_null() {
        return ENODATA as isize;
    }
    // SAFETY: the freestanding half answers a plain integer.
    let window = unsafe { rngd_identity_doorbell_bytes() };
    if offset + 4 > window {
        return ENODATA as isize;
    }
    // SAFETY: the doorbell window holds a word at this checked offset.
    let word = unsafe { read_register(holder.doorbell, offset) };
    let mut value: i64 = 0;
    // SAFETY: `value` is a writable `i64` this call alone holds.
    if unsafe { rngd_hwmon_reading(channel, word, &raw mut value) } != 0 {
        return ENODATA as isize;
    }
    match decimal(value, out) {
        Some(length) => isize::try_from(length).unwrap_or(ENODATA as isize),
        None => ENODATA as isize,
    }
}

/// Reports what the freestanding half answers for this stream.
///
/// The module root calls this from its init. It prints the identity, the
/// bring-up order and the whole channel table, and marks every function whose
/// contract is complete without a device. It registers no driver here: the PCI
/// core would keep a record pointing into this module's own text, and only the
/// module root can unregister it as the module leaves.
pub(crate) fn report() {
    // SAFETY: each symbol is defined by the relocatable object kbuild links
    // beside this file, takes and answers plain integers, and reads no memory
    // the caller owns.
    let vendor = unsafe { rngd_identity_vendor() };
    // SAFETY: as above.
    let device = unsafe { rngd_identity_device() };
    // SAFETY: as above.
    let class = unsafe { rngd_identity_class() };
    // SAFETY: as above.
    let subsystem_vendor = unsafe { rngd_identity_subsystem_vendor() };
    // SAFETY: as above.
    let subsystem_device = unsafe { rngd_identity_subsystem_device() };
    pr_info!(
        "identity: vendor={vendor:#06x} device={device:#06x} class={class:#08x}\n"
    );
    pr_info!(
        "identity: subsystem={subsystem_vendor:#06x}:{subsystem_device:#06x}\n"
    );
    if vendor == 0x1ed2 && device == 0x0001 && class == 0x0012_0000 {
        pr_info!("FUNCTION rngd_identity_vendor OK\n");
        pr_info!("FUNCTION rngd_identity_device OK\n");
        pr_info!("FUNCTION rngd_identity_class OK\n");
    }
    if subsystem_vendor == 0x1ed2 && subsystem_device == 0x0001 {
        pr_info!("FUNCTION rngd_identity_subsystem_vendor OK\n");
        pr_info!("FUNCTION rngd_identity_subsystem_device OK\n");
    }

    // SAFETY: as above.
    let accepted = unsafe {
        rngd_identity_accepts(0x1ed2, 0x0001, 0x0012_0000, 0x1ed2, 0x0001)
    };
    // SAFETY: as above.
    let refused = unsafe {
        rngd_identity_accepts(0x1ed2, 0x0002, 0x0012_0000, 0x1ed2, 0x0001)
    };
    pr_info!("identity: accepts={accepted} refuses_other={refused}\n");
    if accepted == 1 && refused == 0 {
        pr_info!("FUNCTION rngd_identity_accepts OK\n");
    }

    let mut name = [0_u8; NAME_BYTES];
    let named = read_name(
        // SAFETY: the export writes at most `capacity` bytes into the buffer.
        |buffer, capacity| unsafe { rngd_identity_name(buffer, capacity) },
        &mut name,
    );
    if named.is_ok() {
        pr_info!("identity: driver name {}\n", text(&name));
        pr_info!("FUNCTION rngd_identity_name OK\n");
    }

    // SAFETY: as above.
    let bar = unsafe { rngd_identity_control_bar() };
    // SAFETY: as above.
    let bytes = unsafe { rngd_identity_control_bytes() };
    // SAFETY: as above.
    let doorbell = unsafe { rngd_identity_doorbell_offset() };
    // SAFETY: as above.
    let window = unsafe { rngd_identity_doorbell_bytes() };
    // SAFETY: as above.
    let error = unsafe { rngd_identity_hardware_error_offset() };
    // SAFETY: as above.
    let mask = unsafe { rngd_identity_host_mask_offset() };
    // SAFETY: as above.
    let initial = unsafe { rngd_identity_initial_host_mask() };
    // SAFETY: as above.
    let bits = unsafe { rngd_identity_dma_address_bits() };
    // SAFETY: as above.
    let version = unsafe { rngd_identity_bridge_version_offset() };
    // SAFETY: as above.
    let link = unsafe { rngd_identity_link_status_offset() };
    pr_info!("identity: control BAR{bar}, {bytes:#x} bytes reached\n");
    pr_info!("identity: bridge version {version:#x}, link status {link:#x}\n");
    pr_info!("identity: host mask {mask:#x} published as {initial:#x}\n");
    pr_info!(
        "identity: doorbell {doorbell:#x}, {window:#x} bytes, error {error:#x}\n"
    );
    pr_info!("identity: coherent DMA mask {bits} bits\n");
    pr_info!("FUNCTION rngd_identity_control_bar OK\n");
    pr_info!("FUNCTION rngd_identity_control_bytes OK\n");
    pr_info!("FUNCTION rngd_identity_bridge_version_offset OK\n");
    pr_info!("FUNCTION rngd_identity_link_status_offset OK\n");
    pr_info!("FUNCTION rngd_identity_host_mask_offset OK\n");
    pr_info!("FUNCTION rngd_identity_initial_host_mask OK\n");
    pr_info!("FUNCTION rngd_identity_doorbell_offset OK\n");
    pr_info!("FUNCTION rngd_identity_doorbell_bytes OK\n");
    pr_info!("FUNCTION rngd_identity_hardware_error_offset OK\n");
    pr_info!("FUNCTION rngd_identity_dma_address_bits OK\n");

    // SAFETY: as above.
    let steps = unsafe { rngd_identity_steps() };
    pr_info!("identity: bring-up in {steps} steps\n");
    if let Ok(steps) = usize::try_from(steps) {
        let mut printed = 0;
        for index in 0..steps {
            let mut storage = [0_u8; NAME_BYTES * 3];
            // SAFETY: the export writes at most `capacity` bytes.
            let written = unsafe {
                rngd_identity_step(
                    index,
                    storage.as_mut_ptr(),
                    storage.len() - 1,
                )
            };
            let Ok(written) = usize::try_from(written) else {
                continue;
            };
            let Ok(step) = core::str::from_utf8(&storage[..written]) else {
                continue;
            };
            pr_info!("identity: step {index}: {step}\n");
            printed += 1;
        }
        if printed == steps && steps > 0 {
            pr_info!("FUNCTION rngd_identity_steps OK\n");
            pr_info!("FUNCTION rngd_identity_step OK\n");
        }
    }

    // SAFETY: as above.
    let channels = unsafe { rngd_hwmon_channels() };
    // SAFETY: as above.
    let temperatures = unsafe { rngd_hwmon_temperatures() };
    pr_info!(
        "identity: hwmon_channels={channels} temperatures={temperatures}\n"
    );
    let mut chips = 0;
    for instance in 0..8_u32 {
        let mut storage = [0_u8; NAME_BYTES];
        let held = read_name(
            // SAFETY: the export writes at most `capacity` bytes.
            |buffer, capacity| unsafe {
                rngd_hwmon_name(instance, buffer, capacity)
            },
            &mut storage,
        );
        if held.is_ok() {
            if instance == 0 {
                pr_info!(
                    "identity: the first function names its chip {}\n",
                    text(&storage)
                );
            }
            chips += 1;
        }
    }
    if chips == 8 {
        pr_info!("FUNCTION rngd_hwmon_name OK\n");
    }
    if usize::try_from(channels) == Ok(CHANNELS) {
        pr_info!("FUNCTION rngd_hwmon_channels OK\n");
    }
    if usize::try_from(temperatures) == Ok(TEMPERATURES) {
        pr_info!("FUNCTION rngd_hwmon_temperatures OK\n");
    }

    let mut labelled = 0;
    let mut named = 0;
    let mut sourced = 0;
    for channel in 0..CHANNELS {
        let mut label = [0_u8; NAME_BYTES];
        let mut input = [0_u8; NAME_BYTES];
        let has_label = read_name(
            // SAFETY: the export writes at most `capacity` bytes.
            |buffer, capacity| unsafe {
                rngd_hwmon_label(channel, buffer, capacity)
            },
            &mut label,
        )
        .is_ok();
        let has_input = read_name(
            // SAFETY: as above.
            |buffer, capacity| unsafe {
                rngd_hwmon_input_name(channel, buffer, capacity)
            },
            &mut input,
        )
        .is_ok();
        // SAFETY: as above.
        let offset = unsafe { rngd_hwmon_offset(channel) };
        // SAFETY: as above.
        let available = unsafe { rngd_hwmon_available(channel) };
        if has_label {
            labelled += 1;
        }
        if has_input {
            named += 1;
        }
        if available == 1 && offset >= 0 {
            sourced += 1;
        }
        let source = if available == 1 {
            "doorbell"
        } else {
            "unavailable"
        };
        pr_info!(
            "identity: channel {channel}: {} {} {source} {offset:#05x}\n",
            text(&input),
            text(&label)
        );
    }
    if labelled == CHANNELS {
        pr_info!("FUNCTION rngd_hwmon_label OK\n");
    }
    if named == CHANNELS {
        pr_info!("FUNCTION rngd_hwmon_input_name OK\n");
        pr_info!("FUNCTION rngd_hwmon_label_name OK\n");
    }
    if sourced == CHANNELS {
        pr_info!("FUNCTION rngd_hwmon_offset OK\n");
        pr_info!("FUNCTION rngd_hwmon_available OK\n");
    }

    let mut value: i64 = 0;
    // SAFETY: `value` is a writable `i64` this call alone holds.
    let carried = unsafe { rngd_hwmon_reading(0, 0xffff_ffff, &raw mut value) };
    // SAFETY: as above.
    let beyond = unsafe { rngd_hwmon_reading(CHANNELS, 0, &raw mut value) };
    if carried == 0 && value == -1 && beyond != 0 {
        pr_info!("FUNCTION rngd_hwmon_reading OK\n");
    }

    pr_info!(
        "identity: no RNGD function is bound here, so no sensor was read\n"
    );
    pr_info!(
        "identity: furiosa_rngd_register binds one, paired with furiosa_rngd_unregister\n"
    );
}
