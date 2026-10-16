//! The device identity: the PCI match, the bridge bring-up and the hwmon class.
//!
//! An RNGD function answers vendor `0x1ed2`, device `0x0001` and class
//! `0x120000`, with the same pair in its subsystem words, and the vendor
//! driver binds four of them as `npu0` through `npu3`. Alongside the bind it
//! registers one hwmon chip per function, named `rngd0` on `npu0`, carrying
//! twelve temperature channels labelled `PEAK`, `NPU_PE0` through `NPU_PE7`,
//! `MEMORY0`, `MEMORY1` and `AMBIENT`, and one power channel labelled
//! `RMS_TOTAL` with an average and a maximum.
//!
//! Every channel is one 32-bit word of the doorbell window. The firmware
//! supplies temperature millidegrees and power milliwatts, so this module
//! converts the power channels to hwmon microwatts. A millidegree word stays
//! unchanged. A channel whose source
//! lies outside this tree answers [`Source::Unavailable`], and its reading
//! answers a fault rather than a number. No path here invents a sensor
//! value.
//!
//! Sources for every constant are recorded in
//! `contrib/polytime-machine-npu/docs/furiosa/rngd/DRIVER_IDENTITY.md`.

pub use crate::consts::identity::{
    BRIDGE, BRIDGE_VERSION, CLASS, CONTROL_BAR, CONTROL_BYTES, DEVICE,
    DMA_ADDRESS_BITS, DOORBELL, DOORBELL_BYTES, DRIVER_NAME,
    ERROR_HBM_TRAINING, ERROR_PLL_LOCK, ERROR_POWER_SENSE, FUNCTIONS,
    HARDWARE_ERROR, HOST_INTERRUPT_MASK, HOST_INTERRUPT_STATUS,
    INITIAL_HOST_MASK, LINK_STATUS, MSIX, POWER_AVERAGE, POWER_MAXIMUM,
    PRODUCT_ID, SUBSYSTEM_DEVICE, SUBSYSTEM_VENDOR, TEMPERATURES, VENDOR,
};
use crate::consts::identity::{
    BRING_UP, CHANNELS, CHIP_PREFIX, TEMPERATURE_LABELS,
};
use crate::{Answer, Unserved, code, count, place};

/// The PCI header words that name an RNGD function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// The PCI vendor word.
    pub vendor: u16,
    /// The PCI device word.
    pub device: u16,
    /// The PCI class word, base, sub and interface together.
    pub class: u32,
    /// The PCI subsystem vendor word.
    pub subsystem_vendor: u16,
    /// The PCI subsystem device word.
    pub subsystem_device: u16,
}

impl Header {
    /// Reports whether this header names the RNGD function this driver binds.
    ///
    /// The match is the whole header. A function that carries FuriosaAI's
    /// vendor word with another device word is a part outside this driver,
    /// and the answer false says so.
    #[must_use]
    pub const fn accepted(&self) -> bool {
        self.vendor == VENDOR
            && self.device == DEVICE
            && self.class == CLASS
            && self.subsystem_vendor == SUBSYSTEM_VENDOR
            && self.subsystem_device == SUBSYSTEM_DEVICE
    }
}

/// The unit a hwmon channel publishes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Unit {
    /// Millidegrees Celsius, published as `tempN_input`.
    Millidegree,
    /// Microwatts, published as `power1_average` or `power1_max`.
    Microwatt,
}

/// Where a hwmon channel takes its value from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A 32-bit word at this offset inside the doorbell window, which sits at
    /// [`DOORBELL`] inside BAR0.
    Doorbell(usize),
    /// No register interface in this tree names a word for this channel, so
    /// the attribute answers a fault instead of a number.
    Unavailable,
}

impl Source {
    /// The doorbell offset this source reads, or a fault naming the channel
    /// this tree carries no register for.
    pub const fn offset(self) -> Answer<usize> {
        match self {
            Self::Doorbell(offset) => Ok(offset),
            Self::Unavailable => {
                Err(Unserved::new("hwmon channel with no register interface"))
            }
        }
    }
}

/// One hwmon channel: its label, its source and its unit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    /// The text `tempN_label` or `power1_label` publishes.
    pub label: &'static str,
    /// The attribute name `tempN_input`, `power1_average` or `power1_max`
    /// publishes its value under.
    pub input: &'static str,
    /// The register this channel reads.
    pub source: Source,
    /// The unit the published value carries.
    pub unit: Unit,
}

/// One step of the bring-up this driver performs after a function matches.
///
/// The order follows the vendor's own probe, `npu_pdma_dev_probe` at
/// `npu_pdma_pci.c:1192`, whose recorded call order is
/// `npu_pdma_dev_pci_enable`, `npu_pdma_dev_ioremap`,
/// `npu_check_boot_failure`, `npu_read_fn_config`, `npu_hw_dma_chan_init`,
/// `npu_setup_irqs` and then `renegade_mgmt_init`, which registers the hwmon
/// chip last at `npu_mgmt.c:1060`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// What the step does, in the words this driver reports it with.
    pub name: &'static str,
    /// The BAR0 offset the step reads or writes, when it touches a register.
    pub register: Option<u64>,
}

/// The PCI header an RNGD function answers.
pub const fn header() -> Answer<Header> {
    Ok(Header {
        vendor: VENDOR,
        device: DEVICE,
        class: CLASS,
        subsystem_vendor: SUBSYSTEM_VENDOR,
        subsystem_device: SUBSYSTEM_DEVICE,
    })
}

/// Reports whether an observed PCI header names a function this driver binds.
#[must_use]
pub const fn accepts(observed: Header) -> bool {
    observed.accepted()
}

/// The driver name a bound function publishes.
pub const fn driver_name() -> Answer<&'static str> {
    Ok(DRIVER_NAME)
}

/// Admits one PCI function index to the driver's function table.
///
/// The index is the instance number the host assigns in bus order, so an
/// index at or above [`FUNCTIONS`] names a function this driver holds no slot
/// for and answers a fault.
pub const fn probe(function: u32) -> Answer<()> {
    if function >= FUNCTIONS {
        return Err(Unserved::new("pci function beyond the driver's table"));
    }
    Ok(())
}

/// Releases one PCI function index from the driver's function table.
pub const fn remove(function: u32) -> Answer<()> {
    if function >= FUNCTIONS {
        return Err(Unserved::new("pci function beyond the driver's table"));
    }
    Ok(())
}

/// The number of bring-up steps this driver performs after a match.
pub const fn steps() -> Answer<usize> {
    Ok(BRING_UP.len())
}

/// One bring-up step by index, counting from zero.
pub const fn step(index: usize) -> Answer<Step> {
    if index >= BRING_UP.len() {
        return Err(Unserved::new("bring-up step index"));
    }
    Ok(BRING_UP[index])
}

/// The product identity the bridge version word carries, bits 12 through 23,
/// decoded the way `BridgeVersion::product_id` decodes it in `pcie.rs:698`.
#[must_use]
pub const fn bridge_product(word: u32) -> u32 {
    (word >> 12) & 0xfff
}

/// Reports whether a bridge version word names the PLDA bridge this driver
/// drives.
#[must_use]
pub const fn bridge_recognized(word: u32) -> bool {
    bridge_product(word) == PRODUCT_ID
}

/// The DMA channel count the bridge version word carries, bits 24 through 27.
#[must_use]
pub const fn bridge_channels(word: u32) -> u32 {
    (word >> 24) & 0xf
}

/// The negotiated link width the link status word carries, bits 0 through 7,
/// decoded the way `LinkStatus::link_width` decodes it in `pcie.rs:713`.
#[must_use]
pub const fn link_width(word: u32) -> u32 {
    word & 0xff
}

/// The negotiated link speed the link status word carries, bits 8 through 13.
#[must_use]
pub const fn link_speed(word: u32) -> u32 {
    (word >> 8) & 0x3f
}

/// Reads the doorbell hardware error word as `npu_check_boot_failure` does at
/// `npu_pdma_pci.c:620`–`:636`. PLL and HBM bits fail probe. Power sense
/// bit 2 produces a diagnostic in the reference driver and probe continues.
///
/// A word without a fatal bit answers the whole word, including the
/// nonfatal power sense bit.
pub const fn boot_failure(word: u32) -> Answer<u32> {
    if word & ERROR_PLL_LOCK != 0 {
        return Err(Unserved::new("device boot failure: PLL lock fail"));
    }
    if word & ERROR_HBM_TRAINING != 0 {
        return Err(Unserved::new("device boot failure: HBM training fail"));
    }
    Ok(word)
}

/// Renders the hwmon chip name one function publishes, `rngd0` on the
/// first, into `buffer`, and answers the bytes written.
pub fn hwmon_name(chip: u32, buffer: &mut [u8]) -> Answer<usize> {
    if chip >= FUNCTIONS {
        return Err(Unserved::new("hwmon chip beyond the driver's table"));
    }
    let mut digits = [0u8; 10];
    let mut at = digits.len();
    let mut rest = chip;
    loop {
        at -= 1;
        digits[at] = b'0' + u8::try_from(rest % 10).unwrap_or_default();
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let prefix = CHIP_PREFIX.as_bytes();
    let length = prefix.len() + digits.len() - at;
    let room = buffer
        .get_mut(..length)
        .ok_or(Unserved::new("hwmon chip name room"))?;
    room[..prefix.len()].copy_from_slice(prefix);
    room[prefix.len()..].copy_from_slice(&digits[at..]);
    Ok(length)
}

/// The number of hwmon channels one function publishes.
pub const fn channels() -> Answer<usize> {
    Ok(CHANNELS.len())
}

/// One hwmon channel by index, counting from zero.
pub const fn channel(index: usize) -> Answer<Channel> {
    if index >= CHANNELS.len() {
        return Err(Unserved::new("hwmon channel table"));
    }
    Ok(CHANNELS[index])
}

/// The attribute name one channel publishes its value under.
pub const fn input_name(index: usize) -> Answer<&'static str> {
    match channel(index) {
        Ok(channel) => Ok(channel.input),
        Err(fault) => Err(fault),
    }
}

/// The attribute name one channel publishes its label under.
///
/// `power1_max` carries no label of its own: hwmon names the whole power
/// channel once through `power1_label`, which [`POWER_AVERAGE`] publishes. A
/// caller asking for the maximum's label reads that fault as "this channel
/// publishes no label attribute", which is the answer it is.
pub const fn label_name(index: usize) -> Answer<&'static str> {
    if index < TEMPERATURES {
        return Ok(TEMPERATURE_LABELS[index]);
    }
    if index == POWER_AVERAGE {
        return Ok("power1_label");
    }
    if index == POWER_MAXIMUM {
        return Err(Unserved::new("power1_max publishes no label attribute"));
    }
    Err(Unserved::new("hwmon channel table"))
}

/// The doorbell offset one channel reads, or a fault when this tree carries
/// no register interface for it.
pub const fn channel_source(index: usize) -> Answer<usize> {
    match channel(index) {
        Ok(channel) => channel.source.offset(),
        Err(fault) => Err(fault),
    }
}

/// The value one hwmon channel publishes for a doorbell word.
///
/// The vendor's `npu_mgmt_hwmon.c:186-193` multiplies both power words by
/// 1000 before publishing hwmon microwatts. Temperature words already carry
/// millidegrees and are published unchanged. The register is interpreted as
/// a signed 32-bit value, matching the vendor's `%d` rendering.
///
/// A channel whose source is [`Source::Unavailable`] answers a fault. This
/// function produces device-supplied values alone.
pub fn reading(index: usize, word: u32) -> Answer<i64> {
    channel_source(index)?;
    let value = i64::from(signed(word));
    match channel(index)?.unit {
        Unit::Millidegree => Ok(value),
        Unit::Microwatt => Ok(value * 1000),
    }
}

/// Reads a 32-bit register word as the signed integer `%d` prints.
const fn signed(word: u32) -> i32 {
    i32::from_ne_bytes(word.to_ne_bytes())
}

/// Carries the PCI vendor word to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_vendor() -> i32 {
    match header() {
        Ok(header) => i32::from(header.vendor),
        Err(_) => crate::UNSERVED,
    }
}

/// Carries the PCI device word to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_device() -> i32 {
    match header() {
        Ok(header) => i32::from(header.device),
        Err(_) => crate::UNSERVED,
    }
}

/// Carries the PCI class word to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_class() -> i64 {
    match header() {
        Ok(header) => i64::from(header.class),
        Err(_) => i64::from(crate::UNSERVED),
    }
}

/// Carries the PCI subsystem vendor word to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_subsystem_vendor() -> i32 {
    match header() {
        Ok(header) => i32::from(header.subsystem_vendor),
        Err(_) => crate::UNSERVED,
    }
}

/// Carries the PCI subsystem device word to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_subsystem_device() -> i32 {
    match header() {
        Ok(header) => i32::from(header.subsystem_device),
        Err(_) => crate::UNSERVED,
    }
}

/// Answers whether an observed PCI header names a function this driver binds.
///
/// The answer is one for a match and zero for every other identity, so the
/// kernel half fails an unexpected function as a value rather than by
/// binding it and failing later.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_accepts(
    vendor: u32,
    device: u32,
    class: u32,
    subsystem_vendor: u32,
    subsystem_device: u32,
) -> i32 {
    let (Ok(vendor), Ok(device), Ok(subsystem_vendor), Ok(subsystem_device)) = (
        u16::try_from(vendor),
        u16::try_from(device),
        u16::try_from(subsystem_vendor),
        u16::try_from(subsystem_device),
    ) else {
        return 0;
    };
    i32::from(accepts(Header {
        vendor,
        device,
        class,
        subsystem_vendor,
        subsystem_device,
    }))
}

/// Carries the driver name to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_identity_name(
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, and `place` writes no more than that.
    unsafe { place(driver_name(), buffer, capacity) }
}

/// Carries [`probe`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_probe(function: u32) -> i32 {
    code(probe(function))
}

/// Carries [`remove`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_remove(function: u32) -> i32 {
    code(remove(function))
}

/// Carries [`steps`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_steps() -> i32 {
    count(steps())
}

/// Carries one bring-up step name to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_identity_step(
    index: usize,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    let name = match step(index) {
        Ok(step) => Ok(step.name),
        Err(fault) => Err(fault),
    };
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, and `place` writes no more than that.
    unsafe { place(name, buffer, capacity) }
}

/// Carries the BAR index the bring-up maps to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_control_bar() -> i32 {
    i32::from(CONTROL_BAR)
}

/// Carries the bytes of BAR0 the bring-up must reach to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_control_bytes() -> u64 {
    CONTROL_BYTES
}

/// Carries the BAR0 offset of the bridge version word to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_bridge_version_offset() -> u64 {
    BRIDGE_VERSION
}

/// Carries the BAR0 offset of the link status word to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_link_status_offset() -> u64 {
    LINK_STATUS
}

/// Carries the BAR0 offset of the host interrupt mask word to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_host_mask_offset() -> u64 {
    HOST_INTERRUPT_MASK
}

/// Carries the host interrupt mask a bring-up publishes to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_initial_host_mask() -> u32 {
    INITIAL_HOST_MASK
}

/// Carries the BAR0 offset of the doorbell window to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_doorbell_offset() -> u64 {
    DOORBELL
}

/// Carries the byte count of the doorbell window to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_doorbell_bytes() -> usize {
    DOORBELL_BYTES
}

/// Carries the doorbell offset of the hardware error word to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_hardware_error_offset() -> usize {
    HARDWARE_ERROR
}

/// Carries the coherent DMA address bit count to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_dma_address_bits() -> u32 {
    DMA_ADDRESS_BITS
}

/// Answers whether a bridge version word names the expected PLDA bridge.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_bridge_recognized(word: u32) -> i32 {
    i32::from(bridge_recognized(word))
}

/// Carries the bridge product identity to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_bridge_product(word: u32) -> u32 {
    bridge_product(word)
}

/// Carries the bridge DMA channel count to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_bridge_channels(word: u32) -> u32 {
    bridge_channels(word)
}

/// Carries the negotiated link width to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_link_width(word: u32) -> u32 {
    link_width(word)
}

/// Carries the negotiated link speed to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_link_speed(word: u32) -> u32 {
    link_speed(word)
}

/// Carries [`boot_failure`] to the kernel half.
///
/// The answer is zero when the word names no boot failure, and [`UNSERVED`]
/// when it names one.
///
/// [`UNSERVED`]: crate::UNSERVED
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_identity_boot_failure(word: u32) -> i32 {
    match boot_failure(word) {
        Ok(_) => 0,
        Err(_) => crate::UNSERVED,
    }
}

/// Carries the name of the boot failure a hardware error word reports.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_identity_boot_failure_name(
    word: u32,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    let name = match boot_failure(word) {
        Ok(_) => Err(Unserved::new("the device reports no boot failure")),
        Err(fault) => Ok(fault.interface()),
    };
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, and `place` writes no more than that.
    unsafe { place(name, buffer, capacity) }
}

/// Carries [`hwmon_name`] to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_hwmon_name(
    chip: u32,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    if buffer.is_null() {
        return crate::UNSERVED;
    }
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes held by no other thread.
    let room = unsafe { core::slice::from_raw_parts_mut(buffer, capacity) };
    match hwmon_name(chip, room) {
        Ok(written) => i32::try_from(written).unwrap_or(crate::NO_ROOM),
        Err(_) => crate::NO_ROOM,
    }
}

/// Carries [`channels`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_hwmon_channels() -> i32 {
    count(channels())
}

/// Carries the temperature channel count to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_hwmon_temperatures() -> i32 {
    match i32::try_from(TEMPERATURES) {
        Ok(value) => value,
        Err(_) => crate::UNSERVED,
    }
}

/// Carries one channel label to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_hwmon_label(
    index: usize,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    let label = match channel(index) {
        Ok(channel) => Ok(channel.label),
        Err(fault) => Err(fault),
    };
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, and `place` writes no more than that.
    unsafe { place(label, buffer, capacity) }
}

/// Carries one channel's value attribute name to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_hwmon_input_name(
    index: usize,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, and `place` writes no more than that.
    unsafe { place(input_name(index), buffer, capacity) }
}

/// Carries one channel's label attribute name to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_hwmon_label_name(
    index: usize,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, and `place` writes no more than that.
    unsafe { place(label_name(index), buffer, capacity) }
}

/// Carries one channel doorbell offset to the kernel half.
///
/// A channel this tree carries no register interface for answers a fault,
/// which the kernel half publishes as an unavailable attribute.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_hwmon_offset(index: usize) -> i32 {
    count(channel_source(index))
}

/// Answers whether one channel publishes a value from a register this tree
/// carries an interface for.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_hwmon_available(index: usize) -> i32 {
    i32::from(channel_source(index).is_ok())
}

/// Carries one channel reading to the kernel half.
///
/// The answer is zero when the reading is placed in `value`, and a fault
/// code otherwise.
///
/// # Safety
///
/// `value` addresses a writable `i64`.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_hwmon_reading(
    index: usize,
    word: u32,
    value: *mut i64,
) -> i32 {
    match reading(index, word) {
        Ok(reading) => {
            if value.is_null() {
                return crate::UNSERVED;
            }
            // SAFETY: the caller states that `value` addresses a writable
            // `i64`, and the null case answered above.
            unsafe { value.write(reading) };
            0
        }
        Err(_) => crate::UNSERVED,
    }
}
