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
//! this tree does not carry answers [`Source::Unavailable`], and its reading
//! answers a refusal rather than a number. No path here invents a sensor
//! value.
//!
//! Sources for every constant are recorded in
//! `contrib/polytime-machine-npu/docs/furiosa/rngd/DRIVER_IDENTITY.md`.

use crate::{Answer, Unserved, code, count, place};

/// The PCI vendor word FuriosaAI publishes, `PCI_VENDOR_ID_FURIOSA` at
/// `npu_fn_config.h:22` of the RNGD 2026.3.1 source and the `vendor`
/// attribute of every bound function on the accelerator host.
pub const VENDOR: u16 = 0x1ed2;

/// The PCI device word an RNGD function publishes,
/// `PCI_DEVICE_ID_FURIOSA_RNGD` at `npu_fn_config.h:24`.
pub const DEVICE: u16 = 0x0001;

/// The PCI class word an RNGD function publishes: base class `0x12`,
/// processing accelerator, with a zero subclass and interface. Read from the
/// `class` attribute of a bound function.
pub const CLASS: u32 = 0x0012_0000;

/// The PCI subsystem vendor word an RNGD function publishes.
pub const SUBSYSTEM_VENDOR: u16 = 0x1ed2;

/// The PCI subsystem device word an RNGD function publishes.
pub const SUBSYSTEM_DEVICE: u16 = 0x0001;

/// The driver name a bound function's `driver` symbolic link resolves to,
/// `NPU_MOD_NAME` at `npu_pdma.h:52`. The same name reserves the memory
/// regions, so vendor userspace finds the same string this driver publishes.
pub const DRIVER_NAME: &str = "furiosa_rngd";

/// Function indices one host holds: the PCI segment's whole function space,
/// so a host binds every function it carries. `MAX_NPU_IN_GROUP` bounds a
/// peer group, which is a different count.
pub const FUNCTIONS: u32 = 1 << 16;

const _: () = assert!(FUNCTIONS as usize == crate::table::SPAN);

/// The BAR index carrying the PLDA bridge, the MSI-X source block and the
/// doorbell window.
pub const CONTROL_BAR: u8 = 0;

/// Displacement of the PLDA bridge register block inside BAR0,
/// `PCIE_BRIDGE_OFFSET` at `npu_fn_config.h:27`, which
/// `contrib/polytime-machine-npu/src/arch/furiosa/rngd/pcie.rs:7` carries as
/// `BRIDGE`.
pub const BRIDGE: u64 = 0x4000_0000;

/// Displacement of the RNGD MSI-X interface block inside BAR0,
/// `MSIX_INTF_OFFSET` at `npu_fn_config.h:37`, which `pcie.rs:10` carries as
/// `MSIX`. This module reads no register in that block; the transfer stream
/// owns it.
pub const MSIX: u64 = 0x4002_0000;

/// Displacement of the doorbell window inside BAR0, `DB_IPC_MEM_OFFSET` at
/// `npu_fn_config.h:38`. The vendor driver forms its doorbell pointer at this
/// displacement in `npu_check_boot_failure` (`npu_pdma_pci.c:618`) and in
/// `npu_read_fn_config` (`npu_pdma_pci.c:965`), and every offset in
/// `doorbell_address_map.h` counts from there.
pub const DOORBELL: u64 = 0x0010_0000;

/// Bytes the doorbell window covers, `DOORBELL_MEM_SIZE` of `SZ_1K` at
/// `doorbell_address_map.h:27`.
pub const DOORBELL_BYTES: usize = 0x400;

/// Bytes of BAR0 a bring-up must reach to read both the bridge block and the
/// doorbell window. The bridge sits far above the doorbell, so the bridge
/// block fixes the requirement.
pub const CONTROL_BYTES: u64 = BRIDGE + 0x4000;

/// Bridge product identity the driver expects, `PLDA_BRIDGE_PRODUCT_ID` at
/// `plda_address_map.h:94`, which `pcie.rs:34` carries as `PRODUCT_ID`.
pub const PRODUCT_ID: u32 = 0x511;

/// BAR0 offset of the bridge version word, `PLDA_BRIDGE_VER` at
/// `plda_address_map.h:1`, reached through `Function::Physical::bridge_version`
/// in `pcie.rs:183`.
pub const BRIDGE_VERSION: u64 = BRIDGE;

/// BAR0 offset of the PCIe link status word, `PLDA_PCIE_BASIC_STATUS` at
/// `plda_address_map.h:26`, reached through `Function::Physical::link_status`
/// in `pcie.rs:188`.
pub const LINK_STATUS: u64 = BRIDGE + 0x18;

/// BAR0 offset of the host interrupt mask word, `PLDA_IMASK_HOST` at
/// `plda_address_map.h:58`, reached through
/// `Function::Physical::host_interrupt_mask` in `pcie.rs:198`.
pub const HOST_INTERRUPT_MASK: u64 = BRIDGE + 0x188;

/// BAR0 offset of the host interrupt status word, `PLDA_ISTATUS_HOST` at
/// `plda_address_map.h:59`, reached through
/// `Function::Physical::host_interrupt_status` in `pcie.rs:193`.
pub const HOST_INTERRUPT_STATUS: u64 = BRIDGE + 0x18c;

/// The host interrupt mask a bring-up publishes before any vector exists,
/// `INITIAL_HOST_MASK` in `pcie.rs:54`. Every source stays masked until the
/// transfer stream allocates vectors and installs handlers.
pub const INITIAL_HOST_MASK: u32 = 0;

/// Address bits the coherent DMA mask supplies,
/// `dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(47))` at
/// `npu_pdma_pci.c:674`, which `pcie.rs:21` carries as `DMA_ADDRESS_BITS`.
pub const DMA_ADDRESS_BITS: u32 = 47;

/// Doorbell offset of the hardware error word, `HW_ERROR_ADDR` at
/// `doorbell_address_map.h:155`, which is one entry below `DOORBELL_MEM_END`.
pub const HARDWARE_ERROR: usize = DOORBELL_BYTES - 4;

/// Hardware error bit reporting a PLL that never locked,
/// `DOORBELL_HW_ERR_PLL_LOCK_FAIL_MASK` at `doorbell_hw_error.h:21`.
pub const ERROR_PLL_LOCK: u32 = 1 << 0;

/// Hardware error bit reporting HBM training that never completed,
/// `DOORBELL_HW_ERR_HBM_TRAINING_FAIL_MASK` at `doorbell_hw_error.h:23`.
pub const ERROR_HBM_TRAINING: u32 = 1 << 1;

/// Hardware error bit reporting a power sense the firmware rejected,
/// `DOORBELL_HW_ERR_PWR_SENSE_INVALID_MASK` at `doorbell_hw_error.h:24`.
pub const ERROR_POWER_SENSE: u32 = 1 << 2;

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
    /// vendor word with another device word is a part this driver does not
    /// serve, and answering false is how it refuses.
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
    /// No register contract in this tree names a word for this channel, so
    /// the attribute answers a refusal instead of a number.
    Unavailable,
}

impl Source {
    /// The doorbell offset this source reads, or a refusal naming the channel
    /// this tree carries no register for.
    pub const fn offset(self) -> Answer<usize> {
        match self {
            Self::Doorbell(offset) => Ok(offset),
            Self::Unavailable => {
                Err(Unserved::new("hwmon channel with no register contract"))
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

/// The channel table, in the order the vendor's sensor enum declares it at
/// `npu_mgmt_hwmon.c:44` and in the order `npu_sensor_show` reads its words
/// at `npu_mgmt_hwmon.c:151` through `:191`.
///
/// Every offset below is the doorbell offset that chain resolves to, counted
/// from `VF_CONF0` at zero with `DB_ENTRY_SIZE` of four.
const CHANNELS: [Channel; 14] = [
    Channel {
        label: "PEAK",
        input: "temp1_input",
        source: Source::Doorbell(0x274),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "NPU_PE0",
        input: "temp2_input",
        source: Source::Doorbell(0x278),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "NPU_PE1",
        input: "temp3_input",
        source: Source::Doorbell(0x27c),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "NPU_PE2",
        input: "temp4_input",
        source: Source::Doorbell(0x280),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "NPU_PE3",
        input: "temp5_input",
        source: Source::Doorbell(0x284),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "NPU_PE4",
        input: "temp6_input",
        source: Source::Doorbell(0x298),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "NPU_PE5",
        input: "temp7_input",
        source: Source::Doorbell(0x29c),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "NPU_PE6",
        input: "temp8_input",
        source: Source::Doorbell(0x2a0),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "NPU_PE7",
        input: "temp9_input",
        source: Source::Doorbell(0x2a4),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "MEMORY0",
        input: "temp10_input",
        source: Source::Doorbell(0x2b8),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "MEMORY1",
        input: "temp11_input",
        source: Source::Doorbell(0x2bc),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "AMBIENT",
        input: "temp12_input",
        source: Source::Doorbell(0x2c0),
        unit: Unit::Millidegree,
    },
    Channel {
        label: "RMS_TOTAL",
        input: "power1_average",
        source: Source::Doorbell(0x2c4),
        unit: Unit::Microwatt,
    },
    Channel {
        label: "RMS_TOTAL",
        input: "power1_max",
        source: Source::Doorbell(0x31c),
        unit: Unit::Microwatt,
    },
];

/// Temperature channels the chip publishes, `temp1` through `temp12`.
pub const TEMPERATURES: usize = 12;

/// The index of the channel `power1_average` publishes.
pub const POWER_AVERAGE: usize = 12;

/// The index of the channel `power1_max` publishes.
pub const POWER_MAXIMUM: usize = 13;

/// The label attribute name of each temperature channel, paired with
/// [`CHANNELS`] by position.
const TEMPERATURE_LABELS: [&str; TEMPERATURES] = [
    "temp1_label",
    "temp2_label",
    "temp3_label",
    "temp4_label",
    "temp5_label",
    "temp6_label",
    "temp7_label",
    "temp8_label",
    "temp9_label",
    "temp10_label",
    "temp11_label",
    "temp12_label",
];

/// The hwmon chip name prefix of every function this driver holds.
///
/// `npu_mgmt_ctrl_init` writes the name with `snprintf(mctrl->name,
/// sizeof(mctrl->name), "rngd%u", mctrl->npu_id)` at `npu_mgmt.c:901`, so the
/// rule is the literal `rngd` followed by the decimal instance number that
/// `npu_pdma_id_alloc` assigns at `npu_pdma.c:1087`. That allocator walks the
/// bus in domain and BDF order, so the first RNGD function on the host takes
/// instance zero and names its chip `rngd0`.
const CHIP_PREFIX: &str = "rngd";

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

/// The ordered bring-up this stream performs. Vector allocation and handler
/// installation are absent on purpose: the transfer stream owns them, and
/// this stream leaves every source masked at [`INITIAL_HOST_MASK`] so that
/// no source can raise an interrupt before a handler exists.
const BRING_UP: [Step; 9] = [
    Step {
        name: "match the PCI header against the RNGD identity",
        register: None,
    },
    Step {
        name: "enable memory decoding and become bus master",
        register: None,
    },
    Step {
        name: "publish a 47-bit coherent DMA mask",
        register: None,
    },
    Step {
        name: "reserve the memory regions under the driver name",
        register: None,
    },
    Step {
        name: "map BAR0, covering the bridge block and the doorbell window",
        register: None,
    },
    Step {
        name: "read the bridge version and accept product 0x511",
        register: Some(BRIDGE_VERSION),
    },
    Step {
        name: "read the PCIe link status",
        register: Some(LINK_STATUS),
    },
    Step {
        name: "read the doorbell hardware error word",
        register: Some(DOORBELL + 0x3fc),
    },
    Step {
        name: "mask every host interrupt source",
        register: Some(HOST_INTERRUPT_MASK),
    },
];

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
/// for and answers a refusal.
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
/// `npu_pdma_pci.c:620`–`:636`. PLL and HBM bits refuse probe. Power sense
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
        digits[at] = b'0' + (rest % 10) as u8;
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
        Err(refusal) => Err(refusal),
    }
}

/// The attribute name one channel publishes its label under.
///
/// `power1_max` carries no label of its own: hwmon names the whole power
/// channel once through `power1_label`, which [`POWER_AVERAGE`] publishes. A
/// caller asking for the maximum's label reads that refusal as "this channel
/// publishes no label attribute", not as an error.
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

/// The doorbell offset one channel reads, or a refusal when this tree carries
/// no register contract for it.
pub const fn channel_source(index: usize) -> Answer<usize> {
    match channel(index) {
        Ok(channel) => channel.source.offset(),
        Err(refusal) => Err(refusal),
    }
}

/// The value one hwmon channel publishes for a doorbell word.
///
/// The vendor's `npu_mgmt_hwmon.c:186-193` multiplies both power words by
/// 1000 before publishing hwmon microwatts. Temperature words already carry
/// millidegrees and are published unchanged. The register is interpreted as
/// a signed 32-bit value, matching the vendor's `%d` rendering.
///
/// A channel whose source is [`Source::Unavailable`] answers a refusal. This
/// function never produces a value the device did not supply.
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
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_vendor() -> i32 {
    match header() {
        Ok(header) => i32::from(header.vendor),
        Err(_) => crate::REFUSED,
    }
}

/// Carries the PCI device word to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_device() -> i32 {
    match header() {
        Ok(header) => i32::from(header.device),
        Err(_) => crate::REFUSED,
    }
}

/// Carries the PCI class word to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_class() -> i64 {
    match header() {
        Ok(header) => i64::from(header.class),
        Err(_) => i64::from(crate::REFUSED),
    }
}

/// Carries the PCI subsystem vendor word to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_subsystem_vendor() -> i32 {
    match header() {
        Ok(header) => i32::from(header.subsystem_vendor),
        Err(_) => crate::REFUSED,
    }
}

/// Carries the PCI subsystem device word to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_subsystem_device() -> i32 {
    match header() {
        Ok(header) => i32::from(header.subsystem_device),
        Err(_) => crate::REFUSED,
    }
}

/// Answers whether an observed PCI header names a function this driver binds.
///
/// The answer is one for a match and zero for every other identity, so the
/// kernel half refuses an unexpected function as a value rather than by
/// binding it and failing later.
#[unsafe(no_mangle)]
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_identity_name(
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, and `place` writes no more than that.
    unsafe { place(driver_name(), buffer, capacity) }
}

/// Carries [`probe`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_probe(function: u32) -> i32 {
    code(probe(function))
}

/// Carries [`remove`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_remove(function: u32) -> i32 {
    code(remove(function))
}

/// Carries [`steps`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_steps() -> i32 {
    count(steps())
}

/// Carries one bring-up step name to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_identity_step(
    index: usize,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    let name = match step(index) {
        Ok(step) => Ok(step.name),
        Err(refusal) => Err(refusal),
    };
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, and `place` writes no more than that.
    unsafe { place(name, buffer, capacity) }
}

/// Carries the BAR index the bring-up maps to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_control_bar() -> i32 {
    i32::from(CONTROL_BAR)
}

/// Carries the bytes of BAR0 the bring-up must reach to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_control_bytes() -> u64 {
    CONTROL_BYTES
}

/// Carries the BAR0 offset of the bridge version word to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_bridge_version_offset() -> u64 {
    BRIDGE_VERSION
}

/// Carries the BAR0 offset of the link status word to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_link_status_offset() -> u64 {
    LINK_STATUS
}

/// Carries the BAR0 offset of the host interrupt mask word to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_host_mask_offset() -> u64 {
    HOST_INTERRUPT_MASK
}

/// Carries the host interrupt mask a bring-up publishes to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_initial_host_mask() -> u32 {
    INITIAL_HOST_MASK
}

/// Carries the BAR0 offset of the doorbell window to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_doorbell_offset() -> u64 {
    DOORBELL
}

/// Carries the byte count of the doorbell window to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_doorbell_bytes() -> usize {
    DOORBELL_BYTES
}

/// Carries the doorbell offset of the hardware error word to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_hardware_error_offset() -> usize {
    HARDWARE_ERROR
}

/// Carries the coherent DMA address bit count to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_dma_address_bits() -> u32 {
    DMA_ADDRESS_BITS
}

/// Answers whether a bridge version word names the expected PLDA bridge.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_bridge_recognized(word: u32) -> i32 {
    i32::from(bridge_recognized(word))
}

/// Carries the bridge product identity to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_bridge_product(word: u32) -> u32 {
    bridge_product(word)
}

/// Carries the bridge DMA channel count to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_bridge_channels(word: u32) -> u32 {
    bridge_channels(word)
}

/// Carries the negotiated link width to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_link_width(word: u32) -> u32 {
    link_width(word)
}

/// Carries the negotiated link speed to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_link_speed(word: u32) -> u32 {
    link_speed(word)
}

/// Carries [`boot_failure`] to the kernel half.
///
/// The answer is zero when the word names no boot failure, and [`REFUSED`]
/// when it names one.
///
/// [`REFUSED`]: crate::REFUSED
#[unsafe(no_mangle)]
pub extern "C" fn rngd_identity_boot_failure(word: u32) -> i32 {
    match boot_failure(word) {
        Ok(_) => 0,
        Err(_) => crate::REFUSED,
    }
}

/// Carries the name of the boot failure a hardware error word reports.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_identity_boot_failure_name(
    word: u32,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    let name = match boot_failure(word) {
        Ok(_) => Err(Unserved::new("the device reports no boot failure")),
        Err(refusal) => Ok(refusal.contract()),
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_hwmon_name(
    chip: u32,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    if buffer.is_null() {
        return crate::REFUSED;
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
#[unsafe(no_mangle)]
pub extern "C" fn rngd_hwmon_channels() -> i32 {
    count(channels())
}

/// Carries the temperature channel count to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_hwmon_temperatures() -> i32 {
    match i32::try_from(TEMPERATURES) {
        Ok(value) => value,
        Err(_) => crate::REFUSED,
    }
}

/// Carries one channel label to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_hwmon_label(
    index: usize,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    let label = match channel(index) {
        Ok(channel) => Ok(channel.label),
        Err(refusal) => Err(refusal),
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
#[unsafe(no_mangle)]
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
#[unsafe(no_mangle)]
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
/// A channel this tree carries no register contract for answers a refusal,
/// which the kernel half publishes as an unavailable attribute.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_hwmon_offset(index: usize) -> i32 {
    count(channel_source(index))
}

/// Answers whether one channel publishes a value from a register this tree
/// carries a contract for.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_hwmon_available(index: usize) -> i32 {
    i32::from(channel_source(index).is_ok())
}

/// Carries one channel reading to the kernel half.
///
/// The answer is zero when the reading is placed in `value`, and a refusal
/// code otherwise.
///
/// # Safety
///
/// `value` addresses a writable `i64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_hwmon_reading(
    index: usize,
    word: u32,
    value: *mut i64,
) -> i32 {
    match reading(index, word) {
        Ok(reading) => {
            if value.is_null() {
                return crate::REFUSED;
            }
            // SAFETY: the caller states that `value` addresses a writable
            // `i64`, and the null case answered above.
            unsafe { value.write(reading) };
            0
        }
        Err(_) => crate::REFUSED,
    }
}
