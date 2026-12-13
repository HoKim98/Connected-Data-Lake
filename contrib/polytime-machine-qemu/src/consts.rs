//! Every constant of this crate.

/// The memory backend of the guest RAM, which the emulator maps shared, ahead
/// of its size and its file.
pub(crate) const BACKEND: &str = "memory-backend-file,id=ram,share=on";

/// The A64 words at `VECTOR` of the boot image: the vector of a synchronous
/// exception at the level of the record, which writes the stop word and
/// powers the board off, and from the word `START` the start, which reads its
/// values from the first bytes of the boot image.
pub(crate) const BOOT: [u32; 24] = [
    0x10ff_f000, // adr x0, <the boot image>
    0xf940_3001, // ldr x1, [x0, #0x60]: the address of the stop word
    0xf900_0020, // str x0, [x1]: a value other than zero
    0xf940_1800, // ldr x0, [x0, #0x30]: the PSCI function SYSTEM_OFF
    0xd400_0002, // hvc #0
    0x10ff_ef60, // adr x0, <the boot image>
    0xa940_0801, // ldp x1, x2, [x0]
    0xd518_1041, // msr cpacr_el1, x1
    0xd518_a202, // msr mair_el1, x2
    0xa941_0801, // ldp x1, x2, [x0, #0x10]
    0xd518_2041, // msr tcr_el1, x1
    0xd518_2002, // msr ttbr0_el1, x2
    0xa942_0801, // ldp x1, x2, [x0, #0x20]
    0xd518_c001, // msr vbar_el1, x1
    0xd503_3fdf, // isb
    0xd518_1002, // msr sctlr_el1, x2
    0xd503_3fdf, // isb
    0xa943_d013, // ldp x19, x20, [x0, #0x38]: linear memory and the globals
    0xa944_8415, // ldp x21, x1, [x0, #0x48]: the exchange area and the stack
    0x9100_003f, // mov sp, x1
    0xf940_2c01, // ldr x1, [x0, #0x58]: the entry of the record
    0xd63f_0020, // blr x1
    0x10ff_ed40, // adr x0, <the boot image>
    0x17ff_ffec, // b <the fourth word>
];

/// The offset of the image of the DPU Machine in the boot image, right past
/// the translation table.
pub(crate) const CODE: usize = 0x2000;

/// The value of `CPACR_EL1`: the floating point and vector registers at the
/// level of the record.
pub(crate) const CPACR: u64 = 0x30_0000;

/// The emulator of the default machine, resolved on the host's PATH.
pub(crate) const EMULATOR: &str = "qemu-system-aarch64";

/// The arguments of every boot: the board `virt` over the guest RAM `ram`,
/// the processor with every feature QEMU models, KVM where the host offers
/// it and TCG elsewhere, and zero default devices and displays.
pub(crate) const FLAGS: [&str; 11] = [
    "-machine",
    "virt,memory-backend=ram",
    "-cpu",
    "max",
    "-accel",
    "kvm",
    "-accel",
    "tcg",
    "-nodefaults",
    "-display",
    "none",
];

/// The bytes the guest RAM spans a whole count of: one mebibyte.
pub(crate) const GRAIN: u64 = 1 << 20;

/// The offset of the boot image in the guest RAM, past the device tree QEMU
/// writes at its start.
pub(crate) const IMAGE: u64 = 0x20_0000;

/// The value of `MAIR_EL1`: attribute 0 is normal memory, write-back.
pub(crate) const MAIR: u64 = 0xff;

/// The block descriptor bits of one gibibyte of the identity map: attribute
/// 0, inner shareable, accessed.
pub(crate) const NORMAL: u64 = 0x701;

/// The PSCI function `SYSTEM_OFF`, which ends the emulator.
pub(crate) const OFF: u64 = 0x8400_0008;

/// The address of the guest RAM of the board `virt`.
pub(crate) const RAM: u64 = 0x4000_0000;

/// The value of `SCTLR_EL1`: its reserved ones, the map, and the data and
/// instruction caches.
pub(crate) const SCTLR: u64 = 0x30d0_1805;

/// The bytes of the stack of one run.
pub(crate) const STACK: usize = 1 << 20;

/// The word of `BOOT` where the start lies, the word the processor runs
/// first.
pub(crate) const START: usize = 5;

/// The offset of the translation table in the boot image: 512 block
/// descriptors of one gibibyte each.
pub(crate) const TABLE: usize = 0x1000;

/// The value of `TCR_EL1`: 39 bits of address from `TTBR0_EL1` in pages of
/// four kibibytes, write-back and inner shareable walks, 40 bits of physical
/// address, and zero walks from `TTBR1_EL1`.
pub(crate) const TCR: u64 = 0x2_0080_3519;

/// The offset of `BOOT` in the boot image, the offset of the vector of a
/// synchronous exception at the current level from `VBAR_EL1`.
pub(crate) const VECTOR: usize = 0x200;
