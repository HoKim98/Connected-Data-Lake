//! Every constant this crate defines.

/// The management window the RNGD interface states, as a device address.
pub(crate) const WINDOW_BASE: usize = 0x00c0_2000_0000;

/// The management window the RNGD interface states, as a byte count.
pub(crate) const WINDOW_SIZE: usize = (48usize << 30) - (512usize << 20);

pub(crate) mod admin {
    pub(crate) const MEMORY: usize = 0x0010_0000;

    pub(crate) const CONTROL: usize = 0x0010_0400;

    pub(crate) const CQ_TAIL: usize = MEMORY + 0x164;

    pub(crate) const CQ_HEAD: usize = MEMORY + 0x168;

    pub(crate) const SQE: usize = MEMORY + 0x16c;

    pub(crate) const CQE: usize = MEMORY + 0x1ec;

    pub(crate) const SQ_TAIL: usize = CONTROL;

    pub(crate) const SQ_HEAD: usize = CONTROL + 8;

    pub(crate) const HW_ERROR: usize = MEMORY + 0x3fc;

    pub(crate) const WORDS: u32 = 32;

    pub(crate) const PAYLOAD: usize = 29;

    pub(crate) const TIMEOUT_MS: usize = 1000;

    pub(crate) const NO_DEVICE: i32 = -19;

    pub(crate) const BUSY: i32 = -16;

    pub(crate) const INVALID: i32 = -22;

    pub(crate) const IO: i32 = -5;

    pub(crate) const TIMEOUT: i32 = -110;

    /// Completion polls before the wait yields; firmware answers most commands
    /// within this span, so a command costs microseconds instead of a jiffy.
    pub(crate) const COMPLETION_SPINS: u32 = 256;

    /// Bound on one command's completion in monotonic time.
    pub(crate) const COMPLETION_NS: u64 = 5_000_000_000;

    /// The doorbell word the firmware publishes the card's HBM size in, in MiB:
    /// the word after the eight function data words (`INFO_HBM_SZ_MB_ADDR`).
    pub(crate) const HBM_MIB_WORD: usize = 0x40;

    /// HBM as the elements address it (`PE_HBM_ADDR_BASE`).
    pub(crate) const ELEMENT_MEMORY_BASE: u64 = 0xc0_0000_0000;

    /// The span the firmware keeps for itself at the bottom of HBM
    /// (`NPU_FW_SIZE`), which element addresses skip.
    pub(crate) const FIRMWARE_RESERVATION: u64 = 512 << 20;
}

pub(crate) mod capture {
    /// Bytes of one record header.
    pub(crate) const HEADER: usize = 48;

    /// A record of one host transfer.
    pub(crate) const TRANSFER: u32 = 0;

    /// A record of one PE request.
    pub(crate) const REQUEST: u32 = 1;

    pub(crate) const MAGIC: u32 = u32::from_le_bytes(*b"RCAP");

    pub(crate) const INVALID: i32 = -22;

    pub(crate) const NO_MEMORY: i32 = -12;
}

pub(crate) mod identity {
    use core::ptr;

    use kernel::{bindings, ffi::c_int};

    /// Temperature channels the chip publishes.
    pub(crate) const TEMPERATURES: usize = 12;

    /// Channels the chip publishes, twelve temperatures and two power words.
    pub(crate) const CHANNELS: usize = 14;

    /// Sysfs attributes the chip publishes: one value and one label for each
    /// temperature, then `power1_average`, `power1_max` and one `power1_label`.
    pub(crate) const ATTRIBUTES: usize = TEMPERATURES * 2 + 3;

    /// Bytes one name occupies, terminator included.
    pub(crate) const NAME_BYTES: usize = 24;

    /// The file mode every attribute this stream publishes carries.
    pub(crate) const READ_ONLY: u16 = 0o444;

    /// The class mask an exact class match uses: base, sub and interface.
    pub(crate) const CLASS_MASK: u32 = 0x00ff_ffff;

    /// Bytes of a sysfs buffer a show handler fills at most.
    pub(crate) const PAGE: usize = 4096;

    /// The module name `__pci_register_driver` records beside the driver.
    pub(crate) const MODULE_NAME: &[u8] = b"furiosa_rngd\0";

    /// No such device.
    pub(crate) const ENODEV: c_int = -19;

    /// No space left on device.
    pub(crate) const ENOSPC: c_int = -28;

    /// Input/output error.
    pub(crate) const EIO: c_int = -5;

    /// Invalid argument.
    pub(crate) const EINVAL: c_int = -22;

    /// No data available.
    pub(crate) const ENODATA: c_int = -61;

    /// An attribute with no name and no reader, which registration replaces.
    pub(crate) const EMPTY_ATTRIBUTE: bindings::device_attribute =
        bindings::device_attribute {
            attr: bindings::attribute {
                name: ptr::null(),
                mode: READ_ONLY,
            },
            show: None,
            store: None,
        };

    /// A match entry that matches nothing, which registration replaces and
    /// which terminates the table.
    pub(crate) const EMPTY_ID: bindings::pci_device_id =
        bindings::pci_device_id {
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
    pub(crate) const EMPTY_GROUP: bindings::attribute_group =
        bindings::attribute_group {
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
}

pub(crate) mod manage {
    use kernel::ffi::{c_char, c_int};

    /// The management class name, `NPU_MGMT_CLASS_NAME`.
    ///
    /// This stream registers it, and it is the name
    /// `contrib/polytime-machine-npu/src/arch/furiosa/rngd.rs:54` carries as
    /// `MANAGEMENT_CLASS`, so `/sys/class/rngd_mgmt/rngd!npu{N}mgmt` is a
    /// directory of this stream's attributes. The node stream reuses this class
    /// for management-side character devices.
    pub(crate) const CLASS_NAME: &[u8] = b"rngd_mgmt\0";

    /// The format `device_create_with_groups` reads, which takes the whole name
    /// as one argument so no number is promoted through the variadic
    /// boundary.
    pub(crate) const NAME_FORMAT: &[u8] = b"%s\0";

    /// The number of processing elements one function carries.
    ///
    /// This is `manage::ELEMENTS`, and `rngd_manage_elements` answers the same
    /// number at run time. [`report`] prints that answer beside the number of
    /// fields a reading of `pe_occupancy` took, so a tree where the two ever
    /// disagreed would say so in its first line.
    pub(crate) const ELEMENTS: usize = 8;

    /// The bytes one `pe_occupancy` rendering occupies.
    ///
    /// This is `manage::OCCUPANCY_BYTES`: one digit and one newline per
    /// element.
    pub(crate) const OCCUPANCY_BYTES: usize = ELEMENTS * 2;

    /// The code a text other than one whole `pe_occupancy` rendering answers.
    ///
    /// This is `manage::MALFORMED`, `-EINVAL`.
    pub(crate) const MALFORMED: i32 = -22;

    /// The widest management device name, `rngd/npu7mgmt` and its terminator.
    pub(crate) const NAME_BYTES: usize = 32;

    /// The largest error the kernel encodes inside a pointer, `MAX_ERRNO`.
    pub(crate) const MAX_ERRNO: usize = 4095;

    /// The code an absent device answers, `-ENODEV`.
    pub(crate) const ABSENT: c_int = -19;

    /// The code an absent device answers a reader, `-ENODEV`.
    ///
    /// A sysfs `show` answers a byte count or a negative code in the same
    /// width, which is why this constant carries the code in that width.
    pub(crate) const ABSENT_ANSWER: isize = -19;

    /// The code `-EBUSY`, which a device that already exists answers and which
    /// an element an open file holds answers a writer of `pe_holders`.
    pub(crate) const PRESENT: c_int = -16;

    /// The code a class name another registrar holds answers, `-EEXIST`.
    pub(crate) const PRESENT_CLASS: c_int = -17;

    /// The code a failed allocation answers, `-ENOMEM`.
    pub(crate) const NO_MEMORY: c_int = -12;

    /// The code a request outside this attribute's set answers, `-EINVAL`.
    pub(crate) const INVALID: c_int = -22;

    /// One newline, in the character type the kernel spells strings with.
    pub(crate) const NEWLINE: c_char = 10;

    /// The incarnation a holder recorded by its number alone carries.
    ///
    /// This is `manage::UNIDENTIFIED`, the token the table answers to every
    /// reader and every release. A caller whose `group_leader` is null is
    /// recorded by it, because its own `tgid` is then all [`caller`] has to
    /// read. A caller with no task record at all is recorded by nothing:
    /// [`caller`] answers process zero for it, and the table fails a claim
    /// in process zero's name with `-EINVAL`.
    pub(crate) const UNIDENTIFIED: u64 = 0;

    /// The name the module parameter carries.
    pub(crate) const PARAMETER_NAME: &[u8] = b"functions\0";

    /// Two groups of four PE frequencies with a NoC word between them.
    pub(crate) const FREQUENCY_OFFSETS: [usize; 8] =
        [0x2f0, 0x2f4, 0x2f8, 0x2fc, 0x304, 0x308, 0x30c, 0x310];
}

pub(crate) mod native_boot {
    pub(crate) const IMAGE_BASE: u64 = 0xffff_ffc0_1000_0000;

    pub(crate) const SRAM_BYTES: usize = 8 * 1024 * 1024;

    pub(crate) const PE_BAR_BYTES: u64 = 0x2000_0000;

    pub(crate) const PE_SPM_PHYSICAL: u64 = 0x1_0000_0000;

    pub(crate) const PE_SPM_RESOURCE_BYTES: u64 = 0x0038_0000;

    pub(crate) const HBM_IMAGE_BASE: u64 = 0xc0_1000_0000;

    pub(crate) const HBM_IMAGE_STRIDE: u64 = 0x0040_0000;

    pub(crate) const INVALID: i32 = -22;

    pub(crate) const DEVICE: i32 = -19;

    pub(crate) const IO: i32 = -5;

    pub(crate) const TIMEOUT: i32 = -110;

    pub(crate) const BUSY: i32 = -16;

    /// Bytes of a release string the firmware answers (three words).
    pub(crate) const RELEASE_BYTES: usize = 12;
}

pub(crate) mod node {
    use kernel::{bindings, ffi::c_int};

    /// Character devices one function publishes: the freestanding half's
    /// twenty-two fixed nodes and its fourteen element nodes, one per aligned
    /// group of one, two or four of a function's eight elements.
    pub(crate) const NODES: usize = 36;

    /// Name of the management character-device region. Its class is the
    /// `rngd_mgmt` class owned by the management attribute stream.
    pub(crate) const REGION_MANAGEMENT: &[u8] = b"rngd_mgmt\0";

    /// The class carrying the sixteen channel character devices, and the name
    /// of their character-device region, as the vendor names it in
    /// `npu_pdma.h:51`.
    pub(crate) const CLASS_CHANNEL: &[u8] = b"rngd_pdma\0";

    /// The name the freestanding half's node table gives the vendor class of a
    /// management-side node, which selects [`MANAGEMENT`] here.
    pub(crate) const TABLE_MANAGEMENT: &[u8] = b"rngd_mgmt";

    /// The longest device name the table produces plus room for a terminator.
    pub(crate) const NAME_BYTES: usize = 32;

    /// The role ordinals the freestanding half publishes.
    pub(crate) const ROLE_WINDOW: i32 = 1;

    pub(crate) const ROLE_MANAGEMENT: i32 = 0;

    pub(crate) const ROLE_CHANNEL: i32 = 2;

    pub(crate) const ROLE_REMOTE_CHANNEL: i32 = 3;

    pub(crate) const ROLE_MAPPING: i32 = 4;

    pub(crate) const ROLE_PEER_MEMORY: i32 = 5;

    pub(crate) const ROLE_ELEMENT: i32 = 6;

    /// Minor numbers one character-device region carries below its major.
    pub(crate) const MINOR_BITS: u32 = 20;

    /// `-ENXIO`, for a node with no device behind it.
    pub(crate) const NO_ADDRESS: c_int = -6;

    /// `-ENOMEM`.
    pub(crate) const NO_MEMORY: c_int = -12;

    /// `-EFAULT`.
    pub(crate) const NO_ACCESS: c_int = -14;

    /// `-ENODEV`.
    pub(crate) const NO_OPERATION: c_int = -19;

    /// `-EINVAL`.
    pub(crate) const OUTSIDE: c_int = -22;

    /// `-ENOSYS`, for an interface another stream of this driver owes.
    pub(crate) const UNSERVED: c_int = -38;

    /// `-EAGAIN`: io_uring issues the command again on io-wq.
    pub(crate) const AGAIN: c_int = -11;

    /// The largest user-page transfer a submitting thread starts itself:
    /// pinning its pages there costs tens of microseconds, and a larger
    /// transfer pins on io-wq beside the ring's further submissions.
    pub(crate) const INLINE_BYTES: u64 = 1 << 20;

    /// The smallest transfer that stripes across the channels free at its
    /// admission: a transfer of one MiB already runs faster on the striped
    /// channels than on one.
    pub(crate) const STRIPE_BYTES: u64 = 1 << 20;

    /// The most channels one striped transfer takes.
    pub(crate) const STRIPES: usize = 8;

    pub(crate) const URING_NONBLOCK: u32 = 1 << 31;

    pub(crate) const URING_UNLOCKED: u32 = 2;

    pub(crate) const URING_CANCEL: u32 = 1 << 11;

    pub(crate) const URING_IOPOLL: u32 = 1 << 10;

    pub(crate) const URING_QUEUED: i32 = -529;

    pub(crate) const HBM_BASE: u64 = 0xc0_0000_0000;

    pub(crate) const HBM_USABLE: u64 = (48u64 << 30) - (512u64 << 20);

    pub(crate) const PF_HBM_OFFSET: u64 = 256u64 << 20;

    /// The page-attribute value a non-cached mapping adds.
    ///
    /// `pgprot_noncached` on this architecture is
    /// `__pgprot(cachemode2protval(_PAGE_CACHE_MODE_UC_MINUS) |
    /// pgprot_val(prot))`, a plain disjunction. `cachemode2protval` is an
    /// exported function and `_PAGE_CACHE_MODE_UC_MINUS` is a generated
    /// constant, so the attribute is read from this kernel rather than
    /// written here.
    pub(crate) const UNCACHED: bindings::page_cache_mode =
        bindings::page_cache_mode__PAGE_CACHE_MODE_UC_MINUS;
}

pub(crate) mod p2pmem {
    use kernel::ffi::c_int;

    pub(crate) const BAR: c_int = 4;

    pub(crate) const NO_DEVICE: c_int = -19;

    pub(crate) const NO_MEMORY: c_int = -12;

    pub(crate) const NO_ACCESS: c_int = -14;

    pub(crate) const OUTSIDE: c_int = -22;

    pub(crate) const HELD: c_int = -16;

    /// The byte offset of the P2P window inside BAR4.
    pub(crate) const P2P_OFFSET: u64 = 256 << 20;
}

pub(crate) mod pe {
    pub(crate) const PES: usize = 8;

    pub(crate) const CQ_BYTES: usize = 4096;

    pub(crate) const PE_BYTES: usize = 512 * 1024 * 1024;

    pub(crate) const PE_MAP_BYTES: usize = 0x801000;

    pub(crate) const SQ_ENTRIES: u32 = 127;

    pub(crate) const CQ_ENTRIES: u32 = 255;

    pub(crate) const MAX_REPLY_BYTES: usize = (CQ_ENTRIES as usize - 1) * 8;

    pub(crate) const PE_WINDOW_DISPLACEMENT: u64 = 0x1000_0000;

    pub(crate) const WAIT_MS: usize = 60_000;

    pub(crate) const WAIT_NS: u64 = 60_000_000_000;

    /// The lock polls a waiter spins before it sleeps.
    pub(crate) const LOCK_SPINS: u32 = 4096;

    pub(crate) const PENDING_SLOTS: usize = 256;

    pub(crate) const IO_URING_QUEUED: i32 = -529;

    pub(crate) const BUSY: i32 = -16;

    pub(crate) const DEVICE: i32 = -19;

    pub(crate) const INVALID: i32 = -22;

    pub(crate) const IO: i32 = -5;

    pub(crate) const TIMEOUT: i32 = -110;

    /// Task-side counters: a compiled task accumulates `{count:u64, ticks:u64}`
    /// pairs in the lead PE's unused IPC queues 32..63.
    pub(crate) const PROFILE_BASE: usize = 0x40_8000;

    pub(crate) const PROFILE_BYTES: usize = 0x8000;
}

pub(crate) mod peer {
    pub(crate) const REMOTES: usize = 7;

    pub(crate) const ENTRIES: usize = 16;

    pub(crate) const HBM_OFFSET: u64 = 0x1000_0000;

    pub(crate) const HBM_SPAN: u64 = (48u64 << 30) - (512u64 << 20);

    pub(crate) const REMOTE_BASE: u64 = 0x80_0000_0000;

    pub(crate) const REMOTE_END: u64 = 0x90_0000_0000;

    pub(crate) const PE_BASE: u64 = 0xc0_0000_0000;

    pub(crate) const EINVAL: i32 = -22;

    pub(crate) const EBUSY: i32 = -16;

    pub(crate) const ENODEV: i32 = -19;

    pub(crate) const EIO: i32 = -5;

    /// Bytes of the outbound fallback buffer a function's default slave names
    /// (`DEFAULT_SLAVE_SIZE`).
    pub(crate) const DEFAULT_SLAVE_BYTES: usize = 64;
}

pub(crate) mod peer_pdma {
    pub(crate) const BUSY: i32 = -16;

    pub(crate) const TIMEOUT: i32 = -110;

    pub(crate) const DMA_WAIT_NS: u64 = 1_000_000_000;
}

pub(crate) mod record {
    /// The bytes one `firmware_slots` record holds.
    pub(crate) const SLOT_BYTES: usize = 256;

    /// `-EINVAL`, a record text outside the `key=value` form.
    pub(crate) const INVALID: i32 = -22;

    /// `-EBUSY`, a record another writer holds at this moment.
    pub(crate) const BUSY: i32 = -16;
}

pub(crate) mod table {
    /// Entries one page holds.
    pub(crate) const PAGE: usize = 64;

    /// Function indices one table addresses: one PCI segment's function space.
    pub(crate) const SPAN: usize = 256 * 32 * 8;

    pub(crate) const PAGES: usize = SPAN / PAGE;

    /// `-ENODEV`, an index outside the function space.
    pub(crate) const NO_DEVICE: i32 = -19;

    /// `-ENOMEM`, a page the allocator failed.
    pub(crate) const NO_MEMORY: i32 = -12;
}

pub(crate) mod transfer {
    pub(crate) const DMA_CHUNK: usize = 1024 * 1024;

    pub(crate) const USER_BOUNCE_CHUNK: usize = 4 * 1024 * 1024;

    pub(crate) const DIRECT_DMA_CHUNK: usize = 32 * 1024 * 1024;

    pub(crate) const DIRECT_DMA_MINIMUM: usize = 16 * 1024 * 1024;

    pub(crate) const DIRECT_DOWNLOAD_MINIMUM: usize = 256 * 1024;

    /// The smallest pinned user region a channel request returns for reuse:
    /// the same process's next request over the same range takes it pinned
    /// and mapped.
    pub(crate) const REGION_REUSE_BYTES: usize = 4 * 1024 * 1024;

    /// The pinned user regions one function keeps for reuse.
    pub(crate) const REGION_SLOTS: usize = 32;

    pub(crate) const DMA_TIMEOUT_MS: usize = 1000;

    pub(crate) const DMA_TIMEOUT_NS: u64 = 1_000_000_000;

    /// The vectors the bridge requests, which the freestanding half also
    /// states.
    pub(crate) const VECTORS: u32 = 32;

    /// The register number the start plan gives the control word, which is the
    /// last step of the plan.
    pub(crate) const CONTROL_REGISTER: usize = 7;

    /// The register number the status word occupies.
    pub(crate) const STATUS_REGISTER: usize = 8;
}
