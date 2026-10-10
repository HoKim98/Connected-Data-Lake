//! Every constant this crate defines.

/// The code the kernel boundary carries for an interface this crate leaves
/// unserved. It is `-ENOSYS`, which a caller reads as "the driver leaves this
/// operation unimplemented".
pub const UNSERVED: i32 = -38;

/// The code the kernel boundary carries for a caller-supplied buffer too
/// small for the answer. It is `-ENOSPC`.
pub const NO_ROOM: i32 = -28;

/// The page size wasm-direct-core reports for this target.
pub const PAGE: usize = wasm_direct_core::page::PAGE_SIZE;

pub(crate) mod identity {
    use crate::identity::Channel;
    use crate::identity::Source;
    use crate::identity::Step;
    use crate::identity::Unit;

    /// The PCI vendor word FuriosaAI publishes, `PCI_VENDOR_ID_FURIOSA` at
    /// `npu_fn_config.h:22` of the RNGD 2026.3.1 source and the `vendor`
    /// attribute of every bound function on the accelerator host.
    pub const VENDOR: u16 = 0x1ed2;

    /// The PCI device word an RNGD function publishes,
    /// `PCI_DEVICE_ID_FURIOSA_RNGD` at `npu_fn_config.h:24`.
    pub const DEVICE: u16 = 0x0001;

    /// The PCI class word an RNGD function publishes: base class `0x12`,
    /// processing accelerator, with a zero subclass and interface. Read from
    /// the `class` attribute of a bound function.
    pub const CLASS: u32 = 0x0012_0000;

    /// The PCI subsystem vendor word an RNGD function publishes.
    pub const SUBSYSTEM_VENDOR: u16 = 0x1ed2;

    /// The PCI subsystem device word an RNGD function publishes.
    pub const SUBSYSTEM_DEVICE: u16 = 0x0001;

    /// The driver name a bound function's `driver` symbolic link resolves to,
    /// `NPU_MOD_NAME` at `npu_pdma.h:52`. The same name reserves the memory
    /// regions, so vendor userspace finds the same string this driver
    /// publishes.
    pub const DRIVER_NAME: &str = "furiosa_rngd";

    /// Function indices one host holds: the PCI segment's whole function space,
    /// so a host binds every function it carries. `MAX_NPU_IN_GROUP` bounds a
    /// peer group, which is a different count.
    pub const FUNCTIONS: u32 = 1 << 16;

    /// The BAR index carrying the PLDA bridge, the MSI-X source block and the
    /// doorbell window.
    pub const CONTROL_BAR: u8 = 0;

    /// Displacement of the PLDA bridge register block inside BAR0,
    /// `PCIE_BRIDGE_OFFSET` at `npu_fn_config.h:27`, which
    /// `contrib/polytime-machine-npu/src/arch/furiosa/rngd/pcie.rs:7` carries
    /// as `BRIDGE`.
    pub const BRIDGE: u64 = 0x4000_0000;

    /// Displacement of the RNGD MSI-X interface block inside BAR0,
    /// `MSIX_INTF_OFFSET` at `npu_fn_config.h:37`, which `pcie.rs:10` carries
    /// as `MSIX`. This module reads no register in that block; the transfer
    /// stream owns it.
    pub const MSIX: u64 = 0x4002_0000;

    /// Displacement of the doorbell window inside BAR0, `DB_IPC_MEM_OFFSET` at
    /// `npu_fn_config.h:38`. The vendor driver forms its doorbell pointer at
    /// this displacement in `npu_check_boot_failure` (`npu_pdma_pci.c:618`)
    /// and in `npu_read_fn_config` (`npu_pdma_pci.c:965`), and every offset
    /// in `doorbell_address_map.h` counts from there.
    pub const DOORBELL: u64 = 0x0010_0000;

    /// Bytes the doorbell window covers, `DOORBELL_MEM_SIZE` of `SZ_1K` at
    /// `doorbell_address_map.h:27`.
    pub const DOORBELL_BYTES: usize = 0x400;

    /// Bytes of BAR0 a bring-up must reach to read both the bridge block and
    /// the doorbell window. The bridge sits far above the doorbell, so the
    /// bridge block fixes the requirement.
    pub const CONTROL_BYTES: u64 = BRIDGE + 0x4000;

    /// Bridge product identity the driver expects, `PLDA_BRIDGE_PRODUCT_ID` at
    /// `plda_address_map.h:94`, which `pcie.rs:34` carries as `PRODUCT_ID`.
    pub const PRODUCT_ID: u32 = 0x511;

    /// BAR0 offset of the bridge version word, `PLDA_BRIDGE_VER` at
    /// `plda_address_map.h:1`, reached through
    /// `Function::Physical::bridge_version` in `pcie.rs:183`.
    pub const BRIDGE_VERSION: u64 = BRIDGE;

    /// BAR0 offset of the PCIe link status word, `PLDA_PCIE_BASIC_STATUS` at
    /// `plda_address_map.h:26`, reached through
    /// `Function::Physical::link_status` in `pcie.rs:188`.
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
    /// `doorbell_address_map.h:155`, which is one entry below
    /// `DOORBELL_MEM_END`.
    pub const HARDWARE_ERROR: usize = DOORBELL_BYTES - 4;

    /// Hardware error bit reporting a PLL lock failure,
    /// `DOORBELL_HW_ERR_PLL_LOCK_FAIL_MASK` at `doorbell_hw_error.h:21`.
    pub const ERROR_PLL_LOCK: u32 = 1 << 0;

    /// Hardware error bit reporting an HBM training failure,
    /// `DOORBELL_HW_ERR_HBM_TRAINING_FAIL_MASK` at `doorbell_hw_error.h:23`.
    pub const ERROR_HBM_TRAINING: u32 = 1 << 1;

    /// Hardware error bit reporting a power sense the firmware rejected,
    /// `DOORBELL_HW_ERR_PWR_SENSE_INVALID_MASK` at `doorbell_hw_error.h:24`.
    pub const ERROR_POWER_SENSE: u32 = 1 << 2;

    /// The channel table, in the order the vendor's sensor enum declares it at
    /// `npu_mgmt_hwmon.c:44` and in the order `npu_sensor_show` reads its words
    /// at `npu_mgmt_hwmon.c:151` through `:191`.
    ///
    /// Every offset below is the doorbell offset that chain resolves to,
    /// counted from `VF_CONF0` at zero with `DB_ENTRY_SIZE` of four.
    pub(crate) const CHANNELS: [Channel; 14] = [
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
    pub(crate) const TEMPERATURE_LABELS: [&str; TEMPERATURES] = [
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
    /// sizeof(mctrl->name), "rngd%u", mctrl->npu_id)` at `npu_mgmt.c:901`, so
    /// the rule is the literal `rngd` followed by the decimal instance
    /// number that `npu_pdma_id_alloc` assigns at `npu_pdma.c:1087`. That
    /// allocator walks the bus in domain and BDF order, so the first RNGD
    /// function on the host takes instance zero and names its chip `rngd0`.
    pub(crate) const CHIP_PREFIX: &str = "rngd";

    /// The ordered bring-up this stream performs. Vector allocation and handler
    /// installation are absent on purpose: the transfer stream owns them, and
    /// this stream leaves every source masked at [`INITIAL_HOST_MASK`] so that
    /// every source stays silent until a handler exists.
    pub(crate) const BRING_UP: [Step; 9] = [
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
}

pub(crate) mod manage {

    /// The number of processing elements one RNGD function carries.
    ///
    /// The vendor source index records `NPU_PE_NUM = 8` in
    /// `npu_fn_config.h:76`, and `pe_occupancy_show:824` emits one line per
    /// element, which is the eight whitespace fields
    /// `contrib/polytime-machine-npu/src/arch/furiosa/rngd/ runtime.rs`
    /// requires before it opens an inference session.
    pub const ELEMENTS: usize = 8;

    /// The function indices one holder table covers: the PCI segment's whole
    /// function space, with pages allocated as functions bind.
    pub const FUNCTIONS: usize = crate::consts::table::SPAN;

    /// The number of bytes one command name occupies.
    ///
    /// This is the kernel's `TASK_COMM_LEN`, the width of `task_struct::comm`.
    pub const COMMAND: usize = 16;

    /// The bytes one [`occupancy`] rendering occupies: one digit and one
    /// newline per processing element.
    pub const OCCUPANCY_BYTES: usize = ELEMENTS * 2;

    /// The management class the vendor driver registers, `NPU_MGMT_CLASS_NAME`.
    pub const CLASS: &str = "rngd_mgmt";

    /// The management device name, before the chip number joins it.
    ///
    /// The kernel replaces `/` with `!` in a kobject name, so the device named
    /// `rngd/npu0mgmt` appears as `/sys/class/rngd_mgmt/rngd!npu0mgmt` and,
    /// when a node stream gives it a device number, as
    /// `/dev/rngd/npu0mgmt`.
    pub const DEVICE_PREFIX: &str = "rngd/npu";

    /// The management device name, after the chip number.
    pub const DEVICE_SUFFIX: &str = "mgmt";

    /// The attribute that carries the occupancy bitmap.
    pub const OCCUPANCY_ATTRIBUTE: &str = "pe_occupancy";

    /// The attribute that carries device health, `HEALTH_ATTRIBUTE` in this
    /// tree.
    pub const HEALTH_ATTRIBUTE: &str = "device_state";

    /// The attribute that carries this driver's holder table.
    ///
    /// It is this driver's own attribute beside the vendor attributes. It is
    /// the one name in this driver's listing absent from the card's listing,
    /// and the module documentation above names it as an addition,
    /// says what the addition costs and says why it stands: the card
    /// publishes no process identifier anywhere, and `furiosa-smi ps`
    /// resolves a holder by walking `/proc` for the device nodes each
    /// process has open. This attribute answers the same pairing from the
    /// driver's own record, so the pairing is readable without the vendor
    /// tool and without a processing-element node to open.
    pub const HOLDER_ATTRIBUTE: &str = "pe_holders";

    /// The platform this driver serves, `NPU_PLATFORM_TYPE`.
    pub const PLATFORM_TYPE: &str = "FuriosaAI\n";

    /// The device type this driver serves, `NPU_DEVICE_TYPE`.
    pub const DEVICE_TYPE: &str = "RNGD\n";

    /// The `version` attribute this driver publishes.
    ///
    /// `version_show:569` is `sysfs_emit(buf, "%s, %s\n", NPU_MOD_VERSION,
    /// NPU_COMMIT_NUMBER)`, so the format is the vendor's and the two values
    /// are this driver's own. This driver publishes no vendor version:
    /// `2026.3.1, e28c5c0` names the vendor driver alone.
    pub const VERSION: &str = "0.1.0, wasm-direct\n";

    /// The code an absent function or element answers, `-ENODEV`.
    pub const ABSENT: i32 = -19;

    /// The code an element another process holds answers, `-EBUSY`.
    ///
    /// `npu_pe_ncdev_open:208` fails a second opener of any covered element, so
    /// a claim of a held element is a fault rather than a shared tenancy.
    pub const HELD: i32 = -16;

    /// The code a release answers when the caller holds nothing, `-EINVAL`.
    ///
    /// A claim answers it too when the caller names process zero, because the
    /// kernel gives that number to the idle task, which opens and holds
    /// nothing.
    pub const NOT_HELD: i32 = -22;

    /// The code a text other than one whole `pe_occupancy` rendering answers,
    /// `-EINVAL`.
    ///
    /// [`occupancy_fields`] answers this to a text that is shorter than
    /// [`ELEMENTS`] fields, longer than them, or spelled some other way, so a
    /// reader that took part of the attribute is told it took part rather than
    /// handed what it managed to take.
    pub const MALFORMED: i32 = -22;

    /// The code a read answers when the pair moved under it, `-EAGAIN`.
    ///
    /// It is a reader's answer alone. A claim of an element this table carries
    /// answers what `npu_pe_ncdev_open` answers, which is the reservation it
    /// made or `-EBUSY` naming the holder, and a release of one answers the
    /// exchange it made or `-EINVAL`. Both answer `-ENODEV` for a function
    /// or an element outside the table, and a claim answers
    /// `-EINVAL` for process zero. Neither carries this code: a claim's
    /// look at an owned field area ends in `-EBUSY`, and a release's turn
    /// on a moved state word ends in whatever the word it reads next says,
    /// so neither gives up with a code of its own.
    pub const UNSETTLED: i32 = -11;

    /// The identity of a holder whose incarnation nothing named.
    ///
    /// A claim that carries this token records its holder by number alone,
    /// which is what a caller with zero thread group leaders to read names.
    /// A release that carries it names the number alone as well, and frees
    /// whichever incarnation holds the element.
    pub const UNIDENTIFIED: u64 = 0;

    /// How many times a reader reads a moving slot or record before it answers
    /// [`Fault::Unsettled`].
    ///
    /// A reader of a slot turns again only when a writer finished a transition
    /// between its two reads of the state word, so a reader that turns this
    /// many times gave way to this many finished writers. A reader of a
    /// health record turns for that reason and for one more: a generation
    /// of zero names a writer inside the words, and a reader that meets one
    /// turns rather than read them. A writer proceeds past every reader, and
    /// every reader here holds nothing a writer waits for.
    pub(crate) const RETRIES: usize = 64;

    /// How many times a claimant looks at a field area another claimant owns
    /// before it answers that the element is held.
    ///
    /// The claimant that owns the area publishes itself as the holder after a
    /// bounded run of stores, so the element is on its way to being held. This
    /// bound is what keeps the look from becoming a wait without an end: a
    /// claimant that looks this many times answers `-EBUSY` naming the claimant
    /// that owns the area, which is the answer the element is about to deserve,
    /// and always a code the vendor's open gives.
    ///
    /// [`establish`] bounds its own look at a health record's writer by the
    /// same number and answers [`Fault::Unsettled`] instead. A reading is a
    /// reader's business and owes a reader's code, and no vendor open
    /// stands behind it to be matched.
    pub(crate) const ATTEMPTS: usize = 1024;

    /// The ten decimal digits, in value order.
    pub(crate) const DIGITS: &[u8; 10] = b"0123456789";
}

pub(crate) mod node {
    use crate::node::Node;
    use crate::node::Role;
    use crate::node::channel;
    use crate::node::element_nodes;
    use crate::node::element_nodes_table;
    use crate::node::window;

    /// The directory the vendor driver populates and `furiosa-smi info` opens.
    pub const DIRECTORY: &str = "/dev/rngd";

    /// The class carrying the management, BAR, mapping, peer-memory and element
    /// nodes. `npu_mgmt.h:56` names it, and `/sys/class/rngd_mgmt` is the path
    /// the live accelerator host shows.
    pub const CLASS_MANAGEMENT: &str = "rngd_mgmt";

    /// The class carrying the sixteen channel nodes, named by `npu_pdma.h:51`.
    pub const CLASS_CHANNEL: &str = "rngd_pdma";

    /// The device-name prefix every node carries. The `!` becomes `/` in `/dev`
    /// and stays `!` in sysfs.
    pub const PREFIX: &str = "rngd!npu";

    /// Minors each class reserves: the whole minor space of its major, so every
    /// bound function publishes its nodes.
    pub const MINORS: u32 = 1 << 20;

    /// The ioctl type letter every node's table answers, `'N'`. The request
    /// word this tree composes is `0xc000_4e00 | (size << 16) | number`, so
    /// the type occupies bits 15:8.
    pub const IOCTL_TYPE: u32 = 0x4e;

    /// The remote PDMA channel uses the separate `'R'` ioctl family.
    pub const REMOTE_IOCTL_TYPE: u32 = 0x52;

    /// Function indices one host publishes nodes for: the PCI segment's whole
    /// function space.
    pub const FUNCTIONS: usize = crate::consts::table::SPAN;

    /// Processing elements one function carries, from `npu_fn_config.h:76`.
    pub const ELEMENTS: u32 = 8;

    /// Local PDMA channels one function carries, from the RNGD PCIe interface.
    pub const CHANNELS: u32 = 8;

    /// The physical function reserves the first 256 MiB of BAR4 for SoC shared
    /// memory. `npu_address_map.h:57-59` selects this offset for a PF.
    pub const P2PMEM_OFFSET: u64 = 256 << 20;

    /// The fixed RNGD DRAM span and its firmware reservation, in bytes.
    pub const DRAM_BYTES: u64 = 48 << 30;

    pub const FIRMWARE_BYTES: u64 = 512 << 20;

    /// The installed P2PMEM UAPI uses `_IOWR('N', 0, info)` and
    /// `_IOWR('N', 1, char[16])`.
    pub const P2PMEM_INFO_BYTES: u32 = 32;

    pub const P2PMEM_BDF_BYTES: u32 = 16;

    /// The official model SDK's dmar request word reserves eight 24-byte peer
    /// slots after the eight-byte header. The installed flexible-array C UAPI
    /// encodes the header alone; both words address the same bounded N/5 body.
    pub const DMAR_SDK_REQUEST_BYTES: u32 = 8 + 8 * 24;

    /// Processing elements one fused element node spans at most. The vendor
    /// node set of a function of `n` elements carries every aligned group of
    /// one, two and four elements and none wider (`npu_pe_ncdev.c:46-49`):
    /// four elements fill one cluster.
    pub const FUSION: u32 = 4;

    /// Element nodes one function publishes: one per aligned power-of-two group
    /// of at most [`FUSION`] of its [`ELEMENTS`] elements.
    pub const ELEMENT_NODES: usize = element_nodes();

    /// Character devices one function publishes besides its element nodes.
    pub(crate) const FIXED_NODES: usize = 22;

    /// Character devices one function publishes.
    pub const NODES: usize = FIXED_NODES + ELEMENT_NODES;

    /// The allocation-status window an element node maps, in bytes.
    ///
    /// `npu_pe_ncdev_mmap` admits exactly `PAGE_ALIGN(ALLOC_STATUS_SIZE)` at
    /// page offset zero. The vendor's `ALLOC_STATUS_SIZE` is referenced by
    /// the source index and defined nowhere in it, so this driver states
    /// its own: the twelve `u64` values `alloc_status_show` prints, plus
    /// the magic word and the sequence counter that guard them, is fourteen
    /// `u64` values. Every value in `(0, 4096]` page-aligns to one page, so
    /// the admitted mmap length is the same whichever of them the vendor
    /// chose.
    pub const ALLOCATION_STATUS_BYTES: u64 = 14 * 8;

    /// A BAR index no node carries.
    pub const NO_BAR: u8 = 0xff;

    /// Success.
    pub const ADMITTED: i32 = 0;

    /// `-ENXIO`, for a node index outside the published table.
    pub const NO_ADDRESS: i32 = -6;

    /// `-EBUSY`, for an element another opener already holds.
    pub const HELD: i32 = -16;

    /// `-ENODEV`, for an operation outside this class of node.
    pub const NO_OPERATION: i32 = -19;

    /// `-EINVAL`, for an argument outside the extent the interface admits.
    pub const OUTSIDE: i32 = -22;

    /// `-ENOTTY`, for an ioctl request no table of this node answers.
    pub const NO_COMMAND: i32 = -25;

    /// `-ENOSYS`, for an interface another stream of this driver owes.
    pub const UNSERVED: i32 = -38;

    /// `-ENOSPC`, for a caller buffer too small for the answer.
    pub const NO_ROOM: i32 = -28;

    /// Every character device one function publishes, in publication order.
    ///
    /// The order is this driver's, and the kernel half publishes the table from
    /// index zero upward, so a node's index is stable for the life of a build.
    /// The element nodes follow the fixed nodes in the vendor's order: single
    /// elements first, then each wider group from element zero upward.
    pub const TABLE: [Node; NODES] = element_nodes_table();

    /// The character devices every function publishes besides its elements.
    pub(crate) const FIXED: [Node; FIXED_NODES] = [
        Node {
            suffix: "mgmt",
            role: Role::Management,
            // `npu_mgmt_adm_uapi.h` assigns command numbers 2, 3 and 4 to the
            // admin queue, PE ATU mapping and function index respectively.
            base: 2,
            commands: 3,
            bar: NO_BAR,
            elements: 0,
        },
        window("bar0", 0),
        window("bar2", 2),
        window("bar4", 4),
        channel("ch0", false),
        channel("ch1", false),
        channel("ch2", false),
        channel("ch3", false),
        channel("ch4", false),
        channel("ch5", false),
        channel("ch6", false),
        channel("ch7", false),
        channel("ch0r", true),
        channel("ch1r", true),
        channel("ch2r", true),
        channel("ch3r", true),
        channel("ch4r", true),
        channel("ch5r", true),
        channel("ch6r", true),
        channel("ch7r", true),
        Node {
            suffix: "dmar",
            role: Role::Mapping,
            // npu_mgmt_uapi.h: _IOWR('N', 5, group_desc), _IO('N', 6).
            base: 5,
            commands: 2,
            bar: NO_BAR,
            elements: 0,
        },
        Node {
            suffix: "p2pmem",
            role: Role::PeerMemory,
            // npu_p2pmem_uapi.h:23-36 assigns numbers zero and one.
            base: 0,
            commands: 2,
            bar: 4,
            elements: 0,
        },
    ];
}

pub(crate) mod table {
    /// Entries one page holds.
    pub const PAGE: usize = 64;

    /// Function indices one table addresses: one PCI segment's function space.
    pub const SPAN: usize = 256 * 32 * 8;

    pub(crate) const PAGES: usize = SPAN / PAGE;

    /// `-ENODEV`, an index outside the function space.
    pub(crate) const NO_DEVICE: i32 = -19;

    /// `-ENOMEM`, a page the allocator failed.
    pub(crate) const NO_MEMORY: i32 = -12;
}

pub(crate) mod transfer {
    use crate::transfer::Register;

    /// BAR0 offset of the PLDA bridge register block, from `pcie.rs:7`.
    pub const BRIDGE: u64 = 0x4000_0000;

    /// BAR0 offset of the RNGD MSI-X interface block, from `pcie.rs:10`. It is
    /// a namespace of its own, apart from the PLDA bridge.
    pub const MSIX: u64 = 0x4002_0000;

    /// Physical DMA channels one function owns, from `pcie.rs:12`.
    pub const CHANNELS: usize = 8;

    /// Byte stride between two channel register blocks, from `pcie.rs:18`.
    pub const CHANNEL_STRIDE: u64 = 0x40;

    /// Address bits the coherent DMA mask supplies, from `pcie.rs:21`.
    pub const DMA_ADDRESS_BITS: u32 = 47;

    /// Bytes one packed PLDA descriptor occupies, from `pcie.rs:23`.
    pub const DESCRIPTOR_BYTES: usize = 32;

    /// Byte alignment the controller requires of a descriptor-list address,
    /// from `pcie.rs:25`.
    pub const DESCRIPTOR_ALIGNMENT: u64 = 32;

    /// Bytes one descriptor moves at its widest, from `pcie.rs:28`. The 24-bit
    /// page-size field with `PLDA_PAGE_SHIFT` of 24 carries this extent, and
    /// the zero encoding denotes it.
    pub const MAX_DESCRIPTOR_TRANSFER: u32 = 1 << 24;

    /// Host status and mask bits the DMA channels own, from `pcie.rs:37`: end
    /// bits 0-7 and error bits 8-15.
    pub const DMA_INTERRUPT_MASK: u32 = 0x0000_ffff;

    /// MSI-X vectors the driver requests at most, from `pcie.rs:40`.
    pub const MSI_VECTORS: usize = 32;

    /// First vector index the local interrupt sources occupy, from
    /// `pcie.rs:43`.
    pub const LOCAL_VECTOR_START: usize = 24;

    /// Local interrupt vectors, from `pcie.rs:45`.
    pub const LOCAL_VECTORS: usize = 8;

    /// Processing-element sources the MSI-X status word carries in bits 0-7,
    /// from `pcie.rs:48`.
    pub const PROCESSING_ELEMENT_SOURCES: usize = 8;

    /// Management doorbells the MSI-X status word carries in bits 8-23, from
    /// `pcie.rs:51`.
    pub const MANAGEMENT_DOORBELLS: usize = 16;

    /// Value the host interrupt mask holds after setup, from `pcie.rs:54`.
    pub const INITIAL_HOST_MASK: u32 = 0;

    /// Bridge product identity the driver expects, from `pcie.rs:34`.
    pub const PRODUCT_ID: u32 = 0x511;

    /// The address one beyond the widest the DMA mask admits.
    pub const ADDRESS_LIMIT: u64 = 1 << DMA_ADDRESS_BITS;

    /// Descriptors one page of the ring holds. The page size is
    /// wasm-direct-core's answer for this target, carried by the crate
    /// root, so a target with a different page holds a different ring and
    /// the constant follows it.
    pub const MAX_RING_DESCRIPTORS: usize = crate::PAGE / DESCRIPTOR_BYTES;

    /// `-EIO`, the channel status carries an error flag.
    pub const FAILED: i32 = -5;

    /// `-ENXIO`, the source has no interface in this driver.
    pub const NO_INTERFACE: i32 = -6;

    /// `-EFAULT`, a caller-supplied pointer is null or misaligned.
    pub const BAD_ADDRESS: i32 = -14;

    /// `-EBUSY`, the channel holds a running transfer.
    pub const BUSY: i32 = -16;

    /// `-EINVAL`, a field or an index stands outside its declared width.
    pub const INVALID: i32 = -22;

    /// `-ENOSPC`, the buffer or the ring holds no room for the answer.
    pub const FULL: i32 = -28;

    /// `-EOVERFLOW`, an address or an extent stands beyond forty-seven bits.
    pub const TOO_WIDE: i32 = -75;

    /// `-ETIMEDOUT`, the completion stayed absent past the caller's limit.
    pub const LOST: i32 = -110;

    /// `-ECANCELED`, the channel stopped before the transfer completed.
    pub const STOPPED: i32 = -125;

    /// First vector a processing element occupies.
    pub const ELEMENT_VECTOR_START: usize = 0;

    /// First vector a management doorbell occupies.
    pub const DOORBELL_VECTOR_START: usize =
        ELEMENT_VECTOR_START + PROCESSING_ELEMENT_SOURCES;

    /// First vector a DMA channel occupies, which is the local block
    /// [`LOCAL_VECTOR_START`] names.
    pub const CHANNEL_VECTOR_START: usize = LOCAL_VECTOR_START;

    /// The eight registers the start plan publishes, in the order `pcie.rs:601`
    /// establishes, with `Control` last because its bit zero is `START`.
    pub const START_PLAN: [Register; 8] = [
        Register::SourceParameters,
        Register::DestinationParameters,
        Register::SourceLow,
        Register::SourceHigh,
        Register::DestinationLow,
        Register::DestinationHigh,
        Register::Length,
        Register::Control,
    ];

    /// Stop when the transfer reaches its requested length, bit one of the stop
    /// nibble, from `pcie.rs:424-425`.
    pub const STOP_AT_LENGTH: u8 = 1 << 1;

    /// Stop when the transfer errors, bit three of the stop nibble, from
    /// `pcie.rs:428-429`.
    pub const STOP_AT_ERROR: u8 = 1 << 3;

    /// Raise an interrupt at the end of the transfer, bit zero of the interrupt
    /// nibble, from `pcie.rs:430-431`.
    pub const IRQ_AT_END: u8 = 1 << 0;

    /// Raise an interrupt on error, bit one of the interrupt nibble, from
    /// `pcie.rs:432-433`.
    pub const IRQ_AT_ERROR: u8 = 1 << 1;

    /// The control word that starts a combined scatter/gather transfer.
    ///
    /// `START` stands at bit 0 (`pcie.rs:420-421, 467`), scatter/gather enable
    /// at bit 3 with its two-bit type at bits 24-25 (`pcie.rs:444-445,
    /// 481`), the combined type is three (`pcie.rs:497-499, 509`),
    /// stop-at-length at bit 5 and stop-at-error at bit 7 (`pcie.rs:469,
    /// 471`), interrupt-at-end at bit 8 and interrupt-at-error at bit 9
    /// (`pcie.rs:472-473`), and routing to the host interface at bit 13
    /// (`pcie.rs:476`). Both descriptor interfaces are the PCIe interface,
    /// whose identifier is zero, at bits 26-28 and 29-31 (`pcie.rs:460-461,
    /// 478-479`), so both fields stay zero. Every reserved bit stays zero.
    pub const COMBINED_START: u32 = 0x0300_23a9;

    /// The interface identifier of AXI4 master zero, which device memory
    /// reaches (`pcie.rs:304`).
    pub(crate) const DEVICE_INTERFACE: u32 = 4;

    /// The interface identifier of the PCIe interface, which host memory reads
    /// through (`pcie.rs:302`).
    pub(crate) const HOST_INTERFACE: u32 = 0;
}
