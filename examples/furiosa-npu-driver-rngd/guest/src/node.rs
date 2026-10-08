//! The character devices under `/dev/rngd` and their open, release and mmap.
//!
//! The vendor driver publishes one directory, `/dev/rngd`, holding these
//! character devices per accelerator function: `npu{N}mgmt`, `npu{N}bar0`,
//! `npu{N}bar2`, `npu{N}bar4`, `npu{N}ch0` through `npu{N}ch7`, `npu{N}ch0r`
//! through `npu{N}ch7r`, `npu{N}dmar`, `npu{N}p2pmem`, and one element node
//! per aligned group of one, two or four processing elements: `npu{N}pe0`
//! through `npu{N}pe7`, `npu{N}pe0-1` through `npu{N}pe6-7`, `npu{N}pe0-3`
//! and `npu{N}pe4-7` (`npu_pe_ncdev.c:46-49`). `furiosa-smi info` opens the
//! directory itself, so the directory belongs to the contract and not only
//! its contents.
//!
//! The directory is a side effect of the device name. A device named
//! `rngd!npu0mgmt` reaches `/dev` as `rngd/npu0mgmt`, because the device
//! model spells a path separator as `!`. The same name reaches sysfs
//! unchanged, which is why the management attributes sit at
//! `/sys/class/rngd_mgmt/rngd!npu0mgmt`.
//!
//! Two classes carry these devices, as the vendor driver splits
//! them: [`CLASS_MANAGEMENT`] carries the management, BAR, mapping,
//! peer-memory and element nodes, and [`CLASS_CHANNEL`] carries the sixteen
//! channel nodes. Each class owns its own character-device region of
//! [`MINORS`] minors.
//!
//! Every operation here answers a Linux error number rather than a plain
//! refusal, because the contract a vendor client depends on is the number
//! `open`, `mmap` and `ioctl` return. A second opener of an element node must
//! see `EBUSY`, an `O_NONBLOCK` opener of a channel must see `EINVAL`, and an
//! `mmap` past the end of a BAR must see `EINVAL`. A refusal that collapsed
//! all three into one code would not be the vendor contract.
//!
//! No path here panics or calls into the kernel. The module holds its whole
//! state in atomics, one record per bound function in pages the kernel half
//! supplies as functions bind, so the kernel half is a shim that translates
//! file operations into these calls.

use core::sync::atomic::{AtomicU32, Ordering};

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

/// The ioctl type letter every node's table answers, `'N'`. The request word
/// this tree composes is `0xc000_4e00 | (size << 16) | number`, so the type
/// occupies bits 15:8.
pub const IOCTL_TYPE: u32 = 0x4e;
/// The remote PDMA channel uses the separate `'R'` ioctl family.
pub const REMOTE_IOCTL_TYPE: u32 = 0x52;

/// Function indices one host publishes nodes for: the PCI segment's whole
/// function space.
pub const FUNCTIONS: usize = crate::table::SPAN;

/// Processing elements one function carries, from `npu_fn_config.h:76`.
pub const ELEMENTS: u32 = 8;

/// Local PDMA channels one function carries, from the RNGD PCIe contract.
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
/// node set of a function of `n` elements carries every aligned group of one,
/// two and four elements and none wider (`npu_pe_ncdev.c:46-49`): four
/// elements fill one cluster.
pub const FUSION: u32 = 4;

/// Element nodes one function publishes: one per aligned power-of-two group
/// of at most [`FUSION`] of its [`ELEMENTS`] elements.
pub const ELEMENT_NODES: usize = element_nodes();

/// Character devices one function publishes besides its element nodes.
const FIXED_NODES: usize = 22;

/// Character devices one function publishes.
pub const NODES: usize = FIXED_NODES + ELEMENT_NODES;

/// Counts the aligned power-of-two groups [`element_nodes_table`] lays out.
const fn element_nodes() -> usize {
    let mut count = 0;
    let mut width = 1;
    while width <= FUSION && width <= ELEMENTS {
        count += (ELEMENTS / width) as usize;
        width *= 2;
    }
    count
}

/// The allocation-status window an element node maps, in bytes.
///
/// `npu_pe_ncdev_mmap` admits exactly `PAGE_ALIGN(ALLOC_STATUS_SIZE)` at page
/// offset zero. The vendor's `ALLOC_STATUS_SIZE` is referenced by the source
/// index and defined nowhere in it, so this driver states its own: the twelve
/// `u64` values `alloc_status_show` prints, plus the magic word and the
/// sequence counter that guard them, is fourteen `u64` values. Every value in
/// `(0, 4096]` page-aligns to one page, so the admitted mmap length is the
/// same whichever of them the vendor chose.
pub const ALLOCATION_STATUS_BYTES: u64 = 14 * 8;

/// A BAR index no node carries.
pub const NO_BAR: u8 = 0xff;

/// Success.
pub const ADMITTED: i32 = 0;

/// `-ENXIO`, for a node index outside the published table.
pub const NO_ADDRESS: i32 = -6;

/// `-EBUSY`, for an element another opener already holds.
pub const HELD: i32 = -16;

/// `-ENODEV`, for an operation this class of node does not carry at all.
pub const NO_OPERATION: i32 = -19;

/// `-EINVAL`, for an argument outside the extent the contract admits.
pub const OUTSIDE: i32 = -22;

/// `-ENOTTY`, for an ioctl request no table of this node answers.
pub const NO_COMMAND: i32 = -25;

/// `-ENOSYS`, for a contract another stream of this driver owes.
pub const UNSERVED: i32 = -38;

/// `-ENOSPC`, for a caller buffer too small for the answer.
pub const NO_ROOM: i32 = -28;

/// The role one character device plays.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// `npu{N}mgmt`, the management node and its sysfs surface.
    Management,
    /// `npu{N}bar0`, `npu{N}bar2` and `npu{N}bar4`, one per mapped BAR.
    Window,
    /// `npu{N}ch0` through `npu{N}ch7`, the local PDMA channels.
    Channel,
    /// `npu{N}ch0r` through `npu{N}ch7r`, the remote PDMA channels.
    RemoteChannel,
    /// `npu{N}dmar`, the peer-to-peer group mapping node.
    Mapping,
    /// `npu{N}p2pmem`, the peer memory and distance node.
    PeerMemory,
    /// `npu{N}pe0` and its siblings, including the fusion nodes.
    Element,
}

impl Role {
    /// The class this role's devices are registered under.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Channel | Self::RemoteChannel => CLASS_CHANNEL,
            _ => CLASS_MANAGEMENT,
        }
    }

    /// The role as one small integer the kernel half carries.
    #[must_use]
    pub const fn ordinal(self) -> i32 {
        match self {
            Self::Management => 0,
            Self::Window => 1,
            Self::Channel => 2,
            Self::RemoteChannel => 3,
            Self::Mapping => 4,
            Self::PeerMemory => 5,
            Self::Element => 6,
        }
    }
}

/// The exclusion one class of node applies to a second opener.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Exclusion {
    /// Every opener is admitted and the driver keeps no count.
    Shared,
    /// Every opener is admitted and the driver counts them, so the last
    /// release can tear down what the first opener built.
    Counted,
    /// Every opener is admitted, and an opener that asked for `O_NONBLOCK`
    /// is refused.
    Blocking,
    /// One opener at a time holds every element the node covers.
    Element,
}

/// One character device: its suffix, its role, its ioctl table and the device
/// resources it addresses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// The suffix after `npu{N}`, such as `mgmt`. An element node carries
    /// `pe`, and its name continues with the range its bitmap covers, so the
    /// node over elements four to seven is `pe4-7`.
    pub suffix: &'static str,
    /// The role the node plays.
    pub role: Role,
    /// The first ioctl number this driver's table answers, meaningful only
    /// when `commands` is not zero.
    pub base: u32,
    /// Ioctl numbers this driver's table answers, counting from `base`.
    /// Zero names a family whose vendor table start is not recorded, and
    /// every request on such a node answers [`NO_COMMAND`].
    pub commands: u32,
    /// The BAR this node addresses, or [`NO_BAR`].
    pub bar: u8,
    /// The processing elements this node covers, as a bitmap. Zero for a
    /// node that covers none.
    pub elements: u8,
}

impl Node {
    /// The exclusion this node's class applies.
    #[must_use]
    pub const fn exclusion(&self) -> Exclusion {
        match self.role {
            Role::Element => Exclusion::Element,
            Role::Mapping => Exclusion::Counted,
            Role::Channel | Role::RemoteChannel => Exclusion::Blocking,
            _ => Exclusion::Shared,
        }
    }
}

const fn window(suffix: &'static str, bar: u8) -> Node {
    Node {
        suffix,
        role: Role::Window,
        // The installed driver dispatches `'N'` number zero as BAR info,
        // which `NPU_BAR_IOCTL_START_NR = _IOC_NR(NPU_BAR_GET_INFO)` names.
        base: 0,
        commands: 2,
        bar,
        elements: 0,
    }
}

const fn channel(suffix: &'static str, remote: bool) -> Node {
    Node {
        suffix,
        role: if remote {
            Role::RemoteChannel
        } else {
            Role::Channel
        },
        // The local table issues 2, 3 and 4. Installed
        // `npu_pdma_uapi.h:57` assigns remote ATS to `_IOWR('R', 1, ulong)`.
        base: if remote { 1 } else { 2 },
        commands: if remote { 1 } else { 3 },
        bar: NO_BAR,
        elements: 0,
    }
}

const fn element(elements: u8) -> Node {
    Node {
        suffix: "pe",
        role: Role::Element,
        // `NPU_PE_GET_CAPS = _IO('N', 0)` is the one PE ioctl in the
        // installed 2026.3.1 UAPI. The kernel half reports its own support.
        base: 0,
        commands: 1,
        bar: NO_BAR,
        elements,
    }
}

/// Every character device one function publishes, in publication order.
///
/// The order is this driver's, and the kernel half publishes the table from
/// index zero upward, so a node's index is stable for the life of a build.
/// The element nodes follow the fixed nodes in the vendor's order: single
/// elements first, then each wider group from element zero upward.
pub const TABLE: [Node; NODES] = element_nodes_table();

/// Lays [`FIXED`] and then every aligned element group into one table.
const fn element_nodes_table() -> [Node; NODES] {
    let mut table = [FIXED[0]; NODES];
    let mut index = 0;
    while index < FIXED_NODES {
        table[index] = FIXED[index];
        index += 1;
    }
    let mut width = 1;
    while width <= FUSION && width <= ELEMENTS {
        let mut lead = 0;
        while lead + width <= ELEMENTS {
            table[index] = element((((1_u32 << width) - 1) << lead) as u8);
            index += 1;
            lead += width;
        }
        width *= 2;
    }
    table
}

/// The character devices every function publishes besides its elements.
const FIXED: [Node; FIXED_NODES] = [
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

/// The refusal one operation answers, carrying the error number a vendor
/// client sees and the contract that produced it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    code: i32,
    contract: &'static str,
}

impl Refusal {
    /// Names an error number and the contract that answered it.
    #[must_use]
    pub const fn new(code: i32, contract: &'static str) -> Self {
        Self { code, contract }
    }

    /// The error number a vendor client sees.
    #[must_use]
    pub const fn code(&self) -> i32 {
        self.code
    }

    /// The contract this refusal names.
    #[must_use]
    pub const fn contract(&self) -> &'static str {
        self.contract
    }
}

/// The answer shape every node operation carries.
pub type Outcome<T> = Result<T, Refusal>;

/// Carries an answer with no value across the kernel boundary.
#[must_use]
const fn answer(outcome: Outcome<()>) -> i32 {
    match outcome {
        Ok(()) => ADMITTED,
        Err(refusal) => refusal.code,
    }
}

/// One function's node state. Every field is an atomic, so the kernel half
/// needs no lock of its own.
struct Function {
    /// The processing elements an element node holds, as a bitmap. This is
    /// the same bitmap `pe_occupancy` publishes, one line per bit.
    elements: AtomicU32,
    /// Open files on each node, counted for every role. The mapping node
    /// needs the count so the last release can drop the peer group, and the
    /// others carry it because a driver that publishes an occupancy must be
    /// able to answer who still holds a node.
    openers: [AtomicU32; NODES],
    /// Set once the kernel half has published this function's nodes.
    published: AtomicU32,
}

impl Function {
    const EMPTY: Self = Self {
        elements: AtomicU32::new(0),
        openers: [const { AtomicU32::new(0) }; NODES],
        published: AtomicU32::new(0),
    };
}

fn empty_function() -> Function {
    Function::EMPTY
}

static STATE: crate::table::Table<Function> =
    crate::table::Table::new(empty_function);

fn state(chip: u32) -> Outcome<&'static Function> {
    STATE
        .ensure(chip)
        .map_err(|_| Refusal::new(NO_ADDRESS, "/dev/rngd function index"))
}

/// The number of character devices one function publishes.
///
/// Every function publishes the same table, so the answer is [`NODES`] for a
/// function this driver carries state for and [`NO_ADDRESS`] for any other.
pub fn count_nodes(chip: u32) -> Outcome<usize> {
    state(chip)?;
    Ok(NODES)
}

/// One character device by index, counting from zero.
pub fn node(index: usize) -> Outcome<Node> {
    TABLE
        .get(index)
        .copied()
        .ok_or(Refusal::new(NO_ADDRESS, "/dev/rngd node index"))
}

/// Marks one function's nodes published, refusing a second publication.
pub fn publish(chip: u32) -> Outcome<()> {
    let function = state(chip)?;
    function
        .published
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .map(|_| ())
        .map_err(|_| Refusal::new(HELD, "/dev/rngd function already published"))
}

/// Marks one function's nodes withdrawn and clears every count it held.
pub fn withdraw(chip: u32) -> Outcome<()> {
    let function = state(chip)?;
    for opener in &function.openers {
        opener.store(0, Ordering::Release);
    }
    function.elements.store(0, Ordering::Release);
    function.published.store(0, Ordering::Release);
    Ok(())
}

/// Admits one opener of a node, or refuses by the rule the node's class
/// carries.
///
/// `nonblocking` reports whether the caller passed `O_NONBLOCK`, which the
/// two channel classes refuse and every other class ignores.
pub fn open(chip: u32, index: usize, nonblocking: bool) -> Outcome<()> {
    let function = state(chip)?;
    let node = node(index)?;
    let opener = function
        .openers
        .get(index)
        .ok_or(Refusal::new(NO_ADDRESS, "/dev/rngd node index"))?;
    match node.exclusion() {
        Exclusion::Blocking if nonblocking => {
            return Err(Refusal::new(OUTSIDE, "PDMA channel O_NONBLOCK"));
        }
        Exclusion::Element => claim(function, node.elements)?,
        _ => {}
    }
    opener.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

/// Releases one opener of a node, including on abnormal process exit, and
/// answers the openers that remain.
pub fn release(chip: u32, index: usize) -> Outcome<u32> {
    let function = state(chip)?;
    let node = node(index)?;
    let opener = function
        .openers
        .get(index)
        .ok_or(Refusal::new(NO_ADDRESS, "/dev/rngd node index"))?;
    let held = opener.load(Ordering::Acquire);
    if held == 0 {
        return Err(Refusal::new(OUTSIDE, "/dev/rngd release of an idle node"));
    }
    if node.exclusion() == Exclusion::Element {
        function
            .elements
            .fetch_and(!u32::from(node.elements), Ordering::AcqRel);
    }
    Ok(opener.fetch_sub(1, Ordering::AcqRel) - 1)
}

/// Claims every element a node covers, all of them or none.
///
/// The vendor takes one mutex, tests each covered element, refuses the whole
/// open when any is held, and only then marks them all. A compare-and-swap on
/// the same bitmap answers with the same all-or-nothing rule and needs no
/// lock.
fn claim(function: &Function, elements: u8) -> Outcome<()> {
    let wanted = u32::from(elements);
    let mut held = function.elements.load(Ordering::Acquire);
    loop {
        if held & wanted != 0 {
            return Err(Refusal::new(
                HELD,
                "processing element already in use",
            ));
        }
        match function.elements.compare_exchange_weak(
            held,
            held | wanted,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Ok(()),
            Err(seen) => held = seen,
        }
    }
}

/// The processing elements this function's element nodes hold, as the bitmap
/// `pe_occupancy` publishes one line per bit of.
pub fn occupancy(chip: u32) -> Outcome<u32> {
    Ok(state(chip)?.elements.load(Ordering::Acquire))
}

/// Open files on one node.
pub fn openers(chip: u32, index: usize) -> Outcome<u32> {
    let function = state(chip)?;
    node(index)?;
    function
        .openers
        .get(index)
        .map(|opener| opener.load(Ordering::Acquire))
        .ok_or(Refusal::new(NO_ADDRESS, "/dev/rngd node index"))
}

/// The bytes an `mmap` of a node admits, given the extent behind it.
///
/// `extent` is the length of the region the node addresses: the BAR length
/// for a BAR node, the allocation-status window for an element node, the
/// peer-memory pool for the peer-memory node. `offset` is the byte offset the
/// caller's page offset names and `length` is the bytes the caller asked for.
///
/// The BAR rule is the vendor's, in its order: an offset past the end of the
/// region is refused, and a length longer than what remains after the offset
/// is refused. The element rule is the vendor's too: offset zero alone, and
/// exactly one page-aligned allocation-status window.
pub fn admit(
    index: usize,
    extent: u64,
    offset: u64,
    length: u64,
) -> Outcome<u64> {
    let node = node(index)?;
    match node.role {
        Role::Window => span(extent, offset, length, "BAR mmap"),
        Role::Element => {
            if offset != 0 {
                return Err(Refusal::new(OUTSIDE, "element mmap page offset"));
            }
            let admitted = page_align(ALLOCATION_STATUS_BYTES)?;
            if length != admitted {
                return Err(Refusal::new(OUTSIDE, "element mmap length"));
            }
            Ok(admitted)
        }
        Role::PeerMemory => span(extent, offset, length, "peer memory mmap"),
        Role::Management => Err(Refusal::new(
            OUTSIDE,
            "management mmap BAR selector is not recorded",
        )),
        Role::Channel | Role::RemoteChannel | Role::Mapping => {
            Err(Refusal::new(NO_OPERATION, "this node carries no mmap"))
        }
    }
}

/// The provider extent covers DRAM after the firmware reservation, while the
/// preceding 256 MiB of BAR4 remains for SoC shared memory. The BAR resource
/// must contain both the offset and every page the provider publishes.
pub fn p2pmem_extent(bar4_len: u64) -> Outcome<u64> {
    let size = bar4_len
        .min(DRAM_BYTES)
        .checked_sub(FIRMWARE_BYTES)
        .ok_or(Refusal::new(OUTSIDE, "P2PMEM BAR4 too small"))?;
    let end = P2PMEM_OFFSET
        .checked_add(size)
        .ok_or(Refusal::new(OUTSIDE, "P2PMEM BAR4 overflow"))?;
    if size == 0 || end > bar4_len {
        return Err(Refusal::new(OUTSIDE, "P2PMEM BAR4 extent"));
    }
    Ok(size)
}

/// Kernel boundary for the checked P2PMEM extent.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_p2pmem_extent(bar4_len: u64) -> i64 {
    match p2pmem_extent(bar4_len) {
        Ok(size) => i64::try_from(size).unwrap_or(i64::from(OUTSIDE)),
        Err(refusal) => i64::from(refusal.code()),
    }
}

/// A checked PCI address for the sixteen-byte `GET_DISTANCE` argument.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Bdf {
    pub domain: u32,
    pub bus: u32,
    pub device: u32,
    pub function: u32,
}

/// Parses the NUL-terminated BDF string copied from userspace. A full match
/// is required so the kernel never resolves a different PCI function from a
/// truncated or malformed address.
pub fn parse_bdf(input: &[u8; 16]) -> Outcome<Bdf> {
    fn digit(byte: u8) -> Option<u32> {
        match byte {
            b'0'..=b'9' => Some(u32::from(byte - b'0')),
            b'a'..=b'f' => Some(u32::from(byte - b'a' + 10)),
            b'A'..=b'F' => Some(u32::from(byte - b'A' + 10)),
            _ => None,
        }
    }
    fn component(
        input: &[u8; 16],
        cursor: &mut usize,
        separator: u8,
        max_digits: usize,
        max_value: u32,
    ) -> Outcome<u32> {
        let mut value = 0u32;
        let mut count = 0usize;
        while *cursor < input.len() {
            let byte = input[*cursor];
            if byte == separator {
                *cursor += 1;
                if count != 0 && value <= max_value {
                    return Ok(value);
                }
                break;
            }
            let Some(nibble) = digit(byte) else { break };
            count += 1;
            if count > max_digits {
                break;
            }
            value = (value << 4) | nibble;
            *cursor += 1;
        }
        Err(Refusal::new(OUTSIDE, "P2PMEM BDF component"))
    }
    let mut cursor = 0;
    Ok(Bdf {
        domain: component(input, &mut cursor, b':', 4, 0xffff)?,
        bus: component(input, &mut cursor, b':', 2, 0xff)?,
        device: component(input, &mut cursor, b'.', 2, 0x1f)?,
        function: component(input, &mut cursor, 0, 1, 7)?,
    })
}

/// Kernel boundary for the fixed sixteen-byte BDF argument.
///
/// # Safety
/// `input` points to sixteen readable bytes and each output points to a
/// writable `u32`, with no overlapping mutable ranges.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_node_parse_bdf(
    input: *const u8,
    domain: *mut u32,
    bus: *mut u32,
    device: *mut u32,
    function: *mut u32,
) -> i32 {
    if input.is_null()
        || domain.is_null()
        || bus.is_null()
        || device.is_null()
        || function.is_null()
    {
        return OUTSIDE;
    }
    // SAFETY: the caller owns the fixed input and distinct writable outputs.
    unsafe {
        let mut bytes = [0u8; 16];
        core::ptr::copy_nonoverlapping(input, bytes.as_mut_ptr(), bytes.len());
        let Ok(bdf) = parse_bdf(&bytes) else {
            return OUTSIDE;
        };
        *domain = bdf.domain;
        *bus = bdf.bus;
        *device = bdf.device;
        *function = bdf.function;
    }
    ADMITTED
}

/// The vendor's BAR mmap arithmetic, in the vendor's order.
fn span(
    extent: u64,
    offset: u64,
    length: u64,
    contract: &'static str,
) -> Outcome<u64> {
    if offset > extent {
        return Err(Refusal::new(OUTSIDE, contract));
    }
    let remaining = extent - offset;
    if length > remaining {
        return Err(Refusal::new(OUTSIDE, contract));
    }
    Ok(length)
}

/// Rounds a byte count up to a whole number of pages, using the page geometry
/// `wasm-direct-core` reports for this target.
fn page_align(bytes: u64) -> Outcome<u64> {
    let bytes = usize::try_from(bytes)
        .map_err(|_| Refusal::new(OUTSIDE, "mmap extent exceeds an address"))?;
    let pages = crate::pages(bytes);
    let aligned = pages
        .checked_mul(crate::PAGE)
        .ok_or(Refusal::new(OUTSIDE, "mmap extent exceeds an address"))?;
    u64::try_from(aligned)
        .map_err(|_| Refusal::new(OUTSIDE, "mmap extent exceeds an address"))
}

/// The ioctl type letter a request word carries, from bits 15:8.
#[must_use]
pub const fn request_type(request: u32) -> u32 {
    (request >> 8) & 0xff
}

/// The ioctl number a request word carries, from bits 7:0.
#[must_use]
pub const fn request_number(request: u32) -> u32 {
    request & 0xff
}

/// The argument size a request word carries, from bits 29:16.
#[must_use]
pub const fn request_size(request: u32) -> u32 {
    (request >> 16) & 0x3fff
}

/// The bytes one served ioctl number takes as its argument.
///
/// Every fixed descriptor this driver answers is packed and its size is the
/// request word size. DMAR N/5 has a flexible tail: the installed C UAPI
/// encodes its eight-byte header, while the official model SDK encodes a
/// 200-byte capacity for eight peer slots. Both request words reach the same
/// bounded handler, which reads `remote_num` and at most seven descriptors.
/// The BAR information descriptor is two `u64`
/// values, the resource start and the resource end. The management window
/// descriptor is `kind`, `pes`, `base` and `size`, packed, which is eighteen
/// bytes. The channel descriptors are the transfer descriptor, which is two
/// addresses, a length and a flag word packed into twenty-four bytes, and the
/// firmware descriptor, which is an element count, a length and an address
/// packed into sixteen.
pub fn argument_bytes(index: usize, number: u32) -> Outcome<u32> {
    let node = node(index)?;
    let offset = number
        .checked_sub(node.base)
        .filter(|offset| *offset < node.commands)
        .ok_or(Refusal::new(NO_COMMAND, "ioctl number outside this table"))?;
    match (node.role, offset) {
        (Role::Window, 0) => Ok(16),
        (Role::Window, 1) => Ok(20),
        (Role::Management, 0) => Ok(248),
        (Role::Management, 1) => Ok(18),
        (Role::Management, 2) => Ok(0),
        (Role::Channel, 0 | 1) => Ok(24),
        (Role::Channel, 2) => Ok(16),
        (Role::RemoteChannel, 0) => Ok(core::mem::size_of::<usize>() as u32),
        (Role::Mapping, 0) => Ok(DMAR_SDK_REQUEST_BYTES),
        (Role::Mapping, 1) => Ok(0),
        (Role::PeerMemory, 0) => Ok(P2PMEM_INFO_BYTES),
        (Role::PeerMemory, 1) => Ok(P2PMEM_BDF_BYTES),
        (Role::Element, 0) => Ok(0),
        _ => Err(Refusal::new(NO_COMMAND, "ioctl number outside this table")),
    }
}

/// Validates one ioctl request against a node's table and answers its number.
///
/// The vendor checks the type letter, bounds the number between the node's
/// table start and its table length, and dispatches. This adds one check the
/// vendor does not make: a fixed descriptor requires its exact encoded size.
/// The DMAR flexible-tail request admits the installed header size and the
/// official SDK's full-capacity size; the kernel handler independently bounds
/// `remote_num` before it reads or writes the trailing descriptors.
pub fn control(index: usize, request: u32) -> Outcome<u32> {
    let node = node(index)?;
    let expected_type = if node.role == Role::RemoteChannel {
        REMOTE_IOCTL_TYPE
    } else {
        IOCTL_TYPE
    };
    if request_type(request) != expected_type {
        return Err(Refusal::new(NO_COMMAND, "ioctl type"));
    }
    let number = request_number(request);
    let last = node
        .base
        .checked_add(node.commands)
        .ok_or(Refusal::new(NO_COMMAND, "ioctl table bound"))?;
    if node.commands == 0 || number < node.base || number >= last {
        return Err(Refusal::new(
            NO_COMMAND,
            "ioctl number outside this table",
        ));
    }
    let size = request_size(request);
    let expected = argument_bytes(index, number)?;
    let installed_flexible_header =
        node.role == Role::Mapping && number == 5 && size == 8;
    if size != expected && !installed_flexible_header {
        return Err(Refusal::new(OUTSIDE, "ioctl argument size"));
    }
    Ok(number)
}

/// Places text in a caller-supplied buffer and answers its byte count.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
unsafe fn put(text: &str, buffer: *mut u8, capacity: usize) -> i32 {
    let bytes = text.as_bytes();
    if bytes.len() > capacity {
        return NO_ROOM;
    }
    if buffer.is_null() {
        return NO_ADDRESS;
    }
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, the length check above keeps the copy inside that range, and the
    // source is an immutable slice that cannot overlap it.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, bytes.len())
    };
    match i32::try_from(bytes.len()) {
        Ok(written) => written,
        Err(_) => NO_ROOM,
    }
}

/// Writes one decimal number into a buffer and answers the bytes written.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
unsafe fn put_number(value: u32, buffer: *mut u8, capacity: usize) -> i32 {
    let mut digits = [0u8; 10];
    let mut written = 0;
    let mut rest = value;
    loop {
        let digit = u8::try_from(rest % 10).unwrap_or(0);
        digits[written] = b'0' + digit;
        written += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    if written > capacity {
        return NO_ROOM;
    }
    if buffer.is_null() {
        return NO_ADDRESS;
    }
    for (place, digit) in digits[..written].iter().rev().enumerate() {
        // SAFETY: `written <= capacity` and `place < written`, so every write
        // lands inside the buffer the caller supplied.
        unsafe { buffer.add(place).write(*digit) };
    }
    i32::try_from(written).unwrap_or(NO_ROOM)
}

/// Carries [`count_nodes`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_count(chip: u32) -> i32 {
    match count_nodes(chip) {
        Ok(count) => i32::try_from(count).unwrap_or(NO_ROOM),
        Err(refusal) => refusal.code,
    }
}

/// Carries one device name to the kernel half, as the device model spells it.
///
/// The name is `rngd!npu{chip}{suffix}`, which reaches `/dev` as
/// `rngd/npu{chip}{suffix}` and sysfs unchanged.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_node_name(
    chip: u32,
    index: usize,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    let node = match node(index) {
        Ok(node) => node,
        Err(refusal) => return refusal.code,
    };
    if state(chip).is_err() {
        return NO_ADDRESS;
    }
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, and each step below writes inside what the previous step left.
    unsafe {
        let mut written = put(PREFIX, buffer, capacity);
        if written < 0 {
            return written;
        }
        let mut place = usize::try_from(written).unwrap_or(0);
        written = put_number(chip, buffer.add(place), capacity - place);
        if written < 0 {
            return written;
        }
        place += usize::try_from(written).unwrap_or(0);
        written = put_suffix(&node, buffer.add(place), capacity - place);
        if written < 0 {
            return written;
        }
        place += usize::try_from(written).unwrap_or(0);
        i32::try_from(place).unwrap_or(NO_ROOM)
    }
}

/// Writes one node's suffix and answers the bytes written: the table's
/// suffix, and for an element node the range its bitmap covers, `{lead}` for
/// one element and `{lead}-{last}` for a fused group.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
unsafe fn put_suffix(node: &Node, buffer: *mut u8, capacity: usize) -> i32 {
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes, and each step below writes inside what the previous step left.
    unsafe {
        let mut written = put(node.suffix, buffer, capacity);
        if written < 0 || node.role != Role::Element || node.elements == 0 {
            return written;
        }
        let lead = node.elements.trailing_zeros();
        let last = u8::BITS - 1 - node.elements.leading_zeros();
        let mut place = usize::try_from(written).unwrap_or(0);
        written = put_number(lead, buffer.add(place), capacity - place);
        if written < 0 {
            return written;
        }
        place += usize::try_from(written).unwrap_or(0);
        if last != lead {
            written = put("-", buffer.add(place), capacity - place);
            if written < 0 {
                return written;
            }
            place += usize::try_from(written).unwrap_or(0);
            written = put_number(last, buffer.add(place), capacity - place);
            if written < 0 {
                return written;
            }
            place += usize::try_from(written).unwrap_or(0);
        }
        i32::try_from(place).unwrap_or(NO_ROOM)
    }
}

/// Carries one node suffix to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_node_suffix(
    index: usize,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    match node(index) {
        // SAFETY: the caller states that `buffer` addresses `capacity`
        // writable bytes.
        Ok(node) => unsafe { put_suffix(&node, buffer, capacity) },
        Err(refusal) => refusal.code,
    }
}

/// Carries one node's class name to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_node_class(
    index: usize,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    match node(index) {
        // SAFETY: the caller states that `buffer` addresses `capacity`
        // writable bytes.
        Ok(node) => unsafe { put(node.role.class(), buffer, capacity) },
        Err(refusal) => refusal.code,
    }
}

/// Carries [`DIRECTORY`] to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_node_directory(
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes.
    unsafe { put(DIRECTORY, buffer, capacity) }
}

/// Carries the minors one class reserves to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_minors() -> u32 {
    MINORS
}

/// Carries one node's role ordinal to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_role(index: usize) -> i32 {
    match node(index) {
        Ok(node) => node.role.ordinal(),
        Err(refusal) => refusal.code,
    }
}

/// Carries one node's ioctl table base to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_base(chip: u32, index: usize) -> i64 {
    if state(chip).is_err() {
        return i64::from(NO_ADDRESS);
    }
    match node(index) {
        Ok(node) => i64::from(node.base),
        Err(refusal) => i64::from(refusal.code),
    }
}

/// Carries one node's ioctl table length to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_commands(index: usize) -> i32 {
    match node(index) {
        Ok(node) => i32::try_from(node.commands).unwrap_or(NO_ROOM),
        Err(refusal) => refusal.code,
    }
}

/// Carries one node's BAR index to the kernel half, or [`NO_ADDRESS`] for a
/// node that addresses no BAR.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_bar(index: usize) -> i32 {
    match node(index) {
        Ok(node) if node.bar == NO_BAR => NO_ADDRESS,
        Ok(node) => i32::from(node.bar),
        Err(refusal) => refusal.code,
    }
}

/// Carries one node's element bitmap to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_elements(index: usize) -> i32 {
    match node(index) {
        Ok(node) => i32::from(node.elements),
        Err(refusal) => refusal.code,
    }
}

/// Carries [`publish`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_publish(chip: u32) -> i32 {
    answer(publish(chip))
}

/// Carries [`withdraw`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_withdraw(chip: u32) -> i32 {
    answer(withdraw(chip))
}

/// Carries [`open`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_open(
    chip: u32,
    index: usize,
    nonblocking: i32,
) -> i32 {
    answer(open(chip, index, nonblocking != 0))
}

/// Carries [`release`] to the kernel half, answering the openers that remain.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_release(chip: u32, index: usize) -> i32 {
    match release(chip, index) {
        Ok(remaining) => i32::try_from(remaining).unwrap_or(NO_ROOM),
        Err(refusal) => refusal.code,
    }
}

/// Carries [`occupancy`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_occupancy(chip: u32) -> i32 {
    match occupancy(chip) {
        Ok(bitmap) => i32::try_from(bitmap).unwrap_or(NO_ROOM),
        Err(refusal) => refusal.code,
    }
}

/// Carries [`openers`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_openers(chip: u32, index: usize) -> i32 {
    match openers(chip, index) {
        Ok(count) => i32::try_from(count).unwrap_or(NO_ROOM),
        Err(refusal) => refusal.code,
    }
}

/// Carries [`admit`] to the kernel half, answering the admitted length.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_window(
    index: usize,
    extent: u64,
    offset: u64,
    length: u64,
) -> i64 {
    match admit(index, extent, offset, length) {
        Ok(length) => i64::try_from(length).unwrap_or(i64::from(OUTSIDE)),
        Err(refusal) => i64::from(refusal.code),
    }
}

/// Carries [`control`] to the kernel half, answering the validated number.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_control(index: usize, request: u32) -> i32 {
    match control(index, request) {
        Ok(number) => i32::try_from(number).unwrap_or(NO_COMMAND),
        Err(refusal) => refusal.code,
    }
}

/// Carries [`argument_bytes`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_node_argument_bytes(index: usize, number: u32) -> i32 {
    match argument_bytes(index, number) {
        Ok(bytes) => i32::try_from(bytes).unwrap_or(NO_ROOM),
        Err(refusal) => refusal.code,
    }
}
