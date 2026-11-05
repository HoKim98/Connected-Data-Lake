//! Packet execution context and address provenance.
//!
//! A packet is lent apart from [`crate::environment::Environment::linear`].
//! Every byte offset below counts from the start of packet storage, in an
//! address space of its own beside guest memory. An environment checks that
//! the data and network origins lie within the logical packet storage, that
//! the MAC origin lies within it when present, and that fragments stay
//! disjoint. A fragment's logical offset reaches past the initial contiguous
//! allocation as far as the fragment runs. A packet load spans fragments; a
//! boundary pointer addresses the initial contiguous data window alone.
//!
//! Context addresses and storage addresses keep all 64 bits on the wire's
//! integer register file. A native machine also keeps its native pointer
//! provenance, and a boundary stays a full-width pointer for its whole life,
//! apart from every 32-bit guest memory offset. Context identity survives
//! moves, arithmetic shown to stay in the same allocation, and comparisons
//! against the matching end pointer. A packet access is safe on a boundary
//! from its own context alone.
//!
//! `PacketDataRange` reads two original boundaries and an unsigned u32
//! constant prefix length. Its exact 0/1 answer establishes the true path for
//! those pointer values; it leaves the pointer as it is and lets the
//! invocation continue on an insufficient range. A guest keeps the full
//! `Pointer` identity through moves, native pointer spills, and calls, since
//! the checked boundary alone carries the answer: a numerically equal
//! boundary reloaded after the check carries none of it. The range this
//! instruction grants ends inside the initial window, whatever fragments
//! follow. Missing or mismatched context provenance remains an environment
//! error. See [`polyasm_format::packet`] for its overflow and control-flow
//! rules.

/// Stable identity of one packet context during a guest invocation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identity {
    /// The environment-assigned identity, a name apart from every address.
    pub value: u64,
}

/// The full-width value in an instruction's `context` register.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContextAddress {
    /// A native context pointer or an environment-owned opaque context token.
    pub value: u64,
}

/// A full-width address in packet storage, apart from guest linear memory.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageAddress {
    /// The address of a byte in the packet allocation's address space.
    pub value: u64,
}

/// A logical byte position relative to the beginning of packet storage.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageOffset {
    /// The byte position, independent of native address width.
    pub bytes: u64,
}

/// One contiguous borrowed allocation in packet storage.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Storage<'a> {
    /// The full-width address of the allocation's first byte.
    pub address: StorageAddress,
    /// The allocation's readable bytes, including accessible headroom.
    pub bytes: &'a [u8],
}

/// One separately allocated continuation in logical packet storage.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fragment<'a> {
    /// The logical position of this fragment's first byte.
    pub offset: StorageOffset,
    /// The fragment's own allocation and readable bytes.
    pub storage: Storage<'a>,
}

/// A packet boundary address together with the identity naming its origin.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pointer {
    /// The context from which the boundary was obtained.
    pub context: Identity,
    /// The complete address; an end pointer names one byte past storage.
    pub address: StorageAddress,
}

/// The packet context whose origins the packet opcodes name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Context<'a> {
    /// The identity a produced boundary pointer retains.
    pub identity: Identity,
    /// The context token accepted in an instruction's `context` register.
    pub address: ContextAddress,
    /// The initial contiguous allocation. Its exclusive end is DataEnd.
    pub storage: Storage<'a>,
    /// DataStart, relative to the first byte of the initial allocation.
    pub data_start: StorageOffset,
    /// The origin of every PacketNetworkLoad opcode.
    pub network_start: StorageOffset,
    /// The origin of every PacketMacLoad opcode, when a MAC header exists.
    pub mac_start: Option<StorageOffset>,
    /// Separate allocations available to packet loads beyond the window.
    pub fragments: &'a [Fragment<'a>],
}

/// A named packet-context lookup, separate from a guest memory range.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// The context pointer or token carried by the instruction.
    pub address: ContextAddress,
}
