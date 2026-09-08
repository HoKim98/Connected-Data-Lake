//! Packet execution context and address provenance.
//!
//! A packet is lent independently of
//! [`crate::environment::Environment::linear`]. All byte offsets below are
//! relative to its storage, not guest addresses. Environments validate that the
//! data and network origins lie within the logical packet storage, that the MAC
//! origin is valid when present, and that fragments do not overlap. A
//! fragment's logical offset may extend beyond the initial contiguous
//! allocation. A packet load can span fragments; a boundary pointer can address
//! only the initial contiguous data window.
//!
//! Context addresses and storage addresses retain all 64 bits on the wire's
//! integer register file. A native machine also preserves its native pointer
//! provenance; converting a boundary to a 32-bit guest memory offset is not
//! permitted. Context identity survives moves, arithmetic proven to stay in
//! the same allocation, and comparisons against the matching end pointer.
//! A boundary from another context does not prove a packet access safe.
//!
//! `PacketDataRange` reads two original boundaries and an unsigned u32
//! constant prefix length. Its exact 0/1 answer carries the true-path proof
//! for those pointer values; it never changes the pointer or terminates an
//! invocation on an insufficient range. Keep the full `Pointer` identity
//! through moves, native pointer spills, and calls. Reloading a numerically
//! equal boundary after the check is not a substitute for that proof.
//! Separate fragments never extend the range granted by this instruction.
//! Missing or mismatched context provenance remains an environment error.
//! See [`polyasm_format::packet`] for its overflow and control-flow contract.

/// Stable identity of one packet context during a guest invocation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identity {
    /// The environment-assigned identity; it is not an address.
    pub value: u64,
}

/// The full-width value in an instruction's `context` register.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContextAddress {
    /// A native context pointer or an environment-owned opaque context token.
    pub value: u64,
}

/// A full-width address in packet storage, never in guest linear memory.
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

/// A packet boundary address together with the identity proving its origin.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pointer {
    /// The context from which the boundary was obtained.
    pub context: Identity,
    /// The complete address; an end pointer can name one byte past storage.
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
