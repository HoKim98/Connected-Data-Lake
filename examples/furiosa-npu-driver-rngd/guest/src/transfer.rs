//! The DMA channels, their descriptors, their interrupts and completion.
//!
//! The PLDA bridge sits at offset `0x4000_0000` inside BAR0 and its MSI-X
//! block at `0x4002_0000`. It carries eight channels at a stride of `0x40`,
//! descriptors of thirty-two bytes and forty-seven address bits, and thirty-
//! two MSI vectors of which the local block starts at vector twenty-four.
//! The interrupt sources are eight PDMA channels, eight processing elements
//! and sixteen management doorbells.
//!
//! A transfer is described into a descriptor, submitted to a channel and
//! completed from an interrupt. Every constant this module carries names the
//! line of `contrib/polytime-machine-npu/src/arch/furiosa/rngd/pcie.rs` that
//! establishes it, and every register offset names the line of `pcie.rs` or
//! `pcie_mapping.rs` that establishes it. Those two files state the RNGD
//! 2026.3.1 interface; this module restates it for a target that reaches
//! neither of them, because both are `std` sources of a crate outside a
//! kernel module's link.
//!
//! The descriptor ring is wasm-direct-core's. [`Ring`] implements
//! `SubmissionQueueRef`, `SubmissionQueue`, `SubmissionQueueTxRef`,
//! `SubmissionQueueTx`, `CompletionQueueRef`, `CompletionQueue`,
//! `CompletionQueueRxRef` and `CompletionQueueRx` over the DMA-coherent
//! region the kernel half owns, so the tail advance, the head advance and the
//! power-of-two masking are that crate's alone. The address
//! register pair is `SplitPrimitive::high_half` and `low_half` of the same
//! crate, so the two halves of a bus address are named rather than shifted.
//!
//! Every failure answers as a value. [`Fault`] carries a distinct errno
//! across the kernel boundary, so a caller reads which condition failed it
//! instead of one collapsed code, and no path in this module ends in a panic.

use core::{
    cell::UnsafeCell,
    mem::{MaybeUninit, align_of, size_of},
    pin::Pin,
    task::Poll,
};

use wasm_direct_core::{
    primitive::SplitPrimitive,
    ring::{
        CompletionQueue, CompletionQueueRef, CompletionQueueRx,
        CompletionQueueRxExt, CompletionQueueRxRef, SubmissionQueue,
        SubmissionQueueRef, SubmissionQueueTx, SubmissionQueueTxExt,
        SubmissionQueueTxRef,
    },
};

pub use crate::consts::transfer::{
    ADDRESS_LIMIT, BAD_ADDRESS, BRIDGE, BUSY, CHANNEL_STRIDE,
    CHANNEL_VECTOR_START, CHANNELS, COMBINED_START, DESCRIPTOR_ALIGNMENT,
    DESCRIPTOR_BYTES, DMA_ADDRESS_BITS, DMA_INTERRUPT_MASK,
    DOORBELL_VECTOR_START, ELEMENT_VECTOR_START, FAILED, FULL,
    INITIAL_HOST_MASK, INVALID, IRQ_AT_END, IRQ_AT_ERROR, LOCAL_VECTOR_START,
    LOCAL_VECTORS, LOST, MANAGEMENT_DOORBELLS, MAX_DESCRIPTOR_TRANSFER,
    MAX_RING_DESCRIPTORS, MSI_VECTORS, MSIX, NO_INTERFACE,
    PROCESSING_ELEMENT_SOURCES, PRODUCT_ID, START_PLAN, STOP_AT_ERROR,
    STOP_AT_LENGTH, STOPPED, TOO_WIDE,
};
use crate::{
    Answer, Unserved,
    consts::transfer::{DEVICE_INTERFACE, HOST_INTERFACE},
};

// The vendor interface. Each constant restates one `pcie.rs` declaration and
// names the line that carries it.

// Errno values the kernel boundary carries. Each names the condition it
// answers, so a caller distinguishes the faults this module states rather
// than reading one collapsed code.

/// One condition that fails a transfer operation.
///
/// The variants are the complete fault set of this module. Each carries one
/// errno, so the kernel half reports the condition itself beside the failure,
/// and each carries the interface text a log line prints.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A channel index at or above [`CHANNELS`].
    Channel,
    /// A vector index at or above [`MSI_VECTORS`], or a source index above
    /// the count its kind carries.
    Vector,
    /// A descriptor field wider than the bits its position holds.
    Field,
    /// A transfer of zero bytes, or one wider than
    /// [`MAX_DESCRIPTOR_TRANSFER`].
    Length,
    /// A descriptor-list address off a [`DESCRIPTOR_ALIGNMENT`] boundary.
    Alignment,
    /// An address, or an address plus its extent, at or above
    /// [`ADDRESS_LIMIT`].
    Address,
    /// A descriptor buffer shorter than [`DESCRIPTOR_BYTES`], or a ring with
    /// no free slot.
    NoRoom,
    /// A null or misaligned pointer the caller supplied.
    Pointer,
    /// A channel whose `START` bit stands.
    Running,
    /// A channel status word carrying an error flag.
    Error,
    /// A channel that stopped before the transfer completed.
    Canceled,
    /// A completion absent past the caller's own limit.
    Timeout,
    /// An interrupt source this driver holds no interface for.
    Uninterfaced,
    /// A descriptor whose host side no caller has filled in yet.
    Unattached,
}

impl Fault {
    /// The errno the kernel boundary carries for this condition.
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::Channel
            | Self::Vector
            | Self::Field
            | Self::Length
            | Self::Alignment
            | Self::Unattached => INVALID,
            Self::Address => TOO_WIDE,
            Self::NoRoom => FULL,
            Self::Pointer => BAD_ADDRESS,
            Self::Running => BUSY,
            Self::Error => FAILED,
            Self::Canceled => STOPPED,
            Self::Timeout => LOST,
            Self::Uninterfaced => NO_INTERFACE,
        }
    }

    /// The interface text a log line prints for this condition.
    #[must_use]
    pub const fn interface(self) -> &'static str {
        match self {
            Self::Channel => "pdma channel index outside the bridge",
            Self::Vector => "msi-x vector outside the requested block",
            Self::Field => "pdma descriptor field wider than its position",
            Self::Length => "pdma transfer length outside the descriptor",
            Self::Alignment => "pdma descriptor list is not 32-byte aligned",
            Self::Address => "pdma address beyond forty-seven bits",
            Self::NoRoom => "pdma descriptor buffer or ring holds no room",
            Self::Pointer => "pdma caller pointer is null or misaligned",
            Self::Running => "pdma channel holds a running transfer",
            Self::Error => "pdma channel status carries an error",
            Self::Canceled => "pdma channel stopped before completion",
            Self::Timeout => "pdma completion did not arrive",
            Self::Uninterfaced => "msi-x source has no driver interface",
            Self::Unattached => "pdma descriptor carries no host address",
        }
    }

    /// The condition one errno names, when this module states that errno.
    #[must_use]
    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            INVALID => Some(Self::Field),
            TOO_WIDE => Some(Self::Address),
            FULL => Some(Self::NoRoom),
            BAD_ADDRESS => Some(Self::Pointer),
            BUSY => Some(Self::Running),
            FAILED => Some(Self::Error),
            STOPPED => Some(Self::Canceled),
            LOST => Some(Self::Timeout),
            NO_INTERFACE => Some(Self::Uninterfaced),
            _ => None,
        }
    }
}

impl From<Fault> for Unserved {
    fn from(fault: Fault) -> Self {
        Self::new(fault.interface())
    }
}

/// The answer shape every operation in this module carries.
pub type Outcome<T> = Result<T, Fault>;

/// Carries an outcome into the crate-wide answer vocabulary.
///
/// # Errors
///
/// Answers the fault's interface text when the operation failed.
pub fn answer<T>(outcome: Outcome<T>) -> Answer<T> {
    outcome.map_err(Unserved::from)
}

// The MSI-X vector partition. The three source counts sum to exactly the
// vector count, and the element and doorbell blocks sum to exactly the first
// local vector, which is the whole support this partition rests on.

/// The direction one transfer carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Host memory to device memory.
    ToDevice,
    /// Device memory to host memory.
    FromDevice,
}

impl Direction {
    /// The number the kernel boundary carries for this direction.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::ToDevice => 0,
            Self::FromDevice => 1,
        }
    }

    /// The direction one boundary number names.
    #[must_use]
    pub const fn from_number(number: u32) -> Option<Self> {
        match number {
            0 => Some(Self::ToDevice),
            1 => Some(Self::FromDevice),
            _ => None,
        }
    }

    /// The source and destination parameter words this flow selects, in that
    /// order, from `pcie.rs:255-269`.
    ///
    /// Host memory reads through the PCIe interface, whose identifier is zero
    /// (`pcie.rs:302`), and device memory reaches AXI4 master zero, whose
    /// identifier is four (`pcie.rs:304`). The interface identifier occupies
    /// bits 0-3 of the parameter word (`pcie.rs:353-354, 374`), and every
    /// other field of that word stays zero: the TLP type is memory
    /// (`pcie.rs:321`), no translation request stands, the attributes and the
    /// traffic class are zero and no ECRC forwarding is asked for.
    #[must_use]
    pub const fn parameters(self) -> [u32; 2] {
        match self {
            Self::ToDevice => [HOST_INTERFACE, DEVICE_INTERFACE],
            Self::FromDevice => [DEVICE_INTERFACE, HOST_INTERFACE],
        }
    }
}

/// The interrupt source one vector belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// One of the eight PDMA channels.
    Channel,
    /// One of the eight processing elements.
    Element,
    /// One of the sixteen management doorbells.
    Management,
}

impl Source {
    /// The number the kernel boundary carries for this source.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Channel => 0,
            Self::Element => 1,
            Self::Management => 2,
        }
    }

    /// The source one boundary number names.
    #[must_use]
    pub const fn from_number(number: u32) -> Option<Self> {
        match number {
            0 => Some(Self::Channel),
            1 => Some(Self::Element),
            2 => Some(Self::Management),
            _ => None,
        }
    }

    /// The count of indices this source carries.
    #[must_use]
    pub const fn count(self) -> usize {
        match self {
            Self::Channel => CHANNELS,
            Self::Element => PROCESSING_ELEMENT_SOURCES,
            Self::Management => MANAGEMENT_DOORBELLS,
        }
    }
}

/// One register of a channel's block, named by its offset inside the PLDA DMA
/// block. The eight the start plan publishes come from `pcie.rs:601` in that
/// exact order; `Status` and `Processed` come from `pcie_mapping.rs:218` and
/// `pcie_mapping.rs:250`, and `Control` from `pcie_mapping.rs:201`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Register {
    /// Source parameter word, `0x400`.
    SourceParameters,
    /// Destination parameter word, `0x404`.
    DestinationParameters,
    /// Low half of the source address, `0x408`.
    SourceLow,
    /// High half of the source address, `0x40c`.
    SourceHigh,
    /// Low half of the destination address, `0x410`.
    DestinationLow,
    /// High half of the destination address, `0x414`.
    DestinationHigh,
    /// Byte count the transfer requests, `0x418`.
    Length,
    /// Control word whose bit zero is `START`, `0x41c`.
    Control,
    /// Status word the controller publishes, `0x420`.
    Status,
    /// Byte count the controller has processed, `0x424`.
    Processed,
}

impl Register {
    /// The offset of this register inside the PLDA DMA block.
    #[must_use]
    pub const fn offset(self) -> u64 {
        match self {
            Self::SourceParameters => 0x400,
            Self::DestinationParameters => 0x404,
            Self::SourceLow => 0x408,
            Self::SourceHigh => 0x40c,
            Self::DestinationLow => 0x410,
            Self::DestinationHigh => 0x414,
            Self::Length => 0x418,
            Self::Control => 0x41c,
            Self::Status => 0x420,
            Self::Processed => 0x424,
        }
    }

    /// The register one boundary number names, in the order the start plan
    /// publishes them.
    #[must_use]
    pub const fn from_number(number: usize) -> Option<Self> {
        match number {
            0 => Some(Self::SourceParameters),
            1 => Some(Self::DestinationParameters),
            2 => Some(Self::SourceLow),
            3 => Some(Self::SourceHigh),
            4 => Some(Self::DestinationLow),
            5 => Some(Self::DestinationHigh),
            6 => Some(Self::Length),
            7 => Some(Self::Control),
            8 => Some(Self::Status),
            9 => Some(Self::Processed),
            _ => None,
        }
    }
}

/// The number of channels the bridge carries.
///
/// # Errors
///
/// This answer always succeeds; the result shape matches its siblings.
pub fn channels() -> Answer<usize> {
    answer(channel_count())
}

/// The number of channels the bridge carries, answering this module's own
/// fault rather than its crate-wide name.
///
/// # Errors
///
/// This answer always succeeds; the result shape matches its siblings.
pub fn channel_count() -> Outcome<usize> {
    Ok(CHANNELS)
}

/// The BAR0 offset of one channel's register block.
///
/// The block of channel `n` stands `n` strides above the block of channel
/// zero, whose first register is [`Register::SourceParameters`], following
/// `pcie.rs:178-179`.
///
/// # Errors
///
/// Fails on a channel index at or above [`CHANNELS`].
pub fn channel_offset(channel: usize) -> Outcome<usize> {
    let stride = stride(channel)?;
    place(BRIDGE + Register::SourceParameters.offset() + stride)
}

/// The BAR0 offset of one named register of one channel.
///
/// # Errors
///
/// Fails on a channel index at or above [`CHANNELS`].
pub fn register(channel: usize, register: Register) -> Outcome<usize> {
    let stride = stride(channel)?;
    place(BRIDGE + register.offset() + stride)
}

/// The byte displacement of one channel's block from channel zero's.
fn stride(channel: usize) -> Outcome<u64> {
    if channel >= CHANNELS {
        return Err(Fault::Channel);
    }
    let channel = u64::try_from(channel).map_err(|_| Fault::Channel)?;
    Ok(channel * CHANNEL_STRIDE)
}

/// Carries a BAR0 offset into the width a mapping index holds.
fn place(offset: u64) -> Outcome<usize> {
    usize::try_from(offset).map_err(|_| Fault::Address)
}

/// The byte count one descriptor occupies.
///
/// # Errors
///
/// This answer always succeeds; the result shape matches its siblings.
pub fn descriptor_bytes() -> Outcome<usize> {
    Ok(DESCRIPTOR_BYTES)
}

/// The byte alignment a descriptor-list address must start.
///
/// # Errors
///
/// This answer always succeeds; the result shape matches its siblings.
pub fn descriptor_alignment() -> Outcome<usize> {
    place(DESCRIPTOR_ALIGNMENT)
}

/// The number of address bits a descriptor carries.
///
/// # Errors
///
/// This answer always succeeds; the result shape matches its siblings.
pub fn address_bits() -> Outcome<u32> {
    Ok(DMA_ADDRESS_BITS)
}

/// The descriptors one ring holds.
///
/// # Errors
///
/// This answer always succeeds; the result shape matches its siblings.
pub fn ring_descriptors() -> Outcome<usize> {
    Ok(MAX_RING_DESCRIPTORS)
}

// Descriptor field vocabulary. The nibble meanings come from the channel
// control word, whose stop condition stands at bits 4-7 and whose interrupt
// condition stands at bits 8-11 (`pcie.rs:424-435`). A descriptor carries the
// same two nibbles at its own positions, so the vocabulary is shared; that
// sharing is this module's derivation beside the recorded facts.

/// One packed PLDA descriptor, field by field.
///
/// The positions come from `pcie.rs:88-107` and the packing from
/// `pcie.rs:127-137`. Bytes 0-3 are the status word the controller writes
/// back, which the host leaves zero (`pcie.rs:133-134` fills the descriptor
/// with zeroes and writes from byte four on).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    /// Request a status write-back for this descriptor, control bit 0, from
    /// `pcie.rs:89-90`.
    pub request_status: bool,
    /// Descriptor type, control bits 1-3, from `pcie.rs:91-92`.
    pub descriptor_type: u8,
    /// Interrupt condition, control bits 4-7, from `pcie.rs:93-94`.
    pub interrupt_condition: u8,
    /// Bytes this descriptor moves, control bits 8-31, from `pcie.rs:95-96`.
    pub length: u32,
    /// Stop condition, link-word bits 0-3, from `pcie.rs:97-98`.
    pub stop_condition: u8,
    /// Next-descriptor readiness, link-word bit 4, from `pcie.rs:99-100`.
    pub next_ready: bool,
    /// Address of the next descriptor, link-word bits 5-63, from
    /// `pcie.rs:101-102`.
    pub next_address: u64,
    /// Address this descriptor reads, bytes 16-23, from `pcie.rs:103-104`
    /// and `pcie.rs:136`.
    pub source: u64,
    /// Address this descriptor writes, bytes 24-31, from `pcie.rs:105-106`
    /// and `pcie.rs:137`.
    pub destination: u64,
}

impl Descriptor {
    /// Packs the descriptor little-endian with its status word zero.
    ///
    /// # Errors
    ///
    /// Fails on a type above three bits, a condition nibble above four bits, a
    /// zero length, a length above [`MAX_DESCRIPTOR_TRANSFER`], a next
    /// address off a [`DESCRIPTOR_ALIGNMENT`] boundary, and
    /// any address or extent at or above [`ADDRESS_LIMIT`]. The checks
    /// follow `pcie.rs:115-125`.
    pub fn encode(self) -> Outcome<[u8; DESCRIPTOR_BYTES]> {
        if self.descriptor_type > 7
            || self.interrupt_condition > 15
            || self.stop_condition > 15
        {
            return Err(Fault::Field);
        }
        if self.length == 0 || self.length > MAX_DESCRIPTOR_TRANSFER {
            return Err(Fault::Length);
        }
        if !self.next_address.is_multiple_of(DESCRIPTOR_ALIGNMENT) {
            return Err(Fault::Alignment);
        }
        let extent = u64::from(self.length);
        for address in [self.next_address, self.source, self.destination] {
            if address >= ADDRESS_LIMIT {
                return Err(Fault::Address);
            }
        }
        for address in [self.source, self.destination] {
            match address.checked_add(extent) {
                Some(end) if end <= ADDRESS_LIMIT => {}
                _ => return Err(Fault::Address),
            }
        }
        // The zero encoding of the 24-bit length field denotes 16 MiB, which
        // is why `MAX_DESCRIPTOR_TRANSFER` is admitted while zero fails.
        let control = u32::from(self.request_status)
            | (u32::from(self.descriptor_type) << 1)
            | (u32::from(self.interrupt_condition) << 4)
            | ((self.length & 0x00ff_ffff) << 8);
        let next = self.next_address
            | (u64::from(self.next_ready) << 4)
            | u64::from(self.stop_condition);
        // The four fields stand end to end from byte four, so one walk
        // places them all and no index is computed.
        let fields = control
            .to_le_bytes()
            .into_iter()
            .chain(next.to_le_bytes())
            .chain(self.source.to_le_bytes())
            .chain(self.destination.to_le_bytes());
        let mut bytes = [0_u8; DESCRIPTOR_BYTES];
        for (byte, value) in bytes.iter_mut().skip(4).zip(fields) {
            *byte = value;
        }
        Ok(bytes)
    }

    /// The status word the controller wrote back into a packed descriptor.
    ///
    /// A nonzero word is the in-memory completion observation: the controller
    /// owns bytes 0-3 once `request_status` stands, and the host left them
    /// zero when it packed the descriptor.
    ///
    /// # Errors
    ///
    /// Fails on a buffer shorter than [`DESCRIPTOR_BYTES`].
    pub fn written_back(descriptor: &[u8]) -> Outcome<u32> {
        let word = descriptor.get(..4).ok_or(Fault::NoRoom)?;
        Ok(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
    }
}

/// One transfer, as the descriptor writer reads it.
///
/// A PLDA descriptor holds a source and a destination (`pcie.rs:103-106`), so
/// a complete descriptor needs both the host bus address and the device
/// address. This is the form the ring writes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// The channel that carries it.
    pub channel: usize,
    /// The direction it carries.
    pub direction: Direction,
    /// The host bus address it reads or writes.
    pub host: u64,
    /// The device address it writes or reads.
    pub device: u64,
    /// The byte count it carries.
    pub length: u32,
    /// The address of the next descriptor, or zero when this transfer ends the
    /// chain. Address zero holds zero descriptors, so zero is free to name
    /// the end.
    pub next: u64,
}

impl Transfer {
    /// True when this transfer ends its chain.
    #[must_use]
    pub const fn last(&self) -> bool {
        self.next == 0
    }

    /// The descriptor this transfer packs into.
    ///
    /// The source and destination follow the direction: a transfer to the
    /// device reads the host address and writes the device address, and a
    /// transfer from the device reverses them.
    ///
    /// The last descriptor of a chain stops at length and at error and raises
    /// an interrupt at the end and on error, which is the policy the channel
    /// control word itself carries (`pcie.rs:456-458`). An earlier descriptor
    /// stops only at error and raises an interrupt only on error, so an error
    /// in the middle of a chain reaches the handler while a completed
    /// descriptor stays silent on its own. Every descriptor requests a
    /// status write-back, which is what makes the in-memory completion
    /// observation of [`Descriptor::written_back`] available.
    ///
    /// The descriptor type is zero. The record establishes the field and its
    /// three-bit width (`pcie.rs:91-92`) and names no type vocabulary, so the
    /// driver writes the one value it justifies.
    ///
    /// # Errors
    ///
    /// Fails on a channel index at or above [`CHANNELS`], and carries every
    /// fault [`Descriptor::encode`] states.
    pub fn descriptor(&self) -> Outcome<Descriptor> {
        if self.channel >= CHANNELS {
            return Err(Fault::Channel);
        }
        let last = self.last();
        let (source, destination) = match self.direction {
            Direction::ToDevice => (self.host, self.device),
            Direction::FromDevice => (self.device, self.host),
        };
        Ok(Descriptor {
            request_status: true,
            descriptor_type: 0,
            interrupt_condition: if last {
                IRQ_AT_END | IRQ_AT_ERROR
            } else {
                IRQ_AT_ERROR
            },
            length: self.length,
            stop_condition: if last {
                STOP_AT_LENGTH | STOP_AT_ERROR
            } else {
                STOP_AT_ERROR
            },
            next_ready: !last,
            next_address: self.next,
            source,
            destination,
        })
    }
}

/// The byte range of a packed descriptor the host side occupies.
///
/// A transfer to the device reads the host memory, so the host address stands
/// in the source field at bytes 16-23 (`pcie.rs:136`); a transfer from the
/// device writes host memory, so it stands in the destination field at bytes
/// 24-31 (`pcie.rs:137`).
#[must_use]
pub const fn host_field(direction: Direction) -> (usize, usize) {
    match direction {
        Direction::ToDevice => (16, 24),
        Direction::FromDevice => (24, 32),
    }
}

/// Writes one transfer into a descriptor and answers the bytes written.
///
/// The descriptor carries both sides. A caller that knows only the device
/// side writes a host address of zero, fills it in later with [`attach`], and
/// keeps [`submittable`] between that descriptor and a channel.
///
/// # Errors
///
/// Fails on a buffer shorter than [`DESCRIPTOR_BYTES`], and carries every
/// fault [`Transfer::descriptor`] and [`Descriptor::encode`] state.
pub fn describe(transfer: Transfer, descriptor: &mut [u8]) -> Answer<usize> {
    answer(describe_into(transfer, descriptor))
}

/// Writes one transfer into a descriptor and answers the bytes written,
/// answering this module's own fault rather than its crate-wide name.
///
/// # Errors
///
/// Fails on a buffer shorter than [`DESCRIPTOR_BYTES`], and carries every
/// fault [`Transfer::descriptor`] and [`Descriptor::encode`] state.
pub fn describe_into(
    transfer: Transfer,
    descriptor: &mut [u8],
) -> Outcome<usize> {
    let bytes = transfer.descriptor()?.encode()?;
    let room: &mut [u8; DESCRIPTOR_BYTES] = descriptor
        .get_mut(..DESCRIPTOR_BYTES)
        .and_then(|room| room.try_into().ok())
        .ok_or(Fault::NoRoom)?;
    *room = bytes;
    Ok(DESCRIPTOR_BYTES)
}

/// Fills the host side of a packed descriptor in.
///
/// # Errors
///
/// Fails on a buffer shorter than [`DESCRIPTOR_BYTES`] and a host address at
/// or above [`ADDRESS_LIMIT`].
pub fn attach(
    descriptor: &mut [u8],
    direction: Direction,
    host: u64,
) -> Outcome<()> {
    if host == 0 {
        return Err(Fault::Unattached);
    }
    if host >= ADDRESS_LIMIT {
        return Err(Fault::Address);
    }
    let (from, to) = host_field(direction);
    let field: &mut [u8; 8] = descriptor
        .get_mut(from..to)
        .and_then(|field| field.try_into().ok())
        .ok_or(Fault::NoRoom)?;
    *field = host.to_le_bytes();
    Ok(())
}

/// Admits a packed descriptor for submission.
///
/// A descriptor whose host side is still zero would move bytes to or from bus
/// address zero, so it fails here rather than published to a channel.
///
/// # Errors
///
/// Fails on a buffer shorter than [`DESCRIPTOR_BYTES`] and a descriptor whose
/// host side no caller has filled in.
pub fn submittable(descriptor: &[u8], direction: Direction) -> Outcome<()> {
    let (from, to) = host_field(direction);
    let field: &[u8; 8] = descriptor
        .get(from..to)
        .and_then(|field| field.try_into().ok())
        .ok_or(Fault::NoRoom)?;
    if u64::from_le_bytes(*field) == 0 {
        return Err(Fault::Unattached);
    }
    Ok(())
}

// The channel control word. Its fields stand at the positions `pcie.rs:420-449`
// declares and the packing follows `pcie.rs:466-484`.

/// The request one start plan publishes.
///
/// One mapped descriptor list serves both sides under combined
/// scatter/gather, carrying the chain's own total size and direction, which
/// is the plan `pcie.rs:558-574` records.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The channel that carries it.
    pub channel: usize,
    /// The direction it carries.
    pub direction: Direction,
    /// The bus address of the first descriptor of the chain.
    pub list: u64,
    /// The total byte count of the chain.
    pub length: u32,
}

impl Request {
    /// The value one register of the start plan publishes.
    ///
    /// # Errors
    ///
    /// Fails on a channel at or above [`CHANNELS`], a zero length, a list
    /// address at or above [`ADDRESS_LIMIT`], a list address off a
    /// [`DESCRIPTOR_ALIGNMENT`] boundary, and a register number at or
    /// above the eight the plan publishes.
    pub fn value(&self, step: usize) -> Outcome<u32> {
        self.check()?;
        let register = START_PLAN.get(step).ok_or(Fault::Field)?;
        let parameters = self.direction.parameters();
        Ok(match register {
            Register::SourceParameters => parameters[0],
            Register::DestinationParameters => parameters[1],
            // Both sides hold the same descriptor-list address under the
            // combined mode, so both register pairs carry the same halves.
            Register::SourceLow | Register::DestinationLow => {
                self.list.low_half()
            }
            Register::SourceHigh | Register::DestinationHigh => {
                self.list.high_half()
            }
            Register::Length => self.length,
            Register::Control => COMBINED_START,
            Register::Status | Register::Processed => {
                return Err(Fault::Field);
            }
        })
    }

    /// The BAR0 offset one register of the start plan publishes to.
    ///
    /// # Errors
    ///
    /// Fails on a channel at or above [`CHANNELS`] and a register number at or
    /// above the eight the plan publishes.
    pub fn offset(&self, step: usize) -> Outcome<usize> {
        let register = START_PLAN.get(step).ok_or(Fault::Field)?;
        self::register(self.channel, *register)
    }

    /// The steps the start plan publishes, `START` last.
    #[must_use]
    pub const fn steps() -> usize {
        START_PLAN.len()
    }

    /// The step whose publication starts the transfer. Every earlier step is
    /// published first and a barrier stands between them, following
    /// `pcie_mapping.rs:204-208`.
    #[must_use]
    pub const fn start_step() -> usize {
        START_PLAN.len() - 1
    }

    fn check(&self) -> Outcome<()> {
        if self.channel >= CHANNELS {
            return Err(Fault::Channel);
        }
        if self.length == 0 {
            return Err(Fault::Length);
        }
        if self.list >= ADDRESS_LIMIT {
            return Err(Fault::Address);
        }
        if !self.list.is_multiple_of(DESCRIPTOR_ALIGNMENT) {
            return Err(Fault::Alignment);
        }
        Ok(())
    }
}

/// Admits a submission of `descriptors` entries on one channel.
///
/// The PLDA bridge carries no doorbell of its own: the publication of the
/// control word with `START` set is the doorbell, which is why the start plan
/// publishes it last (`pcie_mapping.rs:204-208`). This admission stands
/// before that publication.
///
/// # Errors
///
/// Fails on a channel at or above [`CHANNELS`], a submission of no
/// descriptors, and a submission of more descriptors than a ring holds.
pub fn submit(channel: usize, descriptors: usize) -> Answer<()> {
    answer(admit(channel, descriptors))
}

/// Admits a submission of `descriptors` entries on one channel, answering
/// this module's own fault rather than its crate-wide name.
///
/// # Errors
///
/// Fails on a channel at or above [`CHANNELS`], a submission of no
/// descriptors, and a submission of more descriptors than a ring holds.
pub fn admit(channel: usize, descriptors: usize) -> Outcome<()> {
    if channel >= CHANNELS {
        return Err(Fault::Channel);
    }
    if descriptors == 0 {
        return Err(Fault::Length);
    }
    if descriptors > MAX_RING_DESCRIPTORS {
        return Err(Fault::NoRoom);
    }
    Ok(())
}

/// Admits a channel whose control word the caller has just read.
///
/// `START` at bit zero stands while the controller holds a transfer open, and
/// `pcie_mapping.rs:201-203` fails a new plan on such a channel before it
/// publishes any register.
///
/// # Errors
///
/// Fails on a channel at or above [`CHANNELS`] and a channel whose `START` bit
/// stands.
pub fn idle(channel: usize, control: u32) -> Outcome<()> {
    if channel >= CHANNELS {
        return Err(Fault::Channel);
    }
    if control & 1 != 0 {
        return Err(Fault::Running);
    }
    Ok(())
}

/// The decode of one channel status word, from `pcie.rs:615-641`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Status(pub u32);

impl Status {
    /// Bit 0 reports a transfer that reached the requested length,
    /// `pcie.rs:617`.
    #[must_use]
    pub const fn reached_length(self) -> bool {
        self.0 & 1 != 0
    }

    /// Bit 1 reports an end-of-packet observation, `pcie.rs:619`.
    #[must_use]
    pub const fn end_of_packet(self) -> bool {
        self.0 & (1 << 1) != 0
    }

    /// Bit 2 reports a descriptor chain that reached its end, `pcie.rs:621`.
    #[must_use]
    pub const fn end_of_chain(self) -> bool {
        self.0 & (1 << 2) != 0
    }

    /// Bit 3 is the controller's own error flag, `pcie.rs:632`.
    #[must_use]
    pub const fn errored(self) -> bool {
        self.0 & (1 << 3) != 0
    }

    /// Bit 4 reports a transfer that moved beyond the requested length,
    /// `pcie.rs:634`.
    #[must_use]
    pub const fn over_transfer(self) -> bool {
        self.0 & (1 << 4) != 0
    }

    /// Bit 6 reports a transfer a stop request ended, `pcie.rs:623`.
    #[must_use]
    pub const fn stopped_by_user(self) -> bool {
        self.0 & (1 << 6) != 0
    }

    /// Bit 7 reports a chain that ended while its stop condition stays open,
    /// `pcie.rs:636`.
    #[must_use]
    pub const fn incorrect_end(self) -> bool {
        self.0 & (1 << 7) != 0
    }

    /// Source error code at bits 8-11, `pcie.rs:625`.
    #[must_use]
    pub const fn source_error(self) -> u32 {
        (self.0 >> 8) & 0xf
    }

    /// Destination error code at bits 16-23, `pcie.rs:627`.
    #[must_use]
    pub const fn destination_error(self) -> u32 {
        (self.0 >> 16) & 0xff
    }

    /// Descriptor error code at bits 24-29, `pcie.rs:629`.
    #[must_use]
    pub const fn descriptor_error(self) -> u32 {
        (self.0 >> 24) & 0x3f
    }

    /// True when any error flag or per-side error code carries a value, the
    /// mask `pcie.rs:639` states.
    #[must_use]
    pub const fn has_error(self) -> bool {
        self.0 & ((1 << 3) | (1 << 4) | (1 << 7) | 0xf00 | 0x3fff_0000) != 0
    }

    /// True when the transfer ended without an error.
    #[must_use]
    pub const fn ended(self) -> bool {
        self.reached_length() || self.end_of_chain()
    }
}

/// Reads one channel's completion status and answers the finished count.
///
/// A channel that has neither ended nor errored answers zero, because a
/// transfer still running has finished nothing; a caller polls again. That
/// zero is the answer, returned at once and without a panic.
///
/// # Errors
///
/// Fails on a channel at or above [`CHANNELS`], a submitted count of zero or
/// above a ring, a status carrying any error flag, and a channel a stop
/// request ended before it completed.
pub fn complete(
    channel: usize,
    status: u32,
    submitted: usize,
) -> Answer<usize> {
    answer(settle(channel, status, submitted))
}

/// Reads one channel's completion status and answers how many of `submitted`
/// descriptors finished, answering this module's own fault rather than its
/// crate-wide name.
///
/// # Errors
///
/// Fails on a channel at or above [`CHANNELS`], a submitted count of zero or
/// above a ring, a status carrying any error flag, and a channel a stop
/// request ended before it completed.
pub fn settle(channel: usize, status: u32, submitted: usize) -> Outcome<usize> {
    admit(channel, submitted)?;
    let status = Status(status);
    if status.has_error() {
        return Err(Fault::Error);
    }
    if status.stopped_by_user() {
        return Err(Fault::Canceled);
    }
    if status.ended() {
        return Ok(submitted);
    }
    Ok(0)
}

/// Admits one more poll for a completion still pending.
///
/// The driver holds no reverse-engineered PDMA deadline: the vendor's
/// management surface names `pe_ipc_timeout_ms` for the processing-element
/// IPC path alone, and no recorded attribute carries a PDMA timeout. The
/// caller therefore owns the limit, and a limit of zero waits without one.
///
/// # Errors
///
/// Fails on once `attempts` reaches a nonzero `limit`.
pub fn expired(attempts: usize, limit: usize) -> Outcome<()> {
    if limit != 0 && attempts >= limit {
        return Err(Fault::Timeout);
    }
    Ok(())
}

/// The channels whose end bit stands in a host interrupt word, bits 0-7 from
/// `pcie.rs:659`.
#[must_use]
pub const fn ended_channels(host: u32) -> u32 {
    host & 0xff
}

/// The channels whose error bit stands in a host interrupt word, bits 8-15
/// from `pcie.rs:661`, aligned to bit zero.
#[must_use]
pub const fn errored_channels(host: u32) -> u32 {
    (host >> 8) & 0xff
}

/// The DMA half of a host interrupt word, the span `pcie.rs:665` names.
#[must_use]
pub const fn dma_requests(host: u32) -> u32 {
    host & DMA_INTERRUPT_MASK
}

/// The processing-element sources an MSI-X status word carries in bits 0-7,
/// from `pcie.rs:740`.
#[must_use]
pub const fn element_sources(status: u32) -> u32 {
    status & 0xff
}

/// The management doorbell sources an MSI-X status word carries in bits 8-23,
/// from `pcie.rs:742`, aligned to bit zero.
#[must_use]
pub const fn doorbell_sources(status: u32) -> u32 {
    (status >> 8) & 0xffff
}

/// The bits of an MSI-X status word this driver holds no interface for.
///
/// Bits 24-31 read zero on a bridge that obeys the declared layout
/// (`pcie.rs:743-745`). A nonzero answer names a source the reverse
/// engineering leaves open. The driver reports it and leaves it standing,
/// because clearing a bit whose meaning is unknown acknowledges an event no
/// handler served. [`acknowledge`] leaves those bits alone: the widest mask
/// it produces stands at bit 23.
#[must_use]
pub const fn uninterfaced_sources(status: u32) -> u32 {
    (status >> 24) & 0xff
}

/// True when the bridge version word names the PLDA bridge this interface
/// describes, from `pcie.rs:697-703`.
#[must_use]
pub const fn recognized(version: u32) -> bool {
    ((version >> 12) & 0xfff) == PRODUCT_ID
}

/// The MSI-X vector one interrupt source and index occupy.
///
/// The three source blocks fill the thirty-two vectors exactly: eight
/// processing elements at bits 0-7 of the MSI-X status word (`pcie.rs:48`,
/// `pcie.rs:740`), sixteen management doorbells at bits 8-23 (`pcie.rs:51`,
/// `pcie.rs:742`), and the eight-vector local block from vector twenty-four
/// (`pcie.rs:43`, `pcie.rs:45`) carrying the eight DMA channels
/// (`pcie.rs:12`). The partition rests on that arithmetic alone: eight plus
/// sixteen is exactly the first local vector, and twenty-four plus eight is
/// exactly the vector count. The source lines record no vector number, so the
/// placement of each block is this module's derivation while every block's size
/// and every status bit position is a recorded fact.
///
/// # Errors
///
/// Fails on an index at or above the count its source carries.
pub fn vector(source: Source, index: usize) -> Outcome<usize> {
    if index >= source.count() {
        return Err(Fault::Vector);
    }
    Ok(match source {
        Source::Element => ELEMENT_VECTOR_START + index,
        Source::Management => DOORBELL_VECTOR_START + index,
        Source::Channel => CHANNEL_VECTOR_START + index,
    })
}

/// The source and index one MSI-X vector carries.
///
/// # Errors
///
/// Fails on a vector at or above [`MSI_VECTORS`], which is a source this
/// driver holds no interface for.
pub fn vector_source(vector: usize) -> Outcome<(Source, usize)> {
    if vector < DOORBELL_VECTOR_START {
        return Ok((Source::Element, vector - ELEMENT_VECTOR_START));
    }
    if vector < CHANNEL_VECTOR_START {
        return Ok((Source::Management, vector - DOORBELL_VECTOR_START));
    }
    if vector < MSI_VECTORS {
        return Ok((Source::Channel, vector - CHANNEL_VECTOR_START));
    }
    Err(Fault::Uninterfaced)
}

/// The BAR0 offset of the bridge version register, from `pcie.rs:183-185`.
///
/// # Errors
///
/// Fails on an offset wider than a mapping index.
pub fn bridge_version_offset() -> Outcome<usize> {
    place(BRIDGE)
}

/// The BAR0 offset of the PCIe link status register, from `pcie.rs:188-190`.
///
/// # Errors
///
/// Fails on an offset wider than a mapping index.
pub fn link_status_offset() -> Outcome<usize> {
    place(BRIDGE + 0x18)
}

/// The BAR0 offset of the local interrupt mask register, from
/// `pcie.rs:211-213`.
///
/// # Errors
///
/// Fails on an offset wider than a mapping index.
pub fn local_interrupt_mask_offset() -> Outcome<usize> {
    place(BRIDGE + 0x180)
}

/// The BAR0 offset of the local interrupt status register, from
/// `pcie.rs:205-207`.
///
/// # Errors
///
/// Fails on an offset wider than a mapping index.
pub fn local_interrupt_status_offset() -> Outcome<usize> {
    place(BRIDGE + 0x184)
}

/// The BAR0 offset of the host interrupt mask register, from
/// `pcie.rs:198-200`.
///
/// # Errors
///
/// Fails on an offset wider than a mapping index.
pub fn host_interrupt_mask_offset() -> Outcome<usize> {
    place(BRIDGE + 0x188)
}

/// The BAR0 offset of the host interrupt status register, from
/// `pcie.rs:193-195`.
///
/// # Errors
///
/// Fails on an offset wider than a mapping index.
pub fn host_interrupt_status_offset() -> Outcome<usize> {
    place(BRIDGE + 0x18c)
}

/// The BAR0 offset of the MSI-X source status word, from `pcie.rs:728`.
///
/// # Errors
///
/// Fails on an offset wider than a mapping index.
pub fn management_status_offset() -> Outcome<usize> {
    place(MSIX + 0x2000)
}

/// The BAR0 offset of the MSI-X source write-one-to-clear word, from
/// `pcie.rs:730`.
///
/// # Errors
///
/// Fails on an offset wider than a mapping index.
pub fn management_clear_offset() -> Outcome<usize> {
    place(MSIX + 0x2010)
}

/// The BAR0 offset one vector's acknowledgement writes to.
///
/// A DMA channel clears in the PLDA host interrupt status register
/// (`pcie.rs:649`), and a processing element or a management doorbell clears
/// in the RNGD MSI-X source word (`pcie.rs:755-756, 766-767`), which is a
/// different namespace at a different offset.
///
/// # Errors
///
/// Fails on a vector at or above [`MSI_VECTORS`].
pub fn acknowledge_offset(vector: usize) -> Outcome<usize> {
    match vector_source(vector)?.0 {
        Source::Channel => host_interrupt_status_offset(),
        Source::Element | Source::Management => management_clear_offset(),
    }
}

/// The write-one-to-clear mask one vector answers on acknowledgement.
///
/// A DMA channel owns two bits of the host word, its end bit at the channel
/// index and its error bit eight above it (`pcie.rs:648`). A processing
/// element owns one bit at its own index (`pcie.rs:767`) and a management
/// doorbell one bit eight above its index (`pcie.rs:756`), both of the MSI-X
/// source word. The widest bit any of these reaches is twenty-three, so no
/// acknowledgement this driver produces touches an uninterfaced source.
///
/// # Errors
///
/// Fails on a vector at or above [`MSI_VECTORS`].
pub fn acknowledge(vector: usize) -> Outcome<u32> {
    let (source, index) = vector_source(vector)?;
    let index = u32::try_from(index).map_err(|_| Fault::Vector)?;
    Ok(match source {
        Source::Channel => (1 << index) | (1 << (index + 8)),
        Source::Element => 1 << index,
        Source::Management => 1 << (index + 8),
    })
}

/// The host interrupt mask word that enables or disables one channel's end
/// and error interrupts while preserving every other bit of a fresh snapshot,
/// following `pcie.rs:774-785`.
///
/// # Errors
///
/// Fails on a channel at or above [`CHANNELS`].
pub fn interrupt_mask(
    channel: usize,
    observed: u32,
    end_enabled: bool,
    error_enabled: bool,
) -> Outcome<u32> {
    if channel >= CHANNELS {
        return Err(Fault::Channel);
    }
    let channel = u32::try_from(channel).map_err(|_| Fault::Channel)?;
    let end = 1 << channel;
    let error = 1 << (channel + 8);
    let mut value = observed & !(end | error);
    if end_enabled {
        value |= end;
    }
    if error_enabled {
        value |= error;
    }
    Ok(value)
}

/// One slot of the descriptor ring.
pub type Slot = [u8; DESCRIPTOR_BYTES];

/// A descriptor ring over the DMA-coherent region the kernel half owns.
///
/// The ring is wasm-direct-core's submission and completion queue. Its tail
/// advance, head advance and power-of-two masking come from that crate's
/// `ring` module, its slot writes from that module's `sq_push`, and its
/// completion drain from that module's `try_poll`, which is the one drain of
/// the pair that needs no executor. The asynchronous `poll` of the same
/// module busy-polls through a waker, and the kernel supplies none, so an
/// interrupt handler uses `try_poll` and the driver stays clear of the
/// `Future` and `Stream` half of that module.
///
/// The slots live in memory the kernel half owns: the kernel half
/// allocates a DMA-coherent region, hands its address in, and keeps it alive
/// for as long as the ring stands.
#[repr(C)]
pub struct Ring {
    tail: UnsafeCell<usize>,
    head: UnsafeCell<usize>,
    capacity: usize,
    slots: *mut MaybeUninit<Slot>,
    device: u64,
}

// SAFETY: the tail index stands in a cell this structure owns, and the
// capacity is a power of two established at construction, which is what the
// masking these methods perform requires.
unsafe impl SubmissionQueueRef for Ring {
    type SQTail = usize;

    fn capacity_tail(&self) -> usize {
        self.capacity
    }

    fn tail_raw(&self) -> &UnsafeCell<usize> {
        &self.tail
    }
}

// SAFETY: the slot pointer addresses `capacity` slots of `Slot`, established
// at construction and kept alive by the kernel half for the ring's life.
unsafe impl SubmissionQueue for Ring {
    type SQBuf = *mut MaybeUninit<Slot>;

    fn sq_buf(&self) -> &Self::SQBuf {
        &self.slots
    }

    fn sq_buf_mut(&mut self) -> &mut Self::SQBuf {
        &mut self.slots
    }
}

// SAFETY: the submission queue this implements over is valid, and the tail
// advance it performs stays inside the capacity the push path checks first.
unsafe impl SubmissionQueueTxRef for Ring {}

// SAFETY: as above; this implementation adds no synchronisation of its own,
// and the kernel half publishes the descriptors with its own barrier before
// it starts the channel.
unsafe impl SubmissionQueueTx for Ring {}

// SAFETY: the head index stands in a cell this structure owns, over the same
// power-of-two capacity.
unsafe impl CompletionQueueRef for Ring {
    type CQHead = usize;

    fn capacity_head(&self) -> usize {
        self.capacity
    }

    fn head_raw(&self) -> &UnsafeCell<usize> {
        &self.head
    }
}

// SAFETY: the completion side reads the same slots the submission side wrote,
// which the controller writes back into.
unsafe impl CompletionQueue for Ring {
    type CQBuf = *mut MaybeUninit<Slot>;

    fn cq_buf(&self) -> &Self::CQBuf {
        &self.slots
    }

    fn cq_buf_mut(&mut self) -> &mut Self::CQBuf {
        &mut self.slots
    }
}

// SAFETY: the completion queue this implements over is valid, and the head
// advance it performs stays inside the outstanding count the drain path
// bounds it by.
unsafe impl CompletionQueueRxRef for Ring {}

// SAFETY: as above.
unsafe impl CompletionQueueRx for Ring {
    /// A slot is ready once the controller has written its status word back.
    ///
    /// The host packed the descriptor with that word zero and asked for a
    /// write-back, so a nonzero word is the controller's own report. The read
    /// is volatile because the writer is the device and no compiler-visible
    /// store stands between the two.
    fn cq_ready(&self, _head: usize, entry: Pin<&MaybeUninit<Slot>>) -> bool {
        let slot: *const u8 = entry.get_ref().as_ptr().cast();
        let mut word = [0_u8; 4];
        let mut index = 0;
        while index < word.len() {
            // SAFETY: `slot` addresses a slot of `DESCRIPTOR_BYTES` bytes
            // inside the region the kernel half keeps alive, and the four
            // bytes read stand at its start.
            word[index] = unsafe { slot.add(index).read_volatile() };
            index += 1;
        }
        u32::from_le_bytes(word) != 0
    }
}

impl Ring {
    /// The byte count a ring's control block occupies.
    #[must_use]
    pub const fn control_bytes() -> usize {
        size_of::<Self>()
    }

    /// The byte alignment a ring's control block requires.
    #[must_use]
    pub const fn control_alignment() -> usize {
        align_of::<Self>()
    }

    /// Builds a ring over a caller-owned region of slots.
    ///
    /// # Errors
    ///
    /// Fails on a null slot pointer, a slot address off a
    /// [`DESCRIPTOR_ALIGNMENT`] boundary, a capacity of zero, a capacity off a
    /// power of two, a capacity above [`MAX_RING_DESCRIPTORS`], and
    /// a device address, or the region's last byte, at or above
    /// [`ADDRESS_LIMIT`].
    ///
    /// # Safety
    ///
    /// `slots` addresses at least `capacity` writable slots of
    /// [`DESCRIPTOR_BYTES`] bytes, `device` is the bus address the controller
    /// reads those same slots at, and the region stays mapped and pinned for
    /// as long as this ring stands.
    pub unsafe fn new(
        slots: *mut u8,
        capacity: usize,
        device: u64,
    ) -> Outcome<Self> {
        if slots.is_null() {
            return Err(Fault::Pointer);
        }
        if !slots.addr().is_multiple_of(DESCRIPTOR_BYTES) {
            return Err(Fault::Alignment);
        }
        if capacity == 0 || capacity > MAX_RING_DESCRIPTORS {
            return Err(Fault::NoRoom);
        }
        if !capacity.is_power_of_two() {
            return Err(Fault::Field);
        }
        if !device.is_multiple_of(DESCRIPTOR_ALIGNMENT) {
            return Err(Fault::Alignment);
        }
        let span = u64::try_from(capacity)
            .ok()
            .and_then(|count| {
                count.checked_mul(u64::try_from(DESCRIPTOR_BYTES).ok()?)
            })
            .ok_or(Fault::Address)?;
        match device.checked_add(span) {
            Some(end) if end <= ADDRESS_LIMIT => {}
            _ => return Err(Fault::Address),
        }
        Ok(Self {
            tail: UnsafeCell::new(0),
            head: UnsafeCell::new(0),
            capacity,
            slots: slots.cast(),
            device,
        })
    }

    /// The slots this ring holds.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// The bus address of the first slot.
    #[must_use]
    pub const fn list(&self) -> u64 {
        self.device
    }

    /// The bus address of one slot.
    ///
    /// # Errors
    ///
    /// Fails on a slot index at or above the capacity.
    pub fn slot_address(&self, index: usize) -> Outcome<u64> {
        if index >= self.capacity {
            return Err(Fault::NoRoom);
        }
        let index = u64::try_from(index).map_err(|_| Fault::Address)?;
        let stride =
            u64::try_from(DESCRIPTOR_BYTES).map_err(|_| Fault::Address)?;
        self.device
            .checked_add(index * stride)
            .filter(|address| *address < ADDRESS_LIMIT)
            .ok_or(Fault::Address)
    }

    /// The descriptors submitted and still pending drain.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        self.tail_ref().wrapping_sub(*self.head_ref())
    }

    /// The slots free for a submission.
    #[must_use]
    pub fn free(&self) -> usize {
        self.capacity.saturating_sub(self.outstanding())
    }

    /// Writes one transfer into the next free slot and answers its index.
    ///
    /// The slot write and the tail advance are wasm-direct-core's `sq_push`.
    ///
    /// # Errors
    ///
    /// Fails on a ring with no free slot, and carries every fault
    /// [`Transfer::descriptor`] and [`Descriptor::encode`] state.
    ///
    /// # Safety
    ///
    /// The region this ring was built over stays mapped and writable, and no
    /// other execution context writes the same slot while this call runs.
    pub unsafe fn push(&mut self, transfer: Transfer) -> Outcome<usize> {
        if self.free() == 0 {
            return Err(Fault::NoRoom);
        }
        let bytes = transfer.descriptor()?.encode()?;
        // SAFETY: the free check above leaves at least one slot, and the
        // caller states the region stays writable and unshared.
        Ok(unsafe { self.sq_push(bytes) })
    }

    /// Writes a chain of transfers, linking each slot to the next.
    ///
    /// Every transfer but the last carries the bus address of the slot that
    /// follows it, and the last carries zero, which is what
    /// [`Transfer::last`] reads as the end of the chain. The answer is the
    /// index of the first slot, which is the address a start plan publishes.
    ///
    /// # Errors
    ///
    /// Fails on an empty chain, a chain longer than the free slots, and
    /// carries every fault a single push states. A fault leaves the tail
    /// where it stood, so a chain is admitted whole or fails whole.
    ///
    /// # Safety
    ///
    /// As [`Ring::push`].
    pub unsafe fn push_chain(
        &mut self,
        transfers: &[Transfer],
    ) -> Outcome<usize> {
        if transfers.is_empty() {
            return Err(Fault::Length);
        }
        if transfers.len() > self.free() {
            return Err(Fault::NoRoom);
        }
        let first = self.tail();
        // Resolve every descriptor before writing any slot, so a fault in
        // the middle of a chain leaves the ring as it stood.
        let mut step = 0;
        while step < transfers.len() {
            let mut transfer = transfers[step];
            transfer.next = if step + 1 == transfers.len() {
                0
            } else {
                self.slot_address((first + step + 1) % self.capacity)?
            };
            transfer.descriptor()?.encode()?;
            step += 1;
        }
        let mut step = 0;
        while step < transfers.len() {
            let mut transfer = transfers[step];
            transfer.next = if step + 1 == transfers.len() {
                0
            } else {
                self.slot_address((first + step + 1) % self.capacity)?
            };
            // SAFETY: the free check above leaves room for the whole chain,
            // and the caller states the region stays writable and unshared.
            unsafe { self.push(transfer)? };
            step += 1;
        }
        Ok(first)
    }

    /// The start plan request this ring's chain publishes.
    ///
    /// # Errors
    ///
    /// Fails on a channel at or above [`CHANNELS`], a zero length, and a list
    /// address outside the descriptor interface.
    pub fn request(
        &self,
        channel: usize,
        direction: Direction,
        first: usize,
        length: u32,
    ) -> Outcome<Request> {
        let request = Request {
            channel,
            direction,
            list: self.slot_address(first)?,
            length,
        };
        request.check()?;
        Ok(request)
    }

    /// Drains every slot the controller has written back and answers how many.
    ///
    /// The drain is bounded by the outstanding count, so it consumes submitted
    /// slots alone, and it stops at the first slot the controller still holds.
    /// A pending completion answers zero here on every call; the caller decides
    /// when to stop asking through [`expired`].
    ///
    /// # Safety
    ///
    /// The region this ring was built over stays mapped and readable, and the
    /// kernel half has made the controller's writes visible to this context.
    pub unsafe fn drain(&mut self) -> usize {
        let mut drained = 0;
        let outstanding = self.outstanding();
        while drained < outstanding {
            // SAFETY: the bound above keeps the head at or behind the tail,
            // and the caller states the region stays readable.
            let ready = matches!(self.cq_next().try_poll(), Poll::Ready(_));
            if !ready {
                break;
            }
            drained += 1;
        }
        drained
    }

    /// Clears one slot's written-back status word so the slot serves again.
    ///
    /// # Errors
    ///
    /// Fails on a slot index at or above the capacity.
    ///
    /// # Safety
    ///
    /// The region this ring was built over stays mapped and writable, and the
    /// controller no longer owns the slot.
    pub unsafe fn clear(&mut self, index: usize) -> Outcome<()> {
        if index >= self.capacity {
            return Err(Fault::NoRoom);
        }
        // SAFETY: the bound above keeps the offset inside the region the
        // caller states stays writable.
        let slot: *mut u8 = unsafe { self.slots.add(index) }.cast();
        let mut step = 0;
        while step < 4 {
            // SAFETY: as above; the four bytes stand at the slot's start.
            unsafe { slot.add(step).write_volatile(0) };
            step += 1;
        }
        Ok(())
    }
}

// The kernel boundary. Every export answers a plain integer: a served
// interface answers its value and a failed one answers that fault's errno,
// so the kernel half reports the condition itself beside the failure.

/// Carries a counted outcome across the kernel boundary.
fn counted(outcome: Outcome<usize>) -> i32 {
    match outcome {
        Ok(value) => i32::try_from(value).unwrap_or(FULL),
        Err(fault) => fault.code(),
    }
}

/// Carries a wide outcome across the kernel boundary.
fn wide(outcome: Outcome<usize>) -> i64 {
    match outcome {
        Ok(value) => i64::try_from(value).unwrap_or(i64::from(FULL)),
        Err(fault) => i64::from(fault.code()),
    }
}

/// Carries a word outcome across the kernel boundary.
fn word(outcome: Outcome<u32>) -> i64 {
    match outcome {
        Ok(value) => i64::from(value),
        Err(fault) => i64::from(fault.code()),
    }
}

/// Carries an outcome with no value across the kernel boundary.
fn plain(outcome: Outcome<()>) -> i32 {
    match outcome {
        Ok(()) => 0,
        Err(fault) => fault.code(),
    }
}

/// Carries [`channels`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_channels() -> i32 {
    counted(channel_count())
}

/// Carries [`channel_offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_channel_offset(channel: usize) -> i64 {
    wide(channel_offset(channel))
}

/// Carries [`register`] to the kernel half.
///
/// `register` numbers the registers in the order [`START_PLAN`] publishes
/// them, with the status word at eight and the processed count at nine.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_register(
    channel: usize,
    register: usize,
) -> i64 {
    match Register::from_number(register) {
        Some(register) => wide(self::register(channel, register)),
        None => i64::from(INVALID),
    }
}

/// Carries [`descriptor_bytes`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_descriptor_bytes() -> i32 {
    counted(descriptor_bytes())
}

/// Carries [`descriptor_alignment`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_descriptor_alignment() -> i32 {
    counted(descriptor_alignment())
}

/// Carries [`address_bits`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_address_bits() -> i32 {
    match address_bits() {
        Ok(bits) => i32::try_from(bits).unwrap_or(INVALID),
        Err(fault) => fault.code(),
    }
}

/// Carries [`ring_descriptors`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_ring_descriptors() -> i32 {
    counted(ring_descriptors())
}

/// Carries [`Ring::control_bytes`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_ring_bytes() -> usize {
    Ring::control_bytes()
}

/// Carries [`Ring::control_alignment`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_ring_alignment() -> usize {
    Ring::control_alignment()
}

/// Carries [`describe`] to the kernel half, answering the bytes written.
///
/// `direction` is zero for a transfer to the device and one for a transfer
/// from it. `next` is the bus address of the following descriptor, or zero
/// when this descriptor ends the chain.
///
/// # Safety
///
/// `descriptor` addresses at least `capacity` writable bytes, and no other
/// thread reads or writes that range while this call runs.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_transfer_describe(
    channel: usize,
    direction: u32,
    host: u64,
    device: u64,
    length: u32,
    next: u64,
    descriptor: *mut u8,
    capacity: usize,
) -> i32 {
    let Some(direction) = Direction::from_number(direction) else {
        return INVALID;
    };
    if descriptor.is_null() {
        return BAD_ADDRESS;
    }
    // SAFETY: the caller states that `descriptor` addresses `capacity`
    // writable bytes held by no other thread, and the null case answered
    // above.
    let room = unsafe { core::slice::from_raw_parts_mut(descriptor, capacity) };
    let transfer = Transfer {
        channel,
        direction,
        host,
        device,
        length,
        next,
    };
    counted(describe_into(transfer, room))
}

/// Carries [`Descriptor::written_back`] to the kernel half.
///
/// # Safety
///
/// `descriptor` addresses at least `capacity` readable bytes, and no other
/// thread writes that range while this call runs.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_transfer_written_back(
    descriptor: *const u8,
    capacity: usize,
) -> i64 {
    if descriptor.is_null() {
        return i64::from(BAD_ADDRESS);
    }
    // SAFETY: the caller states that `descriptor` addresses `capacity`
    // readable bytes, and the null case answered above.
    let bytes = unsafe { core::slice::from_raw_parts(descriptor, capacity) };
    word(Descriptor::written_back(bytes))
}

/// Carries [`Request::value`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_start_value(
    channel: usize,
    direction: u32,
    list: u64,
    length: u32,
    step: usize,
) -> i64 {
    let Some(direction) = Direction::from_number(direction) else {
        return i64::from(INVALID);
    };
    word(
        Request {
            channel,
            direction,
            list,
            length,
        }
        .value(step),
    )
}

/// Carries [`Request::offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_start_offset(
    channel: usize,
    step: usize,
) -> i64 {
    wide(
        Request {
            channel,
            direction: Direction::ToDevice,
            list: DESCRIPTOR_ALIGNMENT,
            length: 1,
        }
        .offset(step),
    )
}

/// Carries [`Request::steps`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_start_steps() -> i32 {
    counted(Ok(Request::steps()))
}

/// Carries [`Request::start_step`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_start_step() -> i32 {
    counted(Ok(Request::start_step()))
}

/// Carries [`submit`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_submit(
    channel: usize,
    descriptors: usize,
) -> i32 {
    plain(admit(channel, descriptors))
}

/// Carries [`idle`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_idle(channel: usize, control: u32) -> i32 {
    plain(idle(channel, control))
}

/// Carries [`complete`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_complete(
    channel: usize,
    status: u32,
    submitted: usize,
) -> i32 {
    counted(settle(channel, status, submitted))
}

/// Carries [`expired`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_expired(attempts: usize, limit: usize) -> i32 {
    plain(expired(attempts, limit))
}

/// Carries [`vector`] to the kernel half.
///
/// `source` is zero for a channel, one for a processing element and two for
/// a management doorbell.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_vector(source: u32, index: usize) -> i32 {
    match Source::from_number(source) {
        Some(source) => counted(vector(source, index)),
        None => INVALID,
    }
}

/// Carries the source half of [`vector_source`] to the kernel half, answering
/// the number [`Source::number`] states.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_vector_source(vector: usize) -> i32 {
    match vector_source(vector) {
        Ok((source, _)) => i32::try_from(source.number()).unwrap_or(INVALID),
        Err(fault) => fault.code(),
    }
}

/// Carries the index half of [`vector_source`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_vector_index(vector: usize) -> i32 {
    counted(vector_source(vector).map(|(_, index)| index))
}

/// Carries [`acknowledge`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_acknowledge(vector: usize) -> i64 {
    word(acknowledge(vector))
}

/// Carries [`acknowledge_offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_acknowledge_offset(vector: usize) -> i64 {
    wide(acknowledge_offset(vector))
}

/// Carries [`interrupt_mask`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_interrupt_mask(
    channel: usize,
    observed: u32,
    end_enabled: i32,
    error_enabled: i32,
) -> i64 {
    word(interrupt_mask(
        channel,
        observed,
        end_enabled != 0,
        error_enabled != 0,
    ))
}

/// Carries [`uninterfaced_sources`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_uninterfaced(status: u32) -> i64 {
    i64::from(uninterfaced_sources(status))
}

/// Carries [`dma_requests`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_dma_requests(host: u32) -> i64 {
    i64::from(dma_requests(host))
}

/// Carries [`ended_channels`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_ended_channels(host: u32) -> i64 {
    i64::from(ended_channels(host))
}

/// Carries [`errored_channels`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_errored_channels(host: u32) -> i64 {
    i64::from(errored_channels(host))
}

/// Carries [`element_sources`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_element_sources(status: u32) -> i64 {
    i64::from(element_sources(status))
}

/// Carries [`doorbell_sources`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_doorbell_sources(status: u32) -> i64 {
    i64::from(doorbell_sources(status))
}

/// Carries [`recognized`] to the kernel half as zero or one.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_recognized(version: u32) -> i32 {
    i32::from(recognized(version))
}

/// Carries [`host_interrupt_status_offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_host_status_offset() -> i64 {
    wide(host_interrupt_status_offset())
}

/// Carries [`host_interrupt_mask_offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_host_mask_offset() -> i64 {
    wide(host_interrupt_mask_offset())
}

/// Carries [`local_interrupt_status_offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_local_status_offset() -> i64 {
    wide(local_interrupt_status_offset())
}

/// Carries [`local_interrupt_mask_offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_local_mask_offset() -> i64 {
    wide(local_interrupt_mask_offset())
}

/// Carries [`management_status_offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_management_status_offset() -> i64 {
    wide(management_status_offset())
}

/// Carries [`management_clear_offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_management_clear_offset() -> i64 {
    wide(management_clear_offset())
}

/// Carries [`bridge_version_offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_bridge_offset() -> i64 {
    wide(bridge_version_offset())
}

/// Carries [`link_status_offset`] to the kernel half.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub extern "C" fn rngd_transfer_link_offset() -> i64 {
    wide(link_status_offset())
}

/// Places the interface text one fault errno names.
///
/// The answer is the number of bytes written, [`crate::NO_ROOM`] when the
/// buffer holds fewer bytes than the text, and [`crate::UNSERVED`] when this
/// module states no such errno. No terminator is appended.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_transfer_fault(
    code: i32,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    let text = match Fault::from_code(code) {
        Some(fault) => Ok(fault.interface()),
        None => Err(Unserved::new("transfer fault")),
    };
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes held by no other thread.
    unsafe { crate::place(text, buffer, capacity) }
}

/// Builds a ring in caller-supplied storage.
///
/// The answer is zero on success and the fault's errno otherwise.
///
/// # Safety
///
/// `control` addresses at least [`Ring::control_bytes`] writable bytes
/// aligned to [`Ring::control_alignment`], `slots` addresses at least
/// `capacity` writable slots of [`DESCRIPTOR_BYTES`] bytes, `device` is the
/// bus address of those slots, and both regions stay mapped for as long as
/// the ring stands.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_transfer_ring_new(
    control: *mut u8,
    bytes: usize,
    slots: *mut u8,
    capacity: usize,
    device: u64,
) -> i32 {
    if control.is_null()
        || !control.addr().is_multiple_of(Ring::control_alignment())
    {
        return BAD_ADDRESS;
    }
    if bytes < Ring::control_bytes() {
        return FULL;
    }
    // SAFETY: the caller states the slot region's extent, bus address and
    // lifetime, which is what `Ring::new` requires of them.
    let ring = match unsafe { Ring::new(slots, capacity, device) } {
        Ok(ring) => ring,
        Err(fault) => return fault.code(),
    };
    // SAFETY: the size and alignment checks above admit a `Ring` at this
    // address, and the caller states the storage is writable and unshared.
    unsafe { control.cast::<Ring>().write(ring) };
    0
}

/// Writes one transfer into a ring and answers its slot index.
///
/// # Safety
///
/// `control` addresses a ring [`rngd_transfer_ring_new`] built, and the slot
/// region that ring was built over stays mapped and writable.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_transfer_ring_push(
    control: *mut u8,
    channel: usize,
    direction: u32,
    host: u64,
    device: u64,
    length: u32,
    next: u64,
) -> i32 {
    let Some(direction) = Direction::from_number(direction) else {
        return INVALID;
    };
    if control.is_null()
        || !control.addr().is_multiple_of(Ring::control_alignment())
    {
        return BAD_ADDRESS;
    }
    // SAFETY: the caller states that `control` addresses a built ring held by
    // no other thread, and the alignment check above admits the reference.
    let ring = unsafe { &mut *control.cast::<Ring>() };
    let transfer = Transfer {
        channel,
        direction,
        host,
        device,
        length,
        next,
    };
    // SAFETY: the caller states the slot region stays mapped and writable.
    counted(unsafe { ring.push(transfer) })
}

/// Answers the bus address of one ring slot.
///
/// # Safety
///
/// As [`rngd_transfer_ring_push`].
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_transfer_ring_slot(
    control: *const u8,
    index: usize,
) -> i64 {
    if control.is_null()
        || !control.addr().is_multiple_of(Ring::control_alignment())
    {
        return i64::from(BAD_ADDRESS);
    }
    // SAFETY: the caller states that `control` addresses a built ring, and
    // the alignment check above admits the reference.
    let ring = unsafe { &*control.cast::<Ring>() };
    match ring.slot_address(index) {
        Ok(address) => i64::try_from(address).unwrap_or(i64::from(TOO_WIDE)),
        Err(fault) => i64::from(fault.code()),
    }
}

/// Answers how many descriptors a ring holds outstanding.
///
/// # Safety
///
/// As [`rngd_transfer_ring_push`].
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_transfer_ring_outstanding(
    control: *const u8,
) -> i32 {
    if control.is_null()
        || !control.addr().is_multiple_of(Ring::control_alignment())
    {
        return BAD_ADDRESS;
    }
    // SAFETY: the caller states that `control` addresses a built ring.
    let ring = unsafe { &*control.cast::<Ring>() };
    counted(Ok(ring.outstanding()))
}

/// Drains every written-back slot of a ring and answers how many.
///
/// # Safety
///
/// `control` addresses a ring [`rngd_transfer_ring_new`] built, the slot
/// region stays mapped and readable, and the caller has made the controller's
/// writes visible to this context.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_transfer_ring_drain(control: *mut u8) -> i32 {
    if control.is_null()
        || !control.addr().is_multiple_of(Ring::control_alignment())
    {
        return BAD_ADDRESS;
    }
    // SAFETY: the caller states that `control` addresses a built ring held by
    // no other thread.
    let ring = unsafe { &mut *control.cast::<Ring>() };
    // SAFETY: the caller states the slot region stays mapped and readable.
    counted(Ok(unsafe { ring.drain() }))
}

/// Clears one slot's written-back status word.
///
/// # Safety
///
/// As [`rngd_transfer_ring_push`], and the controller no longer owns the slot.
#[cfg_attr(target_os = "none", unsafe(no_mangle))]
pub unsafe extern "C" fn rngd_transfer_ring_clear(
    control: *mut u8,
    index: usize,
) -> i32 {
    if control.is_null()
        || !control.addr().is_multiple_of(Ring::control_alignment())
    {
        return BAD_ADDRESS;
    }
    // SAFETY: the caller states that `control` addresses a built ring held by
    // no other thread.
    let ring = unsafe { &mut *control.cast::<Ring>() };
    // SAFETY: the caller states the slot region stays mapped and writable and
    // that the controller no longer owns the slot.
    plain(unsafe { ring.clear(index) })
}
