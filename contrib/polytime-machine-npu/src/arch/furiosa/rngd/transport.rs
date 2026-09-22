//! Direct encodings of the published RNGD driver ring and PDMA ABI.
//! These are transport words, not tensor instruction opcodes.

use crate::{Error, Result};

pub const SUBMISSION_RING: usize = 127;
pub const COMPLETION_RING: usize = 255;
pub const MAX_PAYLOAD_WORDS: u8 = 125;

/// Installed RNGD driver PE IPC command. The driver adds its own ring header
/// and replaces the buffer contents with the firmware response before CQE.
/// The CQE result is status, not the response length; decode the firmware frame
/// to determine its length. Keep the writable buffer alive until completion.
///
/// Requiring whole words prevents the driver from padding a partial final
/// word with unspecified allocation contents. Capacity must cover the largest
/// expected response as well as the input; that protocol-specific bound is the
/// caller's responsibility.
pub fn ipc_command(
    buffer: u64,
    capacity: u16,
    input: u16,
) -> Result<(u32, [u8; 16])> {
    if buffer == 0
        || !buffer.is_multiple_of(8)
        || input == 0
        || !input.is_multiple_of(8)
        || !capacity.is_multiple_of(8)
        || capacity < input
        || input > u16::from(MAX_PAYLOAD_WORDS) * 8
        || buffer.checked_add(u64::from(capacity)).is_none()
    {
        return Err(Error::Invalid("invalid RNGD PE IPC buffer"));
    }
    let mut command = [0; 16];
    command[..8].copy_from_slice(&buffer.to_le_bytes());
    command[8..10].copy_from_slice(&capacity.to_le_bytes());
    command[10..12].copy_from_slice(&input.to_le_bytes());
    Ok((0, command))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: u32,
    pub words: u8,
}

impl Entry {
    pub fn submission(self) -> Result<[u8; 8]> {
        if self.words > MAX_PAYLOAD_WORDS {
            return Err(Error::Invalid(
                "RNGD submission exceeds 125 payload words",
            ));
        }
        Ok(
            (u64::from(self.id)
                | (u64::from(self.words) << 48)
                | (1_u64 << 56))
                .to_le_bytes(),
        )
    }

    pub fn completion(bytes: [u8; 8], expected_id: u32) -> Result<Self> {
        if bytes[4..6] != [0, 0] || bytes[7] != 1 || bytes[6] != 3 {
            return Err(Error::Invalid("invalid RNGD completion header"));
        }
        let id = u32::from_le_bytes(bytes[..4].try_into().expect("four bytes"));
        if id != expected_id {
            return Err(Error::Invalid("RNGD completion request ID mismatch"));
        }
        Ok(Self { id, words: 3 })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    HostToDevice,
    DeviceToHost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostMemory {
    Pageable,
    DmaBuf(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub source: u64,
    pub destination: u64,
    pub bytes: u64,
}

impl Segment {
    pub fn encode(self) -> Result<[u8; 24]> {
        if self.bytes == 0
            || self.source.checked_add(self.bytes).is_none()
            || self.destination.checked_add(self.bytes).is_none()
        {
            return Err(Error::Invalid("empty or overflowing PDMA segment"));
        }
        let mut bytes = [0; 24];
        bytes[..8].copy_from_slice(&self.source.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.destination.to_le_bytes());
        bytes[16..].copy_from_slice(&self.bytes.to_le_bytes());
        Ok(bytes)
    }
}

/// io_uring URING_CMD operation and its sixteen inlined payload bytes.
pub fn dma_command(
    direction: Direction,
    host: HostMemory,
    count: u32,
    descriptors: u64,
) -> Result<(u32, [u8; 16])> {
    if count == 0 || descriptors == 0 || !descriptors.is_multiple_of(8) {
        return Err(Error::Invalid(
            "PDMA requires a nonempty aligned descriptor array",
        ));
    }
    let mut bytes = [0; 16];
    let opcode = match (host, direction) {
        (HostMemory::Pageable, Direction::DeviceToHost) => 0,
        (HostMemory::Pageable, Direction::HostToDevice) => 1,
        (HostMemory::DmaBuf(_), Direction::DeviceToHost) => 3,
        (HostMemory::DmaBuf(_), Direction::HostToDevice) => 4,
    };
    match host {
        HostMemory::Pageable => {
            bytes[..8].copy_from_slice(&u64::from(count).to_le_bytes())
        }
        HostMemory::DmaBuf(fd) => {
            if i32::try_from(fd).is_err() {
                return Err(Error::Invalid(
                    "PDMA dma-buf descriptor exceeds i32",
                ));
            }
            bytes[..4].copy_from_slice(&fd.to_le_bytes());
            bytes[4..8].copy_from_slice(&count.to_le_bytes());
        }
    }
    bytes[8..].copy_from_slice(&descriptors.to_le_bytes());
    Ok((opcode, bytes))
}

// ---------------------------------------------------------------------------
// Multi-PE and multi-card execution.
//
// The embedded `pe.h` fixes the remote PE aperture, its per-NPU and per-PE
// entry sizes, and the three address helpers that place one PE's data window
// in another PE's address space. The embedded `tuc.h` fixes `shared_field_t`,
// which publishes the live identity of the running PE, the `msg_send` entry
// point and the trampoline that receives a peer message. This section encodes
// those contracts and emits the control tasks that establish them on silicon.
// ---------------------------------------------------------------------------

/// Base of the remote PE data aperture, from `pe.h REMOTE_PE_DATA_BASE`.
pub const REMOTE_PE_DATA_BASE: u64 = 0x80_0000_0000;
/// Base of the remote PE core aperture, from `pe.h REMOTE_PE_DATA_BASE_CORE`.
pub const REMOTE_PE_DATA_BASE_CORE: u64 = 0x40_0000_0000;
/// Span one NPU occupies in an aperture, from `pe.h REMOTE_ENTRY_SIZE`.
pub const REMOTE_ENTRY_SIZE: u64 = 0x1_0000_0000;
/// Span one PE occupies inside an NPU entry, from `REMOTE_ENTRY_SIZE_PER_PE`.
pub const REMOTE_ENTRY_SIZE_PER_PE: u64 = 0x2000_0000;
/// NPU entries an aperture holds, fixed by `get_base_raw_dram`'s `16` term.
pub const NPU_ENTRIES: u64 = 16;
/// PEs one RNGD chip carries.
pub const PES_PER_CHIP: u64 = 8;
/// PEs one cluster carries, fixed by the `pe_offset & 0b11` helper mask.
pub const PES_PER_CLUSTER: u64 = 4;
/// Clusters one RNGD chip carries, fixed by the `cluster_id & 0b1` mask.
pub const CLUSTERS_PER_CHIP: u64 = 2;
/// Descriptor slots one Tensor DMA request carries, from `tuc.h`
/// `TDMA_DESC_PER_REQUEST`, which names the maximal fused PE count.
pub const FUSION_LIMIT: u64 = 4;
/// Value `run_tdma_bulk` keeps verbatim to mark an inactive descriptor slot.
pub const DESCRIPTOR_SENTINEL: u64 = 0xffff_ffff;
/// Bytes between the descriptors the fusion probe places in its task image.
pub const FUSION_DESCRIPTOR_STRIDE: u64 = 0x100;
/// Byte offset of the first descriptor inside a fusion probe's task image, so
/// slot `i` sits at `image base + 0x400 + i * 0x100`.
pub const FUSION_DESCRIPTOR_BASE: usize = 0x400;

/// Address of `shared_field_t`, from `tuc.h SHARED_FIELDS_ADDR`.
pub const SHARED_FIELDS: u64 = 0x0_EB000;
/// Address of the 4096-byte task-to-task `shared_area`.
pub const SHARED_AREA: u64 = SHARED_FIELDS;
/// Bytes the task-to-task `shared_area` spans, from `tuc.h SHARED_AREA_SIZE`.
pub const SHARED_AREA_BYTES: u64 = 1 << 12;
/// First address of the identity and callback tail this probe publishes.
pub const SHARED_TAIL: u64 = 0x0F_FE80;
/// Bytes the published identity and callback tail spans.
pub const SHARED_TAIL_BYTES: usize = 0x180;
/// Address of `shared_field_t::is_any_valid`.
pub const SHARED_IS_ANY_VALID: u64 = 0x0F_FEC8;
/// Address of `shared_field_t::dma_desc`.
pub const SHARED_DMA_DESC: u64 = 0x0F_FED0;
/// Address of `shared_field_t::self_remote_base`, the remote window the
/// running PE publishes so its fused peers reach its descriptors.
pub const SHARED_SELF_REMOTE_BASE: u64 = 0x0F_FED8;
/// Address of `shared_field_t::profile_count`.
pub const SHARED_PROFILE_COUNT: u64 = 0x0F_FEE0;
/// Address of `shared_field_t::num_peers`, the fused peer count PERT publishes.
pub const SHARED_NUM_PEERS: u64 = 0x0F_FF80;
/// Address of `shared_field_t::prepare_tuc_clock_control`.
pub const SHARED_PREPARE_TUC_CLOCK_CONTROL: u64 = 0x0F_FF88;
/// Address of `shared_field_t::dma_send`.
pub const SHARED_DMA_SEND: u64 = 0x0F_FF90;
/// Address of `shared_field_t::msg_send`, pinned by the header's own
/// `offsetof(struct shared_field_t, msg_send) == 0x14f98` assertion.
pub const SHARED_MSG_SEND: u64 = 0x0F_FF98;
/// Address of `shared_field_t::tuc_profile_level`.
pub const SHARED_TUC_PROFILE_LEVEL: u64 = 0x0F_FFA0;
/// Address of `shared_field_t::panic_message_ptr`.
pub const SHARED_PANIC_MESSAGE: u64 = 0x0F_FFA8;
/// Address of `shared_field_t::panic_lr`.
pub const SHARED_PANIC_LR: u64 = 0x0F_FFB0;
/// Address of `shared_field_t::panic`.
pub const SHARED_PANIC: u64 = 0x0F_FFB8;
/// Address of `shared_field_t::trampoline`, the entry `msg_recv` reuses.
pub const SHARED_TRAMPOLINE: u64 = 0x0F_FFC0;
/// Address of `shared_field_t::span_enter`.
pub const SHARED_SPAN_ENTER: u64 = 0x0F_FFC8;
/// Address of `shared_field_t::span_leave`.
pub const SHARED_SPAN_LEAVE: u64 = 0x0F_FFD0;
/// Address of `shared_field_t::npu_id`, the header's `F_FFD8` anchor.
pub const SHARED_NPU_ID: u64 = 0x0F_FFD8;
/// Address of `shared_field_t::npu_vid`, the header's `F_FFE0` anchor.
pub const SHARED_NPU_VID: u64 = 0x0F_FFE0;
/// Address of `shared_field_t::pe_id`, the header's `F_FFE8` anchor.
pub const SHARED_PE_ID: u64 = 0x0F_FFE8;
/// Address of `shared_field_t::_commit_fn`, the header's `F_FFF0` anchor. The
/// header marks the slot deprecated, so it holds zero or a live entry point.
pub const SHARED_COMMIT_FN: u64 = 0x0F_FFF0;
/// Address of `shared_field_t::pert_isr`, the header's `F_FFF8` anchor.
pub const SHARED_PERT_ISR: u64 = 0x0F_FFF8;

/// Trampoline selector for task exit, from `tuc.h TRAMPOLINE_EXIT`.
pub const TRAMPOLINE_EXIT: u64 = 0;
/// Trampoline selector for a peer message receive, from
/// `tuc.h TRAMPOLINE_RECV_MESSAGE`. The low eight bits carry the peer id.
pub const TRAMPOLINE_RECV_MESSAGE: u64 = 1 << 8;
/// Trampoline selector for an idle wait on the Tensor Unit Controller.
pub const TRAMPOLINE_WAIT_FOR_TUC: u64 = 2 << 8;
/// Trampoline selector for a Tensor DMA completion wait. The low bits carry
/// the completion id.
pub const TRAMPOLINE_COMPLETE_DMA: u64 = 3 << 8;

/// Tensor DMA completion identifiers the controller tracks, from
/// `tuc.h NUM_DMA_COMPLETION_IDS`. A [`TRAMPOLINE_COMPLETE_DMA`] selector
/// carries one of them in its low bits.
pub const DMA_COMPLETION_IDS: u64 = 32;

/// Bits `dma_w_operand0_t::pe0_desc_addr` occupies, from `tuc.h`.
pub const OPERAND0_DESCRIPTOR_BITS: u32 = 40;
/// Bit position `dma_w_operand0_t::dma_tag_id` starts at.
pub const OPERAND0_TAG_SHIFT: u32 = 40;
/// Bits `dma_w_operand0_t::dma_tag_id` occupies.
pub const OPERAND0_TAG_BITS: u32 = 6;
/// Bit position `dma_w_operand0_t::profile` occupies, one reserved bit past
/// the tag field.
pub const OPERAND0_PROFILE_SHIFT: u32 = 47;
/// Bit position `dma_w_operand0_t::profile_id` starts at.
pub const OPERAND0_PROFILE_ID_SHIFT: u32 = 48;
/// Bits `dma_w_operand0_t::profile_id` occupies.
pub const OPERAND0_PROFILE_ID_BITS: u32 = 16;

/// Word `run_tdma_bulk` writes into the first TUC register of a `DMA_W`
/// command, packing `dma_w_operand0_t`: the descriptor address in the low 40
/// bits, the DMA tag in bits 40 through 45, one reserved bit, the profile flag
/// at bit 47 and the profile identifier in the top 16 bits.
///
/// # Errors
/// Rejects a descriptor address, tag, flag or profile identifier wider than
/// the field the header declares.
pub fn dma_write_operand0(
    descriptor: u64,
    tag: u64,
    profile: u64,
    profile_id: u64,
) -> Result<u64> {
    if descriptor >> OPERAND0_DESCRIPTOR_BITS != 0
        || tag >> OPERAND0_TAG_BITS != 0
        || profile > 1
        || profile_id >> OPERAND0_PROFILE_ID_BITS != 0
    {
        return Err(Error::Invalid("DMA_W operand0 field overflows"));
    }
    Ok(descriptor
        | (tag << OPERAND0_TAG_SHIFT)
        | (profile << OPERAND0_PROFILE_SHIFT)
        | (profile_id << OPERAND0_PROFILE_ID_SHIFT))
}

/// Descriptor slot operands `run_tdma_bulk` writes for one active-slot mask.
/// Bit `i` of the mask marks slot `i` active; slot zero always carries the
/// local descriptor address, an active peer slot moves through the sender's
/// own remote window, and an idle slot keeps [`DESCRIPTOR_SENTINEL`].
///
/// # Errors
/// Rejects a mask that leaves the four descriptor slots and a descriptor
/// address that overflows the sender's window.
pub fn slot_mask_operands(
    mask: u8,
    self_remote_base: u64,
    descriptors: [u64; 4],
) -> Result<[u64; 4]> {
    if u64::from(mask) >= 1 << FUSION_LIMIT {
        return Err(Error::Invalid("slot mask leaves the four descriptors"));
    }
    let mut operands = [DESCRIPTOR_SENTINEL; 4];
    operands[0] = descriptors[0];
    for slot in 1..4 {
        if mask & (1 << slot) != 0 {
            operands[slot] = self_remote_base
                .checked_add(descriptors[slot])
                .ok_or(Error::Invalid("fused descriptor leaves the window"))?;
        }
    }
    Ok(operands)
}

/// Poll iterations a probe spends waiting for the controller to retire its
/// Tensor DMA before it reports [`QueueOutcome::Pending`].
pub const POLL_BUDGET: u64 = 0x40_0000;

/// Aperture one remote base helper addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Aperture {
    /// The data aperture `get_base_raw` addresses.
    Data,
    /// The core aperture `get_base_raw_core` addresses.
    Core,
}

impl Aperture {
    /// The aperture base the embedded header assigns.
    pub const fn base(self) -> u64 {
        match self {
            Self::Data => REMOTE_PE_DATA_BASE,
            Self::Core => REMOTE_PE_DATA_BASE_CORE,
        }
    }

    /// The header name the aperture carries.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Data => "get_base_raw",
            Self::Core => "get_base_raw_core",
        }
    }
}

/// Address of one PE's window inside an aperture, matching `get_base_raw` and
/// `get_base_raw_core`.
///
/// # Errors
/// Rejects an NPU index outside the sixteen aperture entries and a PE index
/// outside the eight PEs one chip carries.
pub fn base_raw(aperture: Aperture, npu: u64, pe: u64) -> Result<u64> {
    if npu >= NPU_ENTRIES || pe >= PES_PER_CHIP {
        return Err(Error::Invalid("remote PE entry leaves the aperture"));
    }
    Ok(aperture.base() + REMOTE_ENTRY_SIZE * npu + REMOTE_ENTRY_SIZE_PER_PE * pe)
}

/// Aperture entry index `get_base_raw_dram` selects for one NPU in a partition
/// of `chips` cards: `chips + npu * (16 - chips) / chips`, with the division
/// truncating toward zero exactly as the C expression does.
///
/// # Errors
/// Rejects a card count outside one through sixteen and an NPU index outside
/// the partition.
pub fn dram_entry_index(npu: u64, chips: u64) -> Result<u64> {
    if chips == 0 || chips > NPU_ENTRIES || npu >= chips {
        return Err(Error::Invalid("DRAM entry leaves its card partition"));
    }
    Ok(chips + npu * (NPU_ENTRIES - chips) / chips)
}

/// Address `get_base_raw_dram` computes for one NPU in a partition of `chips`
/// cards.
///
/// # Errors
/// Matches [`dram_entry_index`].
pub fn base_raw_dram(npu: u64, chips: u64) -> Result<u64> {
    Ok(REMOTE_PE_DATA_BASE + REMOTE_ENTRY_SIZE * dram_entry_index(npu, chips)?)
}

/// Address `self_cluster_pe_base` computes. The helper masks its argument with
/// `0b11`, so the result lands in the calling PE's own cluster.
///
/// # Errors
/// Rejects an NPU index outside the sixteen aperture entries.
pub fn self_cluster_pe_base(npu_vid: u64, pe_offset: u64) -> Result<u64> {
    base_raw(Aperture::Data, npu_vid, pe_offset & 0b11)
}

/// Address `other_cluster_pe_base` computes. The helper adds four to the
/// masked offset, so the result lands in the companion cluster of the same
/// chip.
///
/// # Errors
/// Rejects an NPU index outside the sixteen aperture entries.
pub fn other_cluster_pe_base(npu_vid: u64, pe_offset: u64) -> Result<u64> {
    base_raw(Aperture::Data, npu_vid, 4 + (pe_offset & 0b11))
}

/// Address `remote_pe_base` computes. The helper masks the cluster with `0b1`
/// and the offset with `0b11`, so the result names one of the eight PEs of the
/// selected chip.
///
/// # Errors
/// Rejects an NPU index outside the sixteen aperture entries.
pub fn remote_pe_base(npu_vid: u64, cluster: u64, pe_offset: u64) -> Result<u64> {
    base_raw(
        Aperture::Data,
        npu_vid,
        ((cluster & 0b1) * PES_PER_CLUSTER) + (pe_offset & 0b11),
    )
}

/// Peer identifier `msg_recv` forms, `npu_vid * 8 + pe_id`. The sixteen NPU
/// entries and eight PEs give 128 addressable peers, which fits the eight bits
/// the trampoline selector leaves below [`TRAMPOLINE_RECV_MESSAGE`].
///
/// # Errors
/// Rejects an NPU index outside the sixteen aperture entries and a PE index
/// outside the eight PEs one chip carries.
pub fn peer_id(npu_vid: u64, pe_id: u64) -> Result<u64> {
    if npu_vid >= NPU_ENTRIES || pe_id >= PES_PER_CHIP {
        return Err(Error::Invalid("peer leaves the addressable PE space"));
    }
    Ok(npu_vid * PES_PER_CHIP + pe_id)
}

/// Trampoline argument `msg_recv` passes to receive from one peer.
///
/// # Errors
/// Matches [`peer_id`].
pub fn receive_selector(npu_vid: u64, pe_id: u64) -> Result<u64> {
    Ok(TRAMPOLINE_RECV_MESSAGE | peer_id(npu_vid, pe_id)?)
}

/// Response the controller gives a probed Tensor DMA request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueOutcome {
    /// The controller advanced the queue head past the request.
    Retired,
    /// The queue held work when the task started, so the probe published
    /// nothing.
    QueueBusy,
    /// The controller left the head behind the published tail for the whole
    /// poll budget.
    Pending,
}

impl QueueOutcome {
    /// Name the discriminant a probe record carries.
    ///
    /// # Errors
    /// Rejects a word outside the three published discriminants.
    pub fn decode(word: u64) -> Result<Self> {
        match word {
            0 => Ok(Self::Retired),
            1 => Ok(Self::QueueBusy),
            2 => Ok(Self::Pending),
            _ => Err(Error::Invalid("unknown probe queue outcome")),
        }
    }

    /// The name the probe prints for this outcome.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Retired => "Retired",
            Self::QueueBusy => "QueueBusy",
            Self::Pending => "Pending",
        }
    }
}

/// One aligned PE fusion a Tensor DMA request expresses. `run_tdma_bulk`
/// carries four descriptor slots, so a fusion covers one, two or four PEs of a
/// single cluster, and the slot index names the PE offset inside that cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fusion {
    /// Cluster the fused PEs belong to, zero or one.
    pub cluster: u64,
    /// Offset of the first fused PE inside its cluster.
    pub offset: u64,
    /// PEs the fusion covers, one, two or four.
    pub width: u64,
}

impl Fusion {
    /// Build one fusion after checking the alignment the slot map requires.
    ///
    /// # Errors
    /// Rejects a cluster outside the two a chip carries, a width outside one,
    /// two and four, an offset the width leaves unaligned, and a group that
    /// reaches past the four PEs of its cluster.
    pub fn new(cluster: u64, offset: u64, width: u64) -> Result<Self> {
        if cluster >= CLUSTERS_PER_CHIP {
            return Err(Error::Invalid("fusion names a cluster off the chip"));
        }
        if width != 1 && width != 2 && width != 4 {
            return Err(Error::Invalid("fusion width covers 1, 2 or 4 PEs"));
        }
        if offset % width != 0 || offset + width > PES_PER_CLUSTER {
            return Err(Error::Invalid("fusion leaves its aligned cluster slot"));
        }
        Ok(Self {
            cluster,
            offset,
            width,
        })
    }

    /// Every aligned fusion one chip admits: four single PEs, two aligned
    /// pairs and one full quad in each of the two clusters.
    pub fn aligned_groups() -> Vec<Self> {
        let mut groups = Vec::new();
        for cluster in 0..CLUSTERS_PER_CHIP {
            for width in [1_u64, 2, 4] {
                let mut offset = 0;
                while offset + width <= PES_PER_CLUSTER {
                    if let Ok(fusion) = Self::new(cluster, offset, width) {
                        groups.push(fusion);
                    }
                    offset += width;
                }
            }
        }
        groups
    }

    /// Physical PE identifiers the fusion covers, in slot order.
    pub fn members(&self) -> Vec<u64> {
        (0..self.width)
            .map(|slot| self.cluster * PES_PER_CLUSTER + self.offset + slot)
            .collect()
    }

    /// Name the fusion carries in probe output and pinned evidence.
    pub fn slug(&self) -> String {
        format!(
            "cluster{}-offset{}-width{}",
            self.cluster, self.offset, self.width
        )
    }

    /// PEs an FOPT image declares for a chip that hosts this fusion. A fusion
    /// in the companion cluster requires every PE of the first cluster to be
    /// present, so the image declares all eight.
    pub fn image_pes(&self) -> u8 {
        let pes = if self.cluster == 0 {
            self.offset + self.width
        } else {
            PES_PER_CHIP
        };
        u8::try_from(pes).unwrap_or(u8::MAX)
    }

    /// Task columns an FOPT image carries for this fusion across `chips`
    /// cards: one column per cluster per card.
    ///
    /// # Errors
    /// Rejects a card count of zero.
    pub fn image_columns(&self, chips: u8) -> Result<usize> {
        if chips == 0 {
            return Err(Error::Invalid("an image covers at least one chip"));
        }
        Ok(usize::from(chips) * usize::from(self.image_pes().div_ceil(4)))
    }

    /// Active-slot mask the fusion drives into `run_tdma_bulk`. An aligned
    /// fusion of `width` PEs fills slots zero through `width - 1`, so the mask
    /// holds the low `width` bits.
    ///
    /// # Errors
    /// Rejects a width the four descriptor slots leave unrepresented.
    pub fn slot_mask(&self) -> Result<u8> {
        let mask = (1_u64 << self.width) - 1;
        u8::try_from(mask).map_err(|_| Error::Invalid("fusion width overflows"))
    }

    /// Descriptor slot addresses `run_tdma_bulk` writes into TUC registers
    /// zero through three. Slot zero keeps the local descriptor address, the
    /// active peer slots move through the sender's own remote window, and the
    /// idle slots keep [`DESCRIPTOR_SENTINEL`] verbatim.
    ///
    /// # Errors
    /// Rejects a descriptor address that overflows the sender's window.
    pub fn descriptor_operands(
        &self,
        self_remote_base: u64,
        descriptors: [u64; 4],
    ) -> Result<[u64; 4]> {
        slot_mask_operands(self.slot_mask()?, self_remote_base, descriptors)
    }
}

// --- AArch64 control-task emission -----------------------------------------

/// Reinterpret a signed branch displacement as the bit pattern the encoding
/// carries.
fn signed(value: i32) -> u32 {
    u32::from_le_bytes(value.to_le_bytes())
}

/// One sixteen-bit slice of an immediate, counted from the least significant.
fn part(value: u64, index: usize) -> u16 {
    let bytes = value.to_le_bytes();
    u16::from_le_bytes([bytes[index * 2], bytes[index * 2 + 1]])
}

fn movz(rd: u32, immediate: u16, shift: u32) -> u32 {
    0xd280_0000 | (shift << 21) | (u32::from(immediate) << 5) | rd
}

fn movk(rd: u32, immediate: u16, shift: u32) -> u32 {
    0xf280_0000 | (shift << 21) | (u32::from(immediate) << 5) | rd
}

fn ldr_offset(rt: u32, rn: u32, offset: u32) -> u32 {
    0xf940_0000 | ((offset / 8) << 10) | (rn << 5) | rt
}

fn str_offset(rt: u32, rn: u32, offset: u32) -> u32 {
    0xf900_0000 | ((offset / 8) << 10) | (rn << 5) | rt
}

fn str_word(rt: u32, rn: u32) -> u32 {
    0xb900_0000 | (rn << 5) | rt
}

fn ldr_post8(rt: u32, rn: u32) -> u32 {
    0xf840_8400 | (rn << 5) | rt
}

fn str_post8(rt: u32, rn: u32) -> u32 {
    0xf800_8400 | (rn << 5) | rt
}

fn add_immediate(rd: u32, rn: u32, immediate: u32) -> u32 {
    0x9100_0000 | (immediate << 10) | (rn << 5) | rd
}

fn subs_immediate(rd: u32, rn: u32, immediate: u32) -> u32 {
    0xf100_0000 | (immediate << 10) | (rn << 5) | rd
}

fn add_shifted(rd: u32, rn: u32, rm: u32, shift: u32) -> u32 {
    0x8b00_0000 | (rm << 16) | (shift << 10) | (rn << 5) | rd
}

fn sub_register(rd: u32, rn: u32, rm: u32) -> u32 {
    0xcb00_0000 | (rm << 16) | (rn << 5) | rd
}

fn and_register(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8a00_0000 | (rm << 16) | (rn << 5) | rd
}

fn orr_register(rd: u32, rn: u32, rm: u32) -> u32 {
    0xaa00_0000 | (rm << 16) | (rn << 5) | rd
}

fn madd(rd: u32, rn: u32, rm: u32, ra: u32) -> u32 {
    0x9b00_0000 | (rm << 16) | (ra << 10) | (rn << 5) | rd
}

fn multiply(rd: u32, rn: u32, rm: u32) -> u32 {
    madd(rd, rn, rm, 31)
}

fn udiv(rd: u32, rn: u32, rm: u32) -> u32 {
    0x9ac0_0800 | (rm << 16) | (rn << 5) | rd
}

fn lsr_immediate(rd: u32, rn: u32, shift: u32) -> u32 {
    0xd340_0000 | (shift << 16) | (63 << 10) | (rn << 5) | rd
}

fn cmp_register(rn: u32, rm: u32) -> u32 {
    0xeb00_001f | (rm << 16) | (rn << 5)
}

fn cmp_immediate(rn: u32, immediate: u32) -> u32 {
    0xf100_001f | (immediate << 10) | (rn << 5)
}

fn csel(rd: u32, rn: u32, rm: u32, condition: u32) -> u32 {
    0x9a80_0000 | (rm << 16) | (condition << 12) | (rn << 5) | rd
}

fn blr(rn: u32) -> u32 {
    0xd63f_0000 | (rn << 5)
}

fn adr(rd: u32, delta: i32) -> u32 {
    let raw = signed(delta) & 0x001f_ffff;
    0x1000_0000 | ((raw & 3) << 29) | (((raw >> 2) & 0x0007_ffff) << 5) | rd
}

fn clean_line(rn: u32) -> u32 {
    0xd50b_7a20 | rn
}

const DSB_SY: u32 = 0xd503_3f9f;
const CONDITION_EQ: u32 = 0;
const CONDITION_NE: u32 = 1;

/// AArch64 words one probe task carries, in emission order.
struct Code {
    words: Vec<u32>,
}

impl Code {
    fn new() -> Self {
        Self { words: Vec::new() }
    }

    fn push(&mut self, word: u32) {
        self.words.push(word);
    }

    fn extend(&mut self, words: impl IntoIterator<Item = u32>) {
        self.words.extend(words);
    }

    fn here(&self) -> usize {
        self.words.len()
    }

    /// Materialize a 64-bit immediate as one MOVZ and three MOVK words.
    fn immediate(&mut self, rd: u32, value: u64) {
        self.push(movz(rd, part(value, 0), 0));
        for index in 1..4 {
            let shift = u32::try_from(index).unwrap_or(0);
            self.push(movk(rd, part(value, index), shift));
        }
    }

    /// Form a PC-relative address of a byte offset inside the task image.
    fn adr_to(&mut self, rd: u32, target: usize) -> Result<()> {
        let here = i32::try_from(self.here() * 4)
            .map_err(|_| Error::Invalid("probe task exceeds ADR range"))?;
        let to = i32::try_from(target)
            .map_err(|_| Error::Invalid("probe task exceeds ADR range"))?;
        self.push(adr(rd, to - here));
        Ok(())
    }

    /// Branch placeholder; [`Code::land`] fills the displacement.
    fn branch(&mut self) -> usize {
        let slot = self.here();
        self.push(0x1400_0000);
        slot
    }

    /// Conditional branch placeholder; [`Code::land`] fills the displacement.
    fn branch_if(&mut self, condition: u32) -> usize {
        let slot = self.here();
        self.push(0x5400_0000 | condition);
        slot
    }

    /// Point a placed branch at the current position.
    fn land(&mut self, slot: usize) -> Result<()> {
        let target = self.here();
        self.patch(slot, target)
    }

    /// Point a placed branch at an earlier position.
    fn patch(&mut self, slot: usize, target: usize) -> Result<()> {
        let from = i32::try_from(slot)
            .map_err(|_| Error::Invalid("probe task exceeds branch range"))?;
        let to = i32::try_from(target)
            .map_err(|_| Error::Invalid("probe task exceeds branch range"))?;
        let delta = to - from;
        let word = self
            .words
            .get_mut(slot)
            .ok_or(Error::Invalid("probe branch slot leaves the task"))?;
        if *word & 0xfc00_0000 == 0x1400_0000 {
            *word = 0x1400_0000 | (signed(delta) & 0x03ff_ffff);
        } else {
            *word = (*word & 0x0000_000f)
                | 0x5400_0000
                | ((signed(delta) & 0x0007_ffff) << 5);
        }
        Ok(())
    }

    /// Clean `lines` 64-byte cache lines starting at `address`, then fence, so
    /// the host reads the published record.
    fn publish(&mut self, scratch: u32, counter: u32, address: u64, lines: u64) {
        self.push(DSB_SY);
        self.immediate(scratch, address);
        self.immediate(counter, lines);
        let top = self.here();
        self.push(clean_line(scratch));
        self.push(add_immediate(scratch, scratch, 64));
        self.push(subs_immediate(counter, counter, 1));
        let slot = self.branch_if(CONDITION_NE);
        let _ = self.patch(slot, top);
        self.push(DSB_SY);
    }

    /// Return through the pinned firmware coroutine with launch status zero.
    fn exit_zero(&mut self) {
        self.extend([0xd280_0000, 0x5282_1809, 0x72a0_0029, 0xd61f_0120]);
    }

    /// Serialize into a task image of `total` bytes.
    fn bytes(&self, total: usize) -> Result<Vec<u8>> {
        let mut image = vec![0_u8; total];
        let end = self
            .words
            .len()
            .checked_mul(4)
            .ok_or(Error::Invalid("probe task length overflow"))?;
        if end > total {
            return Err(Error::Invalid("probe task overruns its image"));
        }
        for (slot, word) in image[..end]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&self.words)
        {
            slot.copy_from_slice(&word.to_le_bytes());
        }
        Ok(image)
    }
}

/// Cache lines a record of `bytes` occupies.
fn record_lines(bytes: u64) -> u64 {
    bytes.div_ceil(64).max(1)
}

/// Reject a record address the single-line clean fails to publish.
fn check_record(record: u64) -> Result<()> {
    if record == 0 || !record.is_multiple_of(64) {
        return Err(Error::Invalid("probe record needs a 64-byte alignment"));
    }
    Ok(())
}

/// Bytes one address-helper parameter row occupies.
pub const HELPER_ROW_BYTES: usize = 32;
/// Bytes one two-word parameter row occupies.
pub const PAIR_ROW_BYTES: usize = 16;
/// Bytes one `dma_w_operand0_t` parameter row occupies.
pub const OPERAND0_ROW_BYTES: usize = 32;

/// Serialize a four-word `dma_w_operand0_t` parameter row for the request-word
/// kernel.
pub fn operand0_row(
    descriptor: u64,
    tag: u64,
    profile: u64,
    profile_id: u64,
) -> [u8; OPERAND0_ROW_BYTES] {
    let mut bytes = [0; OPERAND0_ROW_BYTES];
    bytes[..8].copy_from_slice(&descriptor.to_le_bytes());
    bytes[8..16].copy_from_slice(&tag.to_le_bytes());
    bytes[16..24].copy_from_slice(&profile.to_le_bytes());
    bytes[24..].copy_from_slice(&profile_id.to_le_bytes());
    bytes
}

/// One address-helper case the device kernel evaluates. The row carries the
/// aperture base, the NPU source, the NPU index and the cluster and offset the
/// header helpers mask.
#[derive(Clone, Copy, Debug)]
pub struct HelperRow {
    /// Aperture the row addresses.
    pub aperture: Aperture,
    /// True when the kernel substitutes the live `npu_vid` of the running PE.
    pub live_npu: bool,
    /// NPU index the row names when `live_npu` reads false.
    pub npu: u64,
    /// Cluster selector the kernel masks with `0b1`.
    pub cluster: u64,
    /// PE offset the kernel masks with `0b11`.
    pub offset: u64,
}

impl HelperRow {
    /// Serialize the row for upload into the kernel's parameter table.
    ///
    /// # Errors
    /// Rejects a cluster or offset outside the sixteen values the packed field
    /// carries and an NPU index outside the aperture.
    pub fn encode(&self) -> Result<[u8; HELPER_ROW_BYTES]> {
        if self.cluster >= 16 || self.offset >= 16 || self.npu >= NPU_ENTRIES {
            return Err(Error::Invalid("helper row leaves its parameter space"));
        }
        let mut bytes = [0; HELPER_ROW_BYTES];
        bytes[..8].copy_from_slice(&self.aperture.base().to_le_bytes());
        bytes[8..16].copy_from_slice(&u64::from(self.live_npu).to_le_bytes());
        bytes[16..24].copy_from_slice(&self.npu.to_le_bytes());
        bytes[24..].copy_from_slice(&((self.cluster << 8) | self.offset).to_le_bytes());
        Ok(bytes)
    }

    /// Address the header helpers compute for this row, given the live
    /// `npu_vid` the running PE publishes.
    ///
    /// # Errors
    /// Rejects an NPU index outside the aperture.
    pub fn model(&self, live_npu_vid: u64) -> Result<u64> {
        let npu = if self.live_npu { live_npu_vid } else { self.npu };
        remote_pe_base(npu, self.cluster, self.offset).map(|address| {
            address - REMOTE_PE_DATA_BASE + self.aperture.base()
        })
    }
}

/// Serialize a two-word parameter row for the DRAM-entry and peer-selector
/// kernels.
pub fn pair_row(first: u64, second: u64) -> [u8; PAIR_ROW_BYTES] {
    let mut bytes = [0; PAIR_ROW_BYTES];
    bytes[..8].copy_from_slice(&first.to_le_bytes());
    bytes[8..].copy_from_slice(&second.to_le_bytes());
    bytes
}

/// Append the Tensor DMA request sequence: reject a busy queue, publish
/// `DMA_W` and `WAIT` at the queue tail, and poll the head for a bounded
/// budget. `tuc` holds the controller base. The sequence leaves the outcome
/// discriminant in x2, the last queue head in x11 and the unspent budget in
/// x15.
fn dma_request_sequence(
    code: &mut Code,
    tuc: u32,
    operands: impl FnOnce(&mut Code) -> Result<()>,
) -> Result<()> {
    let dma = u64::from(u32::from_le_bytes(super::tuc::dma_write([0, 1, 2, 3])?));
    let wait = u64::from(u32::from_le_bytes(super::tuc::wait_dma_zero()));
    code.immediate(15, 0);
    code.push(ldr_offset(11, tuc, 0x20));
    code.push(ldr_offset(12, tuc, 0x28));
    code.push(cmp_register(11, 12));
    let busy = code.branch_if(CONDITION_NE);
    operands(code)?;
    code.immediate(16, 63);
    code.push(add_immediate(13, tuc, 0x100));
    for word in [dma, wait] {
        code.immediate(1, word);
        code.push(add_shifted(14, 13, 12, 2));
        code.push(str_word(1, 14));
        code.push(add_immediate(12, 12, 1));
        code.push(and_register(12, 12, 16));
    }
    code.push(DSB_SY);
    code.push(str_offset(12, tuc, 0x28));
    code.immediate(15, POLL_BUDGET);
    let poll = code.here();
    code.push(ldr_offset(11, tuc, 0x20));
    code.push(cmp_register(11, 12));
    let retired = code.branch_if(CONDITION_EQ);
    code.push(subs_immediate(15, 15, 1));
    let again = code.branch_if(CONDITION_NE);
    code.patch(again, poll)?;
    code.immediate(2, 2);
    let from_pending = code.branch();
    code.land(busy)?;
    code.immediate(2, 1);
    let from_busy = code.branch();
    code.land(retired)?;
    code.immediate(2, 0);
    code.land(from_pending)?;
    code.land(from_busy)?;
    Ok(())
}

/// Emit a task that publishes the live `shared_field_t` identity and callback
/// tail, 384 bytes covering `is_any_valid` through `pert_isr`, into
/// caller-owned DRAM.
///
/// The task reads firmware-published memory and writes the caller's record
/// only, so it retires on every launch and establishes the running PE's
/// `npu_id`, `npu_vid`, `pe_id`, `num_peers`, `self_remote_base` and the
/// `msg_send` and trampoline entry points in one observation.
///
/// # Errors
/// Rejects a record address outside a 64-byte boundary.
pub fn shared_field_probe(record: u64) -> Result<Vec<u8>> {
    check_record(record)?;
    let words = u64::try_from(SHARED_TAIL_BYTES / 8)
        .map_err(|_| Error::Invalid("shared tail word count"))?;
    let mut code = Code::new();
    code.immediate(10, SHARED_TAIL);
    code.immediate(11, record);
    code.immediate(12, words);
    let top = code.here();
    code.push(ldr_post8(13, 10));
    code.push(str_post8(13, 11));
    code.push(subs_immediate(12, 12, 1));
    let again = code.branch_if(CONDITION_NE);
    code.patch(again, top)?;
    let bytes = u64::try_from(SHARED_TAIL_BYTES)
        .map_err(|_| Error::Invalid("shared tail byte count"))?;
    code.publish(11, 12, record, record_lines(bytes));
    code.exit_zero();
    code.bytes(512)
}

/// Emit a kernel that evaluates the `pe.h` remote base helpers on the device.
///
/// Each parameter row supplies the aperture base, the NPU source, the NPU
/// index and the cluster and offset. The kernel masks the cluster with `0b1`
/// and the offset with `0b11` exactly as `remote_pe_base` does, substitutes
/// the live `npu_vid` for rows that request it, and stores one 64-bit address
/// per row into the record. One launch therefore covers the whole helper
/// field space.
///
/// # Errors
/// Rejects an empty row count and a record address outside a 64-byte
/// boundary.
pub fn address_helper_probe(table: u64, rows: u64, record: u64) -> Result<Vec<u8>> {
    check_record(record)?;
    if rows == 0 {
        return Err(Error::Invalid("an address helper sweep carries rows"));
    }
    let mut code = Code::new();
    code.immediate(10, table);
    code.immediate(11, record);
    code.immediate(12, rows);
    code.immediate(13, REMOTE_ENTRY_SIZE);
    code.immediate(14, REMOTE_ENTRY_SIZE_PER_PE);
    code.immediate(15, 1);
    code.immediate(16, 3);
    code.immediate(17, SHARED_NPU_VID);
    code.push(ldr_offset(9, 17, 0));
    let top = code.here();
    code.push(ldr_offset(0, 10, 0));
    code.push(ldr_offset(1, 10, 8));
    code.push(ldr_offset(2, 10, 16));
    code.push(ldr_offset(3, 10, 24));
    code.push(cmp_immediate(1, 0));
    code.push(csel(2, 2, 9, CONDITION_EQ));
    code.push(lsr_immediate(4, 3, 8));
    code.push(and_register(4, 4, 15));
    code.push(and_register(5, 3, 16));
    code.push(add_shifted(4, 5, 4, 2));
    code.push(madd(6, 2, 13, 0));
    code.push(madd(6, 4, 14, 6));
    code.push(str_post8(6, 11));
    code.push(add_immediate(10, 10, 32));
    code.push(subs_immediate(12, 12, 1));
    let again = code.branch_if(CONDITION_NE);
    code.patch(again, top)?;
    code.publish(11, 12, record, record_lines(rows * 8));
    code.exit_zero();
    code.bytes(512)
}

/// Emit a kernel that evaluates `get_base_raw_dram` on the device.
///
/// Each parameter row supplies an NPU index and a card count. The kernel
/// forms `chips + npu * (16 - chips) / chips` with an unsigned divide, scales
/// it by the aperture entry size and adds the data aperture base, so the run
/// establishes the truncating division the C expression performs.
///
/// # Errors
/// Rejects an empty row count and a record address outside a 64-byte
/// boundary.
pub fn dram_entry_probe(table: u64, rows: u64, record: u64) -> Result<Vec<u8>> {
    check_record(record)?;
    if rows == 0 {
        return Err(Error::Invalid("a DRAM entry sweep carries rows"));
    }
    let mut code = Code::new();
    code.immediate(10, table);
    code.immediate(11, record);
    code.immediate(12, rows);
    code.immediate(13, REMOTE_ENTRY_SIZE);
    code.immediate(14, REMOTE_PE_DATA_BASE);
    code.immediate(15, NPU_ENTRIES);
    let top = code.here();
    code.push(ldr_post8(0, 10));
    code.push(ldr_post8(1, 10));
    code.push(sub_register(2, 15, 1));
    code.push(multiply(2, 0, 2));
    code.push(udiv(2, 2, 1));
    code.push(add_shifted(2, 2, 1, 0));
    code.push(madd(3, 2, 13, 14));
    code.push(str_post8(3, 11));
    code.push(subs_immediate(12, 12, 1));
    let again = code.branch_if(CONDITION_NE);
    code.patch(again, top)?;
    code.publish(11, 12, record, record_lines(rows * 8));
    code.exit_zero();
    code.bytes(512)
}

/// Emit a kernel that forms the `msg_recv` trampoline selector on the device.
///
/// Each parameter row supplies an NPU index and a PE index. The kernel forms
/// `npu_vid * 8 + pe_id` with a shifted add and merges
/// [`TRAMPOLINE_RECV_MESSAGE`] with a bitwise or, matching the inline helper.
///
/// # Errors
/// Rejects an empty row count and a record address outside a 64-byte
/// boundary.
pub fn peer_selector_probe(table: u64, rows: u64, record: u64) -> Result<Vec<u8>> {
    check_record(record)?;
    if rows == 0 {
        return Err(Error::Invalid("a peer selector sweep carries rows"));
    }
    let mut code = Code::new();
    code.immediate(10, table);
    code.immediate(11, record);
    code.immediate(12, rows);
    code.immediate(16, TRAMPOLINE_RECV_MESSAGE);
    let top = code.here();
    code.push(ldr_post8(0, 10));
    code.push(ldr_post8(1, 10));
    code.push(add_shifted(2, 1, 0, 3));
    code.push(orr_register(2, 2, 16));
    code.push(str_post8(2, 11));
    code.push(subs_immediate(12, 12, 1));
    let again = code.branch_if(CONDITION_NE);
    code.patch(again, top)?;
    code.publish(11, 12, record, record_lines(rows * 8));
    code.exit_zero();
    code.bytes(512)
}

/// Bytes the remote-window probe's outcome record occupies.
pub const WINDOW_RECORD_BYTES: usize = 32;
/// Bytes the remote-window probe transfers out of the candidate window.
pub const WINDOW_SAMPLE_BYTES: usize = 32;
/// Bytes the fusion probe's outcome record occupies.
pub const FUSION_RECORD_BYTES: usize = 128;
/// Bytes one call probe's outcome record occupies.
pub const CALL_RECORD_BYTES: usize = 64;

/// Emit a task that plants a tag in the local `shared_area` and then reads the
/// same offset through a candidate remote PE window.
///
/// The task writes 32 tag bytes at [`SHARED_AREA`], cleans that line, and runs
/// a Tensor DMA whose source is `candidate + SHARED_AREA` and whose
/// destination is `landing`. A window that aliases the running PE therefore
/// returns the planted tag, and every other window returns other content. The
/// record carries the queue outcome, the unspent poll budget, the last queue
/// head and the tag, so one run classifies every aperture entry.
///
/// # Errors
/// Rejects a record or landing address outside a 64-byte boundary and a
/// candidate window whose sampled address overflows.
pub fn remote_window_probe(
    candidate: u64,
    tag: u64,
    landing: u64,
    record: u64,
) -> Result<Vec<u8>> {
    check_record(record)?;
    check_record(landing)?;
    let source = candidate
        .checked_add(SHARED_AREA)
        .ok_or(Error::Invalid("candidate window sample overflows"))?;
    let descriptor = super::tuc::TensorDma {
        source,
        destination: landing,
        source_limits: [1; 8],
        source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        destination_limits: [1; 8],
        destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
    }
    .encode()?;
    let mut code = Code::new();
    code.immediate(19, record);
    code.immediate(10, SHARED_AREA);
    code.immediate(21, tag);
    for slot in 0..4 {
        code.push(str_offset(21, 10, 8 * slot));
    }
    code.push(DSB_SY);
    code.push(clean_line(10));
    code.push(DSB_SY);
    code.immediate(20, super::tuc::BASE);
    dma_request_sequence(&mut code, 20, |code| {
        code.adr_to(1, 0x200)?;
        code.push(str_offset(1, 20, 0x200));
        code.immediate(1, DESCRIPTOR_SENTINEL);
        for slot in 1..4 {
            code.push(str_offset(1, 20, 0x200 + 8 * slot));
        }
        Ok(())
    })?;
    code.push(str_offset(2, 19, 0));
    code.push(str_offset(15, 19, 8));
    code.push(str_offset(11, 19, 16));
    code.push(str_offset(21, 19, 24));
    code.publish(11, 12, record, 1);
    code.exit_zero();
    let mut image = code.bytes(0x300)?;
    image[0x200..0x300].copy_from_slice(&descriptor);
    Ok(image)
}

/// Emit a task that builds one Tensor DMA request from an active-slot mask
/// and submits it.
///
/// The task reads the live `self_remote_base` and `npu_vid`, publishes its own
/// image base, forms the four descriptor slot operands exactly as
/// `run_tdma_bulk` does, forms the remote base of every named member through
/// the `get_base_raw` arithmetic, publishes all of that to the record, and
/// then submits the request. Publishing the image base ties every slot to an
/// address the host models: slot zero holds `image_base + 0x400` and slot `i`
/// holds `self_remote_base + image_base + 0x400 + i * 0x100`.
///
/// # Errors
/// Rejects a mask that leaves the four descriptor slots, a member list longer
/// than those slots, and a record, scratch or landing address outside a
/// 64-byte boundary.
pub fn descriptor_request_probe(
    mask: u8,
    members: &[u64],
    scratch: u64,
    landing: u64,
    record: u64,
) -> Result<Vec<u8>> {
    check_record(record)?;
    check_record(scratch)?;
    check_record(landing)?;
    if u64::from(mask) >= 1 << FUSION_LIMIT {
        return Err(Error::Invalid("slot mask leaves the four descriptors"));
    }
    if u64::try_from(members.len())
        .map_err(|_| Error::Invalid("member count overflows"))?
        > FUSION_LIMIT
    {
        return Err(Error::Invalid("a request fuses at most four PEs"));
    }
    let mut code = Code::new();
    code.immediate(19, record);
    code.adr_to(4, 0)?;
    code.push(str_offset(4, 19, 104));
    code.immediate(0, SHARED_SELF_REMOTE_BASE);
    code.push(ldr_offset(21, 0, 0));
    code.immediate(0, SHARED_NPU_VID);
    code.push(ldr_offset(22, 0, 0));
    code.immediate(23, REMOTE_PE_DATA_BASE);
    code.immediate(24, REMOTE_ENTRY_SIZE);
    code.immediate(25, REMOTE_ENTRY_SIZE_PER_PE);
    code.push(madd(26, 22, 24, 23));
    for slot in 0..4 {
        let offset = 48 + 8 * u32::try_from(slot)
            .map_err(|_| Error::Invalid("fusion slot index"))?;
        match members.get(slot) {
            Some(&member) => {
                code.immediate(0, member);
                code.push(madd(3, 0, 25, 26));
            }
            None => code.immediate(3, 0),
        }
        code.push(str_offset(3, 19, offset));
    }
    for slot in 0..4_usize {
        let descriptor = FUSION_DESCRIPTOR_BASE + slot * 0x100;
        let offset = 8 * u32::try_from(slot)
            .map_err(|_| Error::Invalid("fusion slot index"))?;
        if slot == 0 {
            code.adr_to(2, descriptor)?;
        } else if mask & (1 << slot) != 0 {
            code.adr_to(2, descriptor)?;
            code.push(add_shifted(2, 21, 2, 0));
        } else {
            code.immediate(2, DESCRIPTOR_SENTINEL);
        }
        code.push(str_offset(2, 19, offset));
    }
    code.push(str_offset(21, 19, 32));
    code.push(str_offset(22, 19, 40));
    code.immediate(20, super::tuc::BASE);
    dma_request_sequence(&mut code, 20, |code| {
        for slot in 0..4 {
            let offset = 8 * u32::try_from(slot)
                .map_err(|_| Error::Invalid("fusion slot index"))?;
            code.push(ldr_offset(1, 19, offset));
            code.push(str_offset(1, 20, 0x200 + offset));
        }
        Ok(())
    })?;
    code.push(str_offset(2, 19, 80));
    code.push(str_offset(15, 19, 88));
    code.push(str_offset(11, 19, 96));
    code.publish(11, 12, record, 2);
    code.exit_zero();
    let mut image = code.bytes(0x800)?;
    for slot in 0..4 {
        let source = scratch
            .checked_add(64 * u64::try_from(slot).unwrap_or(0))
            .ok_or(Error::Invalid("fusion scratch overflows"))?;
        let destination = landing
            .checked_add(64 * u64::try_from(slot).unwrap_or(0))
            .ok_or(Error::Invalid("fusion landing overflows"))?;
        let descriptor = super::tuc::TensorDma {
            source,
            destination,
            source_limits: [1; 8],
            source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
            destination_limits: [1; 8],
            destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        }
        .encode()?;
        let at = FUSION_DESCRIPTOR_BASE + slot * 0x100;
        image[at..at + 256].copy_from_slice(&descriptor);
    }
    Ok(image)
}

/// Emit a task that builds one aligned PE fusion's Tensor DMA request and
/// submits it. The record holds the four operands, the live base and identity,
/// the four member bases, the queue outcome and the image base, so a single
/// launch establishes both the slot map and the controller's response for that
/// fusion width.
///
/// # Errors
/// Matches [`descriptor_request_probe`].
pub fn fusion_probe(
    fusion: Fusion,
    scratch: u64,
    landing: u64,
    record: u64,
) -> Result<Vec<u8>> {
    descriptor_request_probe(
        fusion.slot_mask()?,
        &fusion.members(),
        scratch,
        landing,
        record,
    )
}

/// Emit a task that drives one arbitrary active-slot mask through the same
/// request path. The three peer slots each take a descriptor address or the
/// sentinel independently, so the eight masks cover the whole slot map the
/// header expresses, including the masks no aligned fusion produces.
///
/// # Errors
/// Matches [`descriptor_request_probe`].
pub fn slot_mask_probe(
    mask: u8,
    scratch: u64,
    landing: u64,
    record: u64,
) -> Result<Vec<u8>> {
    descriptor_request_probe(mask | 1, &[], scratch, landing, record)
}

/// Emit a kernel that packs `dma_w_operand0_t` on the device.
///
/// Each 32-byte parameter row supplies a descriptor address, a DMA tag, a
/// profile flag and a profile identifier. The kernel masks each value to the
/// width the header declares and places it at the header's bit position, so
/// one launch establishes the whole request-word field layout against
/// [`dma_write_operand0`].
///
/// # Errors
/// Rejects an empty row count and a record address outside a 64-byte
/// boundary.
pub fn operand0_probe(table: u64, rows: u64, record: u64) -> Result<Vec<u8>> {
    check_record(record)?;
    if rows == 0 {
        return Err(Error::Invalid("an operand0 sweep carries rows"));
    }
    let mut code = Code::new();
    code.immediate(10, table);
    code.immediate(11, record);
    code.immediate(12, rows);
    code.immediate(13, (1 << OPERAND0_DESCRIPTOR_BITS) - 1);
    code.immediate(14, (1 << OPERAND0_TAG_BITS) - 1);
    code.immediate(15, 1);
    code.immediate(16, (1 << OPERAND0_PROFILE_ID_BITS) - 1);
    let top = code.here();
    code.push(ldr_offset(0, 10, 0));
    code.push(ldr_offset(1, 10, 8));
    code.push(ldr_offset(2, 10, 16));
    code.push(ldr_offset(3, 10, 24));
    code.push(and_register(0, 0, 13));
    code.push(and_register(1, 1, 14));
    code.push(and_register(2, 2, 15));
    code.push(and_register(3, 3, 16));
    code.push(add_shifted(4, 0, 1, OPERAND0_TAG_SHIFT));
    code.push(add_shifted(4, 4, 2, OPERAND0_PROFILE_SHIFT));
    code.push(add_shifted(4, 4, 3, OPERAND0_PROFILE_ID_SHIFT));
    code.push(str_post8(4, 11));
    code.push(add_immediate(10, 10, 32));
    code.push(subs_immediate(12, 12, 1));
    let again = code.branch_if(CONDITION_NE);
    code.patch(again, top)?;
    code.publish(11, 12, record, record_lines(rows * 8));
    code.exit_zero();
    code.bytes(512)
}

/// Emit a task that calls the firmware trampoline with one operation word and
/// publishes both returned registers.
///
/// The record holds the returned `x0`, the returned `x1`, a completion marker
/// and the operation word, so a run distinguishes an operation the trampoline
/// answers from one it holds. `msg_recv` returns a `peer_message_t` in the
/// first two registers, so a receive selector publishes the peer core id and
/// the payload directly.
///
/// # Errors
/// Rejects a record address outside a 64-byte boundary.
pub fn trampoline_probe(operation: u64, record: u64) -> Result<Vec<u8>> {
    check_record(record)?;
    let mut code = Code::new();
    code.immediate(19, record);
    code.immediate(20, operation);
    code.immediate(0, SHARED_TRAMPOLINE);
    code.push(ldr_offset(9, 0, 0));
    code.push(cmp_immediate(9, 0));
    let absent = code.branch_if(CONDITION_EQ);
    code.push(orr_register(0, 31, 20));
    code.immediate(1, 0);
    code.immediate(2, 0);
    code.push(blr(9));
    code.push(str_offset(0, 19, 0));
    code.push(str_offset(1, 19, 8));
    code.immediate(3, 1);
    let done = code.branch();
    code.land(absent)?;
    code.immediate(3, 0);
    code.land(done)?;
    code.push(str_offset(3, 19, 16));
    code.push(str_offset(20, 19, 24));
    code.publish(11, 12, record, 1);
    code.exit_zero();
    code.bytes(512)
}

/// Emit a task that calls the firmware `msg_send` entry with one destination
/// and payload.
///
/// `msg_send` returns without a value and without waiting, so the record's
/// completion marker establishes that the send path runs to completion for the
/// named peer. The record repeats the destination NPU, the destination PE and
/// the payload, so the pinned evidence names the peer each send reaches.
///
/// # Errors
/// Rejects a record address outside a 64-byte boundary and a peer outside the
/// addressable PE space.
pub fn message_send_probe(
    npu: u64,
    pe: u64,
    payload: u64,
    record: u64,
) -> Result<Vec<u8>> {
    check_record(record)?;
    if npu >= NPU_ENTRIES || pe >= PES_PER_CHIP {
        return Err(Error::Invalid("send leaves the addressable PE space"));
    }
    let mut code = Code::new();
    code.immediate(19, record);
    code.immediate(0, SHARED_MSG_SEND);
    code.push(ldr_offset(9, 0, 0));
    code.push(cmp_immediate(9, 0));
    let absent = code.branch_if(CONDITION_EQ);
    code.immediate(0, npu);
    code.immediate(1, pe);
    code.immediate(2, payload);
    code.push(blr(9));
    code.immediate(3, 1);
    let done = code.branch();
    code.land(absent)?;
    code.immediate(3, 0);
    code.land(done)?;
    code.push(str_offset(3, 19, 0));
    code.immediate(4, npu);
    code.push(str_offset(4, 19, 8));
    code.immediate(4, pe);
    code.push(str_offset(4, 19, 16));
    code.immediate(4, payload);
    code.push(str_offset(4, 19, 24));
    code.publish(11, 12, record, 1);
    code.exit_zero();
    code.bytes(512)
}

/// Emit a task that sends one message and then receives from a named peer.
///
/// The task calls `msg_send(npu, pe, payload)` and then enters the trampoline
/// with the `msg_recv` selector, publishing the returned peer core id and
/// payload. Sending to the running PE's own identity closes the loop inside one
/// launch and establishes the whole send and receive path.
///
/// # Errors
/// Rejects a record address outside a 64-byte boundary and a peer outside the
/// addressable PE space.
pub fn message_loopback_probe(
    npu: u64,
    pe: u64,
    selector: u64,
    payload: u64,
    record: u64,
) -> Result<Vec<u8>> {
    check_record(record)?;
    if npu >= NPU_ENTRIES || pe >= PES_PER_CHIP {
        return Err(Error::Invalid("send leaves the addressable PE space"));
    }
    let mut code = Code::new();
    code.immediate(19, record);
    code.immediate(20, selector);
    code.immediate(0, SHARED_MSG_SEND);
    code.push(ldr_offset(21, 0, 0));
    code.immediate(0, SHARED_TRAMPOLINE);
    code.push(ldr_offset(22, 0, 0));
    code.push(cmp_immediate(21, 0));
    let absent = code.branch_if(CONDITION_EQ);
    code.push(cmp_immediate(22, 0));
    let missing = code.branch_if(CONDITION_EQ);
    code.immediate(0, npu);
    code.immediate(1, pe);
    code.immediate(2, payload);
    code.push(blr(21));
    code.push(orr_register(0, 31, 20));
    code.immediate(1, 0);
    code.immediate(2, 0);
    code.push(blr(22));
    code.push(str_offset(0, 19, 0));
    code.push(str_offset(1, 19, 8));
    code.immediate(3, 1);
    let done = code.branch();
    code.land(absent)?;
    code.land(missing)?;
    code.immediate(3, 0);
    code.land(done)?;
    code.push(str_offset(3, 19, 16));
    code.push(str_offset(20, 19, 24));
    code.immediate(4, payload);
    code.push(str_offset(4, 19, 32));
    code.publish(11, 12, record, 1);
    code.exit_zero();
    code.bytes(512)
}

#[cfg(test)]
mod multi_pe_tests {
    use super::*;

    fn word(task: &[u8], index: usize) -> u32 {
        u32::from_le_bytes(
            task[index * 4..index * 4 + 4].try_into().expect("word"),
        )
    }

    #[test]
    fn aperture_bases_follow_the_header_entry_arithmetic() {
        assert_eq!(base_raw(Aperture::Data, 0, 0).expect("base"), 0x80_0000_0000);
        assert_eq!(base_raw(Aperture::Core, 0, 0).expect("base"), 0x40_0000_0000);
        assert_eq!(
            base_raw(Aperture::Data, 1, 0).expect("base"),
            0x80_0000_0000 + 0x1_0000_0000
        );
        assert_eq!(
            base_raw(Aperture::Data, 0, 1).expect("base"),
            0x80_0000_0000 + 0x2000_0000
        );
        assert_eq!(
            base_raw(Aperture::Core, 15, 7).expect("base"),
            0x40_0000_0000 + 15 * 0x1_0000_0000 + 7 * 0x2000_0000
        );
        assert!(base_raw(Aperture::Data, 16, 0).is_err());
        assert!(base_raw(Aperture::Data, 0, 8).is_err());
    }

    #[test]
    fn cluster_helpers_mask_their_offset_into_four_pes() {
        for offset in 0..8_u64 {
            assert_eq!(
                self_cluster_pe_base(3, offset).expect("base"),
                base_raw(Aperture::Data, 3, offset % 4).expect("base")
            );
            assert_eq!(
                other_cluster_pe_base(3, offset).expect("base"),
                base_raw(Aperture::Data, 3, 4 + offset % 4).expect("base")
            );
            for cluster in 0..4_u64 {
                assert_eq!(
                    remote_pe_base(3, cluster, offset).expect("base"),
                    base_raw(Aperture::Data, 3, (cluster % 2) * 4 + offset % 4)
                        .expect("base")
                );
            }
        }
    }

    #[test]
    fn dram_entries_land_past_the_card_partition() {
        assert_eq!(dram_entry_index(0, 1).expect("index"), 1);
        assert_eq!(dram_entry_index(0, 2).expect("index"), 2);
        assert_eq!(dram_entry_index(1, 2).expect("index"), 9);
        assert_eq!(dram_entry_index(3, 4).expect("index"), 13);
        assert_eq!(dram_entry_index(15, 16).expect("index"), 16);
        for chips in 1..=16 {
            for npu in 0..chips {
                let index = dram_entry_index(npu, chips).expect("index");
                assert!(index >= chips, "a DRAM entry sits past the PE entries");
                assert_eq!(
                    base_raw_dram(npu, chips).expect("base"),
                    REMOTE_PE_DATA_BASE + REMOTE_ENTRY_SIZE * index
                );
            }
        }
        assert!(dram_entry_index(0, 0).is_err());
        assert!(dram_entry_index(2, 2).is_err());
    }

    #[test]
    fn peer_selectors_fit_below_the_receive_operation() {
        for npu in 0..16_u64 {
            for pe in 0..8_u64 {
                let selector = receive_selector(npu, pe).expect("selector");
                assert_eq!(selector & 0xff, npu * 8 + pe);
                assert_eq!(selector & !0xff, TRAMPOLINE_RECV_MESSAGE);
            }
        }
        assert!(receive_selector(16, 0).is_err());
        assert!(receive_selector(0, 8).is_err());
    }

    #[test]
    fn aligned_groups_cover_every_fusion_a_request_expresses() {
        let groups = Fusion::aligned_groups();
        assert_eq!(groups.len(), 14, "seven aligned groups in each cluster");
        for cluster in 0..2_u64 {
            for width in [1_u64, 2, 4] {
                let held: Vec<_> = groups
                    .iter()
                    .filter(|f| f.cluster == cluster && f.width == width)
                    .collect();
                assert_eq!(held.len(), usize::try_from(4 / width).expect("count"));
            }
        }
        assert!(Fusion::new(0, 1, 2).is_err(), "a pair starts on an even PE");
        assert!(Fusion::new(0, 0, 3).is_err(), "a fusion covers 1, 2 or 4 PEs");
        assert!(Fusion::new(2, 0, 1).is_err(), "a chip carries two clusters");
        assert!(Fusion::new(0, 4, 1).is_err(), "a cluster carries four PEs");
    }

    #[test]
    fn fusion_members_name_physical_pes_of_their_cluster() {
        assert_eq!(Fusion::new(0, 2, 2).expect("fusion").members(), vec![2, 3]);
        assert_eq!(
            Fusion::new(1, 0, 4).expect("fusion").members(),
            vec![4, 5, 6, 7]
        );
        assert_eq!(Fusion::new(1, 3, 1).expect("fusion").members(), vec![7]);
    }

    #[test]
    fn descriptor_slots_relocate_peers_and_keep_idle_sentinels() {
        let base = 0x80_0000_0000;
        let descriptors = [0x1000, 0x1100, 0x1200, 0x1300];
        let single = Fusion::new(0, 0, 1)
            .expect("fusion")
            .descriptor_operands(base, descriptors)
            .expect("operands");
        assert_eq!(single, [0x1000, DESCRIPTOR_SENTINEL, DESCRIPTOR_SENTINEL, DESCRIPTOR_SENTINEL]);
        let pair = Fusion::new(0, 2, 2)
            .expect("fusion")
            .descriptor_operands(base, descriptors)
            .expect("operands");
        assert_eq!(
            pair,
            [0x1000, base + 0x1100, DESCRIPTOR_SENTINEL, DESCRIPTOR_SENTINEL]
        );
        let quad = Fusion::new(1, 0, 4)
            .expect("fusion")
            .descriptor_operands(base, descriptors)
            .expect("operands");
        assert_eq!(
            quad,
            [0x1000, base + 0x1100, base + 0x1200, base + 0x1300]
        );
    }

    #[test]
    fn image_topologies_grow_with_the_cluster_a_fusion_occupies() {
        assert_eq!(Fusion::new(0, 0, 1).expect("fusion").image_pes(), 1);
        assert_eq!(Fusion::new(0, 2, 2).expect("fusion").image_pes(), 4);
        assert_eq!(Fusion::new(0, 0, 4).expect("fusion").image_pes(), 4);
        assert_eq!(Fusion::new(1, 0, 1).expect("fusion").image_pes(), 8);
        assert_eq!(
            Fusion::new(0, 0, 4).expect("fusion").image_columns(2).expect("columns"),
            2
        );
        assert_eq!(
            Fusion::new(1, 0, 4).expect("fusion").image_columns(2).expect("columns"),
            4
        );
    }

    #[test]
    fn helper_rows_reproduce_the_masked_header_helpers() {
        let row = HelperRow {
            aperture: Aperture::Data,
            live_npu: true,
            npu: 0,
            cluster: 1,
            offset: 6,
        };
        assert_eq!(
            row.model(5).expect("model"),
            other_cluster_pe_base(5, 6).expect("base")
        );
        let encoded = row.encode().expect("row");
        assert_eq!(
            u64::from_le_bytes(encoded[..8].try_into().expect("base")),
            REMOTE_PE_DATA_BASE
        );
        assert_eq!(
            u64::from_le_bytes(encoded[8..16].try_into().expect("live")),
            1
        );
        assert_eq!(
            u64::from_le_bytes(encoded[24..].try_into().expect("packed")),
            (1 << 8) | 6
        );
        let core = HelperRow {
            aperture: Aperture::Core,
            live_npu: false,
            npu: 9,
            cluster: 0,
            offset: 2,
        };
        assert_eq!(
            core.model(0).expect("model"),
            base_raw(Aperture::Core, 9, 2).expect("base")
        );
    }

    #[test]
    fn shared_field_addresses_match_the_header_assertions() {
        // The header asserts msg_send at 0x14f98 inside a structure based at
        // SHARED_FIELDS_ADDR, and names the identity anchors F_FFD8..F_FFF8.
        assert_eq!(SHARED_FIELDS + 0x14f98, SHARED_MSG_SEND);
        assert_eq!(SHARED_FIELDS + 0x15000, 0x10_0000);
        assert_eq!(SHARED_NPU_ID, 0x0F_FFD8);
        assert_eq!(SHARED_NPU_VID, 0x0F_FFE0);
        assert_eq!(SHARED_PE_ID, 0x0F_FFE8);
        assert_eq!(SHARED_COMMIT_FN, 0x0F_FFF0);
        assert_eq!(SHARED_PERT_ISR, 0x0F_FFF8);
        // The twenty published tail fields step by one word each.
        let tail = [
            SHARED_NUM_PEERS,
            SHARED_PREPARE_TUC_CLOCK_CONTROL,
            SHARED_DMA_SEND,
            SHARED_MSG_SEND,
            SHARED_TUC_PROFILE_LEVEL,
            SHARED_PANIC_MESSAGE,
            SHARED_PANIC_LR,
            SHARED_PANIC,
            SHARED_TRAMPOLINE,
            SHARED_SPAN_ENTER,
            SHARED_SPAN_LEAVE,
            SHARED_NPU_ID,
            SHARED_NPU_VID,
            SHARED_PE_ID,
            SHARED_COMMIT_FN,
            SHARED_PERT_ISR,
        ];
        for pair in tail.windows(2) {
            assert_eq!(pair[1] - pair[0], 8, "each tail field takes one word");
        }
        // Every published field sits inside the tail the probe copies.
        for address in [
            SHARED_IS_ANY_VALID,
            SHARED_SELF_REMOTE_BASE,
            SHARED_NUM_PEERS,
            SHARED_DMA_SEND,
            SHARED_MSG_SEND,
            SHARED_TRAMPOLINE,
            SHARED_PERT_ISR,
        ] {
            assert!(address >= SHARED_TAIL);
            assert!(
                address
                    < SHARED_TAIL
                        + u64::try_from(SHARED_TAIL_BYTES).expect("tail bytes")
            );
        }
    }

    #[test]
    fn probe_tasks_return_through_the_pinned_firmware_coroutine() {
        let record = 0xc0_10a0_8000;
        let tasks = [
            shared_field_probe(record).expect("task"),
            address_helper_probe(0xc0_10a0_0000, 784, record).expect("task"),
            dram_entry_probe(0xc0_10a0_0000, 136, record).expect("task"),
            peer_selector_probe(0xc0_10a0_0000, 128, record).expect("task"),
            remote_window_probe(0x80_0000_0000, 7, record + 64, record)
                .expect("task"),
            fusion_probe(
                Fusion::new(1, 0, 4).expect("fusion"),
                record + 0x4000,
                record + 0x6000,
                record,
            )
            .expect("task"),
            trampoline_probe(TRAMPOLINE_WAIT_FOR_TUC, record).expect("task"),
            message_send_probe(1, 2, 3, record).expect("task"),
            message_loopback_probe(1, 0, TRAMPOLINE_RECV_MESSAGE, 9, record)
                .expect("task"),
        ];
        for task in &tasks {
            let branch = task
                .as_chunks::<4>()
                .0
                .iter()
                .position(|bytes| u32::from_le_bytes(*bytes) == 0xd61f_0120)
                .expect("the task branches into the firmware coroutine");
            assert_eq!(word(task, branch - 3), 0xd280_0000, "status zero");
            assert_eq!(word(task, branch - 2), 0x5282_1809, "coroutine entry low");
            assert_eq!(word(task, branch - 1), 0x72a0_0029, "coroutine entry high");
        }
    }

    #[test]
    fn probe_tasks_reject_unpublishable_records() {
        assert!(shared_field_probe(0).is_err());
        assert!(shared_field_probe(0xc0_10a0_8020).is_err());
        assert!(address_helper_probe(0xc0_10a0_0000, 0, 0xc0_10a0_8000).is_err());
        assert!(dram_entry_probe(0xc0_10a0_0000, 0, 0xc0_10a0_8000).is_err());
        assert!(peer_selector_probe(0xc0_10a0_0000, 0, 0xc0_10a0_8000).is_err());
        assert!(message_send_probe(16, 0, 0, 0xc0_10a0_8000).is_err());
        assert!(message_send_probe(0, 8, 0, 0xc0_10a0_8000).is_err());
    }

    #[test]
    fn the_fusion_task_carries_one_descriptor_per_slot() {
        let task = fusion_probe(
            Fusion::new(0, 0, 4).expect("fusion"),
            0xc0_10a0_c000,
            0xc0_10a0_e000,
            0xc0_10a0_8000,
        )
        .expect("task");
        assert_eq!(task.len(), 0x800);
        for slot in 0..4_usize {
            let at = 0x400 + slot * 0x100;
            let source = u64::from_le_bytes(
                task[at + 16..at + 24].try_into().expect("source"),
            );
            let destination = u64::from_le_bytes(
                task[at + 24..at + 32].try_into().expect("destination"),
            );
            let step = u64::try_from(slot).expect("slot") * 64;
            assert_eq!(source, 0xc0_10a0_c000 + step);
            assert_eq!(destination, 0xc0_10a0_e000 + step);
        }
    }

    #[test]
    fn operand0_packs_every_header_field_at_its_declared_position() {
        assert_eq!(dma_write_operand0(0x1234, 0, 0, 0).expect("word"), 0x1234);
        assert_eq!(
            dma_write_operand0(0, 0x3f, 0, 0).expect("word"),
            0x3f << 40
        );
        assert_eq!(dma_write_operand0(0, 0, 1, 0).expect("word"), 1 << 47);
        assert_eq!(
            dma_write_operand0(0, 0, 0, 0xffff).expect("word"),
            0xffff << 48
        );
        // The reserved bit 46 stays clear whatever the fields carry.
        let full = dma_write_operand0(
            (1 << OPERAND0_DESCRIPTOR_BITS) - 1,
            0x3f,
            1,
            0xffff,
        )
        .expect("word");
        assert_eq!(full & (1 << 46), 0, "bit 46 stays reserved");
        assert_eq!(full.count_ones(), 40 + 6 + 1 + 16);
        assert!(dma_write_operand0(1 << 40, 0, 0, 0).is_err());
        assert!(dma_write_operand0(0, 64, 0, 0).is_err());
        assert!(dma_write_operand0(0, 0, 2, 0).is_err());
        assert!(dma_write_operand0(0, 0, 0, 0x1_0000).is_err());
    }

    #[test]
    fn slot_masks_cover_every_independent_descriptor_slot() {
        let base = 0x80_0000_0000;
        let descriptors = [0x1000, 0x1100, 0x1200, 0x1300];
        for mask in 0..8_u8 {
            let operands = slot_mask_operands(mask | 1, base, descriptors)
                .expect("operands");
            assert_eq!(operands[0], descriptors[0], "slot zero stays local");
            for slot in 1..4 {
                let active = mask & (1 << slot) != 0;
                if active {
                    assert_eq!(operands[slot], base + descriptors[slot]);
                } else {
                    assert_eq!(operands[slot], DESCRIPTOR_SENTINEL);
                }
            }
        }
        // Every aligned fusion reproduces one of the eight masks.
        let masks: Vec<u8> = Fusion::aligned_groups()
            .iter()
            .map(|fusion| fusion.slot_mask().expect("mask"))
            .collect();
        assert!(masks.contains(&0b0001), "a single PE leaves the peers idle");
        assert!(masks.contains(&0b0011), "a pair drives slot one");
        assert!(masks.contains(&0b1111), "a quad drives every slot");
        assert_eq!(
            masks.iter().collect::<std::collections::BTreeSet<_>>().len(),
            3,
            "aligned fusions reach three of the eight masks"
        );
        assert!(slot_mask_operands(16, base, descriptors).is_err());
    }

    #[test]
    fn the_request_task_publishes_its_own_image_base() {
        let record = 0xc0_10a0_8000;
        let task = slot_mask_probe(0b1010, record + 0x4000, record + 0x6000, record)
            .expect("task");
        assert_eq!(task.len(), 0x800);
        // The fifth word forms an ADR reaching image offset zero, so the task
        // publishes the address its own image loads at.
        assert_eq!(word(&task, 4), adr(4, -16), "an ADR to offset zero");
        assert_eq!(word(&task, 5), str_offset(4, 19, 104), "into record word 13");
        for slot in 0..4_usize {
            let at = FUSION_DESCRIPTOR_BASE + slot * 0x100;
            let source = u64::from_le_bytes(
                task[at + 16..at + 24].try_into().expect("source"),
            );
            let step = u64::try_from(slot).expect("slot") * 64;
            assert_eq!(source, record + 0x4000 + step);
        }
        assert!(slot_mask_probe(16, record + 0x4000, record + 0x6000, record).is_err());
    }

    #[test]
    fn the_operand0_kernel_masks_every_field_before_it_places_it() {
        let task = operand0_probe(0xc0_10a0_0000, 1024, 0xc0_10a0_8000)
            .expect("task");
        let words: Vec<u32> = task
            .as_chunks::<4>()
            .0
            .iter()
            .map(|bytes| u32::from_le_bytes(*bytes))
            .collect();
        for placement in [
            add_shifted(4, 0, 1, OPERAND0_TAG_SHIFT),
            add_shifted(4, 4, 2, OPERAND0_PROFILE_SHIFT),
            add_shifted(4, 4, 3, OPERAND0_PROFILE_ID_SHIFT),
        ] {
            assert!(
                words.contains(&placement),
                "the kernel places each field at its header position"
            );
        }
        for field in [13_u32, 14, 15, 16] {
            assert!(
                words.contains(&and_register(field - 13, field - 13, field)),
                "the kernel masks each field to its header width"
            );
        }
        assert!(operand0_probe(0xc0_10a0_0000, 0, 0xc0_10a0_8000).is_err());
        assert_eq!(
            operand0_row(1, 2, 1, 3)[..8],
            1_u64.to_le_bytes(),
            "the row leads with the descriptor address"
        );
    }

    #[test]
    fn the_window_task_samples_the_shared_area_of_its_candidate() {
        let task = remote_window_probe(
            base_raw(Aperture::Core, 2, 5).expect("base"),
            0xa5,
            0xc0_10a0_8040,
            0xc0_10a0_8000,
        )
        .expect("task");
        assert_eq!(task.len(), 0x300);
        let source =
            u64::from_le_bytes(task[0x210..0x218].try_into().expect("source"));
        assert_eq!(
            source,
            base_raw(Aperture::Core, 2, 5).expect("base") + SHARED_AREA
        );
        let destination =
            u64::from_le_bytes(task[0x218..0x220].try_into().expect("landing"));
        assert_eq!(destination, 0xc0_10a0_8040);
    }
}
