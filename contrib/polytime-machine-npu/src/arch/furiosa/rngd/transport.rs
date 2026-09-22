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
/// Bytes `shared_field_t` spans, from the `tuc.h` size assertion.
pub const SHARED_FIELDS_BYTES: u64 = 0x1_5000;
/// Address a launched task image loads at, the first byte past
/// `shared_field_t`. The runtime stages every task one megabyte above the
/// firmware base, so the PE reads its own image at this address and a task
/// that publishes `adr x, 0` records exactly this value.
pub const TASK_IMAGE_BASE: u64 = SHARED_FIELDS + SHARED_FIELDS_BYTES;
/// Address of the 4096-byte task-to-task `shared_area`.
pub const SHARED_AREA: u64 = SHARED_FIELDS;
/// Bytes the task-to-task `shared_area` spans, from `tuc.h SHARED_AREA_SIZE`.
pub const SHARED_AREA_BYTES: u64 = 1 << 12;
/// Base of the card's own DRAM, from `pe.h DRAM_BASE`.
pub const DRAM_BASE: u64 = 0xc0_0000_0000;
/// Address of `shared_field_t::dma_desc_arena`, the first field past the
/// 4096-byte `shared_area`.
pub const SHARED_DMA_DESC_ARENA: u64 = 0x0E_C000;
/// Bytes `shared_field_t::dma_desc_arena` spans: `TUC_COMMAND_QUEUE_SIZE`
/// requests of `TDMA_DESC_PER_REQUEST` descriptors, 256 bytes each. The end
/// lands on the `tuc.h TUC_DMA_DESC_ARENA_END` anchor, which pins the field
/// and every field the layout places after it.
pub const SHARED_DMA_DESC_ARENA_BYTES: u64 = 0x1_0000;
/// Address of `shared_field_t::dma_completion_id_usage`, the bitmask a task
/// sets for each Tensor DMA completion identifier it puts in flight.
pub const SHARED_DMA_COMPLETION_ID_USAGE: u64 = 0x0F_F180;
/// Address of `shared_field_t::dma_queue_head`, the mirror index PERT
/// advances as it retires completion identifiers.
pub const SHARED_DMA_QUEUE_HEAD: u64 = 0x0F_F188;
/// Address of `shared_field_t::dma_queue_tail`, the mirror index a task
/// advances as it pushes a tagged request.
pub const SHARED_DMA_QUEUE_TAIL: u64 = 0x0F_F190;
/// Address of `shared_field_t::dma_queue`, the ring of
/// [`DMA_COMPLETION_IDS`] one-byte `dma_completion_id_t` entries the mirror
/// holds.
pub const SHARED_DMA_QUEUE: u64 = 0x0F_FEA8;
/// First address of the identity and callback tail this probe publishes.
pub const SHARED_TAIL: u64 = 0x0F_FE80;
/// Bytes the published identity and callback tail spans.
pub const SHARED_TAIL_BYTES: usize = 0x180;
/// Address of `shared_field_t::is_any_valid`.
pub const SHARED_IS_ANY_VALID: u64 = 0x0F_FEC8;
/// Address of `shared_field_t::dma_desc`.
pub const SHARED_DMA_DESC: u64 = 0x0F_FED0;
/// Address of `shared_field_t::self_remote_base`, the remote window slot the
/// running task publishes so its fused peers reach its descriptors. The slot
/// belongs to the task half of the shared fields, so PERT leaves it zero and a
/// task that publishes it reads back
/// [`self_cluster_pe_base`] of its own `npu_vid` and `pe_id`.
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
/// Address of `shared_field_t::pert_isr`, the header's `F_FFF8` anchor. The
/// slot holds the interrupt service routine a task publishes for PERT, so PERT
/// leaves it zero and it reads back the pointer a task stores.
pub const SHARED_PERT_ISR: u64 = 0x0F_FFF8;

/// Trampoline selector for task exit, from `tuc.h TRAMPOLINE_EXIT`.
pub const TRAMPOLINE_EXIT: u64 = 0;
/// Trampoline selector for a peer message receive, from
/// `tuc.h TRAMPOLINE_RECV_MESSAGE`. The low eight bits carry the peer id.
pub const TRAMPOLINE_RECV_MESSAGE: u64 = 1 << 8;
/// Trampoline selector for an idle wait on the Tensor Unit Controller.
pub const TRAMPOLINE_WAIT_FOR_TUC: u64 = 2 << 8;
/// Trampoline selector for a PCIe DMA completion wait. The low bits carry the
/// completion identifier PERT issues for one `dma_send` request.
///
/// The pinned `wait_pcie_dma` pins the binding: the routine waits for a
/// nonzero-size request with `trampoline(completion_id | 0x300, 0, 0)`, and
/// the `completion_id` it passes is the `pdma_request_t` field the interrupt
/// handler fills once `dma_send` starts the transfer. A Tensor DMA tag rides
/// `dma_w_operand0_t::dma_tag_id` and the TUC `WAIT` command retires it, so
/// the two identifier spaces stay apart.
pub const TRAMPOLINE_COMPLETE_DMA: u64 = 3 << 8;

/// Tensor DMA completion identifiers the software mirror of the Tensor DMA
/// command queue tracks, from `tuc.h NUM_DMA_COMPLETION_IDS`. The mirror ring
/// `dma_queue` holds this many entries, and [`record_dma_push`] indexes it
/// modulo this count.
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

/// Role one data-aperture entry carries inside an image of `npus` cards.
///
/// `get_base_raw` and `get_base_raw_dram` share the sixteen entries of the
/// data aperture. The first `npus` entries hold the PE windows of the cards
/// the image runs, and `get_base_raw_dram` places the DRAM of a card in the
/// entries above them, from the entry [`dram_entry_index`] gives that card up
/// to the entry it gives the next one. A card reaches its own DRAM at
/// [`DRAM_BASE`], so the routing behind the aperture serves the DRAM of the
/// companion cards of the image and leaves the running card's own partition
/// entries unrouted. The core aperture keeps the window layout across all
/// sixteen entries, so it carries one role throughout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryRole {
    /// The entry serves the remote PE window of a card the image runs.
    Window,
    /// The entry serves a 4 GiB slice of a companion card's DRAM.
    Dram,
    /// The entry belongs to the running card's own DRAM partition, which the
    /// card reaches at [`DRAM_BASE`], so the aperture routing leaves the
    /// entry free and a read of it answers [`UNROUTED_ENTRY_WORDS`].
    Unrouted,
}

impl EntryRole {
    /// The name a probe record carries for this role.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Window => "pe-window",
            Self::Dram => "dram-partition",
            Self::Unrouted => "unrouted-entry",
        }
    }
}

/// Words a Tensor DMA read of an unrouted data-aperture entry answers with.
///
/// The fabric answers every unrouted data-aperture read with one fixed 32-byte
/// response. The multi-PE sweep pins it across fifteen entries, eight PE
/// sub-entries and both cards, 240 reads that agree word for word, so an
/// [`EntryRole::Unrouted`] entry carries exactly these four words whatever
/// address inside it the request names.
pub const UNROUTED_ENTRY_WORDS: [u64; 4] = [
    0xf768_0000_0000_006c,
    0xf768_0000_0000_7829,
    0xf768_0000_0000_7831,
    0xf768_0000_0000_7839,
];

/// Role `get_base_raw_dram` assigns one data-aperture entry in an image of
/// `npus` cards, as the card holding aperture entry `running` sees it.
///
/// An entry below the card count holds a PE window. An entry of the DRAM
/// partition holds the DRAM of the card [`dram_entry_card`] names, which the
/// running card reaches through the aperture for every companion card. The
/// running card reaches its own DRAM at [`DRAM_BASE`], so the entries of its
/// own partition stay [`EntryRole::Unrouted`] and answer
/// [`UNROUTED_ENTRY_WORDS`].
///
/// # Errors
/// Rejects a card count outside one through sixteen, an entry outside the
/// sixteen the aperture holds and a running entry outside the image.
pub fn data_entry_role(entry: u64, npus: u64, running: u64) -> Result<EntryRole> {
    if npus == 0 || npus > NPU_ENTRIES || entry >= NPU_ENTRIES {
        return Err(Error::Invalid("aperture entry leaves its image"));
    }
    if running >= npus {
        return Err(Error::Invalid("running entry leaves its image"));
    }
    if entry < npus {
        return Ok(EntryRole::Window);
    }
    if dram_entry_card(entry, npus)? == running {
        Ok(EntryRole::Unrouted)
    } else {
        Ok(EntryRole::Dram)
    }
}

/// Card whose DRAM one data-aperture entry of the partition carries.
///
/// [`dram_entry_index`] places card `k` of an image of `npus` cards at entry
/// `npus + k * (16 - npus) / npus`, and those entry indices rise with the card
/// index, so a partition entry belongs to the last card the partition opens at
/// or below it. The formula lands card `npus` on entry sixteen, so the cards
/// cover the partition from entry `npus` through entry fifteen.
///
/// # Errors
/// Rejects an entry the image keeps as a PE window and a card count outside
/// one through sixteen.
pub fn dram_entry_card(entry: u64, npus: u64) -> Result<u64> {
    if npus == 0 || npus > NPU_ENTRIES || entry >= NPU_ENTRIES {
        return Err(Error::Invalid("aperture entry leaves its image"));
    }
    if entry < npus {
        return Err(Error::Invalid("entry holds a PE window, and DRAM sits above it"));
    }
    let mut card = 0;
    for candidate in 0..npus {
        if dram_entry_index(candidate, npus)? <= entry {
            card = candidate;
        }
    }
    Ok(card)
}

/// DRAM address one data-aperture address names once its entry belongs to the
/// DRAM partition.
///
/// The entry belongs to the card [`dram_entry_card`] names, and that card
/// opens its DRAM at the entry [`dram_entry_index`] gives it. The address
/// inside the partition carries straight through from there: the entries the
/// card spans, the PE sub-entry stride and the byte offset add to the base of
/// that card's DRAM.
///
/// # Errors
/// Rejects an entry the image keeps as a PE window, a PE outside the eight one
/// chip carries and an offset past one PE sub-entry.
pub fn dram_alias(entry: u64, pe: u64, offset: u64, npus: u64) -> Result<u64> {
    let card = dram_entry_card(entry, npus)?;
    if pe >= PES_PER_CHIP || offset >= REMOTE_ENTRY_SIZE_PER_PE {
        return Err(Error::Invalid("DRAM alias leaves its aperture entry"));
    }
    Ok(DRAM_BASE
        + REMOTE_ENTRY_SIZE * (entry - dram_entry_index(card, npus)?)
        + REMOTE_ENTRY_SIZE_PER_PE * pe
        + offset)
}

/// Software mirror of the Tensor DMA queue that `record_dma_push` leaves in
/// `shared_field_t` for one completion identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaPush {
    /// `dma_completion_id_usage` once the identifier joins the flight.
    pub usage: u64,
    /// Address of the `dma_queue` byte the push fills.
    pub slot: u64,
    /// `dma_queue_tail` the push publishes.
    pub tail: u64,
}

/// Mirror `record_dma_push` writes for one completion identifier.
///
/// `shared_field_t` carries a software mirror of the Tensor DMA command queue:
/// `dma_completion_id_usage` marks the identifiers in flight, `dma_queue`
/// holds the identifiers in push order and `dma_queue_head` and
/// `dma_queue_tail` index that ring modulo [`DMA_COMPLETION_IDS`]. The mirror
/// belongs to the task half of the shared fields: the pinned `record_dma_push`
/// at `[0x16e0,0x1724)` fills it and the pinned `record_dma_wait` at
/// `[0x1724,0x17a8)` drains it, both inside the task's own image, so a task
/// that keeps the mirror keeps it for its own bookkeeping.
///
/// # Errors
/// Rejects an identifier outside the thirty-two the controller tracks.
pub fn record_dma_push(usage: u64, tail: u64, id: u64) -> Result<DmaPush> {
    Ok(DmaPush {
        usage: usage | completion_id_mask(id)?,
        slot: SHARED_DMA_QUEUE + (tail % DMA_COMPLETION_IDS),
        tail: tail.wrapping_add(1),
    })
}

/// Usage mask the pinned `record_dma_push` and `record_dma_wait` form for one
/// completion identifier.
///
/// Both routines shift a 32-bit one left by the identifier and sign extend the
/// result into the 64-bit usage word, so identifier 31 carries
/// `0xffff_ffff_8000_0000` and every identifier below it carries the plain
/// bit. A mirror model that follows the routines reproduces that high half.
///
/// # Errors
/// Rejects an identifier outside the thirty-two the controller tracks.
pub fn completion_id_mask(id: u64) -> Result<u64> {
    if id >= DMA_COMPLETION_IDS {
        return Err(Error::Invalid("a DMA tag names one of 32 completion ids"));
    }
    let shift = u32::try_from(id)
        .map_err(|_| Error::Invalid("a DMA tag names one of 32 completion ids"))?;
    let bit = 1_i32.wrapping_shl(shift);
    Ok(u64::from_le_bytes(i64::from(bit).to_le_bytes()))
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

/// True when `msg_send` returns without waiting for its destination.
///
/// `msg_send` selects the destination card by aperture entry, the index
/// `npu_vid` carries, and the destination PE by its index inside that card. An
/// entry other than the running PE's own posts the message into that entry's
/// remote window and returns. The running PE's own entry hands the message to
/// a PE of the same card, which returns once that PE drains the message
/// through `msg_recv`, so a session that runs one PE holds the sending task on
/// every destination inside its own entry.
///
/// # Errors
/// Rejects an entry outside the sixteen aperture entries and a PE index
/// outside the eight PEs one chip carries.
pub fn send_returns_without_waiting(
    npu_vid: u64,
    entry: u64,
    pe: u64,
) -> Result<bool> {
    peer_id(entry, pe)?;
    peer_id(npu_vid, 0)?;
    Ok(entry != npu_vid)
}

/// True when two cards reach each other through the message path.
///
/// `npu_base_id` folds `npu_vid` to the first entry of the group one image
/// occupies, so the cards of one image hold distinct entries of a shared space
/// and address each other by entry. Two cards booted as separate single-chip
/// sessions each hold entry zero of their own space, so each reaches only
/// itself.
pub fn cards_reach_each_other(sender_vid: u64, receiver_vid: u64) -> bool {
    sender_vid != receiver_vid
}

/// Trampoline argument `msg_recv` passes to receive from one peer.
///
/// # Errors
/// Matches [`peer_id`].
pub fn receive_selector(npu_vid: u64, pe_id: u64) -> Result<u64> {
    Ok(TRAMPOLINE_RECV_MESSAGE | peer_id(npu_vid, pe_id)?)
}

/// True when a receive selector names a peer the trampoline waits for.
///
/// `msg_recv` folds its destination into `npu_vid * 8 + pe_id` and hands that
/// peer identifier to the trampoline, which parks the task on that peer's
/// mailbox. A peer identifier equal to the running PE's own names the
/// receiver's own mailbox, which PERT refuses: the selector asks the PE to
/// wait for a message it alone would send. The refusal ends the task with a
/// nonzero launch status, so a receive answers, waits or refuses by the
/// identity of the peer it names.
///
/// # Errors
/// Matches [`peer_id`] for both peers.
pub fn receive_waits_for_peer(running: u64, named: u64) -> Result<bool> {
    for peer in [running, named] {
        if peer >= NPU_ENTRIES * PES_PER_CHIP {
            return Err(Error::Invalid("peer leaves the addressable PE space"));
        }
    }
    Ok(running != named)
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

/// `ret`, the whole body of a handler that answers an interrupt and returns.
const RET: u32 = 0xd65f_03c0;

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

/// Bytes the identity task image occupies.
pub const SHARED_FIELD_TASK_BYTES: usize = 1024;
/// Bytes the identity record holds: the 384-byte shared tail and one further
/// cache line whose first word carries the address the task image loads at.
pub const SHARED_FIELD_RECORD_BYTES: usize = SHARED_TAIL_BYTES + 64;
/// Byte offset of the interrupt service routine the identity task publishes
/// into `shared_field_t::pert_isr`. The handler answers with a single `ret`,
/// so PERT returns immediately from any interrupt it dispatches while the slot
/// carries this pointer.
pub const SHARED_FIELD_HANDLER: usize = 768;

/// Emit a task that publishes the live `shared_field_t` identity and callback
/// tail, 384 bytes covering `is_any_valid` through `pert_isr`, into
/// caller-owned DRAM.
///
/// PERT fills the callback half of the tail and leaves the task half zero, so
/// the task first publishes the two slots it owns: `self_remote_base` takes
/// the [`self_cluster_pe_base`] address `run_tdma_bulk` derives from the live
/// `npu_vid` and `pe_id`, and `pert_isr` takes the address of the `ret`
/// handler this image carries at [`SHARED_FIELD_HANDLER`]. The copy follows
/// the publication, so the record holds live values for the whole tail, and
/// the task restores both slots to zero before it exits.
///
/// The record carries the address the task image loads at in the word past the
/// tail, so the host names the handler `pert_isr` holds.
///
/// The task establishes the running PE's `npu_id`, `npu_vid`, `pe_id`,
/// `num_peers`, `self_remote_base`, `pert_isr` and the `msg_send` and
/// trampoline entry points in one observation.
///
/// # Errors
/// Rejects a record address outside a 64-byte boundary and a task image whose
/// code reaches the handler.
pub fn shared_field_probe(record: u64) -> Result<Vec<u8>> {
    check_record(record)?;
    let words = u64::try_from(SHARED_TAIL_BYTES / 8)
        .map_err(|_| Error::Invalid("shared tail word count"))?;
    let mut code = Code::new();
    // Publish the two task-owned slots before the copy, so the tail carries
    // the values the running task supplies for the whole task half.
    code.immediate(0, SHARED_NPU_VID);
    code.push(ldr_offset(1, 0, 0));
    code.immediate(0, SHARED_PE_ID);
    code.push(ldr_offset(2, 0, 0));
    code.immediate(3, PES_PER_CLUSTER - 1);
    code.push(and_register(2, 2, 3));
    code.immediate(4, REMOTE_PE_DATA_BASE);
    code.immediate(5, REMOTE_ENTRY_SIZE);
    code.immediate(6, REMOTE_ENTRY_SIZE_PER_PE);
    code.push(madd(7, 1, 5, 4));
    code.push(madd(7, 2, 6, 7));
    code.immediate(0, SHARED_SELF_REMOTE_BASE);
    code.push(str_offset(7, 0, 0));
    code.adr_to(8, SHARED_FIELD_HANDLER)?;
    code.immediate(0, SHARED_PERT_ISR);
    code.push(str_offset(8, 0, 0));
    code.push(DSB_SY);
    code.immediate(10, SHARED_TAIL);
    code.immediate(11, record);
    code.immediate(12, words);
    let top = code.here();
    code.push(ldr_post8(13, 10));
    code.push(str_post8(13, 11));
    code.push(subs_immediate(12, 12, 1));
    let again = code.branch_if(CONDITION_NE);
    code.patch(again, top)?;
    // The copy leaves x11 one word past the tail, so the image base lands in
    // the record beside the tail and names the handler the slot carries.
    code.adr_to(9, 0)?;
    code.push(str_offset(9, 11, 0));
    // Restore both slots, so the card leaves the launch in the state PERT set.
    code.immediate(0, SHARED_SELF_REMOTE_BASE);
    code.push(str_offset(31, 0, 0));
    code.immediate(0, SHARED_PERT_ISR);
    code.push(str_offset(31, 0, 0));
    code.push(DSB_SY);
    let bytes = u64::try_from(SHARED_FIELD_RECORD_BYTES)
        .map_err(|_| Error::Invalid("shared tail byte count"))?;
    code.publish(11, 12, record, record_lines(bytes));
    code.exit_zero();
    if code.here() * 4 > SHARED_FIELD_HANDLER {
        return Err(Error::Invalid("the identity task covers its handler"));
    }
    let mut image = code.bytes(SHARED_FIELD_TASK_BYTES)?;
    image[SHARED_FIELD_HANDLER..SHARED_FIELD_HANDLER + 4]
        .copy_from_slice(&RET.to_le_bytes());
    Ok(image)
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
pub const WINDOW_RECORD_BYTES: usize = 64;
/// Bytes the remote-window probe transfers out of the candidate window.
pub const WINDOW_SAMPLE_BYTES: usize = 32;
/// Byte offset of the first descriptor inside a window probe's task image.
/// The image carries the aperture descriptor here and the DRAM-alias
/// descriptor one 256-byte stride above it.
pub const WINDOW_DESCRIPTOR_BASE: usize = 0x400;
/// Bytes a window probe task image occupies, code and both descriptors.
pub const WINDOW_TASK_BYTES: usize = 0x600;
/// Outcome word a window probe publishes for its alias read when the entry
/// carries a PE window, one past the three [`QueueOutcome`] discriminants.
pub const ALIAS_ABSENT: u64 = 3;
/// Bytes the fusion probe's outcome record occupies.
pub const FUSION_RECORD_BYTES: usize = 128;
/// Bytes one call probe's outcome record occupies.
pub const CALL_RECORD_BYTES: usize = 64;

/// Emit a task that plants a tag in the local `shared_area`, reads the same
/// offset through a candidate aperture address, and reads the DRAM address
/// that aperture address aliases.
///
/// The task writes 32 tag bytes at [`SHARED_AREA`], cleans that line, and runs
/// a Tensor DMA whose source is `candidate` and whose destination is
/// `landing`. `alias` names the DRAM address [`dram_alias`] assigns the same
/// aperture address, and the task reads it through a second Tensor DMA into
/// `landing + 32`, so one launch compares an aperture entry against the DRAM
/// the partition places behind it. An entry the image keeps as a PE window
/// carries no alias, and the second sample then stays as the host staged it.
///
/// The record carries the queue outcome, the unspent poll budget, the queue
/// head and the tag of the aperture read, followed by the outcome and queue
/// head of the alias read, so one run classifies every aperture entry.
///
/// # Errors
/// Rejects a record or landing address outside a 64-byte boundary and a task
/// image whose code reaches its descriptors.
pub fn remote_window_probe(
    candidate: u64,
    alias: Option<u64>,
    tag: u64,
    landing: u64,
    record: u64,
) -> Result<Vec<u8>> {
    check_record(record)?;
    check_record(landing)?;
    let sample = u64::try_from(WINDOW_SAMPLE_BYTES)
        .map_err(|_| Error::Invalid("window sample width overflows"))?;
    let second = landing
        .checked_add(sample)
        .ok_or(Error::Invalid("window alias landing overflows"))?;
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
        code.adr_to(1, WINDOW_DESCRIPTOR_BASE)?;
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
    if alias.is_some() {
        dma_request_sequence(&mut code, 20, |code| {
            code.adr_to(1, WINDOW_DESCRIPTOR_BASE + 0x100)?;
            code.push(str_offset(1, 20, 0x200));
            code.immediate(1, DESCRIPTOR_SENTINEL);
            for slot in 1..4 {
                code.push(str_offset(1, 20, 0x200 + 8 * slot));
            }
            Ok(())
        })?;
    } else {
        code.immediate(2, ALIAS_ABSENT);
        code.immediate(11, 0);
    }
    code.push(str_offset(2, 19, 32));
    code.push(str_offset(11, 19, 40));
    code.publish(11, 12, record, 1);
    code.exit_zero();
    if code.here() * 4 > WINDOW_DESCRIPTOR_BASE {
        return Err(Error::Invalid("the window task covers its descriptors"));
    }
    let mut image = code.bytes(WINDOW_TASK_BYTES)?;
    let aperture = super::tuc::TensorDma {
        source: candidate,
        destination: landing,
        source_limits: [1; 8],
        source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        destination_limits: [1; 8],
        destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
    }
    .encode()?;
    image[WINDOW_DESCRIPTOR_BASE..WINDOW_DESCRIPTOR_BASE + 256]
        .copy_from_slice(&aperture);
    let mirror = super::tuc::TensorDma {
        source: alias.unwrap_or(candidate),
        destination: second,
        source_limits: [1; 8],
        source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        destination_limits: [1; 8],
        destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
    }
    .encode()?;
    image[WINDOW_DESCRIPTOR_BASE + 0x100..WINDOW_DESCRIPTOR_BASE + 0x200]
        .copy_from_slice(&mirror);
    Ok(image)
}

/// Emit a task that builds one Tensor DMA request from an active-slot mask
/// and submits it.
///
/// The task derives its own remote base exactly as `run_tdma_bulk` does, from
/// the live `npu_vid` and the low two bits of the live `pe_id`, reads the live
/// `npu_vid`, publishes its own image base, forms the four descriptor slot
/// operands, forms the remote base of every named member through the
/// `get_base_raw` arithmetic, publishes all of that to the record, and then
/// submits the request. Publishing the image base ties every slot to an
/// address the host models: slot zero holds `image_base + 0x400` and slot `i`
/// holds `self_remote_base + image_base + 0x400 + i * 0x100`.
///
/// # Errors
/// Rejects a mask that leaves the four descriptor slots, a member list longer
/// than those slots, a record, scratch or landing address outside a 64-byte
/// boundary, and a task image whose code reaches the descriptor arena.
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
    code.immediate(0, SHARED_NPU_VID);
    code.push(ldr_offset(22, 0, 0));
    code.immediate(0, SHARED_PE_ID);
    code.push(ldr_offset(27, 0, 0));
    code.immediate(28, PES_PER_CLUSTER - 1);
    code.push(and_register(27, 27, 28));
    code.immediate(23, REMOTE_PE_DATA_BASE);
    code.immediate(24, REMOTE_ENTRY_SIZE);
    code.immediate(25, REMOTE_ENTRY_SIZE_PER_PE);
    code.push(madd(26, 22, 24, 23));
    code.push(madd(21, 27, 25, 26));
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
    if code.here() * 4 > FUSION_DESCRIPTOR_BASE {
        return Err(Error::Invalid("the request task covers its descriptors"));
    }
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

/// Bytes the PCIe completion probe's task image occupies.
pub const PCIE_COMPLETION_TASK_BYTES: usize = 0x400;
/// PCIe DMA requests PERT tracks at once, from `tuc.h NUM_PDMA_REQUEST_IDS`.
/// The identifier a request carries indexes `shared_field_t::pdma_reqs`, and
/// [`TRAMPOLINE_COMPLETE_DMA`] carries that identifier in its low bits.
pub const PDMA_REQUEST_IDS: u64 = 32;
/// Bytes the PCIe completion probe's record occupies: one 64-byte outcome
/// line and one 64-bit slot for each of the [`PDMA_REQUEST_IDS`] identifiers
/// a sweep puts in flight.
pub const PCIE_RECORD_BYTES: usize = 64 + 8 * 32;

/// Emit a task that puts `sends` PCIe DMA requests in flight through
/// `shared_field_t::dma_send` and completes every identifier PERT answers.
///
/// `TRAMPOLINE_COMPLETE_DMA | id` names a PCIe DMA completion identifier PERT
/// issues. The pinned `wait_pcie_dma` establishes that binding: the routine
/// waits for a nonzero-size request with `trampoline(completion_id | 0x300,
/// 0, 0)` and reads `completion_id` out of the `pdma_request_t` the interrupt
/// handler fills. A Tensor DMA tag belongs to a separate space: `dma_w_operand0_t::dma_tag_id`
/// rides the `DMA_W` request word and the TUC `WAIT` command retires it, the
/// way `run_tdma_and_wait` retires tag zero with the command word
/// `(17 << 25) | (1 << 16)`. An identifier reaches the trampoline through
/// `dma_send`, so the task calls `dma_send` first and enters the trampoline
/// with the identifier that call answers.
///
/// The task issues `sends` copies of `size` bytes from `source` to
/// `destination`, keeping the identifier each call answers in the record, and
/// then enters `TRAMPOLINE_COMPLETE_DMA | identifier` once for each of them in
/// issue order. The record holds the returned `x0` and `x1` of the last
/// completion, a marker, the selector base, the request count, the identifier
/// and the selector the last completion carries, and the whole identifier list
/// from its second cache line on, so one launch establishes which identifier
/// PERT gives each request and that the trampoline completes it.
///
/// The marker reads one for a run that completes every identifier and zero
/// for a shared tail whose `dma_send` or `trampoline` slot waits to be filled.
///
/// # Errors
/// Rejects a request count outside one through [`PDMA_REQUEST_IDS`], a
/// record, source or destination address outside a 64-byte boundary, and a
/// task image whose code overruns it.
pub fn pcie_completion_probe(
    sends: u64,
    source: u64,
    destination: u64,
    size: u64,
    record: u64,
) -> Result<Vec<u8>> {
    check_record(record)?;
    check_record(source)?;
    check_record(destination)?;
    if sends == 0 || sends > PDMA_REQUEST_IDS {
        return Err(Error::Invalid("a completion sweep names one to 32 requests"));
    }
    let mut code = Code::new();
    code.immediate(19, record);
    code.immediate(20, TRAMPOLINE_COMPLETE_DMA);
    code.immediate(25, sends);
    code.immediate(26, source);
    code.immediate(27, destination);
    code.immediate(28, size);
    code.immediate(29, 0xff);
    code.immediate(0, SHARED_DMA_SEND);
    code.push(ldr_offset(21, 0, 0));
    code.push(cmp_immediate(21, 0));
    let no_send = code.branch_if(CONDITION_EQ);
    code.immediate(0, SHARED_TRAMPOLINE);
    code.push(ldr_offset(22, 0, 0));
    code.push(cmp_immediate(22, 0));
    let no_trampoline = code.branch_if(CONDITION_EQ);
    code.push(add_immediate(23, 19, 64));
    code.immediate(24, 0);
    let issue = code.here();
    code.push(orr_register(0, 31, 26));
    code.push(orr_register(1, 31, 27));
    code.push(orr_register(2, 31, 28));
    code.push(blr(21));
    code.push(and_register(0, 0, 29));
    code.push(str_post8(0, 23));
    code.push(add_immediate(24, 24, 1));
    code.push(cmp_register(24, 25));
    let more_sends = code.branch_if(CONDITION_NE);
    code.patch(more_sends, issue)?;
    code.push(add_immediate(23, 19, 64));
    code.immediate(24, 0);
    let complete = code.here();
    code.push(ldr_post8(0, 23));
    code.push(str_offset(0, 19, 40));
    code.push(orr_register(0, 0, 20));
    code.push(str_offset(0, 19, 48));
    code.immediate(1, 0);
    code.immediate(2, 0);
    code.push(blr(22));
    code.push(str_offset(0, 19, 0));
    code.push(str_offset(1, 19, 8));
    code.push(add_immediate(24, 24, 1));
    code.push(cmp_register(24, 25));
    let more_waits = code.branch_if(CONDITION_NE);
    code.patch(more_waits, complete)?;
    code.immediate(3, 1);
    let answered = code.branch();
    code.land(no_send)?;
    code.land(no_trampoline)?;
    code.immediate(3, 0);
    code.land(answered)?;
    code.push(str_offset(3, 19, 16));
    code.push(str_offset(20, 19, 24));
    code.push(str_offset(25, 19, 32));
    let lines = record_lines(u64::try_from(PCIE_RECORD_BYTES).map_err(|_| {
        Error::Invalid("the completion record leaves the address space")
    })?);
    code.publish(11, 12, record, lines);
    code.exit_zero();
    code.bytes(PCIE_COMPLETION_TASK_BYTES)
}

/// Emit a task that calls the firmware `msg_send` entry with one destination
/// and payload.
///
/// `msg_send` returns without a value, so the record's completion marker
/// establishes that the send path runs to completion for the named peer. The
/// record repeats the destination aperture entry, the destination PE and the
/// payload, so the pinned evidence names the peer each send reaches.
///
/// `npu` names the destination aperture entry, the index `npu_vid` carries.
/// [`send_returns_without_waiting`] states which destinations the send returns
/// from.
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
/// payload. `npu` names the destination aperture entry, the index `npu_vid`
/// carries, so a loop that closes inside one card names that card's own entry
/// and the PE a peer of the session drains.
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
        // The runtime stages every task image one megabyte above the firmware
        // base, which is the first byte past shared_field_t, so a task that
        // publishes its own position records exactly this address.
        assert_eq!(SHARED_FIELDS_BYTES, 0x1_5000);
        assert_eq!(TASK_IMAGE_BASE, 0x10_0000);
        assert_eq!(TASK_IMAGE_BASE % 256, 0);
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
            remote_window_probe(
                0x80_0000_0000 + SHARED_AREA,
                None,
                7,
                record + 64,
                record,
            )
            .expect("task"),
            fusion_probe(
                Fusion::new(1, 0, 4).expect("fusion"),
                record + 0x4000,
                record + 0x6000,
                record,
            )
            .expect("task"),
            trampoline_probe(TRAMPOLINE_WAIT_FOR_TUC, record).expect("task"),
            trampoline_dma_probe(7, record + 0x4000, record + 0x6000, record)
                .expect("task"),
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
    fn the_identity_task_publishes_the_two_slots_pert_leaves_zero() {
        let record = 0xc0_10a0_8000;
        let task = shared_field_probe(record).expect("task");
        assert_eq!(task.len(), SHARED_FIELD_TASK_BYTES);
        assert_eq!(
            u32::from_le_bytes(
                task[SHARED_FIELD_HANDLER..SHARED_FIELD_HANDLER + 4]
                    .try_into()
                    .expect("handler")
            ),
            RET,
            "the published handler answers with a return"
        );
        let words: Vec<u32> = task
            .as_chunks::<4>()
            .0
            .iter()
            .map(|bytes| u32::from_le_bytes(*bytes))
            .collect();
        let handler = words
            .iter()
            .enumerate()
            .filter(|(slot, word)| {
                let here = i32::try_from(slot * 4).expect("position");
                let target = i32::try_from(SHARED_FIELD_HANDLER).expect("handler");
                **word == adr(8, target - here)
            })
            .count();
        assert_eq!(handler, 1, "one ADR reaches the published handler");
        let publishes = |register: u32| {
            words
                .windows(5)
                .filter(|window| {
                    window[0] == movz(0, part(SHARED_SELF_REMOTE_BASE, 0), 0)
                        && window[4] == str_offset(register, 0, 0)
                })
                .count()
        };
        assert_eq!(publishes(7), 1, "the base reaches the slot once");
        assert_eq!(publishes(31), 1, "the slot returns to zero once");
        let touches = |address: u64| {
            words
                .windows(5)
                .filter(|window| {
                    window[0] == movz(0, part(address, 0), 0)
                        && window[1] == movk(0, part(address, 1), 1)
                        && window[2] == movk(0, part(address, 2), 2)
                        && window[3] == movk(0, part(address, 3), 3)
                })
                .count()
        };
        assert_eq!(touches(SHARED_PERT_ISR), 2, "publish and restore");
        assert_eq!(touches(SHARED_NPU_VID), 1, "one live identity read");
        assert_eq!(touches(SHARED_PE_ID), 1, "one live identity read");
    }

    #[test]
    fn the_request_task_derives_its_base_from_the_live_identity() {
        let record = 0xc0_10a0_8000;
        let task = slot_mask_probe(0b1110, record + 0x4000, record + 0x6000, record)
            .expect("task");
        let words: Vec<u32> = task[..FUSION_DESCRIPTOR_BASE]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|bytes| u32::from_le_bytes(*bytes))
            .collect();
        assert!(
            !words.contains(&movz(0, part(SHARED_SELF_REMOTE_BASE, 0), 0)),
            "the request derives the base from the live identity"
        );
        assert!(words.contains(&movz(0, part(SHARED_PE_ID, 0), 0)));
        assert!(words.contains(&movz(0, part(SHARED_NPU_VID, 0), 0)));
        assert!(
            words.contains(&madd(21, 27, 25, 26)),
            "the base adds the per-PE entry to the card entry"
        );
        assert!(
            words.contains(&and_register(27, 27, 28)),
            "the PE index folds into its own cluster"
        );
    }

    #[test]
    fn the_completion_task_tags_the_request_it_waits_for() {
        let record = 0xc0_10a0_8000;
        for tag in 0..DMA_COMPLETION_IDS {
            let task =
                trampoline_dma_probe(tag, record + 0x4000, record + 0x6000, record)
                    .expect("task");
            assert_eq!(task.len(), TRAMPOLINE_DMA_TASK_BYTES);
            let words: Vec<u32> = task[..FUSION_DESCRIPTOR_BASE]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|bytes| u32::from_le_bytes(*bytes))
                .collect();
            let operation = TRAMPOLINE_COMPLETE_DMA | tag;
            assert!(
                words.contains(&movz(20, part(operation, 0), 0)),
                "the task carries its trampoline operation"
            );
            let shifted = tag << OPERAND0_TAG_SHIFT;
            assert!(
                words.contains(&movk(2, part(shifted, 2), 2)),
                "the request word carries the tag at bit 40"
            );
            assert!(
                words.contains(&str_offset(1, 23, 0x200)),
                "the tagged word reaches the first DMA_W register"
            );
            let command = u32::from_le_bytes(
                super::super::tuc::dma_write([0, 1, 2, 3]).expect("command"),
            );
            assert!(
                words.contains(&movz(1, part(u64::from(command), 0), 0)),
                "the task pushes the DMA_W command word"
            );
            let source = u64::from_le_bytes(
                task[FUSION_DESCRIPTOR_BASE + 16..FUSION_DESCRIPTOR_BASE + 24]
                    .try_into()
                    .expect("source"),
            );
            assert_eq!(source, record + 0x4000);
        }
        assert!(trampoline_dma_probe(
            DMA_COMPLETION_IDS,
            record + 0x4000,
            record + 0x6000,
            record
        )
        .is_err());
    }

    #[test]
    fn a_send_returns_from_every_entry_but_the_running_card() {
        for entry in 0..NPU_ENTRIES {
            for pe in 0..PES_PER_CHIP {
                assert_eq!(
                    send_returns_without_waiting(0, entry, pe).expect("rule"),
                    entry != 0,
                    "entry {entry} pe {pe}"
                );
                assert_eq!(
                    send_returns_without_waiting(3, entry, pe).expect("rule"),
                    entry != 3,
                    "entry {entry} pe {pe}"
                );
            }
        }
        assert!(send_returns_without_waiting(0, NPU_ENTRIES, 0).is_err());
        assert!(send_returns_without_waiting(0, 0, PES_PER_CHIP).is_err());
        assert!(cards_reach_each_other(0, 1));
        assert!(!cards_reach_each_other(0, 0));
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
        let window = base_raw(Aperture::Core, 2, 5).expect("base") + SHARED_AREA;
        let task = remote_window_probe(window, None, 0xa5, 0xc0_10a0_8040, 0xc0_10a0_8000)
            .expect("task");
        assert_eq!(task.len(), WINDOW_TASK_BYTES);
        let read = |at: usize| {
            u64::from_le_bytes(task[at..at + 8].try_into().expect("descriptor"))
        };
        assert_eq!(read(WINDOW_DESCRIPTOR_BASE + 16), window);
        assert_eq!(read(WINDOW_DESCRIPTOR_BASE + 24), 0xc0_10a0_8040);
        assert_eq!(read(WINDOW_DESCRIPTOR_BASE + 0x100 + 16), window);
        assert_eq!(read(WINDOW_DESCRIPTOR_BASE + 0x100 + 24), 0xc0_10a0_8060);
    }

    #[test]
    fn a_window_task_reads_the_dram_its_entry_aliases() {
        let entry = 5;
        let pe = 3;
        let window = base_raw(Aperture::Data, entry, pe).expect("base") + SHARED_AREA;
        let alias = dram_alias(entry, pe, SHARED_AREA, 1).expect("alias");
        let task =
            remote_window_probe(window, Some(alias), 0xa5, 0xc0_10a0_8040, 0xc0_10a0_8000)
                .expect("task");
        let read = |at: usize| {
            u64::from_le_bytes(task[at..at + 8].try_into().expect("descriptor"))
        };
        assert_eq!(read(WINDOW_DESCRIPTOR_BASE + 16), window);
        assert_eq!(read(WINDOW_DESCRIPTOR_BASE + 0x100 + 16), alias);
        assert_eq!(
            alias,
            DRAM_BASE + REMOTE_ENTRY_SIZE * 4 + REMOTE_ENTRY_SIZE_PER_PE * 3 + SHARED_AREA
        );
    }

    #[test]
    fn the_completion_task_records_its_push_in_the_shared_mirror() {
        let record = 0xc0_10a0_8000;
        for tag in 0..DMA_COMPLETION_IDS {
            let task =
                trampoline_dma_probe(tag, record + 0x4000, record + 0x6000, record)
                    .expect("task");
            let words: Vec<u32> = task[..FUSION_DESCRIPTOR_BASE]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|bytes| u32::from_le_bytes(*bytes))
                .collect();
            assert!(
                words.contains(&movz(6, part(1 << tag, 0), 0)),
                "the task sets the usage bit of its identifier"
            );
            assert!(
                words.contains(&str_byte(22, 7)),
                "the task writes its identifier into the queue ring"
            );
            assert!(
                words.contains(&orr_register(25, 31, 5)),
                "the task keeps the usage mask it reads"
            );
            assert!(
                words.contains(&orr_register(26, 31, 5)),
                "the task keeps the queue tail it reads"
            );
            assert!(
                words.contains(&str_offset(25, 19, 48)),
                "the record carries the usage mask the push reads"
            );
            assert!(
                words.contains(&str_offset(26, 19, 56)),
                "the record carries the queue tail the push reads"
            );
            let push = record_dma_push(0, 0, tag).expect("push");
            assert_eq!(push.usage, 1 << tag);
            assert_eq!(push.slot, SHARED_DMA_QUEUE);
            assert_eq!(push.tail, 1);
        }
    }

    #[test]
    fn the_data_aperture_splits_windows_from_the_dram_partition() {
        for npus in 1..=NPU_ENTRIES {
            for entry in 0..NPU_ENTRIES {
                let role = data_entry_role(entry, npus).expect("role");
                assert_eq!(
                    role,
                    if entry < npus {
                        EntryRole::Window
                    } else {
                        EntryRole::Dram
                    }
                );
                if role == EntryRole::Dram {
                    let card = dram_entry_card(entry, npus).expect("card");
                    let opens = dram_entry_index(card, npus).expect("opens");
                    assert!(opens <= entry, "a card opens at or below its entry");
                    assert!(
                        card + 1 == npus
                            || dram_entry_index(card + 1, npus).expect("next")
                                > entry,
                        "the next card opens above this entry"
                    );
                    assert_eq!(
                        dram_alias(entry, 0, 0, npus).expect("alias"),
                        DRAM_BASE + REMOTE_ENTRY_SIZE * (entry - opens)
                    );
                } else {
                    assert!(dram_alias(entry, 0, 0, npus).is_err());
                    assert!(dram_entry_card(entry, npus).is_err());
                }
            }
            assert_eq!(
                base_raw_dram(0, npus).expect("dram base"),
                REMOTE_PE_DATA_BASE + REMOTE_ENTRY_SIZE * npus
            );
        }
    }

    #[test]
    fn a_receive_waits_only_for_a_peer_other_than_the_running_pe() {
        assert!(!receive_waits_for_peer(0, 0).expect("rule"));
        assert!(receive_waits_for_peer(0, 1).expect("rule"));
        assert!(receive_waits_for_peer(8, 0).expect("rule"));
        assert!(receive_waits_for_peer(127, 0).expect("rule"));
        assert!(receive_waits_for_peer(128, 0).is_err());
    }
}
