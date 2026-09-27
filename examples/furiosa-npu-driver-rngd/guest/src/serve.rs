//! Serving a model: discovery, element spans, firmware and windows.
//!
//! `furiosa-llm serve furiosa-ai/gpt-oss-120b` asks for thirty-two
//! processing elements, which four cards of eight elements supply. The path
//! from four PCI functions to one tensor-parallel span is: register each
//! bound function, claim a span of elements across the cards, stage the
//! element firmware, program the mapping window, form the peer group that
//! lets each card address the other three, and carry every transfer over the
//! channels the transfer module owns.
//!
//! The order is the vendor's order, and the record fixes it. A firmware
//! image is staged while the elements it serves are free, the mapping window
//! is programmed next, and the exclusive claim comes last, because the claim
//! is what boots an element from the image already recorded for it.
//!
//! Two fields the vendor names `pe_ids` are masks, not counts. The firmware
//! descriptor's field is scanned with `find_first_bit` over `NPU_PE_NUM`, and
//! the window descriptor's field is scanned with `for_each_set_bit` over the
//! function's element count, so a value of one names element zero and eight
//! elements are named by `0xff`. This module carries them as masks
//! throughout.
//!
//! Every function here answers a refusal as a value. No path ends in a
//! panic, and the kernel boundary carries each refusal as a negative code.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::{Unserved, transfer};

/// Processing elements one RNGD function carries, from `NPU_PE_NUM`.
pub const ELEMENTS: usize = 8;

/// Card slots this driver tracks, from the sixteen entries the remote data
/// aperture holds.
pub const CARDS: usize = 16;

/// Peers one group carries besides the local card, from
/// `MAX_NPU_IN_GROUP`.
pub const PEERS: usize = 8;

/// Device address the element-visible memory aperture opens at, from
/// `NPU_DRAM_INWARD_ADDR`.
pub const DRAM_BASE: u64 = 0x00c0_0000_0000;

/// Bytes the aperture spans, from `NPU_DRAM_SIZE`.
pub const DRAM_SIZE: u64 = 48 << 30;

/// Bytes the firmware reservation holds at the foot of the aperture, from
/// `NPU_FW_SIZE`.
pub const FIRMWARE_RESERVATION: u64 = 512 << 20;

/// Device address the mapping window opens at, which is the first byte past
/// the firmware reservation.
pub const WINDOW_BASE: u64 = DRAM_BASE + FIRMWARE_RESERVATION;

/// Bytes the mapping window spans, which is the aperture less the firmware
/// reservation. The window therefore ends exactly at the top of the
/// aperture.
pub const WINDOW_SIZE: u64 = DRAM_SIZE - FIRMWARE_RESERVATION;

/// The window kind this driver programs.
pub const WINDOW_KIND: u8 = 0;

/// Alignment the window descriptor demands of its base and its size.
pub const WINDOW_ALIGNMENT: u64 = 4096;

/// Bits the window descriptor carries for its base and for its size, so a
/// window above one tebibyte cannot be expressed.
pub const WINDOW_FIELD_BITS: u32 = 40;

/// Bytes a device address adds to reach its transfer address, which is the
/// offset the physical function's memory window carries.
pub const DISPLACEMENT: u64 = 256 << 20;

/// The peer bar that carries the submission rings.
pub const PEER_QUEUE_BAR: u8 = 2;

/// Bytes of a peer's submission-ring bar a group maps, from the `SZ_4G`
/// argument of the peer mapping.
pub const PEER_QUEUE_SIZE: u64 = 4 << 30;

/// The peer bar that carries device memory.
pub const PEER_MEMORY_BAR: u8 = 4;

/// Offset of a peer's mapped memory inside its bar, which the physical
/// function's `NPU_DRAM_BASE` fixes.
pub const PEER_MEMORY_OFFSET: u64 = DISPLACEMENT;

/// Bytes of a peer's memory bar a group maps.
pub const PEER_MEMORY_SIZE: u64 = DRAM_SIZE - FIRMWARE_RESERVATION;

/// The code the kernel boundary carries for a request another process
/// already answers. It is `-EBUSY`.
pub const BUSY: i32 = -16;

/// The code the kernel boundary carries for a request outside the contract.
/// It is `-EINVAL`.
pub const INVALID: i32 = -22;

/// Why one serve request answers no value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The request names something the contract does not carry.
    Invalid(&'static str),
    /// Another process holds an element this request needs. The value is the
    /// number of elements free when the request was refused.
    Busy(usize),
    /// A contract this module reaches through the transfer module is not
    /// served yet. The value names that contract.
    Unserved(Unserved),
}

impl Refusal {
    /// The code the kernel boundary carries for this refusal.
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::Invalid(_) => INVALID,
            Self::Busy(_) => BUSY,
            Self::Unserved(_) => crate::REFUSED,
        }
    }
}

/// The answer shape every serve operation carries.
pub type Served<T> = Result<T, Refusal>;

/// One card a span reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    /// The instance index, matching `npu{N}`.
    pub chip: u32,
    /// The number of processing elements the card carries.
    pub elements: usize,
}

/// One mapping window a card programs.
///
/// The field the vendor descriptor names `pe_ids` is a mask over the card's
/// elements, so one window request serves every element the mask names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// The window kind the management descriptor carries.
    pub kind: u8,
    /// The elements the window serves, one bit each.
    pub pe_ids: u8,
    /// The device address the window starts at.
    pub base: u64,
    /// The byte count the window spans.
    pub size: u64,
}

impl Window {
    /// Reports whether the window satisfies every check the management
    /// descriptor applies.
    ///
    /// The base and the size are aligned to four kibibytes, both fit the
    /// forty bits the descriptor carries, the mask names at least one
    /// element, and the window lies inside the memory aperture above the
    /// firmware reservation.
    #[must_use]
    pub const fn admissible(self) -> bool {
        let limit = 1_u64 << WINDOW_FIELD_BITS;
        let Some(end) = self.base.checked_add(self.size) else {
            return false;
        };
        self.pe_ids != 0
            && self.size != 0
            && self.base % WINDOW_ALIGNMENT == 0
            && self.size % WINDOW_ALIGNMENT == 0
            && self.base < limit
            && self.size < limit
            && self.base >= WINDOW_BASE
            && end <= DRAM_BASE + DRAM_SIZE
    }
}

/// One group of elements a claim opens as a single node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    /// The card the group belongs to.
    pub chip: u32,
    /// The lowest element the group covers.
    pub lead: usize,
    /// The number of elements the group covers.
    pub count: usize,
}

impl Group {
    /// The element mask the group covers.
    #[must_use]
    pub const fn mask(self) -> u32 {
        if self.count == 0 || self.count >= 32 || self.lead >= 32 {
            return 0;
        }
        ((1_u32 << self.count) - 1) << self.lead
    }

    /// Reports whether the ring side admits the shape: a count of one, two
    /// or four, a lead that is a multiple of the count, and a group that
    /// ends inside the card.
    #[must_use]
    pub const fn aligned(self) -> bool {
        matches!(self.count, 1 | 2 | 4)
            && self.lead < ELEMENTS
            && self.lead % self.count == 0
            && self.count <= ELEMENTS - self.lead
    }

    /// Reports whether the vendor's default node set carries a node for the
    /// shape. The observed set is `pe0` through `pe7`, `pe0-1` and `pe0-3`,
    /// so a fused group of the default set always leads at element zero.
    #[must_use]
    pub const fn default_node(self) -> bool {
        self.aligned() && (self.count == 1 || self.lead == 0)
    }

    /// Writes the node name this group opens and answers its byte count.
    ///
    /// A single element is `pe{lead}` and a fused group is
    /// `pe{lead}-{lead + count - 1}`, which spells the observed `pe0-1` and
    /// `pe0-3`.
    pub fn node_name(self, buffer: &mut [u8]) -> Served<usize> {
        if !self.aligned() {
            return Err(Refusal::Invalid("element group is not aligned"));
        }
        let last = self.lead + self.count - 1;
        let mut written = 0;
        for byte in [b'p', b'e', digit(self.lead)?] {
            written = put(buffer, written, byte)?;
        }
        if self.count > 1 {
            for byte in [b'-', digit(last)?] {
                written = put(buffer, written, byte)?;
            }
        }
        Ok(written)
    }
}

/// What a claim holds once it is granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    /// The cards the span reaches.
    pub cards: usize,
    /// The groups the span opens, which is the number of nodes a caller
    /// opens to hold it.
    pub groups: usize,
    /// The elements the span holds.
    pub elements: usize,
}

/// The firmware image one element boots from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Staged {
    /// The device address the image occupies.
    pub address: u64,
    /// The byte count the image occupies.
    pub size: usize,
}

/// One region of a peer's bar a group maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    /// The bar the region belongs to.
    pub bar: u8,
    /// The offset inside that bar.
    pub offset: u64,
    /// The byte count the region spans.
    pub size: u64,
}

/// One peer of a group, with the two regions the group maps for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The peer's instance index.
    pub chip: u32,
    /// The index the group sorting assigns the peer.
    pub vid: usize,
    /// The peer's submission-ring region.
    pub queue: Region,
    /// The peer's device-memory region.
    pub memory: Region,
}

/// One card's live state.
struct Slot {
    elements: AtomicU32,
    held: AtomicU32,
    holder: [AtomicU32; ELEMENTS],
    firmware: [AtomicU64; ELEMENTS],
    firmware_size: [AtomicU32; ELEMENTS],
    region_base: AtomicU64,
    region_size: AtomicU64,
    window_base: AtomicU64,
    window_size: AtomicU64,
    window_mask: AtomicU32,
    window_kind: AtomicU32,
    peers: AtomicU32,
    peer_chip: [AtomicU32; PEERS],
    peer_vid: [AtomicU32; PEERS],
    local_vid: AtomicU32,
}

impl Slot {
    const fn new() -> Self {
        Self {
            elements: AtomicU32::new(0),
            held: AtomicU32::new(0),
            holder: [const { AtomicU32::new(0) }; ELEMENTS],
            firmware: [const { AtomicU64::new(0) }; ELEMENTS],
            firmware_size: [const { AtomicU32::new(0) }; ELEMENTS],
            region_base: AtomicU64::new(0),
            region_size: AtomicU64::new(0),
            window_base: AtomicU64::new(0),
            window_size: AtomicU64::new(0),
            window_mask: AtomicU32::new(0),
            window_kind: AtomicU32::new(0),
            peers: AtomicU32::new(0),
            peer_chip: [const { AtomicU32::new(0) }; PEERS],
            peer_vid: [const { AtomicU32::new(0) }; PEERS],
            local_vid: AtomicU32::new(0),
        }
    }
}

/// The card table. A slot with zero elements carries no registered card, and
/// a holder of zero carries no holding process, because the kernel gives
/// process zero to the idle task and the idle task claims nothing.
static SLOTS: [Slot; CARDS] = [const { Slot::new() }; CARDS];

/// The memory order every access here uses, so a reader of one field never
/// observes it ahead of the field that published it.
const ORDER: Ordering = Ordering::SeqCst;

fn put(buffer: &mut [u8], at: usize, byte: u8) -> Served<usize> {
    let Some(slot) = buffer.get_mut(at) else {
        return Err(Refusal::Invalid("node name leaves its buffer"));
    };
    *slot = byte;
    Ok(at + 1)
}

fn digit(value: usize) -> Served<u8> {
    if value > 9 {
        return Err(Refusal::Invalid("element index needs two digits"));
    }
    let Ok(value) = u8::try_from(value) else {
        return Err(Refusal::Invalid("element index leaves one byte"));
    };
    Ok(b'0' + value)
}

fn index(chip: u32) -> Served<usize> {
    let Ok(index) = usize::try_from(chip) else {
        return Err(Refusal::Invalid("chip index leaves the card table"));
    };
    if index >= CARDS {
        return Err(Refusal::Invalid("chip index leaves the card table"));
    }
    Ok(index)
}

fn slot(chip: u32) -> Served<&'static Slot> {
    Ok(&SLOTS[index(chip)?])
}

fn element_count(slot: &Slot) -> Served<usize> {
    let count = slot.elements.load(ORDER);
    if count == 0 {
        return Err(Refusal::Invalid("card is not registered"));
    }
    let Ok(count) = usize::try_from(count) else {
        return Err(Refusal::Invalid("card carries too many elements"));
    };
    // The count bounds every index into a slot's per-element arrays, so a
    // count wider than those arrays is refused here rather than carried to
    // an index that would leave them.
    if count > ELEMENTS {
        return Err(Refusal::Invalid("card carries too many elements"));
    }
    Ok(count)
}

fn mask_of(elements: usize) -> u32 {
    if elements >= 32 {
        u32::MAX
    } else {
        (1_u32 << elements) - 1
    }
}

/// The number of cards registered.
pub fn cards() -> Served<usize> {
    Ok(SLOTS
        .iter()
        .filter(|slot| slot.elements.load(ORDER) != 0)
        .count())
}

/// One registered card by index, counting from zero in chip order.
pub fn card(position: usize) -> Served<Card> {
    let mut seen = 0;
    for (index, slot) in SLOTS.iter().enumerate() {
        let elements = slot.elements.load(ORDER);
        if elements == 0 {
            continue;
        }
        if seen == position {
            let Ok(chip) = u32::try_from(index) else {
                return Err(Refusal::Invalid("chip index leaves its width"));
            };
            let Ok(elements) = usize::try_from(elements) else {
                return Err(Refusal::Invalid("card carries too many elements"));
            };
            return Ok(Card { chip, elements });
        }
        seen += 1;
    }
    Err(Refusal::Invalid("card position leaves the card table"))
}

/// Registers one bound function and answers the cards registered after it.
///
/// The kernel half calls this once per probed function, so discovery is the
/// probe order and no path here reads a file system.
pub fn register(chip: u32, elements: usize) -> Served<usize> {
    let slot = slot(chip)?;
    if elements == 0 || elements > ELEMENTS {
        return Err(Refusal::Invalid("card element count leaves its card"));
    }
    let Ok(elements) = u32::try_from(elements) else {
        return Err(Refusal::Invalid("card element count leaves its width"));
    };
    slot.elements.store(elements, ORDER);
    cards()
}

/// Forgets one card and answers the elements a process still held.
///
/// A nonzero answer reports that the function left while a process held its
/// elements, which a caller reads as a removal under load.
pub fn forget(chip: u32) -> Served<usize> {
    let slot = slot(chip)?;
    let mut held = 0;
    for element in 0..ELEMENTS {
        if slot.holder[element].swap(0, ORDER) != 0 {
            held += 1;
        }
        slot.firmware[element].store(0, ORDER);
        slot.firmware_size[element].store(0, ORDER);
    }
    slot.held.store(0, ORDER);
    slot.elements.store(0, ORDER);
    slot.window_base.store(0, ORDER);
    slot.window_size.store(0, ORDER);
    slot.window_mask.store(0, ORDER);
    slot.window_kind.store(0, ORDER);
    slot.region_base.store(0, ORDER);
    slot.region_size.store(0, ORDER);
    slot.peers.store(0, ORDER);
    slot.local_vid.store(0, ORDER);
    Ok(held)
}

/// The elements one card holds free.
pub fn free(chip: u32) -> Served<u32> {
    let slot = slot(chip)?;
    let elements = element_count(slot)?;
    Ok(mask_of(elements) & !slot.held.load(ORDER))
}

/// The next group a claim takes from one card, given the elements free there
/// and the elements still wanted.
///
/// The rule takes the largest node the vendor's default set carries: the
/// four-element node when four are wanted and elements zero through three
/// are free, then the two-element node, then the lowest free element on its
/// own. A card of eight free elements therefore answers five groups, because
/// the default set carries no node above element three.
#[must_use]
pub fn next_group(chip: u32, free: u32, wanted: usize) -> Option<Group> {
    if wanted == 0 || free == 0 {
        return None;
    }
    for count in [4_usize, 2] {
        let group = Group {
            chip,
            lead: 0,
            count,
        };
        if wanted >= count && free & group.mask() == group.mask() {
            return Some(group);
        }
    }
    for lead in 0..ELEMENTS {
        let group = Group {
            chip,
            lead,
            count: 1,
        };
        if free & group.mask() != 0 {
            return Some(group);
        }
    }
    None
}

/// Claims a span of elements across the cards a caller names.
///
/// The caller names the cards it wants reached and the elements it needs.
/// The claim is all or nothing: a span that cannot be completed takes
/// nothing and answers [`Refusal::Busy`] with the elements free across those
/// cards at the moment of refusal. A second caller therefore sees either a
/// span of its own on the elements the first left, or a refusal naming how
/// many remain.
pub fn claim_span(
    chips: &[u32],
    elements: usize,
    process: u32,
) -> Served<Span> {
    if process == 0 {
        return Err(Refusal::Invalid("a claim needs a holding process"));
    }
    if elements == 0 {
        return Err(Refusal::Invalid("a claim needs at least one element"));
    }
    if chips.len() > CARDS {
        return Err(Refusal::Invalid("a claim names too many cards"));
    }
    for (position, chip) in chips.iter().enumerate() {
        element_count(slot(*chip)?)?;
        let earlier = chips.get(..position).unwrap_or(&[]);
        if earlier.contains(chip) {
            return Err(Refusal::Invalid("a claim names one card twice"));
        }
    }

    let mut taken = [0_u32; CARDS];
    let mut wanted = elements;
    let mut groups = 0;
    let mut reached = 0;
    for (position, chip) in chips.iter().enumerate() {
        if wanted == 0 {
            break;
        }
        let slot = slot(*chip)?;
        let card = mask_of(element_count(slot)?);
        let mut mine = 0;
        while wanted > 0 {
            let held = slot.held.load(ORDER);
            let Some(group) = next_group(*chip, card & !held, wanted) else {
                break;
            };
            let mask = group.mask();
            if slot
                .held
                .compare_exchange(held, held | mask, ORDER, ORDER)
                .is_err()
            {
                continue;
            }
            mine |= mask;
            wanted -= group.count;
            groups += 1;
        }
        let Some(row) = taken.get_mut(position) else {
            return Err(Refusal::Invalid("a claim names too many cards"));
        };
        *row = mine;
        if mine != 0 {
            reached += 1;
        }
    }

    if wanted > 0 {
        let mut left = 0;
        for (position, chip) in chips.iter().enumerate() {
            let slot = slot(*chip)?;
            let mine = taken.get(position).copied().unwrap_or(0);
            slot.held.fetch_and(!mine, ORDER);
            left += usize::try_from(free(*chip)?.count_ones()).unwrap_or(0);
        }
        return Err(Refusal::Busy(left));
    }

    for (position, chip) in chips.iter().enumerate() {
        let slot = slot(*chip)?;
        let mine = taken.get(position).copied().unwrap_or(0);
        for (element, holder) in slot.holder.iter().enumerate() {
            if mine & (1_u32 << element) != 0 {
                holder.store(process, ORDER);
            }
        }
    }
    Ok(Span {
        cards: reached,
        groups,
        elements,
    })
}

/// Releases every element one process holds and answers how many it held.
///
/// The kernel half calls this from the release handler of the node the
/// process opened, so a process that dies holding elements frees them.
pub fn release_span(process: u32) -> Served<usize> {
    if process == 0 {
        return Err(Refusal::Invalid("a release needs a holding process"));
    }
    let mut released = 0;
    for slot in &SLOTS {
        let mut mask = 0;
        for element in 0..ELEMENTS {
            if slot.holder[element]
                .compare_exchange(process, 0, ORDER, ORDER)
                .is_ok()
            {
                mask |= 1_u32 << element;
                released += 1;
            }
        }
        if mask != 0 {
            slot.held.fetch_and(!mask, ORDER);
        }
    }
    Ok(released)
}

/// The elements one process holds on one card.
pub fn span_mask(chip: u32, process: u32) -> Served<u32> {
    if process == 0 {
        return Err(Refusal::Invalid("a span needs a holding process"));
    }
    let slot = slot(chip)?;
    let elements = element_count(slot)?;
    let mut mask = 0;
    for (element, holder) in slot.holder.iter().take(elements).enumerate() {
        if holder.load(ORDER) == process {
            mask |= 1_u32 << element;
        }
    }
    Ok(mask)
}

/// The number of groups one process holds on one card.
pub fn span_groups(chip: u32, process: u32) -> Served<usize> {
    let mut mask = span_mask(chip, process)?;
    let mut groups = 0;
    while let Some(group) = next_group(chip, mask, ELEMENTS) {
        mask &= !group.mask();
        groups += 1;
    }
    Ok(groups)
}

/// One group of the span a process holds on one card.
///
/// The groups answer in the order the claim opened them, because the same
/// rule reads the mask back.
pub fn span_group(chip: u32, process: u32, position: usize) -> Served<Group> {
    let mut mask = span_mask(chip, process)?;
    let mut seen = 0;
    while let Some(group) = next_group(chip, mask, ELEMENTS) {
        if seen == position {
            return Ok(group);
        }
        mask &= !group.mask();
        seen += 1;
    }
    Err(Refusal::Invalid("group position leaves the span"))
}

/// Records the firmware region one card publishes.
///
/// The management shared-memory information answers a base and a size for
/// the element firmware. This driver divides that region evenly among the
/// card's elements and stages one image per slot, which is the one division
/// that uses the whole region and matches a descriptor scanned with
/// `find_first_bit`. The division is this driver's choice; the record fixes
/// the region, not its interior.
pub fn firmware_region(chip: u32, base: u64, size: u64) -> Served<()> {
    let slot = slot(chip)?;
    let elements = element_count(slot)?;
    let Ok(elements) = u64::try_from(elements) else {
        return Err(Refusal::Invalid("card carries too many elements"));
    };
    if base == 0 || size == 0 || size % elements != 0 {
        return Err(Refusal::Invalid("firmware region is not divisible"));
    }
    if base.checked_add(size).is_none() {
        return Err(Refusal::Invalid(
            "firmware region leaves the address space",
        ));
    }
    slot.region_base.store(base, ORDER);
    slot.region_size.store(size, ORDER);
    Ok(())
}

/// The address one firmware staging request writes to.
///
/// The lowest element the mask names selects the slot, and every element the
/// mask names then boots from that one address.
pub fn staging_address(chip: u32, pe_ids: u32) -> Served<u64> {
    let slot = slot(chip)?;
    let elements = element_count(slot)?;
    let base = slot.region_base.load(ORDER);
    let size = slot.region_size.load(ORDER);
    if base == 0 || size == 0 {
        return Err(Refusal::Invalid("firmware region is unknown"));
    }
    let first = lowest(pe_ids, elements)?;
    let Ok(elements) = u64::try_from(elements) else {
        return Err(Refusal::Invalid("card carries too many elements"));
    };
    let Ok(first) = u64::try_from(first) else {
        return Err(Refusal::Invalid("element index leaves its width"));
    };
    Ok(base + (size / elements) * first)
}

fn lowest(pe_ids: u32, elements: usize) -> Served<usize> {
    if pe_ids == 0 || pe_ids & !mask_of(elements) != 0 {
        return Err(Refusal::Invalid("element mask leaves its card"));
    }
    let Ok(first) = usize::try_from(pe_ids.trailing_zeros()) else {
        return Err(Refusal::Invalid("element index leaves its width"));
    };
    Ok(first)
}

/// Stages one firmware image for the elements a mask names.
///
/// The image is refused while any element the mask names is held, because
/// an element boots from the image recorded for it when it is claimed, and
/// rewriting that record under a running element would change what it ran.
/// A served request answers the bytes staged.
pub fn stage_firmware(chip: u32, pe_ids: u32, image: &[u8]) -> Served<usize> {
    let slot = slot(chip)?;
    let elements = element_count(slot)?;
    lowest(pe_ids, elements)?;
    let address = staging_address(chip, pe_ids)?;
    let region = slot.region_size.load(ORDER);
    let Ok(count) = u64::try_from(elements) else {
        return Err(Refusal::Invalid("card carries too many elements"));
    };
    let Ok(length) = u64::try_from(image.len()) else {
        return Err(Refusal::Invalid("firmware image leaves its width"));
    };
    if image.is_empty() || length > region / count {
        return Err(Refusal::Invalid("firmware image leaves its slot"));
    }
    if slot.held.load(ORDER) & pe_ids != 0 {
        return Err(Refusal::Busy(pe_ids.count_ones().try_into().unwrap_or(0)));
    }
    let Ok(size) = u32::try_from(image.len()) else {
        return Err(Refusal::Invalid("firmware image leaves its width"));
    };
    let staged = slot
        .firmware
        .iter()
        .zip(slot.firmware_size.iter())
        .take(elements);
    for (element, (image_address, image_size)) in staged.enumerate() {
        if pe_ids & (1_u32 << element) != 0 {
            image_address.store(address, ORDER);
            image_size.store(size, ORDER);
        }
    }
    Ok(image.len())
}

/// The image one element boots from when it is claimed.
pub fn staged(chip: u32, element: usize) -> Served<Staged> {
    let slot = slot(chip)?;
    let elements = element_count(slot)?;
    if element >= elements {
        return Err(Refusal::Invalid("element index leaves its card"));
    }
    let (Some(image_address), Some(image_size)) =
        (slot.firmware.get(element), slot.firmware_size.get(element))
    else {
        return Err(Refusal::Invalid("element index leaves its card"));
    };
    let address = image_address.load(ORDER);
    let size = image_size.load(ORDER);
    if address == 0 || size == 0 {
        return Err(Refusal::Invalid("element carries no staged firmware"));
    }
    let Ok(size) = usize::try_from(size) else {
        return Err(Refusal::Invalid("firmware image leaves its width"));
    };
    Ok(Staged { address, size })
}

/// The mapping window one card programs for the elements a mask names.
///
/// Every element the mask names reaches the same window, which opens above
/// the firmware reservation and ends at the top of the memory aperture. The
/// record carries one base and one size per request and no interior
/// division, so a mask of eight elements carries the same geometry as a mask
/// of one.
pub fn window(chip: u32, pe_ids: u32) -> Served<Window> {
    let slot = slot(chip)?;
    let elements = element_count(slot)?;
    lowest(pe_ids, elements)?;
    let Ok(pe_ids) = u8::try_from(pe_ids) else {
        return Err(Refusal::Invalid("element mask leaves one byte"));
    };
    let window = Window {
        kind: WINDOW_KIND,
        pe_ids,
        base: WINDOW_BASE,
        size: WINDOW_SIZE,
    };
    if !window.admissible() {
        return Err(Refusal::Invalid("window leaves the memory aperture"));
    }
    Ok(window)
}

/// Programs one mapping window on one card.
pub fn program_window(chip: u32, window: Window) -> Served<()> {
    let slot = slot(chip)?;
    let elements = element_count(slot)?;
    lowest(u32::from(window.pe_ids), elements)?;
    if !window.admissible() {
        return Err(Refusal::Invalid("window leaves the memory aperture"));
    }
    slot.window_kind.store(u32::from(window.kind), ORDER);
    slot.window_mask.store(u32::from(window.pe_ids), ORDER);
    slot.window_base.store(window.base, ORDER);
    slot.window_size.store(window.size, ORDER);
    Ok(())
}

/// The window one card carries, once it is programmed.
pub fn programmed(chip: u32) -> Served<Window> {
    let slot = slot(chip)?;
    element_count(slot)?;
    let base = slot.window_base.load(ORDER);
    let size = slot.window_size.load(ORDER);
    let mask = slot.window_mask.load(ORDER);
    if base == 0 || size == 0 || mask == 0 {
        return Err(Refusal::Invalid("card carries no programmed window"));
    }
    let Ok(pe_ids) = u8::try_from(mask) else {
        return Err(Refusal::Invalid("element mask leaves one byte"));
    };
    let Ok(kind) = u8::try_from(slot.window_kind.load(ORDER)) else {
        return Err(Refusal::Invalid("window kind leaves one byte"));
    };
    Ok(Window {
        kind,
        pe_ids,
        base,
        size,
    })
}

/// The transfer address of one device address inside the mapping window.
///
/// The physical function's window carries a fixed offset, so the two
/// namespaces name the same memory through different bases. An address that
/// leaves the programmed window is refused rather than translated.
pub fn transfer_address(address: u64) -> Served<u64> {
    let Some(moved) = address.checked_add(DISPLACEMENT) else {
        return Err(Refusal::Invalid("address leaves the address space"));
    };
    if moved < WINDOW_BASE || moved >= WINDOW_BASE + WINDOW_SIZE {
        return Err(Refusal::Invalid("address leaves the mapping window"));
    }
    Ok(moved)
}

/// Forms the peer group that lets one card address the others.
///
/// The group sorts the local card together with its peers and gives each a
/// place in that order, then maps two regions of every peer: its
/// submission-ring bar from its first byte, and its memory bar from the
/// offset the physical function carries. A served request answers the peers
/// the group reached.
pub fn form_group(chip: u32, peers: &[u32]) -> Served<usize> {
    let local = slot(chip)?;
    element_count(local)?;
    if peers.len() > PEERS {
        return Err(Refusal::Invalid("a group names too many peers"));
    }
    for (position, peer) in peers.iter().enumerate() {
        if *peer == chip {
            return Err(Refusal::Invalid("a group names its own card"));
        }
        let earlier = peers.get(..position).unwrap_or(&[]);
        if earlier.contains(peer) {
            return Err(Refusal::Invalid("a group names one peer twice"));
        }
        element_count(slot(*peer)?)?;
    }

    let mut order = [0_u32; PEERS + 1];
    let Some(first) = order.first_mut() else {
        return Err(Refusal::Invalid("a group carries no place for its card"));
    };
    *first = chip;
    for (place, peer) in order.iter_mut().skip(1).zip(peers.iter()) {
        *place = *peer;
    }
    let members = peers.len() + 1;
    let Some(group) = order.get_mut(..members) else {
        return Err(Refusal::Invalid("a group names too many peers"));
    };
    sort(group);

    let Some(group) = order.get(..members) else {
        return Err(Refusal::Invalid("a group names too many peers"));
    };
    let rows = local.peer_chip.iter().zip(local.peer_vid.iter());
    for ((chip_row, vid_row), peer) in rows.zip(peers.iter()) {
        chip_row.store(*peer, ORDER);
        let Ok(vid) = u32::try_from(rank(group, *peer)?) else {
            return Err(Refusal::Invalid("peer place leaves its width"));
        };
        vid_row.store(vid, ORDER);
    }
    let Ok(place) = u32::try_from(rank(group, chip)?) else {
        return Err(Refusal::Invalid("peer place leaves its width"));
    };
    local.local_vid.store(place, ORDER);
    let Ok(count) = u32::try_from(peers.len()) else {
        return Err(Refusal::Invalid("peer count leaves its width"));
    };
    local.peers.store(count, ORDER);
    Ok(peers.len())
}

fn sort(values: &mut [u32]) {
    for position in 1..values.len() {
        let mut at = position;
        while at > 0 && values[at - 1] > values[at] {
            values.swap(at - 1, at);
            at -= 1;
        }
    }
}

fn rank(order: &[u32], value: u32) -> Served<usize> {
    match order.iter().position(|member| *member == value) {
        Some(place) => Ok(place),
        None => Err(Refusal::Invalid("card is not a member of its group")),
    }
}

/// The cards one group carries, which is its peers and the local card.
pub fn group_members(chip: u32) -> Served<usize> {
    let slot = slot(chip)?;
    element_count(slot)?;
    let peers = slot.peers.load(ORDER);
    if peers == 0 {
        return Err(Refusal::Invalid("card carries no peer group"));
    }
    let Ok(peers) = usize::try_from(peers) else {
        return Err(Refusal::Invalid("peer count leaves its width"));
    };
    // The count bounds every index into a slot's per-peer arrays, so a count
    // wider than those arrays is refused here rather than carried to an
    // index that would leave them.
    if peers > PEERS {
        return Err(Refusal::Invalid("card carries too many peers"));
    }
    Ok(peers + 1)
}

/// The place the group sorting gives the local card.
pub fn local_place(chip: u32) -> Served<usize> {
    let slot = slot(chip)?;
    group_members(chip)?;
    let Ok(place) = usize::try_from(slot.local_vid.load(ORDER)) else {
        return Err(Refusal::Invalid("peer place leaves its width"));
    };
    Ok(place)
}

/// One peer of a card's group, with the regions the group maps for it.
pub fn peer(chip: u32, position: usize) -> Served<Peer> {
    let slot = slot(chip)?;
    let members = group_members(chip)?;
    if position + 1 >= members {
        return Err(Refusal::Invalid("peer position leaves the group"));
    }
    let (Some(vid_row), Some(chip_row)) =
        (slot.peer_vid.get(position), slot.peer_chip.get(position))
    else {
        return Err(Refusal::Invalid("peer position leaves the group"));
    };
    let Ok(vid) = usize::try_from(vid_row.load(ORDER)) else {
        return Err(Refusal::Invalid("peer place leaves its width"));
    };
    Ok(Peer {
        chip: chip_row.load(ORDER),
        vid,
        queue: Region {
            bar: PEER_QUEUE_BAR,
            offset: 0,
            size: PEER_QUEUE_SIZE,
        },
        memory: Region {
            bar: PEER_MEMORY_BAR,
            offset: PEER_MEMORY_OFFSET,
            size: PEER_MEMORY_SIZE,
        },
    })
}

/// The channel one group of a span submits over.
///
/// A span spreads its groups over the channels the bridge carries, so a
/// four-card span of twenty groups keeps every channel busy. The vendor's
/// own rule for assigning a channel to a transfer is not recorded, so this
/// is the rule this driver states and keeps.
pub fn channel(position: usize, channels: usize) -> Served<usize> {
    if channels == 0 {
        return Err(Refusal::Invalid("the bridge carries no channel"));
    }
    Ok(position % channels)
}

/// Submits one transfer for one group of a span and answers the descriptor
/// bytes written.
///
/// `device` is an address inside the mapping window, which this call
/// translates to its transfer address before the transfer module describes
/// it. Every channel operation belongs to the transfer module and this call
/// performs none of them itself.
pub fn submit(
    chip: u32,
    process: u32,
    position: usize,
    direction: transfer::Direction,
    host: u64,
    device: u64,
    length: u32,
    descriptor: &mut [u8],
) -> Served<usize> {
    span_group(chip, process, position)?;
    if length == 0 {
        return Err(Refusal::Invalid("a transfer carries at least one byte"));
    }
    let Some(end) = device.checked_add(u64::from(length) - 1) else {
        return Err(Refusal::Invalid("transfer leaves the address space"));
    };
    let start = transfer_address(device)?;
    transfer_address(end)?;
    let channel = channel(position, carried(transfer::channels())?)?;
    let written = carried(transfer::describe(
        transfer::Transfer {
            channel,
            direction,
            host,
            device: start,
            length,
            next: 0,
        },
        descriptor,
    ))?;
    carried(transfer::submit(channel, 1))?;
    Ok(written)
}

/// Completes one group's submitted transfers and answers those that
/// finished.
pub fn complete(
    chip: u32,
    process: u32,
    position: usize,
    status: u32,
    submitted: usize,
) -> Served<usize> {
    span_group(chip, process, position)?;
    let channel = channel(position, carried(transfer::channels())?)?;
    carried(transfer::complete(channel, status, submitted))
}

/// Carries an answer from another module into this module's vocabulary.
fn carried<T>(answer: crate::Answer<T>) -> Served<T> {
    answer.map_err(Refusal::Unserved)
}

fn carry(answer: Served<usize>) -> i32 {
    match answer {
        Ok(value) => i32::try_from(value).unwrap_or(INVALID),
        Err(refusal) => refusal.code(),
    }
}

fn carry_wide(answer: Served<u64>) -> i64 {
    match answer {
        Ok(value) => i64::try_from(value).unwrap_or(i64::from(INVALID)),
        Err(refusal) => i64::from(refusal.code()),
    }
}

fn carry_empty(answer: Served<()>) -> i32 {
    match answer {
        Ok(()) => 0,
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`cards`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_cards() -> i32 {
    carry(cards())
}

/// Carries one card's element count to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_card_elements(position: usize) -> i32 {
    carry(card(position).map(|card| card.elements))
}

/// Carries one card's chip index to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_card_chip(position: usize) -> i32 {
    carry(card(position).and_then(|card| {
        usize::try_from(card.chip)
            .map_err(|_| Refusal::Invalid("chip index leaves its width"))
    }))
}

/// Carries [`register`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_register(chip: u32, elements: usize) -> i32 {
    carry(register(chip, elements))
}

/// Carries [`forget`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_forget(chip: u32) -> i32 {
    carry(forget(chip))
}

/// Carries [`free`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_free(chip: u32) -> i32 {
    match free(chip) {
        Ok(mask) => i32::try_from(mask).unwrap_or(INVALID),
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`claim_span`] to the kernel half, answering the elements held.
///
/// # Safety
///
/// `chips` addresses at least `length` readable `u32` values, and no other
/// thread writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_serve_claim_span(
    chips: *const u32,
    length: usize,
    elements: usize,
    process: u32,
) -> i32 {
    if chips.is_null() && length != 0 {
        return INVALID;
    }
    // SAFETY: the caller states that `chips` addresses `length` readable
    // `u32` values written by no other thread, and the null case answered
    // above. A zero length carries an empty slice instead.
    let chips = unsafe {
        if length == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(chips, length)
        }
    };
    carry(claim_span(chips, elements, process).map(|span| span.elements))
}

/// Carries the groups one claim opened to the kernel half.
///
/// # Safety
///
/// As [`rngd_serve_claim_span`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_serve_claim_groups(
    chips: *const u32,
    length: usize,
    elements: usize,
    process: u32,
) -> i32 {
    if chips.is_null() && length != 0 {
        return INVALID;
    }
    // SAFETY: as [`rngd_serve_claim_span`].
    let chips = unsafe {
        if length == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(chips, length)
        }
    };
    carry(claim_span(chips, elements, process).map(|span| span.groups))
}

/// Carries [`release_span`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_release_span(process: u32) -> i32 {
    carry(release_span(process))
}

/// Carries [`span_mask`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_span_mask(chip: u32, process: u32) -> i32 {
    match span_mask(chip, process) {
        Ok(mask) => i32::try_from(mask).unwrap_or(INVALID),
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`span_groups`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_span_groups(chip: u32, process: u32) -> i32 {
    carry(span_groups(chip, process))
}

/// Carries one group's shape to the kernel half as its lead in bits fifteen
/// through eight and its count in bits seven through zero.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_span_group(
    chip: u32,
    process: u32,
    position: usize,
) -> i32 {
    carry(span_group(chip, process, position).and_then(|group| {
        if group.lead > 0xff || group.count > 0xff {
            return Err(Refusal::Invalid("group shape leaves its width"));
        }
        Ok((group.lead << 8) | group.count)
    }))
}

/// Carries one group's node name to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other
/// thread reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_serve_span_node(
    chip: u32,
    process: u32,
    position: usize,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    if buffer.is_null() {
        return INVALID;
    }
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes held by no other thread, and the null case answered above.
    let buffer = unsafe { core::slice::from_raw_parts_mut(buffer, capacity) };
    carry(
        span_group(chip, process, position)
            .and_then(|group| group.node_name(buffer)),
    )
}

/// Carries [`firmware_region`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_firmware_region(
    chip: u32,
    base: u64,
    size: u64,
) -> i32 {
    carry_empty(firmware_region(chip, base, size))
}

/// Carries [`staging_address`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_staging_address(chip: u32, pe_ids: u32) -> i64 {
    carry_wide(staging_address(chip, pe_ids))
}

/// Carries [`stage_firmware`] to the kernel half.
///
/// # Safety
///
/// `image` addresses at least `length` readable bytes, and no other thread
/// writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_serve_stage_firmware(
    chip: u32,
    pe_ids: u32,
    image: *const u8,
    length: usize,
) -> i32 {
    if image.is_null() && length != 0 {
        return INVALID;
    }
    // SAFETY: the caller states that `image` addresses `length` readable
    // bytes written by no other thread, and the null case answered above. A
    // zero length carries an empty slice instead.
    let image = unsafe {
        if length == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(image, length)
        }
    };
    carry(stage_firmware(chip, pe_ids, image))
}

/// Carries one element's staged firmware address to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_staged_address(chip: u32, element: usize) -> i64 {
    carry_wide(staged(chip, element).map(|staged| staged.address))
}

/// Carries one element's staged firmware size to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_staged_size(chip: u32, element: usize) -> i32 {
    carry(staged(chip, element).map(|staged| staged.size))
}

/// Carries the mapping window's base to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_window_base(chip: u32, pe_ids: u32) -> i64 {
    carry_wide(window(chip, pe_ids).map(|window| window.base))
}

/// Carries the mapping window's size to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_window_size(chip: u32, pe_ids: u32) -> i64 {
    carry_wide(window(chip, pe_ids).map(|window| window.size))
}

/// Carries the mapping window's kind to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_window_kind(chip: u32, pe_ids: u32) -> i32 {
    carry(window(chip, pe_ids).map(|window| usize::from(window.kind)))
}

/// Carries [`window`] and [`program_window`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_program_window(chip: u32, pe_ids: u32) -> i32 {
    match window(chip, pe_ids) {
        Ok(window) => carry_empty(program_window(chip, window)),
        Err(refusal) => refusal.code(),
    }
}

/// Carries the programmed window's element mask to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_programmed_mask(chip: u32) -> i32 {
    carry(programmed(chip).map(|window| usize::from(window.pe_ids)))
}

/// Carries [`transfer_address`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_transfer_address(address: u64) -> i64 {
    carry_wide(transfer_address(address))
}

/// Carries [`form_group`] to the kernel half.
///
/// # Safety
///
/// `peers` addresses at least `length` readable `u32` values, and no other
/// thread writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_serve_form_group(
    chip: u32,
    peers: *const u32,
    length: usize,
) -> i32 {
    if peers.is_null() && length != 0 {
        return INVALID;
    }
    // SAFETY: the caller states that `peers` addresses `length` readable
    // `u32` values written by no other thread, and the null case answered
    // above. A zero length carries an empty slice instead.
    let peers = unsafe {
        if length == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(peers, length)
        }
    };
    carry(form_group(chip, peers))
}

/// Carries [`group_members`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_group_members(chip: u32) -> i32 {
    carry(group_members(chip))
}

/// Carries [`local_place`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_local_place(chip: u32) -> i32 {
    carry(local_place(chip))
}

/// Carries one peer's place in its group to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_peer_place(chip: u32, position: usize) -> i32 {
    carry(peer(chip, position).map(|peer| peer.vid))
}

/// Carries one peer's memory region size to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_peer_memory(chip: u32, position: usize) -> i64 {
    carry_wide(peer(chip, position).map(|peer| peer.memory.size))
}

/// Carries one peer's submission-ring region size to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_peer_queue(chip: u32, position: usize) -> i64 {
    carry_wide(peer(chip, position).map(|peer| peer.queue.size))
}

/// Carries [`channel`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_channel(position: usize, channels: usize) -> i32 {
    carry(channel(position, channels))
}

/// Carries [`submit`] to the kernel half, answering the descriptor bytes.
///
/// `direction` is zero for a transfer to the device and one for a transfer
/// from it.
///
/// # Safety
///
/// `descriptor` addresses at least `capacity` writable bytes, and no other
/// thread reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_serve_submit(
    chip: u32,
    process: u32,
    position: usize,
    direction: u32,
    host: u64,
    device: u64,
    length: u32,
    descriptor: *mut u8,
    capacity: usize,
) -> i32 {
    let direction = match direction {
        0 => transfer::Direction::ToDevice,
        1 => transfer::Direction::FromDevice,
        _ => return INVALID,
    };
    if descriptor.is_null() {
        return INVALID;
    }
    // SAFETY: the caller states that `descriptor` addresses `capacity`
    // writable bytes held by no other thread, and the null case answered
    // above.
    let descriptor =
        unsafe { core::slice::from_raw_parts_mut(descriptor, capacity) };
    carry(submit(
        chip, process, position, direction, host, device, length, descriptor,
    ))
}

/// Carries [`complete`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_serve_complete(
    chip: u32,
    process: u32,
    position: usize,
    status: u32,
    submitted: usize,
) -> i32 {
    carry(complete(chip, process, position, status, submitted))
}
