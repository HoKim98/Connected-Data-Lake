//! Fetch mode and indirect-table word encoding. These raw fields do not by
//! themselves establish a complete or valid fetch operation.

/// Number of channels represented by the fetch routing selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channels {
    /// One data-path channel carries the fetch stream.
    One,
    /// Two data-path channels carry the fetch stream.
    Two,
}

impl Channels {
    /// Channel count the selector names, as the register map stores it
    /// minus one.
    pub const fn count(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

/// Couple the fetch network and main data-path channel selectors.
/// `topology` is a lowered four-bit topology code; this function
/// does not derive the topology's iteration/chunk metadata or snoop bitmap.
/// Padding and unrelated configuration fields are preserved.
pub fn write_main_routing(
    register_map: &mut [u8; 0x528],
    topology: u8,
    channels: Channels,
) -> crate::Result<()> {
    if topology >= 16 {
        return Err(crate::Error::Invalid("fetch topology exceeds four bits"));
    }
    let channel = channels.count() - 1;
    register_map[0x58] = topology | (channel << 4);
    register_map[0x80] = 0;
    register_map[0x84] = channel;
    Ok(())
}

/// Configure Direct fetch-network routing without cross-slice broadcast.
/// `num_slices` is the hardware configuration's power-of-two slice count
/// (64 in the pinned RNGD configuration). Fetch addressing and transfer
/// counts remain separate. Custom snoop bitmap bytes are cleared.
pub fn write_direct_network(
    register_map: &mut [u8; 0x528],
    channels: Channels,
    num_slices: u32,
) -> crate::Result<()> {
    if !num_slices.is_power_of_two() {
        return Err(crate::Error::Invalid(
            "slice count must be a power of two",
        ));
    }
    write_main_routing(register_map, 0, channels)?;
    register_map[0x59] = u8::try_from(num_slices.trailing_zeros()).map_err(
        |_| crate::Error::Invalid("slice logarithm exceeds a byte"),
    )?;
    register_map[0x5a..0x80].fill(0);
    register_map[0x5c] = 1;
    Ok(())
}

/// Fetch mode the `mode_indirect_table` word selects in its low four bits.
///
/// The RNGD fetch sequencer drives the three modes [`Mode::retires`] names,
/// and [`RENEGADE_S_MODE`] ships on the renegade-s sequencer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    /// Linear tensor iteration over the fetch address descriptors.
    TensorLoop = 0,
    /// Iteration whose addresses come from an indirect pointer table.
    IndirectLoop = 1,
    /// Iteration that reads elements through a lookup table.
    TableLookUp = 2,
    /// Linear tensor iteration that applies the zero-point fields.
    TensorLoopWithZeropoints = 3,
}

impl Mode {
    /// Numeric field value in the pinned RNGD encoding.
    pub const fn code(self) -> u8 {
        match self {
            Self::TensorLoop => 0,
            Self::IndirectLoop => 1,
            Self::TableLookUp => 2,
            Self::TensorLoopWithZeropoints => 3,
        }
    }

    /// Report whether the RNGD fetch sequencer retires a task image that
    /// selects this mode.
    ///
    /// The linear loop, the indirect loop and the table lookup each drive an
    /// RNGD fetch. [`RENEGADE_S_MODE`] belongs to the renegade-s sequencer,
    /// so a task image that selects it answers with a launch rejection.
    pub const fn retires(self) -> bool {
        matches!(
            self,
            Self::TensorLoop | Self::IndirectLoop | Self::TableLookUp
        )
    }
}

/// Named fields of `mode_indirect_table`, at fetch component offset zero.
/// Address units and legal field combinations depend on the selected mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeIndirectTable {
    /// Two-bit `fetch_mode` selector at bit 0.
    pub mode: Mode,
    /// Two-bit `num_zero_points` count at bit 4.
    pub num_zero_points: u8,
    /// The `zero_point0` and `zero_point1` bytes at bits 8 and 16.
    pub zero_points: [u8; 2],
    /// Three-bit `indirect_pointers_table_entry_size` at bit 24.
    pub entry_size: u8,
    /// Four-bit `tables` count at bit 28.
    pub tables: u8,
    /// The 22-bit `indirect_pointer_table_base` at bit 32.
    pub table_base: u32,
    /// Three-bit `indirect_access_dim` at bit 56.
    pub access_dimension: u8,
    /// The `table_base_mode` flag at bit 59.
    pub table_base_mode: bool,
    /// Two-bit `indirect_table_pointer_size` at bit 60.
    pub pointer_size: u8,
    /// The `zero_point_tail_mode` flag at bit 63.
    pub zero_point_tail_mode: bool,
}

impl ModeIndirectTable {
    /// Encode field widths with all reserved bits zero. This does not assign
    /// physical units to the 22-bit table base or select a mode implicitly.
    pub fn encode(self) -> crate::Result<[u8; 8]> {
        if self.num_zero_points > 3
            || self.entry_size > 7
            || self.tables > 15
            || self.table_base > 0x3fffff
            || self.access_dimension > 7
            || self.pointer_size > 3
        {
            return Err(crate::Error::Invalid(
                "RNGD fetch mode field out of range",
            ));
        }
        Ok(((u64::from(self.mode.code()))
            | (u64::from(self.num_zero_points) << 4)
            | (u64::from(self.zero_points[0]) << 8)
            | (u64::from(self.zero_points[1]) << 16)
            | (u64::from(self.entry_size) << 24)
            | (u64::from(self.tables) << 28)
            | (u64::from(self.table_base) << 32)
            | (u64::from(self.access_dimension) << 56)
            | (u64::from(self.table_base_mode) << 59)
            | (u64::from(self.pointer_size) << 60)
            | (u64::from(self.zero_point_tail_mode) << 63))
            .to_le_bytes())
    }
}

/// Named fetch conversion codes from the pinned MainFetchLastDimInfo decoder.
/// These identify encodings, not rounding, saturation, or NaN behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Conversion {
    /// The fetch stream keeps the source encoding.
    None = 0,
    /// Four-bit integers reach five-bit integers.
    Int4ToInt5 = 1,
    /// Four-bit integers reach 32-bit integers.
    Int4ToInt32 = 2,
    /// Eight-bit integers reach nine-bit integers.
    Int8ToInt9 = 3,
    /// Eight-bit integers reach 32-bit integers.
    Int8ToInt32 = 4,
    /// Sixteen-bit integers reach 32-bit integers.
    Int16ToInt32 = 5,
    /// The e4m3 eight-bit float reaches float32.
    Float8e4m3ToFloat32 = 6,
    /// The e5m2 eight-bit float reaches float32.
    Float8e5m2ToFloat32 = 7,
    /// Bfloat16 reaches float32.
    Bfloat16ToFloat32 = 8,
    /// Float16 reaches float32.
    Float16ToFloat32 = 9,
    /// Float32 reaches bfloat16.
    Float32ToBfloat16 = 10,
    /// Four-bit integers reach nine-bit integers.
    Int4ToInt9 = 11,
    /// Sixteen-bit integers reach nine-bit integers.
    Int16ToInt9 = 12,
    /// The e4m3 eight-bit float reaches bfloat16.
    Float8e4m3ToBfloat16 = 13,
    /// The e5m2 eight-bit float reaches bfloat16.
    Float8e5m2ToBfloat16 = 14,
}

impl Conversion {
    /// Numeric field value in the pinned RNGD encoding.
    pub const fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Int4ToInt5 => 1,
            Self::Int4ToInt32 => 2,
            Self::Int8ToInt9 => 3,
            Self::Int8ToInt32 => 4,
            Self::Int16ToInt32 => 5,
            Self::Float8e4m3ToFloat32 => 6,
            Self::Float8e5m2ToFloat32 => 7,
            Self::Bfloat16ToFloat32 => 8,
            Self::Float16ToFloat32 => 9,
            Self::Float32ToBfloat16 => 10,
            Self::Int4ToInt9 => 11,
            Self::Int16ToInt9 => 12,
            Self::Float8e4m3ToBfloat16 => 13,
            Self::Float8e5m2ToBfloat16 => 14,
        }
    }
}

/// Complete list of the named fetch conversions, in code order.
pub const CONVERSIONS: [Conversion; 15] = [
    Conversion::None,
    Conversion::Int4ToInt5,
    Conversion::Int4ToInt32,
    Conversion::Int8ToInt9,
    Conversion::Int8ToInt32,
    Conversion::Int16ToInt32,
    Conversion::Float8e4m3ToFloat32,
    Conversion::Float8e5m2ToFloat32,
    Conversion::Bfloat16ToFloat32,
    Conversion::Float16ToFloat32,
    Conversion::Float32ToBfloat16,
    Conversion::Int4ToInt9,
    Conversion::Int16ToInt9,
    Conversion::Float8e4m3ToBfloat16,
    Conversion::Float8e5m2ToBfloat16,
];

/// Values the four-bit `type_conversion` field encodes. Codes 0 through 14
/// carry the named conversions, and code 15 completes the field.
pub const CONVERSION_CODES: u8 = 16;

/// The single `type_conversion` code the pinned formatter leaves unnamed and
/// reports as an invalid bit pattern.
pub const UNNAMED_CONVERSION_CODE: u8 = 15;

/// Byte of the main register map that holds the `type_conversion` field.
/// `last_dim_info` occupies bytes 8 through 15 and the field sits at bit 48.
pub const CONVERSION_BYTE: usize = 14;

/// Bytes one commit access carries. The commit unit holds this pinned
/// 32-byte access for every conversion, and a conversion whose container is
/// narrower than 32 bits fills the access with more elements.
pub const COMMIT_ACCESS_BYTES: u8 = 32;
/// Bytes one fetch access carries at most. The fetch network moves 32 bytes
/// per access, and a source packet above that width arrives as several
/// accesses.
pub const FETCH_ACCESS_BYTES: u8 = 32;
/// Bits the fetch mode SFR latches out of a written `mode_indirect_table`
/// word: bits 0 through 58 together with bit 60. The hardware sweep reaches
/// bits 59, 61 and 63 and reads zero at each, and bit 62 stays reserved,
/// which [`ModeIndirectTable::encode`] holds at zero, so the mask clears it
/// alongside them.
pub const MODE_SFR_READBACK_MASK: u64 = 0x17ff_ffff_ffff_ffff;
/// Zero-point words the fetch sequencer reads when the mode selects
/// [`Mode::TensorLoopWithZeropoints`]. The sequencer reads one word per named
/// zero point and one word when the mode names none.
pub const ZERO_POINT_FETCH_WORDS: u16 = 1;
/// Width in bits of the main data-path lane the fetch conversion stage
/// converts against. The stage holds one conversion step, and that step
/// either widens a narrow source encoding into this lane or narrows this lane
/// into a narrow committed container.
pub const MAIN_LANE_BITS: u16 = 32;
/// The named conversions whose source encoding and committed container both
/// stay narrower than [`MAIN_LANE_BITS`].
///
/// Each of these asks the conversion stage for two steps: one into the main
/// lane and one back out of it. The stage holds one step, so an RNGD task
/// image that selects one of these codes answers with a launch rejection.
/// The pinned compiler reaches the same four integer codes through zero-point
/// subtraction, which belongs to [`RENEGADE_S_MODE`].
pub const TWO_STEP_CONVERSIONS: [Conversion; 6] = [
    Conversion::Int4ToInt5,
    Conversion::Int8ToInt9,
    Conversion::Int4ToInt9,
    Conversion::Int16ToInt9,
    Conversion::Float8e4m3ToBfloat16,
    Conversion::Float8e5m2ToBfloat16,
];
/// The one fetch mode the RNGD tensor unit leaves to its renegade-s sibling.
///
/// The pinned compiler states `TensorLoopWithZeropoints is supported for
/// renegade-s only`, and an RNGD task image that selects the mode answers
/// with a launch rejection. The fetch mode SFR latches the word across
/// its whole field space, which [`mode_readback_word`] reports.
pub const RENEGADE_S_MODE: Mode = Mode::TensorLoopWithZeropoints;
/// Fetch map byte that carries the `zero_point_dims` field of
/// `last_dim_info`, which sits at bit 56 of the word at map offset 8.
pub const ZERO_POINT_DIMS_BYTE: usize = 15;
/// Fetch map offset of the `zero_point_fetch_limit` halfword.
pub const ZERO_POINT_FETCH_LIMIT: usize = 0x56;
/// Offset of the tensor DMA descriptor that stages the source window in SRAM
/// inside the emitted probe task.
pub const SOURCE_DESCRIPTOR_OFFSET: usize = 512;
/// Offset of the first source limit inside one tensor DMA descriptor.
pub const DESCRIPTOR_SOURCE_LIMIT: usize = 32;
/// Offset of the first destination limit inside one tensor DMA descriptor.
pub const DESCRIPTOR_DESTINATION_LIMIT: usize = 80;
/// Bytes one staged tensor DMA iteration carries. The pinned copy descriptor
/// names this stride on its innermost axis, so one iteration lands one
/// [`FETCH_ACCESS_BYTES`] access in SRAM.
pub const STAGED_ITERATION_BYTES: u8 = 32;
/// Bytes the emitted fetch/commit probe task occupies.
pub const PROBE_TASK_BYTES: usize = 1792;
/// Offset of the 352-byte main register map inside the probe task.
pub const CONFIGURATION_OFFSET: usize = 1024;
/// Bytes each emitted control probe occupies.
pub const CONTROL_TASK_BYTES: usize = 320;
/// Bytes [`mode_readback_probe`] publishes at its record address.
pub const READBACK_RECORD_BYTES: usize = 32;
/// Bytes [`table_load_probe`] publishes at its record address.
pub const TABLE_RECORD_BYTES: usize = 40;
/// Poll iterations a control probe spends waiting for the queue head to
/// retire the command it publishes.
pub const POLL_BUDGET: u64 = 0x10_0000;

impl Conversion {
    /// Recover the named conversion a `type_conversion` field value selects.
    ///
    /// # Errors
    /// Reports the 15 the formatter marks `InvalidBitPattern`.
    pub fn from_code(code: u8) -> crate::Result<Self> {
        CONVERSIONS
            .into_iter()
            .find(|conversion| conversion.code() == code)
            .ok_or(crate::Error::Invalid(
                "RNGD fetch conversion code names an invalid bit pattern",
            ))
    }

    /// Width in bits of one source element the conversion reads.
    /// [`Conversion::None`] keeps the 32-bit lane the pinned copy fetches.
    pub const fn source_bits(self) -> u16 {
        match self {
            Self::None | Self::Float32ToBfloat16 => 32,
            Self::Int4ToInt5 | Self::Int4ToInt32 | Self::Int4ToInt9 => 4,
            Self::Int8ToInt9
            | Self::Int8ToInt32
            | Self::Float8e4m3ToFloat32
            | Self::Float8e5m2ToFloat32
            | Self::Float8e4m3ToBfloat16
            | Self::Float8e5m2ToBfloat16 => 8,
            Self::Int16ToInt32
            | Self::Int16ToInt9
            | Self::Bfloat16ToFloat32
            | Self::Float16ToFloat32 => 16,
        }
    }

    /// Width in bits of the container the commit unit stores for one
    /// converted element. Int5 occupies a byte and Int9 occupies a halfword.
    pub const fn committed_bits(self) -> u16 {
        match self {
            Self::Int4ToInt5 => 8,
            Self::Int8ToInt9
            | Self::Int4ToInt9
            | Self::Int16ToInt9
            | Self::Float32ToBfloat16
            | Self::Float8e4m3ToBfloat16
            | Self::Float8e5m2ToBfloat16 => 16,
            Self::None
            | Self::Int4ToInt32
            | Self::Int8ToInt32
            | Self::Int16ToInt32
            | Self::Float8e4m3ToFloat32
            | Self::Float8e5m2ToFloat32
            | Self::Bfloat16ToFloat32
            | Self::Float16ToFloat32 => 32,
        }
    }

    /// Elements one commit access holds for this conversion. The commit
    /// access keeps [`COMMIT_ACCESS_BYTES`], so a narrow container raises the
    /// element count: 8 for a 32-bit container, 16 for a halfword and 32 for
    /// a byte.
    pub const fn packet_elements(self) -> u16 {
        match self.committed_bits() {
            8 => 32,
            16 => 16,
            _ => 8,
        }
    }

    /// Bytes one source packet occupies: the element count at the source
    /// element width.
    ///
    /// # Errors
    /// Reports a packet wider than the access-width field.
    pub fn source_packet_bytes(self) -> crate::Result<u8> {
        let bits =
            u32::from(self.packet_elements()) * u32::from(self.source_bits());
        u8::try_from(bits / 8).map_err(|_| {
            crate::Error::Invalid("RNGD fetch packet exceeds an access width")
        })
    }

    /// Bytes one committed packet occupies: the pinned
    /// [`COMMIT_ACCESS_BYTES`] commit access, whatever the conversion
    /// commits into it.
    pub const fn committed_packet_bytes(self) -> u8 {
        COMMIT_ACCESS_BYTES
    }

    /// Bytes one fetch access reads for this conversion. A packet inside
    /// [`FETCH_ACCESS_BYTES`] arrives in one access of its own width, and a
    /// wider packet arrives in accesses of the full network width.
    ///
    /// # Errors
    /// Reports a packet wider than the access-width field.
    pub fn fetch_access_bytes(self) -> crate::Result<u8> {
        let packet = self.source_packet_bytes()?;
        Ok(packet.min(FETCH_ACCESS_BYTES))
    }

    /// Fetch accesses one source packet needs.
    ///
    /// # Errors
    /// Reports a packet wider than the access-width field.
    pub fn fetch_accesses(self) -> crate::Result<u16> {
        let packet = u16::from(self.source_packet_bytes()?);
        let access = u16::from(self.fetch_access_bytes()?);
        packet.checked_div(access).ok_or(crate::Error::Invalid(
            "RNGD fetch access width names zero bytes",
        ))
    }

    /// Report whether one side of the conversion occupies the whole
    /// [`MAIN_LANE_BITS`] main data-path lane.
    ///
    /// A widening conversion reads a narrow source encoding into the lane and
    /// a narrowing conversion writes the lane into a narrow container, so
    /// each of them holds one conversion step. A conversion that keeps both
    /// sides narrow appears in [`TWO_STEP_CONVERSIONS`].
    pub const fn crosses_main_lane(self) -> bool {
        self.source_bits() == MAIN_LANE_BITS
            || self.committed_bits() == MAIN_LANE_BITS
    }

    /// Report whether the RNGD fetch unit retires a task image that selects
    /// this conversion.
    ///
    /// The conversion stage holds one step against the main lane, so the
    /// fetch unit retires exactly the conversions
    /// [`Conversion::crosses_main_lane`] names.
    pub const fn retires(self) -> bool {
        self.crosses_main_lane()
    }
}

/// Word the fetch mode SFR returns for one written `mode_indirect_table`
/// value. The SFR latches [`MODE_SFR_READBACK_MASK`] and returns zero at
/// `table_base_mode`, at the high bit of `indirect_table_pointer_size` and at
/// `zero_point_tail_mode`.
pub const fn mode_readback_word(written: u64) -> u64 {
    written & MODE_SFR_READBACK_MASK
}

/// Emit the pinned native 32-byte fetch/commit copy with one named fetch
/// conversion selected in `last_dim_info`.
///
/// [`Conversion::None`] keeps the pinned copy geometry, so it serves as the
/// control case. Every other conversion sizes the fetch access width to the
/// source packet, repeats the access until the packet arrives, and keeps the
/// pinned [`COMMIT_ACCESS_BYTES`] commit access, so one commit access holds
/// [`Conversion::packet_elements`] containers. The staging descriptor carries
/// one [`STAGED_ITERATION_BYTES`] iteration per fetch access, so the whole
/// source packet reaches SRAM ahead of the fetch. Shares the firmware, queue,
/// SRAM and DRAM ownership contract of `task::tensor_copy_32`, reads
/// [`Conversion::source_packet_bytes`] at `source`, and writes at most 32
/// bytes at `destination`.
///
/// The emitted image drives a fetch for every conversion
/// [`Conversion::retires`] names. A conversion from [`TWO_STEP_CONVERSIONS`]
/// asks the conversion stage for a second step, and the task image it
/// produces answers with a launch rejection, which the fetch-mode probe
/// records as the outcome its model holds.
///
/// # Errors
/// Reports unaligned DRAM windows and a packet wider than an access field.
pub fn conversion_task(
    source: u64,
    destination: u64,
    conversion: Conversion,
) -> crate::Result<[u8; PROBE_TASK_BYTES]> {
    let mut bytes = super::task::tensor_copy_32(source, destination)?;
    let last = super::addressing::LastDimension::without_special_dimension()
        .with_conversion(conversion)
        .encode()?;
    let map = &mut bytes[CONFIGURATION_OFFSET..CONFIGURATION_OFFSET + 352];
    map[8..16].copy_from_slice(&last);
    if conversion == Conversion::None {
        return Ok(bytes);
    }
    let access = conversion.fetch_access_bytes()?;
    let accesses = conversion.fetch_accesses()?;
    map[0x1c] = access;
    map[0x20..0x22].copy_from_slice(&accesses.to_le_bytes());
    map[0x30..0x34].copy_from_slice(&i32::from(access).to_le_bytes());
    stage_source_accesses(&mut bytes, accesses);
    Ok(bytes)
}

/// Carry one [`STAGED_ITERATION_BYTES`] iteration per fetch access in the
/// descriptor that stages the source window, so the fetch unit reads the
/// whole source packet from SRAM. One access keeps the pinned single
/// iteration, so the task image stays byte for byte.
fn stage_source_accesses(bytes: &mut [u8; PROBE_TASK_BYTES], accesses: u16) {
    let staged = accesses.to_le_bytes();
    let source = SOURCE_DESCRIPTOR_OFFSET + DESCRIPTOR_SOURCE_LIMIT;
    let destination =
        SOURCE_DESCRIPTOR_OFFSET + DESCRIPTOR_DESTINATION_LIMIT;
    bytes[source..source + 2].copy_from_slice(&staged);
    bytes[destination..destination + 2].copy_from_slice(&staged);
}

/// Emit the pinned native 32-byte fetch/commit copy with a raw
/// `type_conversion` code, whether the pinned formatter names it or leaves it
/// unnamed.
///
/// A named code reaches [`conversion_task`] and keeps its packet geometry.
/// [`UNNAMED_CONVERSION_CODE`] keeps the pinned 32-byte copy geometry and
/// writes the raw code into [`CONVERSION_BYTE`], so the destination bytes
/// report what the fetch unit does with the one code outside the names.
///
/// # Errors
/// Reports a code beyond the four-bit field and the errors
/// [`conversion_task`] reports.
pub fn raw_conversion_task(
    source: u64,
    destination: u64,
    code: u8,
) -> crate::Result<[u8; PROBE_TASK_BYTES]> {
    if code >= CONVERSION_CODES {
        return Err(crate::Error::Invalid(
            "RNGD type_conversion occupies four bits",
        ));
    }
    if let Ok(named) = Conversion::from_code(code) {
        return conversion_task(source, destination, named);
    }
    let mut bytes = conversion_task(source, destination, Conversion::None)?;
    bytes[CONFIGURATION_OFFSET + CONVERSION_BYTE] = code;
    Ok(bytes)
}

/// Emit the pinned native 32-byte fetch/commit copy with one
/// `mode_indirect_table` word selected.
///
/// The addressing, conversion and transfer fields keep the pinned copy
/// values, so the destination bytes report what the selected mode does to a
/// linear 32-byte fetch. [`Mode::TensorLoopWithZeropoints`] additionally
/// names one zero-point dimension in `last_dim_info` and a matching
/// `zero_point_fetch_limit`, which supply the zero-point words the mode
/// reads; [`RENEGADE_S_MODE`] names the sequencer that consumes them, so on
/// RNGD the image that carries them answers with a launch rejection, and
/// [`Mode::retires`] names the three modes the RNGD fetch sequencer drives.
/// Shares the ownership contract of `conversion_task`.
///
/// # Errors
/// Reports unaligned DRAM windows and a mode field out of range.
pub fn mode_task(
    source: u64,
    destination: u64,
    mode: ModeIndirectTable,
) -> crate::Result<[u8; PROBE_TASK_BYTES]> {
    let mut bytes = super::task::tensor_copy_32(source, destination)?;
    let word = mode.encode()?;
    let map = &mut bytes[CONFIGURATION_OFFSET..CONFIGURATION_OFFSET + 352];
    map[..8].copy_from_slice(&word);
    if mode.mode == Mode::TensorLoopWithZeropoints {
        let words = zero_point_fetch_limit(mode.num_zero_points);
        map[ZERO_POINT_DIMS_BYTE] = 1;
        map[ZERO_POINT_FETCH_LIMIT..ZERO_POINT_FETCH_LIMIT + 2]
            .copy_from_slice(&words.to_le_bytes());
    }
    Ok(bytes)
}

/// Zero-point words the fetch sequencer reads for one zero-point count. The
/// sequencer reads one word per named zero point, and a mode that names none
/// reads the single word [`ZERO_POINT_FETCH_WORDS`] holds.
pub fn zero_point_fetch_limit(num_zero_points: u8) -> u16 {
    u16::from(num_zero_points).max(ZERO_POINT_FETCH_WORDS)
}

/// Controller response one control probe records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    /// The controller advanced the queue head past the published command.
    Retired,
    /// The queue held work when the task started.
    QueueBusy,
    /// The queue head stayed behind the published tail for the whole budget.
    Pending,
    /// The stack address reaches beyond the 24-bit SFR source field.
    UnsuitableStack,
}

impl Response {
    /// Name the response a record's status word carries.
    ///
    /// # Errors
    /// Reports a status word outside the four recorded values.
    pub fn from_code(code: u64) -> crate::Result<Self> {
        match code {
            0 => Ok(Self::Retired),
            1 => Ok(Self::QueueBusy),
            2 => Ok(Self::Pending),
            3 => Ok(Self::UnsuitableStack),
            _ => Err(crate::Error::Invalid("unknown fetch probe status")),
        }
    }
}

/// Values [`mode_readback_probe`] publishes: the controller response, the
/// eight bytes the fetch mode SFR returns, the unspent poll budget and the
/// last queue head the task reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeReadback {
    /// Controller response to the SFR load command.
    pub response: Response,
    /// Word the fetch mode SFR returns after the load retires.
    pub word: u64,
    /// Poll iterations left when the task published its record.
    pub remaining: u64,
    /// Queue head the task read last.
    pub head: u64,
}

impl ModeReadback {
    /// Read one record [`mode_readback_probe`] writes.
    ///
    /// # Errors
    /// Reports a status word outside the recorded values.
    pub fn decode(
        record: &[u8; READBACK_RECORD_BYTES],
    ) -> crate::Result<Self> {
        let words = record_words::<READBACK_RECORD_BYTES, 4>(record);
        Ok(Self {
            response: Response::from_code(words[0])?,
            word: words[1],
            remaining: words[2],
            head: words[3],
        })
    }
}

/// Values [`table_load_probe`] publishes: the controller response, the two
/// argument registers read back from the TUC register file, the unspent poll
/// budget and the last queue head the task reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableLoad {
    /// Controller response to the `LoadTable` command.
    pub response: Response,
    /// Argument registers 1 and 2 as the register file returns them.
    pub registers: [u64; 2],
    /// Poll iterations left when the task published its record.
    pub remaining: u64,
    /// Queue head the task read last.
    pub head: u64,
}

impl TableLoad {
    /// Read one record [`table_load_probe`] writes.
    ///
    /// # Errors
    /// Reports a status word outside the recorded values.
    pub fn decode(record: &[u8; TABLE_RECORD_BYTES]) -> crate::Result<Self> {
        let words = record_words::<TABLE_RECORD_BYTES, 5>(record);
        Ok(Self {
            response: Response::from_code(words[0])?,
            registers: [words[1], words[2]],
            remaining: words[3],
            head: words[4],
        })
    }
}

fn record_words<const BYTES: usize, const WORDS: usize>(
    record: &[u8; BYTES],
) -> [u64; WORDS] {
    let mut words = [0; WORDS];
    for (index, word) in words.iter_mut().enumerate() {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(
            record.get(index * 8..index * 8 + 8).unwrap_or(&[0; 8]),
        );
        *word = u64::from_le_bytes(bytes);
    }
    words
}

fn movz_x(register: u32, immediate: u16, shift: u32) -> u32 {
    0xd280_0000 | (shift << 21) | (u32::from(immediate) << 5) | register
}

fn movk_x(register: u32, immediate: u16, shift: u32) -> u32 {
    0xf280_0000 | (shift << 21) | (u32::from(immediate) << 5) | register
}

fn movz_w(register: u32, immediate: u16, shift: u32) -> u32 {
    0x5280_0000 | (shift << 21) | (u32::from(immediate) << 5) | register
}

fn movk_w(register: u32, immediate: u16, shift: u32) -> u32 {
    0x7280_0000 | (shift << 21) | (u32::from(immediate) << 5) | register
}

fn wide(register: u32, value: u64) -> [u32; 4] {
    let part = |shift: u32| {
        u16::try_from((value >> shift) & 0xffff).unwrap_or_default()
    };
    [
        movz_x(register, part(0), 0),
        movk_x(register, part(16), 1),
        movk_x(register, part(32), 2),
        movk_x(register, part(48), 3),
    ]
}

fn ldr_x(target: u32, base: u32, offset: u32) -> u32 {
    0xf940_0000 | ((offset / 8) << 10) | (base << 5) | target
}

fn str_x(source: u32, base: u32, offset: u32) -> u32 {
    0xf900_0000 | ((offset / 8) << 10) | (base << 5) | source
}

fn branch(delta: i32) -> u32 {
    0x1400_0000 | (delta.cast_unsigned() & 0x03ff_ffff)
}

fn branch_if(delta: i32, condition: u32) -> u32 {
    0x5400_0000 | ((delta.cast_unsigned() & 0x0007_ffff) << 5) | condition
}

fn cbnz_x(register: u32, delta: i32) -> u32 {
    0xb500_0000 | ((delta.cast_unsigned() & 0x0007_ffff) << 5) | register
}

fn control_task(words: &[u32]) -> crate::Result<[u8; CONTROL_TASK_BYTES]> {
    if words.len() * 4 > CONTROL_TASK_BYTES {
        return Err(crate::Error::Invalid(
            "RNGD control probe exceeds its task image",
        ));
    }
    let mut bytes = [0; CONTROL_TASK_BYTES];
    for (output, word) in
        bytes.as_chunks_mut::<4>().0.iter_mut().zip(words.iter())
    {
        output.copy_from_slice(&word.to_le_bytes());
    }
    Ok(bytes)
}

fn poll_budget() -> crate::Result<u32> {
    let high = u16::try_from(POLL_BUDGET >> 16).ok().filter(|_| {
        POLL_BUDGET.is_multiple_of(0x1_0000) && POLL_BUDGET != 0
    });
    high.map(|high| movz_x(15, high, 1)).ok_or(crate::Error::Invalid(
        "poll budget occupies one halfword at bit 16",
    ))
}

fn aligned_record(record: u64) -> crate::Result<()> {
    if record == 0 || !record.is_multiple_of(64) {
        return Err(crate::Error::Invalid(
            "fetch probe record needs a 64-byte alignment",
        ));
    }
    Ok(())
}

/// Emit an ARM control task that loads one `mode_indirect_table` word into
/// the fetch mode SFR and reads the whole word back.
///
/// The task reserves 16 stack bytes for the payload, publishes
/// `LOAD_SFR_FROM_MEMORY` with argument `(0xff1000 << 32) | (1 << 24) |
/// stack_address` in TUC register 0, polls the queue head for
/// [`POLL_BUDGET`] iterations, and reads eight bytes at
/// `TUC_SFR_BASE + 0x1000`. The record at `record` receives the response
/// code, the readback word, the unspent budget and the last queue head, so
/// every outcome returns as caller-owned DRAM and the launch status stays 0.
/// The task requires an idle queue, exclusive TUC register 0 ownership and
/// the pinned firmware.
///
/// # Errors
/// Reports a record address outside a 64-byte boundary.
pub fn mode_readback_probe(
    word: u64,
    record: u64,
) -> crate::Result<[u8; CONTROL_TASK_BYTES]> {
    aligned_record(record)?;
    let address = wide(16, record);
    let payload = wide(1, word);
    let budget = poll_budget()?;
    const POLL: i32 = 37;
    const DONE: i32 = 44;
    const READ: i32 = 45;
    const STACK: i32 = 50;
    const BUSY: i32 = 52;
    const PUBLISH: i32 = 53;
    let words = [
        movz_x(10, 0x0c00, 1),
        address[0],
        address[1],
        address[2],
        address[3],
        movz_x(5, 0, 0),
        movz_x(11, 0, 0),
        movz_x(15, 0, 0),
        0xd100_43ff,
        0x9100_03e3,
        0xd358_fc64,
        cbnz_x(4, STACK - 11),
        ldr_x(11, 10, 0x20),
        ldr_x(12, 10, 0x28),
        0xeb0c_017f,
        branch_if(BUSY - 15, 1),
        payload[0],
        payload[1],
        payload[2],
        payload[3],
        str_x(1, 3, 0),
        0xd50b_7a23,
        0xd503_3f9f,
        movz_x(1, 0x0100, 1),
        movk_x(1, 0x1000, 2),
        movk_x(1, 0x00ff, 3),
        0xaa03_0021,
        str_x(1, 10, 0x200),
        0x9104_014d,
        0x8b0c_09ae,
        movz_w(1, 0x0800, 1),
        0xb900_01c1,
        0x9100_058c,
        0x9240_158c,
        0xd503_3f9f,
        str_x(12, 10, 0x28),
        budget,
        ldr_x(11, 10, 0x20),
        0xeb0c_017f,
        branch_if(DONE - 39, 0),
        0xf100_05ef,
        branch_if(POLL - 41, 1),
        movz_x(0, 2, 0),
        branch(READ - 43),
        movz_x(0, 0, 0),
        0xd503_3f9f,
        movz_x(17, 0x0e00, 1),
        0x9140_0631,
        ldr_x(5, 17, 0),
        branch(PUBLISH - 49),
        movz_x(0, 3, 0),
        branch(PUBLISH - 51),
        movz_x(0, 1, 0),
        str_x(0, 16, 0),
        str_x(5, 16, 8),
        str_x(15, 16, 16),
        str_x(11, 16, 24),
        0xd503_3f9f,
        0xd50b_7a30,
        0xd503_3f9f,
        0x9100_43ff,
        movz_x(0, 0, 0),
        0x5282_1809,
        0x72a0_0029,
        0xd61f_0120,
    ];
    control_task(&words)
}

/// Emit an ARM control task that publishes `LoadTable` with one table
/// geometry in TUC registers 1 and 2 and reads both registers back.
///
/// The task clears registers 0 and 3, writes `arg0` and `arg1`, publishes
/// command word `0x16084000`, polls the queue head for [`POLL_BUDGET`]
/// iterations, and records the response, both registers, the unspent budget
/// and the last queue head in caller-owned DRAM, so the launch status stays
/// 0 for every geometry. The task requires an idle queue, exclusive
/// ownership of TUC registers 0 through 3 and the pinned firmware.
///
/// # Errors
/// Reports a record address outside a 64-byte boundary.
pub fn table_load_probe(
    arg0: u64,
    arg1: u64,
    record: u64,
) -> crate::Result<[u8; CONTROL_TASK_BYTES]> {
    aligned_record(record)?;
    let address = wide(16, record);
    let first = wide(1, arg0);
    let second = wide(2, arg1);
    let budget = poll_budget()?;
    let command = u32::from_le_bytes(
        super::instruction::Instruction::LoadTable([1, 2]).encode()?,
    );
    let low = u16::try_from(command & 0xffff).unwrap_or_default();
    let high = u16::try_from(command >> 16).unwrap_or_default();
    const POLL: i32 = 36;
    const DONE: i32 = 43;
    const READ: i32 = 44;
    const BUSY: i32 = 48;
    const PUBLISH: i32 = 49;
    let words = [
        movz_x(10, 0x0c00, 1),
        address[0],
        address[1],
        address[2],
        address[3],
        movz_x(5, 0, 0),
        movz_x(6, 0, 0),
        movz_x(15, 0, 0),
        movz_x(11, 0, 0),
        ldr_x(11, 10, 0x20),
        ldr_x(12, 10, 0x28),
        0xeb0c_017f,
        branch_if(BUSY - 12, 1),
        first[0],
        first[1],
        first[2],
        first[3],
        str_x(1, 10, 0x208),
        second[0],
        second[1],
        second[2],
        second[3],
        str_x(2, 10, 0x210),
        str_x(31, 10, 0x200),
        str_x(31, 10, 0x218),
        0xd503_3f9f,
        0x9104_014d,
        0x8b0c_09ae,
        movz_w(1, low, 0),
        movk_w(1, high, 1),
        0xb900_01c1,
        0x9100_058c,
        0x9240_158c,
        0xd503_3f9f,
        str_x(12, 10, 0x28),
        budget,
        ldr_x(11, 10, 0x20),
        0xeb0c_017f,
        branch_if(DONE - 38, 0),
        0xf100_05ef,
        branch_if(POLL - 40, 1),
        movz_x(0, 2, 0),
        branch(READ - 42),
        movz_x(0, 0, 0),
        0xd503_3f9f,
        ldr_x(5, 10, 0x208),
        ldr_x(6, 10, 0x210),
        branch(PUBLISH - 47),
        movz_x(0, 1, 0),
        str_x(0, 16, 0),
        str_x(5, 16, 8),
        str_x(6, 16, 16),
        str_x(15, 16, 24),
        str_x(11, 16, 32),
        0xd503_3f9f,
        0xd50b_7a30,
        0xd503_3f9f,
        movz_x(0, 0, 0),
        0x5282_1809,
        0x72a0_0029,
        0xd61f_0120,
    ];
    control_task(&words)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: u64 = 0xc010_9002_00;

    fn word(task: &[u8; CONTROL_TASK_BYTES], index: usize) -> u32 {
        u32::from_le_bytes(
            task[index * 4..index * 4 + 4].try_into().expect("word"),
        )
    }

    fn conditional_target(
        task: &[u8; CONTROL_TASK_BYTES],
        index: usize,
    ) -> usize {
        let raw = word(task, index);
        assert_eq!(raw & 0xff00_0000, 0x5400_0000, "conditional branch");
        let delta = (raw >> 5) & 0x7_ffff;
        let delta = i32::try_from(delta).expect("branch delta");
        let delta = if delta & 0x4_0000 == 0 {
            delta
        } else {
            delta - 0x8_0000
        };
        usize::try_from(i32::try_from(index).expect("index") + delta)
            .expect("branch target")
    }

    fn unconditional_target(
        task: &[u8; CONTROL_TASK_BYTES],
        index: usize,
    ) -> usize {
        let raw = word(task, index);
        assert_eq!(raw & 0xfc00_0000, 0x1400_0000, "unconditional branch");
        index + usize::try_from(raw & 0x03ff_ffff).expect("branch delta")
    }

    #[test]
    fn every_conversion_code_names_one_source_and_one_target_width() {
        for (index, conversion) in CONVERSIONS.into_iter().enumerate() {
            assert_eq!(
                u32::from(conversion.code()),
                u32::try_from(index).expect("code"),
            );
            assert_eq!(
                Conversion::from_code(conversion.code()).expect("named"),
                conversion,
            );
            assert!(matches!(conversion.source_bits(), 4 | 8 | 16 | 32));
            assert!(matches!(conversion.committed_bits(), 8 | 16 | 32));
            let elements = conversion.packet_elements();
            let source = conversion.source_packet_bytes().expect("packet");
            let committed = conversion.committed_packet_bytes();
            assert_eq!(
                u32::from(elements) * u32::from(conversion.committed_bits()),
                u32::from(COMMIT_ACCESS_BYTES) * 8,
                "one commit access holds the whole packet"
            );
            assert_eq!(
                u32::from(source) * 8,
                u32::from(elements) * u32::from(conversion.source_bits()),
                "the source packet carries the same element count"
            );
            assert_eq!(
                committed, COMMIT_ACCESS_BYTES,
                "the commit access keeps its pinned width"
            );
            let access = conversion.fetch_access_bytes().expect("access");
            let accesses = conversion.fetch_accesses().expect("accesses");
            assert!(access <= FETCH_ACCESS_BYTES);
            assert_eq!(u16::from(access) * accesses, u16::from(source));
        }
        assert!(Conversion::from_code(15).is_err());
    }

    #[test]
    fn conversion_task_selects_the_conversion_and_its_access_widths() {
        let plain =
            super::super::task::tensor_copy_32(0xc010_9000_00, 0xc010_9001_00)
                .expect("copy");
        let control =
            conversion_task(0xc010_9000_00, 0xc010_9001_00, Conversion::None)
                .expect("control");
        assert_eq!(control, plain, "the control case keeps the pinned copy");
        let task = conversion_task(
            0xc010_9000_00,
            0xc010_9001_00,
            Conversion::Int8ToInt32,
        )
        .expect("task");
        let map = &task[CONFIGURATION_OFFSET..CONFIGURATION_OFFSET + 352];
        assert_eq!(map[14], 4, "type_conversion occupies byte 6 of the word");
        assert_eq!(map[0x1c], 8, "eight int8 elements fill eight bytes");
        assert_eq!(map[0x20..0x22], [1, 0], "one fetch access");
        assert_eq!(map[0x30..0x34], [8, 0, 0, 0], "one eight-byte stride");
        assert_eq!(map[0x10c], 32, "the commit access keeps 32 bytes");
        assert_eq!(map[0x10d], 32);
        assert_eq!(map[0x120..0x124], [32, 0, 0, 0]);
        // A narrow container raises the element count and keeps the commit
        // access, and a wide source packet arrives as several accesses.
        let narrow = conversion_task(
            0xc010_9000_00,
            0xc010_9001_00,
            Conversion::Int4ToInt5,
        )
        .expect("task");
        let map = &narrow[CONFIGURATION_OFFSET..CONFIGURATION_OFFSET + 352];
        assert_eq!(map[0x1c], 16, "32 int4 elements fill 16 bytes");
        assert_eq!(map[0x20..0x22], [1, 0], "one fetch access");
        assert_eq!(map[0x10c], 32, "32 int5 containers fill 32 bytes");
        assert_eq!(map[0x10d], 32);
        let wide = conversion_task(
            0xc010_9000_00,
            0xc010_9001_00,
            Conversion::Float32ToBfloat16,
        )
        .expect("task");
        let map = &wide[CONFIGURATION_OFFSET..CONFIGURATION_OFFSET + 352];
        assert_eq!(map[0x1c], 32, "the fetch network moves 32 bytes");
        assert_eq!(map[0x20..0x22], [2, 0], "16 float32 elements fill 64");
        assert_eq!(map[0x30..0x34], [32, 0, 0, 0], "a 32-byte stride");
        assert_eq!(map[0x10c], 32, "16 bfloat16 containers fill 32 bytes");
    }

    #[test]
    fn the_conversion_stage_holds_one_step_against_the_main_lane() {
        for conversion in CONVERSIONS {
            let crosses = conversion.source_bits() == MAIN_LANE_BITS
                || conversion.committed_bits() == MAIN_LANE_BITS;
            assert_eq!(
                conversion.crosses_main_lane(),
                crosses,
                "{conversion:?} states the lane it converts against"
            );
            assert_eq!(
                conversion.retires(),
                crosses,
                "{conversion:?} retires with one conversion step"
            );
            assert_eq!(
                TWO_STEP_CONVERSIONS.contains(&conversion),
                !crosses,
                "{conversion:?} belongs to the two-step list exactly when \
                 both of its sides stay narrow"
            );
        }
        assert!(Conversion::None.retires());
        assert!(Conversion::Int4ToInt32.retires());
        assert!(Conversion::Float32ToBfloat16.retires());
        assert!(!Conversion::Int8ToInt9.retires());
        assert!(!Conversion::Float8e4m3ToBfloat16.retires());
    }

    #[test]
    fn the_rngd_fetch_sequencer_drives_three_of_the_four_modes() {
        assert!(Mode::TensorLoop.retires());
        assert!(Mode::IndirectLoop.retires());
        assert!(Mode::TableLookUp.retires());
        assert!(!Mode::TensorLoopWithZeropoints.retires());
        assert_eq!(RENEGADE_S_MODE, Mode::TensorLoopWithZeropoints);
        assert_eq!(RENEGADE_S_MODE.code(), 3);
        // The SFR keeps the whole mode field space, zero points included.
        let word = ModeIndirectTable {
            mode: RENEGADE_S_MODE,
            num_zero_points: 3,
            zero_points: [0x5a, 0xa5],
            entry_size: 0,
            tables: 0,
            table_base: 0,
            access_dimension: 0,
            table_base_mode: false,
            pointer_size: 0,
            zero_point_tail_mode: true,
        }
        .encode()
        .expect("mode word");
        let written = u64::from_le_bytes(word);
        assert_eq!(written & 0xff_ffff, 0xa5_5a_33);
        assert_eq!(
            mode_readback_word(written),
            written & MODE_SFR_READBACK_MASK
        );
    }

    #[test]
    fn the_staging_descriptor_carries_the_whole_source_packet() {
        let source = SOURCE_DESCRIPTOR_OFFSET + DESCRIPTOR_SOURCE_LIMIT;
        let destination =
            SOURCE_DESCRIPTOR_OFFSET + DESCRIPTOR_DESTINATION_LIMIT;
        let pinned = super::super::task::tensor_copy_32(
            0xc010_9000_00,
            0xc010_9001_00,
        )
        .expect("pinned copy");
        assert_eq!(pinned[source..source + 2], [1, 0], "one staged iteration");
        for conversion in CONVERSIONS {
            let task =
                conversion_task(0xc010_9000_00, 0xc010_9001_00, conversion)
                    .expect("task");
            let accesses = if conversion == Conversion::None {
                1
            } else {
                conversion.fetch_accesses().expect("accesses")
            };
            let staged = u16::from_le_bytes([
                task[source],
                task[source + 1],
            ]);
            assert_eq!(staged, accesses, "{conversion:?} stages its packet");
            assert_eq!(
                task[destination..destination + 2],
                task[source..source + 2],
                "{conversion:?} lands every staged iteration"
            );
            assert!(
                u32::from(staged) * u32::from(STAGED_ITERATION_BYTES)
                    >= u32::from(
                        conversion.source_packet_bytes().expect("packet")
                    ),
                "{conversion:?} stages the whole source packet"
            );
            if accesses == 1 {
                assert_eq!(
                    task[..CONFIGURATION_OFFSET],
                    pinned[..CONFIGURATION_OFFSET],
                    "{conversion:?} keeps the pinned descriptors"
                );
            }
        }
    }

    #[test]
    fn the_unnamed_conversion_code_reaches_the_conversion_field() {
        const SOURCE: u64 = 0xc010_9000_00;
        const DESTINATION: u64 = 0xc010_9001_00;
        assert_eq!(CONVERSIONS.len() + 1, usize::from(CONVERSION_CODES));
        for conversion in CONVERSIONS {
            assert_eq!(
                raw_conversion_task(SOURCE, DESTINATION, conversion.code())
                    .expect("named"),
                conversion_task(SOURCE, DESTINATION, conversion)
                    .expect("named"),
                "a named code reaches its named task"
            );
        }
        let raw =
            raw_conversion_task(SOURCE, DESTINATION, UNNAMED_CONVERSION_CODE)
                .expect("raw");
        assert_eq!(
            raw[CONFIGURATION_OFFSET + CONVERSION_BYTE],
            UNNAMED_CONVERSION_CODE,
            "the raw code reaches the type_conversion byte"
        );
        let control = conversion_task(SOURCE, DESTINATION, Conversion::None)
            .expect("control");
        let mut rebuilt = raw;
        rebuilt[CONFIGURATION_OFFSET + CONVERSION_BYTE] = 0;
        assert_eq!(
            rebuilt, control,
            "the unnamed code keeps the pinned copy geometry"
        );
        assert!(raw_conversion_task(SOURCE, DESTINATION, 16).is_err());
    }

    #[test]
    fn mode_task_replaces_only_the_mode_word() {
        let plain =
            super::super::task::tensor_copy_32(0xc010_9000_00, 0xc010_9001_00)
                .expect("copy");
        let mode = ModeIndirectTable {
            mode: Mode::TableLookUp,
            num_zero_points: 0,
            zero_points: [0, 0],
            entry_size: 3,
            tables: 5,
            table_base: 0x1000,
            access_dimension: 2,
            table_base_mode: true,
            pointer_size: 1,
            zero_point_tail_mode: false,
        };
        let task = mode_task(0xc010_9000_00, 0xc010_9001_00, mode)
            .expect("mode task");
        assert_eq!(
            task[CONFIGURATION_OFFSET..CONFIGURATION_OFFSET + 8],
            mode.encode().expect("word")
        );
        assert_eq!(
            task[CONFIGURATION_OFFSET + 8..],
            plain[CONFIGURATION_OFFSET + 8..]
        );
        assert_eq!(task[..CONFIGURATION_OFFSET], plain[..CONFIGURATION_OFFSET]);
        // The zero-point mode additionally names one zero-point dimension
        // and the zero-point words the fetch sequencer reads.
        let points = ModeIndirectTable {
            mode: Mode::TensorLoopWithZeropoints,
            num_zero_points: 3,
            zero_points: [0x5a, 0xa5],
            entry_size: 0,
            tables: 0,
            table_base: 0,
            access_dimension: 0,
            table_base_mode: false,
            pointer_size: 0,
            zero_point_tail_mode: true,
        };
        let task = mode_task(0xc010_9000_00, 0xc010_9001_00, points)
            .expect("zero-point task");
        let map = &task[CONFIGURATION_OFFSET..CONFIGURATION_OFFSET + 352];
        assert_eq!(map[ZERO_POINT_DIMS_BYTE], 1, "one zero-point dimension");
        assert_eq!(
            map[ZERO_POINT_FETCH_LIMIT..ZERO_POINT_FETCH_LIMIT + 2],
            [3, 0],
            "three zero-point words"
        );
        assert_eq!(zero_point_fetch_limit(0), ZERO_POINT_FETCH_WORDS);
        assert_eq!(zero_point_fetch_limit(3), 3);
    }

    #[test]
    fn the_mode_sfr_returns_the_bits_it_latches() {
        assert_eq!(mode_readback_word(0x0800_0000_0000_0002), 2);
        assert_eq!(mode_readback_word(0x2000_0000_0000_0002), 2);
        assert_eq!(
            mode_readback_word(0x3000_0000_0000_0002),
            0x1000_0000_0000_0002
        );
        assert_eq!(mode_readback_word(0x8000_0000_0000_0002), 2);
        assert_eq!(
            mode_readback_word(0x07ff_ffff_ffff_ffff),
            0x07ff_ffff_ffff_ffff,
            "every latched bit below 59 returns"
        );
    }

    #[test]
    fn readback_probe_publishes_the_mode_word_and_reaches_the_fetch_sfr() {
        let task = mode_readback_probe(0x0123_4567_89ab_cdef, RECORD)
            .expect("probe");
        let payload = [16, 17, 18, 19].map(|index| {
            u64::from((word(&task, index) >> 5) & 0xffff)
        });
        let rebuilt = payload
            .into_iter()
            .enumerate()
            .fold(0_u64, |value, (index, part)| {
                value | (part << (16 * u32::try_from(index).expect("part")))
            });
        assert_eq!(rebuilt, 0x0123_4567_89ab_cdef);
        // The SFR argument names address 0xff1000 with one eight-byte word.
        assert_eq!(word(&task, 23), movz_x(1, 0x0100, 1));
        assert_eq!(word(&task, 24), movk_x(1, 0x1000, 2));
        assert_eq!(word(&task, 25), movk_x(1, 0x00ff, 3));
        assert_eq!(word(&task, 30), movz_w(1, 0x0800, 1), "load SFR command");
        // Readback reads eight bytes at TUC_SFR_BASE + 0x1000.
        assert_eq!(word(&task, 46), movz_x(17, 0x0e00, 1));
        assert_eq!(word(&task, 47), 0x9140_0631);
        assert_eq!(word(&task, 48), ldr_x(5, 17, 0));
        assert!(mode_readback_probe(0, 0xc010_9002_20).is_err());
    }

    #[test]
    fn readback_probe_branches_land_on_their_status_writers() {
        let task = mode_readback_probe(3, RECORD).expect("probe");
        assert_eq!(
            word(&task, conditional_target(&task, 15)),
            movz_x(0, 1, 0),
            "queue busy"
        );
        assert_eq!(
            word(&task, conditional_target(&task, 39)),
            movz_x(0, 0, 0),
            "retired"
        );
        assert_eq!(
            word(&task, conditional_target(&task, 41)),
            ldr_x(11, 10, 0x20),
            "poll edge"
        );
        let raw = word(&task, 11);
        assert_eq!(raw & 0xff00_0000, 0xb500_0000, "compare and branch");
        let stack = 11 + usize::try_from((raw >> 5) & 0x7_ffff).expect("delta");
        assert_eq!(word(&task, stack), movz_x(0, 3, 0), "unsuitable stack");
        assert_eq!(
            word(&task, unconditional_target(&task, 43)),
            0xd503_3f9f,
            "the pending path reaches the readback"
        );
        for index in [49, 51] {
            assert_eq!(
                word(&task, unconditional_target(&task, index)),
                str_x(0, 16, 0),
                "the record writer receives every status"
            );
        }
    }

    #[test]
    fn table_probe_publishes_load_table_with_registers_one_and_two() {
        let task = table_load_probe(0x1111_2222_3333_4444, 0x5555_6666, RECORD)
            .expect("probe");
        let command = ((word(&task, 29) >> 5) & 0xffff) << 16
            | ((word(&task, 28) >> 5) & 0xffff);
        assert_eq!(command, 0x1608_4000, "LoadTable reads registers 1 and 2");
        assert_eq!(word(&task, 17), str_x(1, 10, 0x208), "register 1");
        assert_eq!(word(&task, 22), str_x(2, 10, 0x210), "register 2");
        assert_eq!(word(&task, 23), str_x(31, 10, 0x200), "register 0 clears");
        assert_eq!(word(&task, 24), str_x(31, 10, 0x218), "register 3 clears");
        assert_eq!(word(&task, 45), ldr_x(5, 10, 0x208), "register 1 readback");
        assert_eq!(word(&task, 46), ldr_x(6, 10, 0x210), "register 2 readback");
        assert_eq!(
            word(&task, conditional_target(&task, 12)),
            movz_x(0, 1, 0),
            "queue busy"
        );
        assert_eq!(
            word(&task, conditional_target(&task, 38)),
            movz_x(0, 0, 0),
            "retired"
        );
        assert_eq!(
            word(&task, unconditional_target(&task, 47)),
            str_x(0, 16, 0),
            "record writer"
        );
    }

    #[test]
    fn records_decode_into_named_responses() {
        let mut record = [0; TABLE_RECORD_BYTES];
        record[0] = 2;
        record[8] = 7;
        record[16] = 9;
        record[24] = 11;
        record[32] = 13;
        assert_eq!(
            TableLoad::decode(&record).expect("record"),
            TableLoad {
                response: Response::Pending,
                registers: [7, 9],
                remaining: 11,
                head: 13,
            }
        );
        let mut readback = [0; READBACK_RECORD_BYTES];
        readback[0] = 3;
        readback[8] = 5;
        assert_eq!(
            ModeReadback::decode(&readback).expect("record"),
            ModeReadback {
                response: Response::UnsuitableStack,
                word: 5,
                remaining: 0,
                head: 0,
            }
        );
        record[0] = 9;
        assert!(TableLoad::decode(&record).is_err());
    }
}
