//! Recovered RNGD register-file load argument encodings and the complete mode
//! space of the two load commands that fill them.
//!
//! `LoadRegisterFile` (opcode 12) fills the tensor register file and
//! `LoadVectorRegisterFile` (opcode 13) fills the vector register file. Each
//! command names four TUC operand registers holding four packed 64-bit
//! argument records. The pinned packed-field formatters at `0x6c7de00`,
//! `0x6c7e450`, `0x6c7e600`, `0x6c7dfc0`, `0x6c7e150`, `0x6c7e300`,
//! `0x6c7e780` and `0x6c7e880` name every field of those eight records; the
//! tables below carry that layout, and [`modes`] walks the whole space those
//! fields encode: every conversion code, every write mode, every sequencer
//! and interleaving selection, every MAC-row count, every bit of every
//! layout, slice and stride field, the reserved bits the formatters leave
//! unnamed, the six-bit operand index the command word carries, and the
//! `tuc_command_t` option bit.
//!
//! Provenance and verification boundaries are in `REVERSE_ENGINEERING.md`.

use crate::{Error, Result};

/// `LoadRegisterFileArg2`: write-row geometry of a TRF load.
/// Values are raw hardware fields, and zero keeps its raw meaning under any
/// count convention. The record carries row geometry alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteRows {
    /// First register-file row the load writes.
    pub row_base: u16,
    /// Rows the load writes.
    pub row_count: u16,
    /// MAC rows the load feeds.
    pub mac_rows: u8,
    /// Flits each write period carries.
    pub flits_per_period: u16,
    /// Flits each write period consumes.
    pub valid_flits_per_period: u16,
}

impl WriteRows {
    /// Pack the five range-checked row-geometry fields; reserved bits stay
    /// zero.
    ///
    /// # Errors
    /// Rejects a field value wider than the bits the pinned `Arg2` formatter
    /// prints for it.
    pub fn encode(self) -> Result<[u8; 8]> {
        if self.row_base >= 4096
            || self.row_count >= 4096
            || self.mac_rows >= 16
            || self.flits_per_period >= 4096
            || self.valid_flits_per_period >= 4096
        {
            return Err(Error::Invalid(
                "RNGD register-file write field out of range",
            ));
        }
        Ok((u64::from(self.row_base)
            | (u64::from(self.row_count) << 16)
            | (u64::from(self.mac_rows) << 28)
            | (u64::from(self.flits_per_period) << 32)
            | (u64::from(self.valid_flits_per_period) << 48))
            .to_le_bytes())
    }
}

/// One named field of one operand record, exactly as the pinned formatter
/// prints it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    /// Field name the pinned formatter prints.
    pub name: &'static str,
    /// Operand record this field belongs to, 0 for `Arg0` through 3 for
    /// `Arg3`.
    pub slot: u8,
    /// Least significant bit the field occupies inside its 64-bit record.
    pub lsb: u8,
    /// Bits the field occupies.
    pub width: u8,
}

impl FieldSpec {
    /// Mask of the value the field holds, before the shift to its position.
    /// A width of 64 or wider yields every bit of the record.
    pub const fn mask(self) -> u64 {
        width_mask(self.width)
    }

    /// Bits of the record this field owns, in place. A field reaching past
    /// the 64-bit record owns no bits.
    pub fn placed_mask(self) -> u64 {
        self.mask().checked_shl(u32::from(self.lsb)).unwrap_or_default()
    }

    /// Place one in-range value at the field's position inside its record.
    ///
    /// # Errors
    /// Rejects a value wider than the field and a field reaching past the
    /// 64-bit record.
    pub fn place(self, value: u64) -> Result<u64> {
        if value > self.mask() {
            return Err(Error::Invalid("register-file field value out of range"));
        }
        value
            .checked_shl(u32::from(self.lsb))
            .ok_or(Error::Invalid("register-file field leaves its record"))
    }
}

/// `LoadRegisterFile` operand records, in operand order.
/// `Arg0` carries the fetch window and the conversion and write selections,
/// `Arg1` the packet layout and slice selection, `Arg2` the write-row
/// geometry, and `Arg3` four iteration limits with four strides.
pub const TENSOR_FIELDS: [FieldSpec; 30] = [
    FieldSpec { name: "fetch_base", slot: 0, lsb: 0, width: 24 },
    FieldSpec { name: "fetch_size", slot: 0, lsb: 24, width: 8 },
    FieldSpec { name: "rx_flit_count", slot: 0, lsb: 32, width: 16 },
    FieldSpec { name: "type_conversion", slot: 0, lsb: 48, width: 4 },
    FieldSpec { name: "register_file_write_mode", slot: 0, lsb: 52, width: 2 },
    FieldSpec { name: "fetch_sequencer_mode", slot: 0, lsb: 54, width: 1 },
    FieldSpec { name: "write_mac_row_interleaving", slot: 0, lsb: 55, width: 1 },
    FieldSpec { name: "zeropoint", slot: 0, lsb: 56, width: 8 },
    FieldSpec { name: "topology", slot: 1, lsb: 0, width: 8 },
    FieldSpec { name: "slice_dim", slot: 1, lsb: 8, width: 8 },
    FieldSpec { name: "dim0_size", slot: 1, lsb: 16, width: 8 },
    FieldSpec { name: "dim1_size", slot: 1, lsb: 24, width: 8 },
    FieldSpec { name: "flits_per_packet", slot: 1, lsb: 32, width: 8 },
    FieldSpec { name: "dim0_chunk_size", slot: 1, lsb: 40, width: 8 },
    FieldSpec {
        name: "register_file_write_skip_flit_count",
        slot: 1,
        lsb: 48,
        width: 10,
    },
    FieldSpec { name: "interleaving_flit_count_high", slot: 1, lsb: 58, width: 6 },
    FieldSpec { name: "register_file_write_row_base", slot: 2, lsb: 0, width: 12 },
    FieldSpec { name: "register_file_write_row_count", slot: 2, lsb: 16, width: 12 },
    FieldSpec { name: "register_file_write_mac_rows", slot: 2, lsb: 28, width: 4 },
    FieldSpec {
        name: "register_file_write_flits_per_period",
        slot: 2,
        lsb: 32,
        width: 12,
    },
    FieldSpec {
        name: "register_file_write_valid_flits_per_period",
        slot: 2,
        lsb: 48,
        width: 12,
    },
    FieldSpec { name: "interleaving_flit_count_low", slot: 2, lsb: 60, width: 4 },
    FieldSpec { name: "limit1", slot: 3, lsb: 0, width: 8 },
    FieldSpec { name: "limit2", slot: 3, lsb: 8, width: 8 },
    FieldSpec { name: "limit3", slot: 3, lsb: 16, width: 8 },
    FieldSpec { name: "limit4", slot: 3, lsb: 24, width: 8 },
    FieldSpec { name: "stride1", slot: 3, lsb: 32, width: 8 },
    FieldSpec { name: "stride2", slot: 3, lsb: 40, width: 8 },
    FieldSpec { name: "stride3", slot: 3, lsb: 48, width: 8 },
    FieldSpec { name: "stride4", slot: 3, lsb: 56, width: 8 },
];

/// `LoadVectorRegisterFile` operand records, in operand order.
/// `Arg0` carries the fetch window, the conversion code and the sequencer
/// selection, `Arg1` the packet layout and slice selection, `Arg2` the row
/// window with its row stride, and `Arg3` four iteration limits with four
/// strides.
pub const VECTOR_FIELDS: [FieldSpec; 22] = [
    FieldSpec { name: "fetch_base", slot: 0, lsb: 0, width: 24 },
    FieldSpec { name: "fetch_size", slot: 0, lsb: 24, width: 8 },
    FieldSpec { name: "rx_flit_count", slot: 0, lsb: 32, width: 16 },
    FieldSpec { name: "type_conversion", slot: 0, lsb: 48, width: 4 },
    FieldSpec { name: "fetch_sequencer_mode", slot: 0, lsb: 54, width: 1 },
    FieldSpec { name: "topology", slot: 1, lsb: 0, width: 8 },
    FieldSpec { name: "slice_dim", slot: 1, lsb: 8, width: 8 },
    FieldSpec { name: "dim0_size", slot: 1, lsb: 16, width: 8 },
    FieldSpec { name: "dim1_size", slot: 1, lsb: 24, width: 8 },
    FieldSpec { name: "words_per_packet", slot: 1, lsb: 32, width: 16 },
    FieldSpec {
        name: "register_file_write_skip_flit_count",
        slot: 1,
        lsb: 48,
        width: 16,
    },
    FieldSpec { name: "register_file_write_row_base", slot: 2, lsb: 0, width: 16 },
    FieldSpec { name: "register_file_write_row_count", slot: 2, lsb: 16, width: 16 },
    FieldSpec { name: "register_file_write_row_stride", slot: 2, lsb: 32, width: 8 },
    FieldSpec { name: "limit1", slot: 3, lsb: 0, width: 8 },
    FieldSpec { name: "limit2", slot: 3, lsb: 8, width: 8 },
    FieldSpec { name: "limit3", slot: 3, lsb: 16, width: 8 },
    FieldSpec { name: "limit4", slot: 3, lsb: 24, width: 8 },
    FieldSpec { name: "stride1", slot: 3, lsb: 32, width: 8 },
    FieldSpec { name: "stride2", slot: 3, lsb: 40, width: 8 },
    FieldSpec { name: "stride3", slot: 3, lsb: 48, width: 8 },
    FieldSpec { name: "stride4", slot: 3, lsb: 56, width: 8 },
];

/// Composite values the ten-bit interleaving flit count takes: every single
/// bit position and the saturated count. The count spans two operand records,
/// with its low four bits in `Arg2` and its high six bits in `Arg1`.
pub const INTERLEAVING_VALUES: [u64; 11] =
    [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 0x3ff];

/// Operand words the pinned BF16 dot schedule loads into the tensor register
/// file: SRAM base 32 with fetch length 32, the verified conversion and slice
/// geometry, and row count 2 over 8 MAC rows with period 1.
pub const PINNED_SCHEDULE_WORDS: [u64; 4] =
    [0x0000_0000_2000_0020, 0x0000_0101_0604_0809, 0x0001_0001_8002_0000, 0];

/// TUC general registers the pinned BF16 dot schedule names for its load,
/// quoted from the control task at `dot::CONTROL`: three loaded registers and
/// register 0 for the fourth argument.
pub const PINNED_SCHEDULE_REGISTERS: [u8; 4] = [9, 10, 11, 0];

/// TUC general registers the probe names to reach the top of the 64-register
/// file, so the run establishes the span of the six-bit operand index field.
pub const HIGH_OPERAND_REGISTERS: [u8; 4] = [60, 61, 62, 63];

/// TUC general registers every other mode names, in `Arg0` through `Arg3`
/// order.
pub const BASE_OPERAND_REGISTERS: [u8; 4] = [0, 1, 2, 3];

/// Register file a load command fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// Tensor register file, filled by `LoadRegisterFile`.
    Tensor,
    /// Vector register file, filled by `LoadVectorRegisterFile`.
    Vector,
}

impl Unit {
    /// TUC opcode the seven-bit command field carries for this register file.
    pub const fn opcode(self) -> u8 {
        match self {
            Self::Tensor => 12,
            Self::Vector => 13,
        }
    }

    /// Short identifier this register file carries in evidence rows.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Tensor => "trf",
            Self::Vector => "vrf",
        }
    }

    /// Field table of the four operand records this register file consumes.
    pub const fn fields(self) -> &'static [FieldSpec] {
        match self {
            Self::Tensor => &TENSOR_FIELDS,
            Self::Vector => &VECTOR_FIELDS,
        }
    }

    /// Bits of the four operand records the pinned formatters leave unnamed,
    /// one mask per record.
    pub fn reserved_mask(self) -> [u64; 4] {
        let mut named = [0_u64; 4];
        for field in self.fields() {
            if let Some(slot) = named.get_mut(usize::from(field.slot)) {
                *slot |= field.placed_mask();
            }
        }
        [!named[0], !named[1], !named[2], !named[3]]
    }

    /// Bits of the four operand records the pinned formatters name, one mask
    /// per record.
    pub fn named_mask(self) -> [u64; 4] {
        let reserved = self.reserved_mask();
        [!reserved[0], !reserved[1], !reserved[2], !reserved[3]]
    }

    /// Selections this register file carries beyond its per-field walk, in
    /// probe order.
    pub const fn extras(self) -> &'static [Selection] {
        match self {
            Self::Tensor => &TENSOR_EXTRAS,
            Self::Vector => &VECTOR_EXTRAS,
        }
    }

    /// Both register files, in probe order.
    pub const fn all() -> [Self; 2] {
        [Self::Tensor, Self::Vector]
    }
}

/// Selections the tensor register file carries beyond its per-field walk.
pub const TENSOR_EXTRAS: [Selection; 6] = [
    Selection::Saturated,
    Selection::Reserved,
    Selection::AllBits,
    Selection::HighOperands,
    Selection::OptionBit,
    Selection::PinnedSchedule,
];

/// Selections the vector register file carries beyond its per-field walk.
pub const VECTOR_EXTRAS: [Selection; 5] = [
    Selection::Saturated,
    Selection::Reserved,
    Selection::AllBits,
    Selection::HighOperands,
    Selection::OptionBit,
];

/// Mask a field of `width` bits holds, before the shift to its position.
pub const fn width_mask(width: u8) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1_u64 << width) - 1
    }
}

/// Values one field carries across the probe: every value of a selector four
/// bits wide or narrower, and every single-bit position plus the saturated
/// value of a wider layout, slice or stride field. The zero value belongs to
/// the baseline mode, which covers it once for the whole record set.
pub fn value_count(width: u8) -> usize {
    if width <= 4 {
        (1_usize << width) - 1
    } else {
        usize::from(width) + 1
    }
}

/// Value at `index` in the probe order [`value_count`] describes, and `None`
/// past the values that order holds.
pub fn value_at(width: u8, index: usize) -> Option<u64> {
    if width <= 4 {
        let value = u64::try_from(index).ok()? + 1;
        if value <= width_mask(width) {
            Some(value)
        } else {
            None
        }
    } else if index < usize::from(width) {
        Some(1_u64 << index)
    } else if index == usize::from(width) {
        Some(width_mask(width))
    } else {
        None
    }
}

/// What one probe case varies inside the operand records and the command
/// word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// Every operand record holds zero.
    Baseline,
    /// One named field carries one probed value while every other field of
    /// every record holds zero.
    Field {
        /// Field the case varies.
        field: FieldSpec,
        /// Value the field carries.
        value: u64,
    },
    /// The ten-bit interleaving flit count, split across `Arg1` and `Arg2`.
    Interleaving {
        /// Composite count the two halves carry.
        value: u64,
    },
    /// Every field of every operand record carries its maximum value, leaving
    /// the reserved bits at zero.
    Saturated,
    /// Every bit the pinned formatters leave unnamed carries one, leaving the
    /// named fields at zero.
    Reserved,
    /// Every bit of every operand record carries one.
    AllBits,
    /// The saturated record set in the top four TUC general registers, named
    /// by the six-bit operand index field.
    HighOperands,
    /// The zero record set published with the `tuc_command_t` option bit.
    OptionBit,
    /// The pinned BF16 dot schedule's three-register tensor load.
    PinnedSchedule,
}

/// One probe case: a register file with the selection that names its operand
/// words, its operand registers and its option bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    /// Register file the load command fills.
    pub unit: Unit,
    /// Selection the case varies.
    pub selection: Selection,
}

impl Mode {
    /// TUC opcode of this mode's load command.
    pub const fn opcode(self) -> u8 {
        self.unit.opcode()
    }

    /// TUC operand register indices the command word names, in `Arg0` through
    /// `Arg3` order. The pinned schedule keeps the three-register form the
    /// stress helper emits, and the high-operand mode reaches the top of the
    /// 64-register file.
    pub const fn operands(self) -> [u8; 4] {
        match self.selection {
            Selection::PinnedSchedule => PINNED_SCHEDULE_REGISTERS,
            Selection::HighOperands => HIGH_OPERAND_REGISTERS,
            _ => BASE_OPERAND_REGISTERS,
        }
    }

    /// State of the `tuc_command_t` option bit this mode publishes.
    pub const fn option(self) -> bool {
        matches!(self.selection, Selection::OptionBit)
    }

    /// Operand words this mode loads into the four named TUC registers.
    pub fn words(self) -> [u64; 4] {
        let mut words = [0_u64; 4];
        match self.selection {
            Selection::Baseline | Selection::OptionBit => {}
            Selection::Field { field, value } => {
                if let Some(slot) = words.get_mut(usize::from(field.slot)) {
                    *slot |= (value & field.mask()) << field.lsb;
                }
            }
            Selection::Interleaving { value } => {
                for field in self.unit.fields() {
                    if field.name == "interleaving_flit_count_low" {
                        words[usize::from(field.slot).min(3)] |=
                            (value & field.mask()) << field.lsb;
                    }
                    if field.name == "interleaving_flit_count_high" {
                        words[usize::from(field.slot).min(3)] |=
                            ((value >> 4) & field.mask()) << field.lsb;
                    }
                }
            }
            Selection::Saturated | Selection::HighOperands => {
                words = self.unit.named_mask();
            }
            Selection::Reserved => words = self.unit.reserved_mask(),
            Selection::AllBits => words = [u64::MAX; 4],
            Selection::PinnedSchedule => words = PINNED_SCHEDULE_WORDS,
        }
        words
    }
}

/// Modes the probe enumerates for one register file.
pub fn mode_count(unit: Unit) -> usize {
    let mut total = 1 + unit.extras().len();
    for field in unit.fields() {
        total += value_count(field.width);
    }
    if matches!(unit, Unit::Tensor) {
        total += INTERLEAVING_VALUES.len();
    }
    total
}

/// Modes the probe enumerates across both register files in one run.
pub fn total_mode_count() -> usize {
    Unit::all().into_iter().map(mode_count).sum()
}

/// Mode at `index` in one register file's enumeration order.
pub fn mode_at(unit: Unit, index: usize) -> Option<Mode> {
    if index == 0 {
        return Some(Mode { unit, selection: Selection::Baseline });
    }
    let mut cursor = index - 1;
    for field in unit.fields() {
        let count = value_count(field.width);
        if cursor < count {
            let value = value_at(field.width, cursor)?;
            return Some(Mode {
                unit,
                selection: Selection::Field { field: *field, value },
            });
        }
        cursor -= count;
    }
    if matches!(unit, Unit::Tensor) {
        if let Some(value) = INTERLEAVING_VALUES.get(cursor) {
            return Some(Mode {
                unit,
                selection: Selection::Interleaving { value: *value },
            });
        }
        cursor -= INTERLEAVING_VALUES.len();
    }
    unit.extras()
        .get(cursor)
        .map(|selection| Mode { unit, selection: *selection })
}

/// Walk of every mode of both register files, tensor file first.
#[derive(Clone, Copy, Debug)]
pub struct Modes {
    unit: usize,
    index: usize,
}

impl Iterator for Modes {
    type Item = Mode;

    fn next(&mut self) -> Option<Mode> {
        loop {
            let unit = *Unit::all().get(self.unit)?;
            match mode_at(unit, self.index) {
                Some(mode) => {
                    self.index += 1;
                    return Some(mode);
                }
                None => {
                    self.unit += 1;
                    self.index = 0;
                }
            }
        }
    }
}

/// Every mode of both register files, in probe order.
pub fn modes() -> Modes {
    Modes { unit: 0, index: 0 }
}

/// Bytes the probe publishes at the record address.
pub const RECORD_BYTES: usize = 64;
/// Bytes the emitted control task occupies.
pub const TASK_BYTES: usize = 384;
/// Poll iterations the task spends waiting for the queue head to retire the
/// published load command before it reports [`Response::Held`].
pub const POLL_BUDGET: u64 = 0x40_0000;
/// Instructions the emitted control task contains.
pub const INSTRUCTIONS: usize = 78;
/// TUC general registers the command word reaches through its six-bit
/// operand index field.
pub const GENERAL_REGISTERS: u8 = 64;

/// Controller response to one published register-file load command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    /// The controller advanced the queue head past the load command.
    Retired,
    /// The queue holds work at task start, so the probe keeps its
    /// command word.
    QueueBusy,
    /// The controller kept the queue head behind the published tail for the
    /// whole poll budget.
    Held,
}

impl Response {
    /// Name this response carries in evidence rows.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Retired => "Retired",
            Self::QueueBusy => "QueueBusy",
            Self::Held => "Held",
        }
    }
}

/// One record the probe publishes to caller-owned DRAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeRecord {
    /// Opcode of the load command the task published.
    pub opcode: u8,
    /// Controller response to that command.
    pub response: Response,
    /// Poll budget the task keeps.
    pub unspent_poll_budget: u64,
    /// Queue head the task reads last.
    pub queue_head: u64,
    /// Operand words the task reads back from the four named TUC registers.
    pub operand_words: [u64; 4],
}

/// Pack one register-file load command word exactly as `tuc_command_t` lays
/// its fields out: opcode at bit 25, operands at bits 19, 13, 7 and 1, and the
/// option bit at bit 0.
///
/// # Errors
/// Rejects an operand index wider than six bits.
pub fn load_command_word(unit: Unit, operands: [u8; 4], option: bool) -> Result<u32> {
    if operands.iter().any(|operand| *operand >= GENERAL_REGISTERS) {
        return Err(Error::Invalid("TUC operand index exceeds six bits"));
    }
    let mut word = u32::from(unit.opcode()) << 25;
    for (operand, shift) in operands.iter().zip([19_u32, 13, 7, 1]) {
        word |= u32::from(*operand) << shift;
    }
    Ok(word | u32::from(option))
}

/// Read one record [`mode_probe`] publishes.
///
/// # Errors
/// Rejects a record naming an opcode outside the two load commands and a
/// response value outside the three the task writes.
pub fn decode_record(bytes: &[u8; RECORD_BYTES]) -> Result<ProbeRecord> {
    let word = |index: usize| {
        let mut slot = [0_u8; 8];
        slot.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
        u64::from_le_bytes(slot)
    };
    let opcode = u8::try_from(word(0))
        .map_err(|_| Error::Invalid("probe record opcode exceeds a byte"))?;
    if opcode != Unit::Tensor.opcode() && opcode != Unit::Vector.opcode() {
        return Err(Error::Invalid("probe record names another opcode"));
    }
    let response = match word(1) {
        0 => Response::Retired,
        1 => Response::QueueBusy,
        2 => Response::Held,
        _ => return Err(Error::Invalid("unknown probe record response")),
    };
    Ok(ProbeRecord {
        opcode,
        response,
        unspent_poll_budget: word(2),
        queue_head: word(3),
        operand_words: [word(4), word(5), word(6), word(7)],
    })
}

fn movz(register: u32, immediate: u16) -> u32 {
    0xd280_0000 | (u32::from(immediate) << 5) | register
}

fn movk(register: u32, immediate: u16, shift: u32) -> u32 {
    0xf280_0000 | (shift << 21) | (u32::from(immediate) << 5) | register
}

fn branch(delta: i32) -> u32 {
    0x1400_0000 | (u32::from_ne_bytes(delta.to_ne_bytes()) & 0x03ff_ffff)
}

fn branch_if(delta: i32, condition: u32) -> u32 {
    0x5400_0000
        | ((u32::from_ne_bytes(delta.to_ne_bytes()) & 0x0007_ffff) << 5)
        | condition
}

fn halfword(value: u64, shift: u32) -> u16 {
    u16::try_from((value >> shift) & 0xffff).unwrap_or_default()
}

/// `str x1, [x17, #register * 8]`, which writes one TUC general register.
fn store_operand(register: u8) -> u32 {
    0xf900_0221 | (u32::from(register) << 10)
}

/// `ldr x<20 + slot>, [x17, #register * 8]`, which reads one TUC general
/// register back.
fn load_operand(register: u8, slot: u32) -> u32 {
    0xf940_0234 | (u32::from(register) << 10) | slot
}

/// Emit an ARM control task that loads one mode's four operand words into the
/// TUC general registers its command word names, reads those registers back,
/// publishes the load command word, and reports what the controller does with
/// it.
///
/// The `record` address receives eight little-endian words: the load opcode,
/// the [`Response`] discriminant, the unspent poll budget, the queue head the
/// task reads last, and the four operand words the task reads back from the
/// named general registers before publication. The address lies in
/// caller-owned DRAM on a 64-byte boundary, so the task's single cache-line
/// clean publishes the whole record. The task exits with status zero on every
/// path, so one held command leaves the session usable for the record the next
/// case reads.
///
/// Execution requires an idle TUC queue, exclusive ownership of PE0 and of the
/// four named TUC general registers, and a task load address aligned to 256
/// bytes.
///
/// # Errors
/// Rejects a record address off a 64-byte boundary, an operand index the
/// six-bit command field rejects, and a mode naming one register twice.
pub fn mode_probe(mode: Mode, record: u64) -> Result<[u8; TASK_BYTES]> {
    if record == 0 || !record.is_multiple_of(64) {
        return Err(Error::Invalid("probe record needs a 64-byte alignment"));
    }
    let registers = mode.operands();
    let command = load_command_word(mode.unit, registers, mode.option())?;
    for (index, register) in registers.iter().enumerate() {
        if registers[..index].contains(register) {
            return Err(Error::Invalid("a mode names one TUC register twice"));
        }
    }
    let operands = mode.words();
    const BUSY: i32 = 61;
    const RETIRED: i32 = 59;
    const RECORD: i32 = 62;
    let mut words = [0_u32; INSTRUCTIONS];
    words[0] = movz(10, 0);
    words[1] = movk(10, 0x0c00, 1);
    words[2] = movz(16, halfword(record, 0));
    words[3] = movk(16, halfword(record, 16), 1);
    words[4] = movk(16, halfword(record, 32), 2);
    words[5] = movk(16, halfword(record, 48), 3);
    words[6] = movz(15, 0);
    words[7] = movz(20, 0);
    words[8] = movz(21, 0);
    words[9] = movz(22, 0);
    words[10] = movz(23, 0);
    // 0x2c: x17 reaches TUC_GENERAL_REGISTERS; an occupied queue reports busy.
    words[11] = 0x9108_0151;
    words[12] = 0xf940_114b;
    words[13] = 0xf940_154c;
    words[14] = 0xeb0c_017f;
    words[15] = branch_if(BUSY - 15, 1);
    // 0x40: materialize the four operand words and store them at the named
    // general registers.
    for (slot, (value, register)) in
        operands.iter().zip(registers.iter()).enumerate()
    {
        let base = 16 + 5 * slot;
        words[base] = movz(1, halfword(*value, 0));
        words[base + 1] = movk(1, halfword(*value, 16), 1);
        words[base + 2] = movk(1, halfword(*value, 32), 2);
        words[base + 3] = movk(1, halfword(*value, 48), 3);
        words[base + 4] = store_operand(*register);
    }
    // 0x90: read the four named registers back, so the record names what the
    // controller reads.
    words[36] = 0xd503_3f9f;
    for (slot, register) in registers.iter().enumerate() {
        let target = u32::try_from(slot)
            .map_err(|_| Error::Invalid("operand slot exceeds a word"))?;
        words[37 + slot] = load_operand(*register, target);
    }
    // 0xa4: store the load command at the tail entry, then advance the tail.
    words[41] = 0x9104_014d;
    words[42] = movz(1, halfword(u64::from(command), 0));
    words[43] = movk(1, halfword(u64::from(command), 16), 1);
    words[44] = 0x8b0c_09ae;
    words[45] = 0xb900_01c1;
    words[46] = 0x9100_058c;
    words[47] = 0xd340_158c;
    words[48] = 0xd503_3f9f;
    words[49] = 0xf900_154c;
    // 0xc8: bounded poll for the head to reach the published tail.
    words[50] = movz(15, halfword(POLL_BUDGET, 0));
    words[51] = movk(15, halfword(POLL_BUDGET, 16), 1);
    words[52] = 0xf940_114b;
    words[53] = 0xeb0c_017f;
    words[54] = branch_if(RETIRED - 54, 0);
    words[55] = 0xf100_05ef;
    words[56] = branch_if(52 - 56, 1);
    // 0xe4: held, retired and busy responses.
    words[57] = movz(2, 2);
    words[58] = branch(RECORD - 58);
    words[59] = movz(2, 0);
    words[60] = branch(RECORD - 60);
    words[61] = movz(2, 1);
    // 0xf8: publish the record and clean its cache line.
    words[62] = movz(3, u16::from(mode.opcode()));
    words[63] = 0xf900_0203;
    words[64] = 0xf900_0602;
    words[65] = 0xf900_0a0f;
    words[66] = 0xf900_0e0b;
    words[67] = 0xf900_1214;
    words[68] = 0xf900_1615;
    words[69] = 0xf900_1a16;
    words[70] = 0xf900_1e17;
    words[71] = 0xd503_3f9f;
    words[72] = 0xd50b_7a30;
    words[73] = 0xd503_3f9f;
    // 0x128: exit(0) through the pinned firmware coroutine.
    words[74] = 0xd280_0000;
    words[75] = 0x5282_1809;
    words[76] = 0x72a0_0029;
    words[77] = 0xd61f_0120;
    let mut bytes = [0; TASK_BYTES];
    for (output, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        output.copy_from_slice(&word.to_le_bytes());
    }
    Ok(bytes)
}
