//! The register-file load mode space must cover every field the pinned
//! operand-record formatters name, every bit those formatters leave unnamed,
//! and the operand index and option bit the command word carries. The encoder
//! must pack each mode where an independent model puts it, the emitted probe
//! must publish the load opcode with those words at the registers it names,
//! and the pinned hardware run must agree with the same model recomputed here.
use polytime_machine_npu::arch::furiosa::rngd::{
    operand::{
        LoadRegisterFileArg0, LoadRegisterFileArg1, LoadRegisterFileArg2,
        LoadRegisterFileArg3, LoadVectorRegisterFileArg0,
        LoadVectorRegisterFileArg1, LoadVectorRegisterFileArg2,
        LoadVectorRegisterFileArg3,
    },
    register_file::{
        self, Mode, Response, Selection, Unit, INSTRUCTIONS, RECORD_BYTES,
        TASK_BYTES,
    },
};
use std::collections::BTreeSet;

/// Probe record window this requirement owns.
const RECORD: u64 = 0xc010_b000_00;

/// The field layout the pinned packed-field formatters print, restated here
/// as `(register file, operand record, field, low bit, width)`.
const PINNED_FIELDS: [(&str, u8, &str, u8, u8); 52] = [
    ("trf", 0, "fetch_base", 0, 24),
    ("trf", 0, "fetch_size", 24, 8),
    ("trf", 0, "rx_flit_count", 32, 16),
    ("trf", 0, "type_conversion", 48, 4),
    ("trf", 0, "register_file_write_mode", 52, 2),
    ("trf", 0, "fetch_sequencer_mode", 54, 1),
    ("trf", 0, "write_mac_row_interleaving", 55, 1),
    ("trf", 0, "zeropoint", 56, 8),
    ("trf", 1, "topology", 0, 8),
    ("trf", 1, "slice_dim", 8, 8),
    ("trf", 1, "dim0_size", 16, 8),
    ("trf", 1, "dim1_size", 24, 8),
    ("trf", 1, "flits_per_packet", 32, 8),
    ("trf", 1, "dim0_chunk_size", 40, 8),
    ("trf", 1, "register_file_write_skip_flit_count", 48, 10),
    ("trf", 1, "interleaving_flit_count_high", 58, 6),
    ("trf", 2, "register_file_write_row_base", 0, 12),
    ("trf", 2, "register_file_write_row_count", 16, 12),
    ("trf", 2, "register_file_write_mac_rows", 28, 4),
    ("trf", 2, "register_file_write_flits_per_period", 32, 12),
    ("trf", 2, "register_file_write_valid_flits_per_period", 48, 12),
    ("trf", 2, "interleaving_flit_count_low", 60, 4),
    ("trf", 3, "limit1", 0, 8),
    ("trf", 3, "limit2", 8, 8),
    ("trf", 3, "limit3", 16, 8),
    ("trf", 3, "limit4", 24, 8),
    ("trf", 3, "stride1", 32, 8),
    ("trf", 3, "stride2", 40, 8),
    ("trf", 3, "stride3", 48, 8),
    ("trf", 3, "stride4", 56, 8),
    ("vrf", 0, "fetch_base", 0, 24),
    ("vrf", 0, "fetch_size", 24, 8),
    ("vrf", 0, "rx_flit_count", 32, 16),
    ("vrf", 0, "type_conversion", 48, 4),
    ("vrf", 0, "fetch_sequencer_mode", 54, 1),
    ("vrf", 1, "topology", 0, 8),
    ("vrf", 1, "slice_dim", 8, 8),
    ("vrf", 1, "dim0_size", 16, 8),
    ("vrf", 1, "dim1_size", 24, 8),
    ("vrf", 1, "words_per_packet", 32, 16),
    ("vrf", 1, "register_file_write_skip_flit_count", 48, 16),
    ("vrf", 2, "register_file_write_row_base", 0, 16),
    ("vrf", 2, "register_file_write_row_count", 16, 16),
    ("vrf", 2, "register_file_write_row_stride", 32, 8),
    ("vrf", 3, "limit1", 0, 8),
    ("vrf", 3, "limit2", 8, 8),
    ("vrf", 3, "limit3", 16, 8),
    ("vrf", 3, "limit4", 24, 8),
    ("vrf", 3, "stride1", 32, 8),
    ("vrf", 3, "stride2", 40, 8),
    ("vrf", 3, "stride3", 48, 8),
    ("vrf", 3, "stride4", 56, 8),
];

/// Modes the enumeration covers: 324 tensor cases and 258 vector cases.
const ENUMERATED: usize = 582;

/// Named field values the pinned BF16 dot schedule carries, read off the
/// control task at `dot::CONTROL`.
const PINNED_SCHEDULE_VALUES: [(&str, u64); 12] = [
    ("fetch_base", 32),
    ("fetch_size", 32),
    ("topology", 9),
    ("slice_dim", 8),
    ("dim0_size", 4),
    ("dim1_size", 6),
    ("flits_per_packet", 1),
    ("dim0_chunk_size", 1),
    ("register_file_write_row_count", 2),
    ("register_file_write_mac_rows", 8),
    ("register_file_write_flits_per_period", 1),
    ("register_file_write_valid_flits_per_period", 1),
];

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-register-file.json"))
        .expect("pinned register-file evidence")
}

fn verified() -> bool {
    evidence()["register_file_verified"].as_bool() == Some(true)
}

/// Case name the probe prints, rebuilt from the mode identity.
fn case_name(mode: Mode) -> String {
    let tag = mode.unit.tag();
    match mode.selection {
        Selection::Baseline => format!("{tag}-baseline"),
        Selection::Field { field, value } => {
            format!("{tag}-arg{}-{}-{value:#x}", field.slot, field.name)
        }
        Selection::Interleaving { value } => {
            format!("{tag}-interleaving-{value:#x}")
        }
        Selection::Saturated => format!("{tag}-saturated"),
        Selection::Reserved => format!("{tag}-reserved-bits"),
        Selection::AllBits => format!("{tag}-all-bits"),
        Selection::HighOperands => format!("{tag}-high-operand-registers"),
        Selection::OptionBit => format!("{tag}-option-bit"),
        Selection::PinnedSchedule => format!("{tag}-pinned-bf16-schedule"),
    }
}

/// One named field of the pinned table.
fn pinned_field(tag: &str, name: &str) -> (u8, u8, u8) {
    PINNED_FIELDS
        .iter()
        .find(|(unit, _, field, _, _)| *unit == tag && *field == name)
        .map(|(_, slot, _, lsb, width)| (*slot, *lsb, *width))
        .expect("the pinned table names this field")
}

/// Bits the pinned table names in each record of one register file.
fn named_mask(tag: &str) -> [u64; 4] {
    let mut named = [0_u64; 4];
    for (unit, slot, _, lsb, width) in PINNED_FIELDS {
        if unit == tag {
            named[usize::from(slot)] |= ((1_u64 << width) - 1) << lsb;
        }
    }
    named
}

/// TUC general registers the model expects the command word to name.
fn model_registers(mode: Mode) -> [u8; 4] {
    match mode.selection {
        Selection::PinnedSchedule => [9, 10, 11, 0],
        Selection::HighOperands => [60, 61, 62, 63],
        _ => [0, 1, 2, 3],
    }
}

/// Command word the model expects, packed straight from `tuc_command_t`.
fn model_command(mode: Mode) -> u32 {
    let mut word = u32::from(mode.opcode()) << 25;
    for (register, shift) in model_registers(mode).iter().zip([19_u32, 13, 7, 1]) {
        word |= u32::from(*register) << shift;
    }
    word | u32::from(mode.option())
}

/// Independent packing of one mode's four operand words.
fn model_words(mode: Mode) -> [u64; 4] {
    let tag = mode.unit.tag();
    let named = named_mask(tag);
    let mut words = [0_u64; 4];
    match mode.selection {
        Selection::Baseline | Selection::OptionBit => {}
        Selection::Field { field, value } => {
            let (slot, lsb, width) = pinned_field(tag, field.name);
            assert_eq!(slot, field.slot, "{} keeps its record", field.name);
            assert!(value < (1_u64 << width), "{} stays in range", field.name);
            words[usize::from(slot)] = value << lsb;
        }
        Selection::Interleaving { value } => {
            let (low_slot, low_lsb, low_width) =
                pinned_field(tag, "interleaving_flit_count_low");
            let (high_slot, high_lsb, high_width) =
                pinned_field(tag, "interleaving_flit_count_high");
            words[usize::from(low_slot)] |=
                (value & ((1_u64 << low_width) - 1)) << low_lsb;
            words[usize::from(high_slot)] |=
                ((value >> low_width) & ((1_u64 << high_width) - 1)) << high_lsb;
        }
        Selection::Saturated | Selection::HighOperands => words = named,
        Selection::Reserved => {
            words = [!named[0], !named[1], !named[2], !named[3]];
        }
        Selection::AllBits => words = [u64::MAX; 4],
        Selection::PinnedSchedule => {
            for (name, value) in PINNED_SCHEDULE_VALUES {
                let (slot, lsb, width) = pinned_field(tag, name);
                assert!(value < (1_u64 << width), "{name} stays in range");
                words[usize::from(slot)] |= value << lsb;
            }
        }
    }
    words
}

macro_rules! pack {
    ($ty:ident { $field:ident }, $value:expr) => {
        u64::from_le_bytes(
            $ty { $field: $value, ..Default::default() }
                .encode()
                .expect("the pinned operand encoder accepts an in-range field"),
        )
    };
}

/// Placement the independently pinned operand encoders in `operand.rs` give
/// one named field, which `tests/operand_encoding.rs` holds to the formatter
/// evidence.
fn independent_placement(tag: &str, slot: u8, name: &str, value: u64) -> u64 {
    match (tag, slot, name) {
        ("trf", 0, "fetch_base") => pack!(LoadRegisterFileArg0 { fetch_base }, value),
        ("trf", 0, "fetch_size") => pack!(LoadRegisterFileArg0 { fetch_size }, value),
        ("trf", 0, "rx_flit_count") => pack!(LoadRegisterFileArg0 { rx_flit_count }, value),
        ("trf", 0, "type_conversion") => pack!(LoadRegisterFileArg0 { type_conversion }, value),
        ("trf", 0, "register_file_write_mode") => pack!(LoadRegisterFileArg0 { register_file_write_mode }, value),
        ("trf", 0, "fetch_sequencer_mode") => pack!(LoadRegisterFileArg0 { fetch_sequencer_mode }, value),
        ("trf", 0, "write_mac_row_interleaving") => pack!(LoadRegisterFileArg0 { write_mac_row_interleaving }, value),
        ("trf", 0, "zeropoint") => pack!(LoadRegisterFileArg0 { zeropoint }, value),
        ("trf", 1, "topology") => pack!(LoadRegisterFileArg1 { topology }, value),
        ("trf", 1, "slice_dim") => pack!(LoadRegisterFileArg1 { slice_dim }, value),
        ("trf", 1, "dim0_size") => pack!(LoadRegisterFileArg1 { dim0_size }, value),
        ("trf", 1, "dim1_size") => pack!(LoadRegisterFileArg1 { dim1_size }, value),
        ("trf", 1, "flits_per_packet") => pack!(LoadRegisterFileArg1 { flits_per_packet }, value),
        ("trf", 1, "dim0_chunk_size") => pack!(LoadRegisterFileArg1 { dim0_chunk_size }, value),
        ("trf", 1, "register_file_write_skip_flit_count") => pack!(LoadRegisterFileArg1 { register_file_write_skip_flit_count }, value),
        ("trf", 1, "interleaving_flit_count_high") => pack!(LoadRegisterFileArg1 { interleaving_flit_count_high }, value),
        ("trf", 2, "register_file_write_row_base") => pack!(LoadRegisterFileArg2 { register_file_write_row_base }, value),
        ("trf", 2, "register_file_write_row_count") => pack!(LoadRegisterFileArg2 { register_file_write_row_count }, value),
        ("trf", 2, "register_file_write_mac_rows") => pack!(LoadRegisterFileArg2 { register_file_write_mac_rows }, value),
        ("trf", 2, "register_file_write_flits_per_period") => pack!(LoadRegisterFileArg2 { register_file_write_flits_per_period }, value),
        ("trf", 2, "register_file_write_valid_flits_per_period") => pack!(LoadRegisterFileArg2 { register_file_write_valid_flits_per_period }, value),
        ("trf", 2, "interleaving_flit_count_low") => pack!(LoadRegisterFileArg2 { interleaving_flit_count_low }, value),
        ("trf", 3, "limit1") => pack!(LoadRegisterFileArg3 { limit1 }, value),
        ("trf", 3, "limit2") => pack!(LoadRegisterFileArg3 { limit2 }, value),
        ("trf", 3, "limit3") => pack!(LoadRegisterFileArg3 { limit3 }, value),
        ("trf", 3, "limit4") => pack!(LoadRegisterFileArg3 { limit4 }, value),
        ("trf", 3, "stride1") => pack!(LoadRegisterFileArg3 { stride1 }, value),
        ("trf", 3, "stride2") => pack!(LoadRegisterFileArg3 { stride2 }, value),
        ("trf", 3, "stride3") => pack!(LoadRegisterFileArg3 { stride3 }, value),
        ("trf", 3, "stride4") => pack!(LoadRegisterFileArg3 { stride4 }, value),
        ("vrf", 0, "fetch_base") => pack!(LoadVectorRegisterFileArg0 { fetch_base }, value),
        ("vrf", 0, "fetch_size") => pack!(LoadVectorRegisterFileArg0 { fetch_size }, value),
        ("vrf", 0, "rx_flit_count") => pack!(LoadVectorRegisterFileArg0 { rx_flit_count }, value),
        ("vrf", 0, "type_conversion") => pack!(LoadVectorRegisterFileArg0 { type_conversion }, value),
        ("vrf", 0, "fetch_sequencer_mode") => pack!(LoadVectorRegisterFileArg0 { fetch_sequencer_mode }, value),
        ("vrf", 1, "topology") => pack!(LoadVectorRegisterFileArg1 { topology }, value),
        ("vrf", 1, "slice_dim") => pack!(LoadVectorRegisterFileArg1 { slice_dim }, value),
        ("vrf", 1, "dim0_size") => pack!(LoadVectorRegisterFileArg1 { dim0_size }, value),
        ("vrf", 1, "dim1_size") => pack!(LoadVectorRegisterFileArg1 { dim1_size }, value),
        ("vrf", 1, "words_per_packet") => pack!(LoadVectorRegisterFileArg1 { words_per_packet }, value),
        ("vrf", 1, "register_file_write_skip_flit_count") => pack!(LoadVectorRegisterFileArg1 { register_file_write_skip_flit_count }, value),
        ("vrf", 2, "register_file_write_row_base") => pack!(LoadVectorRegisterFileArg2 { register_file_write_row_base }, value),
        ("vrf", 2, "register_file_write_row_count") => pack!(LoadVectorRegisterFileArg2 { register_file_write_row_count }, value),
        ("vrf", 2, "register_file_write_row_stride") => pack!(LoadVectorRegisterFileArg2 { register_file_write_row_stride }, value),
        ("vrf", 3, "limit1") => pack!(LoadVectorRegisterFileArg3 { limit1 }, value),
        ("vrf", 3, "limit2") => pack!(LoadVectorRegisterFileArg3 { limit2 }, value),
        ("vrf", 3, "limit3") => pack!(LoadVectorRegisterFileArg3 { limit3 }, value),
        ("vrf", 3, "limit4") => pack!(LoadVectorRegisterFileArg3 { limit4 }, value),
        ("vrf", 3, "stride1") => pack!(LoadVectorRegisterFileArg3 { stride1 }, value),
        ("vrf", 3, "stride2") => pack!(LoadVectorRegisterFileArg3 { stride2 }, value),
        ("vrf", 3, "stride3") => pack!(LoadVectorRegisterFileArg3 { stride3 }, value),
        ("vrf", 3, "stride4") => pack!(LoadVectorRegisterFileArg3 { stride4 }, value),
        _ => panic!("the pinned operand encoders name {tag} arg{slot} {name}"),
    }
}

fn instruction(task: &[u8; TASK_BYTES], index: usize) -> u32 {
    u32::from_le_bytes(
        task[index * 4..index * 4 + 4].try_into().expect("instruction"),
    )
}

/// The 64-bit value a `movz` plus three `movk` instructions materialize.
fn materialized(task: &[u8; TASK_BYTES], base: usize) -> u64 {
    let mut value = 0_u64;
    for step in 0..4 {
        let raw = instruction(task, base + step);
        value |= u64::from((raw >> 5) & 0xffff) << (16 * step);
    }
    value
}

/// The 32-bit value a `movz` plus one `movk` materialize.
fn materialized_word(task: &[u8; TASK_BYTES], base: usize) -> u32 {
    let mut value = 0_u32;
    for step in 0..2 {
        let raw = instruction(task, base + step);
        value |= ((raw >> 5) & 0xffff) << (16 * step);
    }
    value
}

fn recorded(case: &str) -> Option<serde_json::Value> {
    evidence()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|row| row["case"] == serde_json::json!(case))
        .cloned()
}

#[test]
fn field_tables_name_every_bit_the_pinned_formatters_print() {
    for unit in Unit::all() {
        let pinned: Vec<_> = PINNED_FIELDS
            .iter()
            .filter(|(tag, _, _, _, _)| *tag == unit.tag())
            .collect();
        assert_eq!(unit.fields().len(), pinned.len(), "{} field count", unit.tag());
        for (field, (_, slot, name, lsb, width)) in
            unit.fields().iter().zip(pinned)
        {
            assert_eq!(field.name, *name);
            assert_eq!(field.slot, *slot);
            assert_eq!(field.lsb, *lsb);
            assert_eq!(field.width, *width);
            assert!(
                u32::from(field.lsb) + u32::from(field.width) <= 64,
                "{name} stays inside its record"
            );
        }
    }
}

#[test]
fn field_tables_place_every_field_where_the_pinned_operand_encoders_place_it() {
    for unit in Unit::all() {
        for field in unit.fields() {
            for value in [1, field.mask()] {
                assert_eq!(
                    field.place(value).expect("an in-range value fits"),
                    independent_placement(
                        unit.tag(),
                        field.slot,
                        field.name,
                        value
                    ),
                    "{} arg{} {} lands where the operand encoder lands it",
                    unit.tag(),
                    field.slot,
                    field.name
                );
            }
        }
    }
}

#[test]
fn fields_of_one_record_occupy_disjoint_bits() {
    for unit in Unit::all() {
        let mut occupied = [0_u64; 4];
        for field in unit.fields() {
            let slot = usize::from(field.slot);
            let placed = field.place(field.mask()).expect("a maximum value fits");
            assert_eq!(
                occupied[slot] & placed,
                0,
                "{} overlaps another field",
                field.name
            );
            occupied[slot] |= placed;
        }
        assert_eq!(occupied, unit.named_mask(), "{} named bits", unit.tag());
    }
}

#[test]
fn reserved_masks_name_exactly_the_bits_the_formatters_leave_unnamed() {
    let tensor = Unit::Tensor.reserved_mask();
    // `LoadRegisterFileArg2` leaves bits 12..16 and 44..48 unnamed.
    assert_eq!(tensor, [0, 0, 0x0000_f000_0000_f000, 0]);
    let vector = Unit::Vector.reserved_mask();
    // `LoadVectorRegisterFileArg0` names reserved1 at bits 52..54 and
    // reserved2 at bits 55..64; `Arg2` reserves bits 40..64.
    assert_eq!(
        vector,
        [0xffb0_0000_0000_0000, 0, 0xffff_ff00_0000_0000, 0]
    );
    for unit in Unit::all() {
        let named = unit.named_mask();
        let reserved = unit.reserved_mask();
        for slot in 0..4 {
            assert_eq!(named[slot] & reserved[slot], 0, "the masks stay apart");
            assert_eq!(named[slot] | reserved[slot], u64::MAX, "the masks tile");
            assert_eq!(named[slot], named_mask(unit.tag())[slot], "model agrees");
        }
    }
}

#[test]
fn enumeration_covers_every_selector_value_and_every_field_bit() {
    assert_eq!(register_file::mode_count(Unit::Tensor), 324);
    assert_eq!(register_file::mode_count(Unit::Vector), 258);
    assert_eq!(register_file::total_mode_count(), ENUMERATED);
    let mut names = BTreeSet::new();
    for mode in register_file::modes() {
        assert!(names.insert(case_name(mode)), "case names stay distinct");
    }
    assert_eq!(names.len(), ENUMERATED);
    for unit in Unit::all() {
        for field in unit.fields() {
            let seen: BTreeSet<u64> = register_file::modes()
                .filter_map(|mode| match mode.selection {
                    Selection::Field { field: probed, value }
                        if mode.unit == unit
                            && probed.name == field.name
                            && probed.slot == field.slot =>
                    {
                        Some(value)
                    }
                    _ => None,
                })
                .collect();
            if field.width <= 4 {
                let every: BTreeSet<u64> = (1..(1_u64 << field.width)).collect();
                assert_eq!(seen, every, "{} covers every value", field.name);
            } else {
                for bit in 0..field.width {
                    assert!(
                        seen.contains(&(1_u64 << bit)),
                        "{} covers bit {bit}",
                        field.name
                    );
                }
                assert!(
                    seen.contains(&field.mask()),
                    "{} covers its saturated value",
                    field.name
                );
            }
        }
        for selection in unit.extras() {
            assert!(
                register_file::modes()
                    .any(|mode| mode.unit == unit && mode.selection == *selection),
                "{} carries {selection:?}",
                unit.tag()
            );
        }
    }
}

#[test]
fn the_baseline_record_set_carries_the_zero_value_of_every_selector() {
    for unit in Unit::all() {
        let baseline = Mode { unit, selection: Selection::Baseline };
        assert_eq!(baseline.words(), [0; 4]);
        for field in unit.fields() {
            assert_eq!(
                baseline.words()[usize::from(field.slot)] & field.placed_mask(),
                0,
                "{} reads zero in the baseline record set",
                field.name
            );
        }
    }
}

#[test]
fn interleaving_count_spans_both_operand_records() {
    for value in register_file::INTERLEAVING_VALUES {
        let mode = Mode {
            unit: Unit::Tensor,
            selection: Selection::Interleaving { value },
        };
        let words = mode.words();
        let rebuilt = ((words[2] >> 60) & 0xf) | (((words[1] >> 58) & 0x3f) << 4);
        assert_eq!(rebuilt, value, "the ten-bit count survives the split");
        assert_eq!(words[0], 0);
        assert_eq!(words[3], 0);
    }
}

#[test]
fn encoder_packs_every_mode_where_the_independent_model_puts_it() {
    for mode in register_file::modes() {
        assert_eq!(
            mode.words(),
            model_words(mode),
            "{} packs where the model puts it",
            case_name(mode)
        );
        assert_eq!(
            mode.operands(),
            model_registers(mode),
            "{} names the model registers",
            case_name(mode)
        );
    }
}

#[test]
fn saturated_modes_leave_the_reserved_bits_at_zero() {
    let tensor = Mode { unit: Unit::Tensor, selection: Selection::Saturated }
        .words();
    // `Arg2` reserves bits 12..16 and 44..48.
    assert_eq!(tensor[2] & 0x0000_f000_0000_f000, 0);
    let vector = Mode { unit: Unit::Vector, selection: Selection::Saturated }
        .words();
    // Vector `Arg0` reserves bits 52..54 and 55..64, and `Arg2` bits 40..64.
    assert_eq!(vector[0] & 0xffb0_0000_0000_0000, 0);
    assert_eq!(vector[2] & 0xffff_ff00_0000_0000, 0);
}

#[test]
fn the_reserved_and_saturated_record_sets_tile_the_all_bits_record_set() {
    for unit in Unit::all() {
        let saturated =
            Mode { unit, selection: Selection::Saturated }.words();
        let reserved = Mode { unit, selection: Selection::Reserved }.words();
        let all = Mode { unit, selection: Selection::AllBits }.words();
        for slot in 0..4 {
            assert_eq!(saturated[slot] & reserved[slot], 0, "the sets stay apart");
            assert_eq!(saturated[slot] | reserved[slot], all[slot], "the sets tile");
            assert_eq!(all[slot], u64::MAX, "every bit carries one");
        }
    }
}

#[test]
fn the_pinned_schedule_composes_from_its_named_field_values() {
    let mode = Mode { unit: Unit::Tensor, selection: Selection::PinnedSchedule };
    assert_eq!(
        register_file::PINNED_SCHEDULE_WORDS,
        model_words(mode),
        "the pinned words carry the schedule's named field values"
    );
    assert_eq!(mode.words(), register_file::PINNED_SCHEDULE_WORDS);
    // The control task at `dot::CONTROL` names registers 9, 10 and 11 for the
    // three loaded records and register 0 for the fourth.
    assert_eq!(mode.operands(), [9, 10, 11, 0]);
    assert_eq!(mode.words()[3], 0, "the fourth record stays at zero");
}

#[test]
fn probe_publishes_the_load_opcode_with_the_mode_words() {
    for mode in register_file::modes() {
        let task = register_file::mode_probe(mode, RECORD).expect("task");
        let words = mode.words();
        for (slot, expected) in words.iter().enumerate() {
            assert_eq!(
                materialized(&task, 16 + 5 * slot),
                *expected,
                "{} materializes operand {slot}",
                case_name(mode)
            );
        }
        let published = materialized_word(&task, 42);
        let expected = register_file::load_command_word(
            mode.unit,
            mode.operands(),
            mode.option(),
        )
        .expect("command word");
        assert_eq!(published, expected);
        assert_eq!(published, model_command(mode), "{}", case_name(mode));
        assert_eq!(published >> 25, u32::from(mode.opcode()));
        assert_eq!(published & 1, u32::from(mode.option()));
        assert_eq!(
            instruction(&task, 62) & 0x001f_ffe0,
            u32::from(mode.opcode()) << 5,
            "the record names the load opcode"
        );
    }
}

#[test]
fn probe_stores_and_reads_back_each_word_at_the_register_the_command_names() {
    for mode in register_file::modes() {
        let task = register_file::mode_probe(mode, RECORD).expect("task");
        let registers = mode.operands();
        for (slot, register) in registers.iter().enumerate() {
            let store = instruction(&task, 20 + 5 * slot);
            // `str x1, [x17, #register * 8]`.
            assert_eq!(
                store,
                0xf900_0221 | (u32::from(*register) << 10),
                "{} stores operand {slot} at register {register}",
                case_name(mode)
            );
            let load = instruction(&task, 37 + slot);
            // `ldr x<20 + slot>, [x17, #register * 8]`.
            let target = u32::try_from(slot).expect("slot fits a word");
            assert_eq!(
                load,
                0xf940_0234 | (u32::from(*register) << 10) | target,
                "{} reads register {register} back",
                case_name(mode)
            );
        }
    }
}

#[test]
fn the_probe_reaches_every_general_register_the_operand_index_encodes() {
    let named: BTreeSet<u8> = register_file::modes()
        .flat_map(|mode| mode.operands())
        .collect();
    assert!(named.contains(&0), "the index field reaches register 0");
    assert!(
        named.contains(&(register_file::GENERAL_REGISTERS - 1)),
        "the index field reaches the last register"
    );
    for register in named {
        assert!(register < register_file::GENERAL_REGISTERS);
    }
}

#[test]
fn load_command_word_places_operands_where_tuc_command_expects_them() {
    assert_eq!(
        register_file::load_command_word(Unit::Tensor, [1, 2, 3, 4], false)
            .expect("word"),
        0x1808_4188
    );
    assert_eq!(
        register_file::load_command_word(Unit::Vector, [1, 2, 3, 4], false)
            .expect("word"),
        0x1a08_4188
    );
    assert_eq!(
        register_file::load_command_word(Unit::Tensor, [1, 2, 3, 4], true)
            .expect("word"),
        0x1808_4189,
        "the option bit rides bit 0"
    );
    assert_eq!(
        register_file::load_command_word(Unit::Tensor, [63, 63, 63, 63], false)
            .expect("word"),
        0x19ff_fffe,
        "the six-bit operand index reaches the last register"
    );
    assert!(register_file::load_command_word(Unit::Tensor, [64, 0, 0, 0], false)
        .is_err());
}

#[test]
fn probe_rejects_a_record_off_a_cache_line() {
    let mode = Mode { unit: Unit::Tensor, selection: Selection::Baseline };
    assert!(register_file::mode_probe(mode, RECORD + 32).is_err());
    assert!(register_file::mode_probe(mode, 0).is_err());
    assert_eq!(
        register_file::mode_probe(mode, RECORD).expect("task").len(),
        TASK_BYTES
    );
    assert!(INSTRUCTIONS * 4 <= TASK_BYTES, "the emitted task fits its image");
}

#[test]
fn every_mode_names_four_distinct_general_registers() {
    for mode in register_file::modes() {
        let registers = mode.operands();
        let distinct: BTreeSet<u8> = registers.iter().copied().collect();
        assert_eq!(
            distinct.len(),
            4,
            "{} keeps its four records apart",
            case_name(mode)
        );
        assert!(register_file::mode_probe(mode, RECORD).is_ok());
    }
}

#[test]
fn records_decode_into_controller_responses() {
    let mut record = [0_u8; RECORD_BYTES];
    record[0] = 13;
    record[8] = 2;
    record[16] = 7;
    record[24] = 9;
    record[32] = 0x20;
    let decoded = register_file::decode_record(&record).expect("record");
    assert_eq!(decoded.opcode, 13);
    assert_eq!(decoded.response, Response::Held);
    assert_eq!(decoded.unspent_poll_budget, 7);
    assert_eq!(decoded.queue_head, 9);
    assert_eq!(decoded.operand_words, [0x20, 0, 0, 0]);
    record[8] = 5;
    assert!(register_file::decode_record(&record).is_err());
    record[8] = 0;
    record[0] = 14;
    assert!(register_file::decode_record(&record).is_err());
}

#[test]
fn pinned_evidence_counts_the_modes_the_enumeration_walks() {
    if let Some(count) = evidence()["enumerated_modes"].as_u64() {
        assert_eq!(
            usize::try_from(count).expect("mode count fits"),
            ENUMERATED,
            "the pinned run walks the enumeration"
        );
    }
}

#[test]
fn pinned_evidence_covers_every_enumerated_mode() {
    if !verified() {
        return;
    }
    let cases = evidence()["cases"].as_array().expect("cases").len();
    assert_eq!(cases, ENUMERATED, "one run covers the whole mode space");
    for mode in register_file::modes() {
        let name = case_name(mode);
        assert!(recorded(&name).is_some(), "{name} appears in the run");
    }
}

#[test]
fn pinned_evidence_agrees_with_the_independent_model() {
    if !verified() {
        return;
    }
    for mode in register_file::modes() {
        let name = case_name(mode);
        let row = recorded(&name).expect("the run records this mode");
        assert_eq!(
            row["opcode"].as_u64(),
            Some(u64::from(mode.opcode())),
            "{name} names its load opcode"
        );
        assert_eq!(
            row["observed_opcode"].as_u64(),
            Some(u64::from(mode.opcode())),
            "{name} records its load opcode"
        );
        assert_eq!(
            row["command_word"].as_str(),
            Some(format!("{:#010x}", model_command(mode)).as_str()),
            "{name} publishes the model command word"
        );
        assert_eq!(
            row["option"].as_bool(),
            Some(mode.option()),
            "{name} carries the model option bit"
        );
        let operands = row["operands"]
            .as_array()
            .expect("operand registers")
            .iter()
            .map(|slot| slot.as_u64().expect("register index"))
            .collect::<Vec<_>>();
        assert_eq!(
            operands,
            model_registers(mode).map(u64::from).to_vec(),
            "{name} names the model registers"
        );
        let observed = row["observed_words"]
            .as_array()
            .expect("observed words")
            .iter()
            .map(|word| {
                let text = word.as_str().expect("hexadecimal word");
                u64::from_str_radix(text.trim_start_matches("0x"), 16)
                    .expect("hexadecimal word")
            })
            .collect::<Vec<_>>();
        let model = model_words(mode);
        assert_eq!(observed, model.to_vec(), "{name} loads the model words");
        assert_eq!(
            row["matches_model"].as_bool(),
            Some(true),
            "{name} matches its model"
        );
    }
}

