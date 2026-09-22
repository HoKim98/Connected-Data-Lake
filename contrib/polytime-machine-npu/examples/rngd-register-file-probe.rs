//! Enumerate the complete tensor and vector register-file load mode space on
//! hardware in one session run.
//!
//! `LoadRegisterFile` (opcode 12) and `LoadVectorRegisterFile` (opcode 13)
//! each name four TUC operand registers holding four packed argument records.
//! This run walks every mode those eight records encode: every conversion
//! code, every register-file write mode, both fetch sequencer modes, both MAC
//! row interleavings, every MAC row count, every value of the interleaving
//! flit count nibble, every single bit of every fetch, layout, slice, row and
//! stride field, the ten-bit interleaving count that spans two records, the
//! saturated record set, the reserved bits the pinned formatters leave
//! unnamed, the all-ones record set, the top of the 64-register operand
//! index space, the `tuc_command_t` option bit, and the pinned BF16 dot
//! schedule's three-register load. The baseline record set carries the zero
//! value of every selector.
//!
//! Each case loads its operand words into the TUC general registers its
//! command word names, reads them back, publishes the load command word, and
//! records the controller's response in caller-owned DRAM. The example
//! repacks the same words, the same operand registers and the same command
//! word from its own copy of the recovered field table, and compares that
//! independent model with what the device reports. A held command occupies
//! the queue, so the run drops the session and reopens with bounded retries
//! before the next case.
use polytime_machine_npu::arch::furiosa::rngd::{
    register_file::{
        self, Mode, ProbeRecord, Response, Selection, RECORD_BYTES,
    },
    runtime::Session,
};
use std::{error::Error, thread::sleep, time::Duration};

/// Caller-owned 64-KiB probe window, distinct from every window in use.
const RECORD: u64 = 0xc010_b000_00;
const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
const SETTLE_PAUSE: Duration = Duration::from_millis(200);

/// The recovered field layout, repeated here so the model that judges the run
/// stands apart from the encoder that produces it. Entries are
/// `(register file, operand record, field, low bit, width)`.
const MODEL_FIELDS: [(&str, u8, &str, u8, u8); 52] = [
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

/// Named field values the pinned BF16 dot schedule carries, read off the
/// control task the stress helper emits. The model composes the schedule's
/// operand words from these values through the field table, so the run
/// judges the pinned constants by their meaning.
const MODEL_PINNED_VALUES: [(&str, u64); 12] = [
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

/// TUC general registers the pinned schedule's load command names, read off
/// the same control task.
const MODEL_PINNED_REGISTERS: [u8; 4] = [9, 10, 11, 0];
/// TUC general registers the high-operand mode names.
const MODEL_HIGH_REGISTERS: [u8; 4] = [60, 61, 62, 63];
/// TUC general registers every other mode names.
const MODEL_BASE_REGISTERS: [u8; 4] = [0, 1, 2, 3];

fn open(chip: u8, boot: &[u8], firmware: &[u8]) -> Result<Session, Box<dyn Error>> {
    let mut last = None;
    for attempt in 0..REOPEN_ATTEMPTS {
        match Session::open(chip, boot, firmware, Duration::from_secs(5)) {
            Ok(session) => return Ok(session),
            Err(error) => {
                eprintln!("chip {chip} reopen attempt {attempt}: {error}");
                last = Some(error);
                sleep(REOPEN_PAUSE);
            }
        }
    }
    Err(last.map_or_else(|| "no reopen attempt ran".into(), Box::<dyn Error>::from))
}

/// Name one case carries in its evidence row.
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

/// Bits the model field table names in each record of one register file.
fn model_named_mask(tag: &str) -> [u64; 4] {
    let mut named = [0_u64; 4];
    for (unit, slot, _, lsb, width) in MODEL_FIELDS {
        if unit == tag {
            named[usize::from(slot)] |= ((1_u64 << width) - 1) << lsb;
        }
    }
    named
}

/// One named field of the model table.
fn model_field(tag: &str, name: &str) -> Result<(u8, u8, u8), String> {
    MODEL_FIELDS
        .iter()
        .find(|(unit, _, field, _, _)| *unit == tag && *field == name)
        .map(|(_, slot, _, lsb, width)| (*slot, *lsb, *width))
        .ok_or_else(|| format!("{tag} lacks a model for {name}"))
}

/// Repack one mode's four operand words from the model field table.
fn model_words(mode: Mode) -> Result<[u64; 4], String> {
    let tag = mode.unit.tag();
    let named = model_named_mask(tag);
    let mut words = [0_u64; 4];
    match mode.selection {
        Selection::Baseline | Selection::OptionBit => {}
        Selection::Field { field, value } => {
            let entry = MODEL_FIELDS
                .iter()
                .find(|(unit, slot, name, _, _)| {
                    *unit == tag && *slot == field.slot && *name == field.name
                })
                .ok_or_else(|| format!("{tag} lacks a model for {}", field.name))?;
            let (_, slot, _, lsb, width) = *entry;
            if value >= (1_u64 << width) {
                return Err(format!("{} carries {value:#x}", field.name));
            }
            words[usize::from(slot)] = value << lsb;
        }
        Selection::Interleaving { value } => {
            let (low_slot, low_lsb, low_width) =
                model_field(tag, "interleaving_flit_count_low")?;
            let (high_slot, high_lsb, high_width) =
                model_field(tag, "interleaving_flit_count_high")?;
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
            for (name, value) in MODEL_PINNED_VALUES {
                let (slot, lsb, width) = model_field(tag, name)?;
                if value >= (1_u64 << width) {
                    return Err(format!("{name} carries {value:#x}"));
                }
                words[usize::from(slot)] |= value << lsb;
            }
        }
    }
    Ok(words)
}

/// TUC general registers the model expects the command word to name.
fn model_registers(mode: Mode) -> [u8; 4] {
    match mode.selection {
        Selection::PinnedSchedule => MODEL_PINNED_REGISTERS,
        Selection::HighOperands => MODEL_HIGH_REGISTERS,
        _ => MODEL_BASE_REGISTERS,
    }
}

/// Command word the model expects, packed straight from `tuc_command_t`:
/// opcode at bit 25, operands at bits 19, 13, 7 and 1, option at bit 0.
fn model_command(mode: Mode) -> u32 {
    let mut word = u32::from(mode.opcode()) << 25;
    for (register, shift) in model_registers(mode).iter().zip([19_u32, 13, 7, 1]) {
        word |= u32::from(*register) << shift;
    }
    word | u32::from(mode.option())
}

/// Hexadecimal rendering of four operand words.
fn rendered(words: [u64; 4]) -> Vec<String> {
    words.iter().map(|word| format!("{word:#018x}")).collect()
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-register-file-probe CHIP BOOT FIRMWARE".into());
    }
    let chip: u8 = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let mut session = open(chip, &boot, &firmware)?;
    let mut failures = 0_u32;
    let mut enumerated = 0_u32;
    for mode in register_file::modes() {
        enumerated += 1;
        let name = case_name(mode);
        let registers = mode.operands();
        let model_registers = model_registers(mode);
        let model_command = model_command(mode);
        let encoded = mode.words();
        let mut row = serde_json::json!({
            "case": name,
            "chip": chip,
            "unit": mode.unit.tag(),
            "opcode": mode.opcode(),
            "operands": registers,
            "model_operands": model_registers,
            "option": mode.option(),
            "model_command_word": format!("{model_command:#010x}"),
            "encoded_words": rendered(encoded),
        });
        if let Selection::Field { field, value } = mode.selection {
            row["field"] = serde_json::json!(field.name);
            row["field_slot"] = serde_json::json!(field.slot);
            row["field_lsb"] = serde_json::json!(field.lsb);
            row["field_width"] = serde_json::json!(field.width);
            row["field_value"] = serde_json::json!(format!("{value:#x}"));
        }
        // A model or encoder rejection keeps the session, so the run reports
        // the case and moves to the next one.
        let model = match model_words(mode) {
            Ok(words) => words,
            Err(error) => {
                row["response"] = serde_json::json!("ModelUnavailable");
                row["error"] = serde_json::json!(error);
                row["matches_model"] = serde_json::json!(false);
                failures += 1;
                println!("{row}");
                continue;
            }
        };
        row["model_words"] = serde_json::json!(rendered(model));
        let command =
            match register_file::load_command_word(mode.unit, registers, mode.option())
            {
                Ok(word) => word,
                Err(error) => {
                    row["response"] = serde_json::json!("CommandUnavailable");
                    row["error"] = serde_json::json!(error.to_string());
                    row["matches_model"] = serde_json::json!(false);
                    failures += 1;
                    println!("{row}");
                    continue;
                }
            };
        row["command_word"] = serde_json::json!(format!("{command:#010x}"));
        let task = match register_file::mode_probe(mode, RECORD) {
            Ok(task) => task,
            Err(error) => {
                row["response"] = serde_json::json!("TaskUnavailable");
                row["error"] = serde_json::json!(error.to_string());
                row["matches_model"] = serde_json::json!(false);
                failures += 1;
                println!("{row}");
                continue;
            }
        };
        let encoding_matches = encoded == model
            && registers == model_registers
            && command == model_command;
        let zeros = [0_u8; RECORD_BYTES];
        let mut published = [0_u8; RECORD_BYTES];
        let launched = unsafe {
            session.execute_task(&task, &[(RECORD, &zeros)], RECORD, &mut published)
        };
        let mut retired = false;
        match launched {
            Ok(()) => match register_file::decode_record(&published) {
                Ok(ProbeRecord {
                    opcode,
                    response,
                    unspent_poll_budget,
                    queue_head,
                    operand_words,
                }) => {
                    retired = response == Response::Retired;
                    let matched = encoding_matches
                        && opcode == mode.opcode()
                        && operand_words == model
                        && response != Response::QueueBusy;
                    row["observed_words"] = serde_json::json!(rendered(operand_words));
                    row["observed_opcode"] = serde_json::json!(opcode);
                    row["response"] = serde_json::json!(response.label());
                    row["spent_poll_iterations"] = serde_json::json!(
                        register_file::POLL_BUDGET - unspent_poll_budget
                    );
                    row["queue_head"] = serde_json::json!(queue_head);
                    row["matches_model"] = serde_json::json!(matched);
                    failures += u32::from(!matched);
                }
                Err(error) => {
                    row["response"] = serde_json::json!("RecordUnreadable");
                    row["error"] = serde_json::json!(error.to_string());
                    row["matches_model"] = serde_json::json!(false);
                    failures += 1;
                }
            },
            Err(error) => {
                row["response"] = serde_json::json!("LaunchFailed");
                row["error"] = serde_json::json!(error.to_string());
                row["matches_model"] = serde_json::json!(false);
                failures += 1;
            }
        }
        println!("{row}");
        if retired {
            continue;
        }
        // A held or failed load leaves the queue occupied, so the chip reboots
        // before the next mode publishes its command.
        drop(session);
        sleep(SETTLE_PAUSE);
        session = open(chip, &boot, &firmware)?;
    }
    eprintln!("{enumerated} register-file modes enumerated");
    if failures > 0 {
        return Err(
            format!("{failures} register-file modes miss their model").into()
        );
    }
    Ok(())
}
