//! Verify the indirect Tensor DMA index contract on hardware in one run.
//! The embedded `dma_desc_t` assigns descriptor opcode 1 to SourceIndirect and
//! 2 to DestinationIndirect and holds 32 signed `indirect_indices`. Address
//! entries add their index, in bytes, to the iteration address the loop
//! descriptor produces, so iteration `i` of the indirect side reaches
//! `base + i * stride + indices[i]`. This run checks that model against a
//! tagged source for both directions and probes list entries with a real
//! offset table in device memory.
use polytime_machine_npu::arch::furiosa::rngd::{
    runtime::Session,
    task,
    tuc::{IndirectDma, IndirectEntry, Indirection, TensorDma},
};
use std::{error::Error, thread::sleep, time::Duration};

const SOURCE: u64 = 0xc010_8000_00;
const DESTINATION: u64 = 0xc010_8100_00;
const ROWS: usize = 8;
const ROW: usize = 32;
const SPAN: usize = ROWS * ROW;
const EMPTY: u8 = 0xff;
const INDICES: [i32; ROWS] = [96, 32, 224, 0, 160, 64, 192, 128];
const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);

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

fn stride() -> i32 {
    i32::try_from(ROW).expect("row stride fits a signed word")
}

fn loop_descriptor() -> TensorDma {
    let rows = u16::try_from(ROWS).expect("row count fits a limit");
    TensorDma {
        source: SOURCE,
        destination: DESTINATION,
        source_limits: [rows, 1, 1, 1, 1, 1, 1, 1],
        source_strides: [stride(), 0, 0, 0, 0, 0, 0, 0],
        destination_limits: [rows, 1, 1, 1, 1, 1, 1, 1],
        destination_strides: [stride(), 0, 0, 0, 0, 0, 0, 0],
    }
}

/// Byte offset the indirect side reaches on iteration `index`.
fn reach(index: usize) -> usize {
    let offset = i32::try_from(index).expect("iteration fits")
        * stride()
        + INDICES[index];
    usize::try_from(offset).expect("the probed indices stay positive")
}

/// Destination bytes the additive model produces for a source-indirect
/// gather: iteration `index` writes the linear destination row `index` with
/// the source bytes the indirect address reaches.
fn gather_model(source: &[u8]) -> Vec<u8> {
    let mut rows = vec![EMPTY; SPAN];
    for index in 0..ROWS {
        let offset = reach(index);
        if offset + ROW <= source.len() {
            rows[index * ROW..index * ROW + ROW]
                .copy_from_slice(&source[offset..offset + ROW]);
        }
    }
    rows
}

/// Destination bytes the additive model produces for a destination-indirect
/// scatter: iteration `index` reads the linear source row `index` and writes
/// it at the indirect address. Later iterations overwrite earlier ones.
fn scatter_model(source: &[u8]) -> Vec<u8> {
    let mut rows = vec![EMPTY; SPAN];
    for index in 0..ROWS {
        let offset = reach(index);
        if offset + ROW <= SPAN {
            rows[offset..offset + ROW]
                .copy_from_slice(&source[index * ROW..index * ROW + ROW]);
        }
    }
    rows
}

fn tags(output: &[u8]) -> Vec<i32> {
    output
        .chunks_exact(ROW)
        .map(|chunk| {
            if chunk.iter().all(|byte| *byte == chunk[0]) {
                i32::from(chunk[0])
            } else {
                -1
            }
        })
        .collect()
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-indirect-dma CHIP BOOT FIRMWARE".into());
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let mut session = open(chip, &boot, &firmware)?;
    // Every source row carries its own row number in all 32 bytes, so a
    // destination row names the source row the engine reads.
    let mut initial = vec![0_u8; SPAN + 192];
    for (row, chunk) in initial[..SPAN].chunks_exact_mut(ROW).enumerate() {
        chunk.fill(u8::try_from(row).expect("row tag"));
    }
    // Three real tables follow the tagged rows, one per list entry width and
    // meaning: signed word offsets, unsigned double-word offsets, and
    // unsigned double-word device addresses.
    for (slot, value) in INDICES.iter().enumerate() {
        let offset = u64::try_from(*value).expect("table offset");
        initial[SPAN + 4 * slot..SPAN + 4 * slot + 4]
            .copy_from_slice(&value.to_le_bytes());
        initial[SPAN + 64 + 8 * slot..SPAN + 64 + 8 * slot + 8]
            .copy_from_slice(&offset.to_le_bytes());
        initial[SPAN + 128 + 8 * slot..SPAN + 128 + 8 * slot + 8]
            .copy_from_slice(&(SOURCE + offset).to_le_bytes());
    }
    let mut failures = 0_u32;
    let table = i32::try_from(SPAN).expect("table offset fits");
    let cases: [(&str, Indirection, IndirectEntry, [i32; 32], Option<Vec<u8>>);
        7] = [
        ("source-address", Indirection::Source, IndirectEntry::Address,
         padded(INDICES), Some(gather_model(&initial))),
        ("destination-address", Indirection::Destination,
         IndirectEntry::Address, padded(INDICES), Some(scatter_model(&initial))),
        ("source-list-word-offsets", Indirection::Source,
         IndirectEntry::ListAddress, padded([table; ROWS]), None),
        ("source-list-double-offsets", Indirection::Source,
         IndirectEntry::ListAddress, padded([table + 64; ROWS]), None),
        ("source-list-double-addresses", Indirection::Source,
         IndirectEntry::ListAddress, padded([table + 128; ROWS]), None),
        ("destination-list-double-offsets", Indirection::Destination,
         IndirectEntry::ListAddress, padded([table + 64; ROWS]), None),
        ("destination-list-double-addresses", Indirection::Destination,
         IndirectEntry::ListAddress, padded([table + 128; ROWS]), None),
    ];
    for (name, indirection, entry, indices, expected) in cases {
        let descriptor = IndirectDma {
            loop_descriptor: loop_descriptor(),
            indirection,
            dimension: 0,
            entry,
            indices,
        }
        .encode()?;
        let code = task::dma_descriptor_task(&descriptor)?;
        let cleared = vec![EMPTY; SPAN];
        let mut output = vec![0_u8; SPAN];
        let launched = unsafe {
            session.execute_task(
                &code,
                &[(SOURCE, &initial), (DESTINATION, &cleared)],
                DESTINATION,
                &mut output,
            )
        };
        let mut row = serde_json::json!({
            "case": name,
            "indices": indices[..ROWS],
            "descriptor_opcode": descriptor[0],
        });
        match launched {
            Ok(()) => {
                let observed = tags(&output);
                row["destination_rows"] = serde_json::json!(observed);
                if let Some(model) = expected {
                    row["model_rows"] = serde_json::json!(tags(&model));
                    let matched = output == model;
                    row["matches_additive_model"] = serde_json::json!(matched);
                    failures += u32::from(!matched);
                }
            }
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                failures += 1;
            }
        }
        let clean = row.get("error").is_none();
        println!("{row}");
        if !clean {
            // A descriptor the engine holds occupies the queue, so the chip
            // reboots before the next candidate publishes.
            drop(session);
            session = open(chip, &boot, &firmware)?;
        }
    }
    if failures > 0 {
        return Err(format!("{failures} indirect DMA cases miss their model").into());
    }
    Ok(())
}

fn padded(head: [i32; ROWS]) -> [i32; 32] {
    let mut indices = [0; 32];
    indices[..ROWS].copy_from_slice(&head);
    indices
}
