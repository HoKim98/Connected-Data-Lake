//! Establish multi-PE and multi-card execution on RNGD hardware in one run.
//!
//! The embedded `pe.h` places every PE's data window in a remote aperture at
//! `0x8000000000`, gives each NPU a `0x100000000` entry and each PE a
//! `0x20000000` sub-entry, and derives the self, companion-cluster and remote
//! bases from that arithmetic. The embedded `tuc.h` carries four Tensor DMA
//! descriptor slots per request, packs the request word `dma_w_operand0_t`
//! from a 40-bit descriptor address, a six-bit DMA tag, a profile flag and a
//! sixteen-bit profile identifier, and publishes `msg_send` plus the
//! `msg_recv` trampoline selector `0x100 | (npu_vid * 8 + pe_id)`. This run
//! sweeps the whole field space on each of the two surviving chips: the twenty
//! live `shared_field_t` tail fields, all 784 address-helper cases, all 136
//! DRAM-entry cases, all 128 peer selectors, all 1024 request-word field
//! combinations, all 256 aperture entries as live Tensor DMA reads, all
//! fourteen aligned fusions, all eight independent descriptor slot masks, the
//! trampoline exit, wait and all 32 DMA completion identifiers, all 128
//! `msg_send` targets and the self-loop receive, and then both card-to-card
//! directions.
use polytime_machine_npu::arch::furiosa::rngd::{
    image::{Chunk, Image},
    runtime::Session,
    task,
    transport::{
        self, Aperture, Fusion, HelperRow, QueueOutcome, CALL_RECORD_BYTES,
        DESCRIPTOR_SENTINEL, DMA_COMPLETION_IDS, FUSION_DESCRIPTOR_BASE,
        FUSION_DESCRIPTOR_STRIDE, FUSION_RECORD_BYTES, HELPER_ROW_BYTES,
        OPERAND0_ROW_BYTES, PAIR_ROW_BYTES, SHARED_TAIL, SHARED_TAIL_BYTES,
        TRAMPOLINE_COMPLETE_DMA, TRAMPOLINE_RECV_MESSAGE,
        TRAMPOLINE_WAIT_FOR_TUC, WINDOW_SAMPLE_BYTES,
    },
};
use serde_json::json;
use std::{error::Error, thread::sleep, time::Duration};

/// Probe window inside the free DRAM range, distinct from every window in use.
const WINDOW: u64 = 0xc010_a000_00;
/// Parameter table the device kernels read, 32 KiB wide.
const TABLE: u64 = WINDOW;
/// Records the device kernels publish, 8 KiB wide.
const RECORD: u64 = WINDOW + 0x8000;
/// Source bytes the fusion descriptors read.
const SCRATCH: u64 = WINDOW + 0xc000;
/// Destination bytes the fusion descriptors write.
const LANDING: u64 = WINDOW + 0xe000;
/// Landing address the remote-window sample uses, one cache line past the
/// outcome record so a single read returns both.
const SAMPLE: u64 = RECORD + 64;

const REOPEN_ATTEMPTS: u32 = 40;
const REOPEN_PAUSE: Duration = Duration::from_millis(1500);
const SETTLE_PAUSE: Duration = Duration::from_millis(200);
/// Launches the identity probe spends establishing the live chip identity.
const IDENTITY_ATTEMPTS: u32 = 3;

/// Independent aperture arithmetic, written from the header constants.
const APERTURE_DATA: u64 = 0x80_0000_0000;
const APERTURE_CORE: u64 = 0x40_0000_0000;
const ENTRY: u64 = 0x1_0000_0000;
const ENTRY_PER_PE: u64 = 0x2000_0000;
const ENTRIES: u64 = 16;
const PES: u64 = 8;
const CLUSTER_PES: u64 = 4;
/// Firmware text stays below the shared fields, so a live callback pointer and
/// a loaded task image both land inside this range.
const SHARED_FIELDS: u64 = 0x0_eb000;

/// Descriptor addresses the request-word sweep carries: a realistic slot
/// address and the full 40-bit field.
const OPERAND0_DESCRIPTORS: [u64; 2] = [0x0000_0001_0400, 0xff_ffff_ffff];
/// Profile identifiers the request-word sweep carries: zero, the low bit, the
/// high bit and the full sixteen-bit field.
const OPERAND0_PROFILE_IDS: [u64; 4] = [0, 1, 0x8000, 0xffff];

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

/// Case counter and miss counter the run reports on exit.
struct Report {
    cases: u64,
    misses: u64,
}

impl Report {
    fn emit(&mut self, mut row: serde_json::Value, matched: bool) {
        row["matches_model"] = json!(matched);
        self.cases += 1;
        self.misses += u64::from(!matched);
        println!("{row}");
    }
}

/// One card's session, held so any launch failure drops it and reopens before
/// the next case runs. A held task occupies the controller queue and poisons
/// the session, so every case starts from a session this holder reopened.
struct Probe<'a> {
    chip: u8,
    boot: &'a [u8],
    firmware: &'a [u8],
    session: Option<Session>,
}

impl<'a> Probe<'a> {
    fn new(chip: u8, boot: &'a [u8], firmware: &'a [u8]) -> Self {
        Self {
            chip,
            boot,
            firmware,
            session: open(chip, boot, firmware).ok(),
        }
    }

    /// Drop the session and reopen it with the bounded retry budget.
    fn reopen(&mut self) {
        self.session = None;
        self.session = open(self.chip, self.boot, self.firmware).ok();
        sleep(SETTLE_PAUSE);
    }

    /// Execute one task and answer with the failure text when the launch
    /// misses, reopening the session so the next case starts clean.
    fn run(
        &mut self,
        task: &[u8],
        uploads: &[(u64, &[u8])],
        output: u64,
        into: &mut [u8],
    ) -> Option<String> {
        if self.session.is_none() {
            self.reopen();
        }
        let result = match self.session.as_mut() {
            // SAFETY: every probe task reads firmware-published memory and
            // writes the probe's own table, record, scratch and landing
            // windows inside the window this example owns.
            Some(session) => unsafe {
                session.execute_task(task, uploads, output, into)
            }
            .map_err(|error| error.to_string()),
            None => Err("the session stays closed".to_owned()),
        };
        match result {
            Ok(()) => None,
            Err(text) => {
                self.reopen();
                Some(text)
            }
        }
    }
}

/// Independent model of `get_base_raw` and `get_base_raw_core`.
fn entry_base(aperture_base: u64, npu: u64, pe: u64) -> u64 {
    aperture_base + ENTRY * npu + ENTRY_PER_PE * pe
}

/// Independent model of the masked helper family.
fn masked_base(aperture_base: u64, npu: u64, cluster: u64, offset: u64) -> u64 {
    entry_base(aperture_base, npu, (cluster & 1) * CLUSTER_PES + (offset & 3))
}

/// Independent model of `get_base_raw_dram`.
fn dram_base(npu: u64, chips: u64) -> u64 {
    APERTURE_DATA + ENTRY * (chips + npu * (ENTRIES - chips) / chips)
}

/// Read one little-endian 64-bit word from a published record.
fn word(bytes: &[u8], index: usize) -> u64 {
    let start = index * 8;
    bytes
        .get(start..start + 8)
        .and_then(|slice| slice.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

/// Read one shared field out of the published identity tail.
fn shared(tail: &[u8], address: u64) -> u64 {
    let offset = usize::try_from(address - SHARED_TAIL).unwrap_or(0);
    word(tail, offset / 8)
}

/// A live firmware callback pointer is nonzero, instruction aligned and below
/// the shared fields.
fn is_callback(value: u64) -> bool {
    value != 0 && value % 4 == 0 && value < SHARED_FIELDS
}

/// A loaded task image sits on a 256-byte boundary below the shared fields.
fn is_image_base(value: u64) -> bool {
    value != 0 && value % 256 == 0 && value < SHARED_FIELDS
}

/// Hexadecimal rendering of a published word list.
fn hex_list(values: &[u64]) -> serde_json::Value {
    json!(values.iter().map(|v| format!("{v:#x}")).collect::<Vec<_>>())
}

/// Every address-helper case the run covers, as a name, a kernel row, and the
/// independently modelled address.
fn helper_cases(live_npu_vid: u64) -> Vec<(String, HelperRow, u64)> {
    let mut cases = Vec::new();
    for (aperture, base) in
        [(Aperture::Data, APERTURE_DATA), (Aperture::Core, APERTURE_CORE)]
    {
        for npu in 0..ENTRIES {
            for pe in 0..PES {
                cases.push((
                    format!("{}-npu{npu}-pe{pe}", aperture.name()),
                    HelperRow {
                        aperture,
                        live_npu: false,
                        npu,
                        cluster: pe / CLUSTER_PES,
                        offset: pe % CLUSTER_PES,
                    },
                    entry_base(base, npu, pe),
                ));
            }
        }
    }
    for offset in 0..PES {
        cases.push((
            format!("self_cluster_pe_base-offset{offset}"),
            HelperRow {
                aperture: Aperture::Data,
                live_npu: true,
                npu: 0,
                cluster: 0,
                offset,
            },
            entry_base(APERTURE_DATA, live_npu_vid, offset & 3),
        ));
    }
    for offset in 0..PES {
        cases.push((
            format!("other_cluster_pe_base-offset{offset}"),
            HelperRow {
                aperture: Aperture::Data,
                live_npu: true,
                npu: 0,
                cluster: 1,
                offset,
            },
            entry_base(APERTURE_DATA, live_npu_vid, 4 + (offset & 3)),
        ));
    }
    for npu in 0..ENTRIES {
        for cluster in 0..4 {
            for offset in 0..PES {
                cases.push((
                    format!("remote_pe_base-npu{npu}-cluster{cluster}-offset{offset}"),
                    HelperRow {
                        aperture: Aperture::Data,
                        live_npu: false,
                        npu,
                        cluster,
                        offset,
                    },
                    masked_base(APERTURE_DATA, npu, cluster, offset),
                ));
            }
        }
    }
    cases
}

/// Every `get_base_raw_dram` case the run covers.
fn dram_cases() -> Vec<(u64, u64, u64)> {
    let mut cases = Vec::new();
    for chips in 1..=ENTRIES {
        for npu in 0..chips {
            cases.push((npu, chips, dram_base(npu, chips)));
        }
    }
    cases
}

/// Every `msg_recv` selector case the run covers.
fn selector_cases() -> Vec<(u64, u64, u64)> {
    let mut cases = Vec::new();
    for npu in 0..ENTRIES {
        for pe in 0..PES {
            cases.push((npu, pe, TRAMPOLINE_RECV_MESSAGE | (npu * PES + pe)));
        }
    }
    cases
}

/// One request-word case: the four field values and the modelled word.
struct Operand0Case {
    name: String,
    descriptor: u64,
    tag: u64,
    profile: u64,
    profile_id: u64,
    expected: u64,
}

/// Every `dma_w_operand0_t` combination the run covers: both descriptor
/// patterns, all 64 DMA tags, both profile flags and the four profile
/// identifiers.
///
/// # Errors
/// Propagates a field value the header layout rejects.
fn operand0_cases() -> Result<Vec<Operand0Case>, Box<dyn Error>> {
    let mut cases = Vec::new();
    for (index, descriptor) in OPERAND0_DESCRIPTORS.iter().enumerate() {
        for tag in 0..64_u64 {
            for profile in 0..2_u64 {
                for (slot, profile_id) in OPERAND0_PROFILE_IDS.iter().enumerate() {
                    cases.push(Operand0Case {
                        name: format!(
                            "operand0-d{index}-t{tag}-p{profile}-i{slot}"
                        ),
                        descriptor: *descriptor,
                        tag,
                        profile,
                        profile_id: *profile_id,
                        expected: transport::dma_write_operand0(
                            *descriptor,
                            tag,
                            profile,
                            *profile_id,
                        )?,
                    });
                }
            }
        }
    }
    Ok(cases)
}

/// Live identity the shared-field probe establishes for one chip.
#[derive(Clone, Copy, Debug)]
struct Identity {
    live: bool,
    npu_id: u64,
    npu_vid: u64,
    pe_id: u64,
    self_remote_base: u64,
}

/// Publish and check the twenty live `shared_field_t` tail fields.
fn identity_phase(
    probe: &mut Probe,
    chip: u8,
    report: &mut Report,
) -> Result<Identity, Box<dyn Error>> {
    let task = transport::shared_field_probe(RECORD)?;
    let zeros = vec![0_u8; SHARED_TAIL_BYTES];
    let mut tail = vec![0_u8; SHARED_TAIL_BYTES];
    let mut failure = Some("no identity launch ran".to_owned());
    for _ in 0..IDENTITY_ATTEMPTS {
        tail.iter_mut().for_each(|byte| *byte = 0);
        failure = probe.run(&task, &[(RECORD, &zeros)], RECORD, &mut tail);
        if failure.is_none() {
            break;
        }
    }
    let live = failure.is_none();
    let value = |address| shared(&tail, address);
    let npu_vid = value(transport::SHARED_NPU_VID);
    let pe_id = value(transport::SHARED_PE_ID);
    let identity = Identity {
        live,
        npu_id: value(transport::SHARED_NPU_ID),
        npu_vid,
        pe_id,
        self_remote_base: value(transport::SHARED_SELF_REMOTE_BASE),
    };
    let expected_self = entry_base(APERTURE_DATA, npu_vid, pe_id & 3);
    let fields: [(&str, u64, String, bool); 20] = [
        ("is_any_valid", transport::SHARED_IS_ANY_VALID,
         "zero or one".into(), value(transport::SHARED_IS_ANY_VALID) <= 1),
        ("dma_desc", transport::SHARED_DMA_DESC,
         "zero or a 256-aligned descriptor arena address".into(), {
            let address = value(transport::SHARED_DMA_DESC);
            address == 0 || (address % 256 == 0 && (0xec000..0xfc000).contains(&address))
        }),
        ("self_remote_base", transport::SHARED_SELF_REMOTE_BASE,
         format!("{expected_self:#x}"),
         identity.self_remote_base == expected_self),
        ("profile_count", transport::SHARED_PROFILE_COUNT,
         "zero while profiling stays disabled".into(),
         value(transport::SHARED_PROFILE_COUNT) == 0),
        ("num_peers", transport::SHARED_NUM_PEERS,
         "one peer for a single-PE session".into(),
         value(transport::SHARED_NUM_PEERS) == 1),
        ("prepare_tuc_clock_control", transport::SHARED_PREPARE_TUC_CLOCK_CONTROL,
         "a live firmware callback".into(),
         is_callback(value(transport::SHARED_PREPARE_TUC_CLOCK_CONTROL))),
        ("dma_send", transport::SHARED_DMA_SEND, "a live firmware callback".into(),
         is_callback(value(transport::SHARED_DMA_SEND))),
        ("msg_send", transport::SHARED_MSG_SEND, "a live firmware callback".into(),
         is_callback(value(transport::SHARED_MSG_SEND))),
        ("tuc_profile_level", transport::SHARED_TUC_PROFILE_LEVEL,
         "zero while profiling stays disabled".into(),
         value(transport::SHARED_TUC_PROFILE_LEVEL) == 0),
        ("panic_message_ptr", transport::SHARED_PANIC_MESSAGE,
         "zero on a healthy PE".into(),
         value(transport::SHARED_PANIC_MESSAGE) == 0),
        ("panic_lr", transport::SHARED_PANIC_LR, "zero on a healthy PE".into(),
         value(transport::SHARED_PANIC_LR) == 0),
        ("panic", transport::SHARED_PANIC, "a live firmware callback".into(),
         is_callback(value(transport::SHARED_PANIC))),
        ("trampoline", transport::SHARED_TRAMPOLINE,
         "a live firmware callback".into(),
         is_callback(value(transport::SHARED_TRAMPOLINE))),
        ("span_enter", transport::SHARED_SPAN_ENTER,
         "a live firmware callback".into(),
         is_callback(value(transport::SHARED_SPAN_ENTER))),
        ("span_leave", transport::SHARED_SPAN_LEAVE,
         "a live firmware callback".into(),
         is_callback(value(transport::SHARED_SPAN_LEAVE))),
        ("npu_id", transport::SHARED_NPU_ID, format!("chip {chip}"),
         identity.npu_id == u64::from(chip)),
        ("npu_vid", transport::SHARED_NPU_VID,
         "an index inside the sixteen aperture entries".into(),
         npu_vid < ENTRIES),
        ("pe_id", transport::SHARED_PE_ID, "PE zero of the booted chip".into(),
         pe_id == 0),
        ("commit_fn", transport::SHARED_COMMIT_FN,
         "zero or a live entry point in the deprecated slot".into(),
         value(transport::SHARED_COMMIT_FN) == 0
             || is_callback(value(transport::SHARED_COMMIT_FN))),
        ("pert_isr", transport::SHARED_PERT_ISR, "a live firmware callback".into(),
         is_callback(value(transport::SHARED_PERT_ISR))),
    ];
    for (name, address, expected, matched) in fields {
        let mut row = json!({
            "case": format!("shared-field-{name}"),
            "phase": "shared-fields",
            "chip": chip,
            "field": name,
            "address": format!("{address:#x}"),
            "expected": expected,
            "observed": format!("{:#x}", value(address)),
        });
        if let Some(text) = failure.as_ref() {
            row["launch_error"] = json!(text);
        }
        report.emit(row, matched && live);
    }
    Ok(identity)
}

/// Evaluate every address helper on the device in one launch.
fn helper_phase(
    probe: &mut Probe,
    chip: u8,
    identity: Identity,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    let cases = helper_cases(identity.npu_vid);
    let mut table = Vec::with_capacity(cases.len() * HELPER_ROW_BYTES);
    for (_, row, _) in &cases {
        table.extend_from_slice(&row.encode()?);
    }
    let rows = u64::try_from(cases.len())?;
    let task = transport::address_helper_probe(TABLE, rows, RECORD)?;
    let zeros = vec![0_u8; cases.len() * 8];
    let mut results = vec![0_u8; cases.len() * 8];
    let failure = probe.run(
        &task,
        &[(TABLE, &table), (RECORD, &zeros)],
        RECORD,
        &mut results,
    );
    for (index, (name, row, expected)) in cases.iter().enumerate() {
        let observed = word(&results, index);
        let mut published = json!({
            "case": format!("address-{name}"),
            "phase": "address-helpers",
            "chip": chip,
            "aperture": row.aperture.name(),
            "live_npu": row.live_npu,
            "npu": row.npu,
            "cluster": row.cluster,
            "offset": row.offset,
            "expected": format!("{expected:#x}"),
            "observed": format!("{observed:#x}"),
        });
        if let Some(text) = failure.as_ref() {
            published["launch_error"] = json!(text);
        }
        let matched =
            failure.is_none() && identity.live && observed == *expected;
        report.emit(published, matched);
    }
    Ok(())
}

/// Evaluate every `get_base_raw_dram` partition on the device in one launch.
fn dram_phase(
    probe: &mut Probe,
    chip: u8,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    let cases = dram_cases();
    let mut table = Vec::with_capacity(cases.len() * PAIR_ROW_BYTES);
    for (npu, chips, _) in &cases {
        table.extend_from_slice(&transport::pair_row(*npu, *chips));
    }
    let rows = u64::try_from(cases.len())?;
    let task = transport::dram_entry_probe(TABLE, rows, RECORD)?;
    let zeros = vec![0_u8; cases.len() * 8];
    let mut results = vec![0_u8; cases.len() * 8];
    let failure = probe.run(
        &task,
        &[(TABLE, &table), (RECORD, &zeros)],
        RECORD,
        &mut results,
    );
    for (index, (npu, chips, expected)) in cases.iter().enumerate() {
        let observed = word(&results, index);
        let mut row = json!({
            "case": format!("dram-entry-npu{npu}-chips{chips}"),
            "phase": "dram-entries",
            "chip": chip,
            "npu": npu,
            "chips": chips,
            "entry_index": (expected - APERTURE_DATA) / ENTRY,
            "expected": format!("{expected:#x}"),
            "observed": format!("{observed:#x}"),
        });
        if let Some(text) = failure.as_ref() {
            row["launch_error"] = json!(text);
        }
        report.emit(row, failure.is_none() && observed == *expected);
    }
    Ok(())
}

/// Evaluate every `msg_recv` selector on the device in one launch.
fn selector_phase(
    probe: &mut Probe,
    chip: u8,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    let cases = selector_cases();
    let mut table = Vec::with_capacity(cases.len() * PAIR_ROW_BYTES);
    for (npu, pe, _) in &cases {
        table.extend_from_slice(&transport::pair_row(*npu, *pe));
    }
    let rows = u64::try_from(cases.len())?;
    let task = transport::peer_selector_probe(TABLE, rows, RECORD)?;
    let zeros = vec![0_u8; cases.len() * 8];
    let mut results = vec![0_u8; cases.len() * 8];
    let failure = probe.run(
        &task,
        &[(TABLE, &table), (RECORD, &zeros)],
        RECORD,
        &mut results,
    );
    for (index, (npu, pe, expected)) in cases.iter().enumerate() {
        let observed = word(&results, index);
        let mut row = json!({
            "case": format!("peer-selector-npu{npu}-pe{pe}"),
            "phase": "peer-selectors",
            "chip": chip,
            "npu_vid": npu,
            "pe_id": pe,
            "peer_id": npu * PES + pe,
            "expected": format!("{expected:#x}"),
            "observed": format!("{observed:#x}"),
        });
        if let Some(text) = failure.as_ref() {
            row["launch_error"] = json!(text);
        }
        report.emit(row, failure.is_none() && observed == *expected);
    }
    Ok(())
}

/// Pack every `dma_w_operand0_t` field combination on the device in one
/// launch.
fn operand0_phase(
    probe: &mut Probe,
    chip: u8,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    let cases = operand0_cases()?;
    let mut table = Vec::with_capacity(cases.len() * OPERAND0_ROW_BYTES);
    for case in &cases {
        table.extend_from_slice(&transport::operand0_row(
            case.descriptor,
            case.tag,
            case.profile,
            case.profile_id,
        ));
    }
    let rows = u64::try_from(cases.len())?;
    let task = transport::operand0_probe(TABLE, rows, RECORD)?;
    let zeros = vec![0_u8; cases.len() * 8];
    let mut results = vec![0_u8; cases.len() * 8];
    let failure = probe.run(
        &task,
        &[(TABLE, &table), (RECORD, &zeros)],
        RECORD,
        &mut results,
    );
    for (index, case) in cases.iter().enumerate() {
        let observed = word(&results, index);
        let mut row = json!({
            "case": case.name,
            "phase": "request-word",
            "chip": chip,
            "descriptor": format!("{:#x}", case.descriptor),
            "dma_tag_id": case.tag,
            "profile": case.profile,
            "profile_id": case.profile_id,
            "expected": format!("{:#x}", case.expected),
            "observed": format!("{observed:#x}"),
        });
        if let Some(text) = failure.as_ref() {
            row["launch_error"] = json!(text);
        }
        report.emit(row, failure.is_none() && observed == case.expected);
    }
    Ok(())
}

/// Read every aperture entry through a live Tensor DMA and classify which one
/// aliases the running PE.
fn window_phase(
    probe: &mut Probe,
    chip: u8,
    identity: Identity,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    for (aperture, base) in
        [(Aperture::Data, APERTURE_DATA), (Aperture::Core, APERTURE_CORE)]
    {
        for npu in 0..ENTRIES {
            for pe in 0..PES {
                let candidate = entry_base(base, npu, pe);
                let tag = 0xa5a5_0000_0000_0000 | (npu << 8) | pe;
                let aliases = candidate == identity.self_remote_base;
                let task =
                    transport::remote_window_probe(candidate, tag, SAMPLE, RECORD)?;
                // The sample lands one aligned cache line past the record,
                // so a single readback returns both regions.
                let cleared = vec![0_u8; 64 + WINDOW_SAMPLE_BYTES];
                let mut published = cleared.clone();
                let failure =
                    probe.run(&task, &[(RECORD, &cleared)], RECORD, &mut published);
                let mut row = json!({
                    "case": format!("window-{}-npu{npu}-pe{pe}", aperture.name()),
                    "phase": "remote-windows",
                    "chip": chip,
                    "aperture": aperture.name(),
                    "npu": npu,
                    "pe": pe,
                    "candidate": format!("{candidate:#x}"),
                    "tag": format!("{tag:#x}"),
                    "expected": if aliases {
                        "the sample returns the planted tag"
                    } else {
                        "the sample returns other content"
                    },
                    "aliases_self_remote_base": aliases,
                });
                let mut matched = false;
                let mut clean = false;
                match failure {
                    None => {
                        let outcome = QueueOutcome::decode(word(&published, 0))
                            .map(QueueOutcome::name)
                            .unwrap_or("Unknown");
                        let sample: Vec<u64> =
                            (0..4).map(|slot| word(&published, 8 + slot)).collect();
                        let tagged = sample.iter().all(|value| *value == tag);
                        row["outcome"] = json!(outcome);
                        row["unspent_poll_budget"] = json!(word(&published, 1));
                        row["queue_head"] = json!(word(&published, 2));
                        row["observed"] = hex_list(&sample);
                        row["sample_carries_tag"] = json!(tagged);
                        matched = identity.live && tagged == aliases;
                        clean = outcome == "Retired";
                    }
                    Some(text) => {
                        row["outcome"] = json!("LaunchFailed");
                        row["observed"] = json!(text);
                    }
                }
                report.emit(row, matched);
                if !clean {
                    // A held request occupies the queue, so the chip reboots
                    // before the next candidate publishes.
                    probe.reopen();
                }
            }
        }
    }
    Ok(())
}

/// Check one published descriptor-request record against the header model.
fn request_row(
    published: &[u8],
    mask: u8,
    members: &[u64],
    identity: Identity,
) -> Result<(serde_json::Value, bool, bool), Box<dyn Error>> {
    let operands: Vec<u64> = (0..4).map(|slot| word(published, slot)).collect();
    let base = word(published, 4);
    let npu_vid = word(published, 5);
    let member_bases: Vec<u64> = (0..4).map(|slot| word(published, 6 + slot)).collect();
    let outcome = QueueOutcome::decode(word(published, 10))
        .map(QueueOutcome::name)
        .unwrap_or("Unknown");
    let image_base = word(published, 13);
    let descriptor_base = image_base
        .checked_add(u64::try_from(FUSION_DESCRIPTOR_BASE)?)
        .ok_or("the descriptor arena leaves the image")?;
    let mut descriptors = [0_u64; 4];
    for (slot, address) in descriptors.iter_mut().enumerate() {
        *address = descriptor_base + FUSION_DESCRIPTOR_STRIDE * u64::try_from(slot)?;
    }
    let expected_operands =
        transport::slot_mask_operands(mask, identity.self_remote_base, descriptors)?;
    let mut expected_members = [0_u64; 4];
    for (slot, member) in members.iter().enumerate() {
        expected_members[slot] = entry_base(APERTURE_DATA, identity.npu_vid, *member);
    }
    // A request that names one PE runs entirely on the booted PE, so the
    // controller retires it; a request that names peers waits for PEs a
    // single-PE session leaves absent.
    let retires = mask & 0b1110 == 0;
    let row = json!({
        "image_base": format!("{image_base:#x}"),
        "descriptor_addresses": hex_list(&descriptors),
        "observed_operands": hex_list(&operands),
        "expected_operands": hex_list(&expected_operands),
        "observed_member_bases": hex_list(&member_bases),
        "expected_member_bases": hex_list(&expected_members),
        "self_remote_base": format!("{base:#x}"),
        "npu_vid": npu_vid,
        "outcome": outcome,
        "unspent_poll_budget": word(published, 11),
        "queue_head": word(published, 12),
    });
    let matched = identity.live
        && is_image_base(image_base)
        && operands[..] == expected_operands[..]
        && operands[0]
            == transport::dma_write_operand0(descriptor_base, 0, 0, 0)?
        && member_bases[..] == expected_members[..]
        && base == identity.self_remote_base
        && npu_vid == identity.npu_vid
        && (outcome == "Retired") == retires;
    Ok((row, matched, outcome == "Retired"))
}

/// Source bytes the descriptor requests read.
fn scratch_bytes() -> Vec<u8> {
    (0..256_u32)
        .map(|byte| u8::try_from(byte % 251).unwrap_or(0))
        .collect()
}

/// Build and submit every aligned fusion the descriptor slot map admits.
fn fusion_phase(
    probe: &mut Probe,
    chip: u8,
    identity: Identity,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    for fusion in Fusion::aligned_groups() {
        let mask = fusion.slot_mask()?;
        let task = transport::fusion_probe(fusion, SCRATCH, LANDING, RECORD)?;
        let scratch = scratch_bytes();
        let cleared = vec![0_u8; 256];
        let record = vec![0_u8; FUSION_RECORD_BYTES];
        let mut published = record.clone();
        let failure = probe.run(
            &task,
            &[(SCRATCH, &scratch), (LANDING, &cleared), (RECORD, &record)],
            RECORD,
            &mut published,
        );
        let members: Vec<u64> = fusion.members();
        let mut columns = Vec::new();
        for chips in [1_u8, 2] {
            let code = [0_u8; 256];
            let count = fusion.image_columns(chips)?;
            let clusters: Vec<&[u8]> = (0..count).map(|_| code.as_slice()).collect();
            let chunks = [Chunk {
                clusters: &clusters,
            }];
            let image = Image {
                chips,
                pes: fusion.image_pes(),
                chunks: &chunks,
                weight: None,
                stacks: &[],
                slots: &[],
                inputs: &[],
                outputs: &[],
            };
            columns.push(json!({
                "chips": chips,
                "pes": fusion.image_pes(),
                "columns": count,
                "image_accepted": image.encoded_len().is_ok(),
            }));
        }
        let accepted = columns
            .iter()
            .all(|entry| entry["image_accepted"] == json!(true));
        let mut row = json!({
            "case": format!("fusion-{}", fusion.slug()),
            "phase": "fusions",
            "chip": chip,
            "cluster": fusion.cluster,
            "offset": fusion.offset,
            "width": fusion.width,
            "slot_mask": mask,
            "members": members,
            "image_topologies": columns,
            "expected": "slot zero holds the image descriptor address, active \
                         peer slots add self_remote_base, idle slots keep the \
                         sentinel, and a single-PE request retires",
        });
        let mut matched = false;
        let mut clean = false;
        match failure {
            None => {
                let (fields, agreed, retired) =
                    request_row(&published, mask, &members, identity)?;
                merge(&mut row, fields);
                matched = agreed && accepted;
                clean = retired;
            }
            Some(text) => {
                row["outcome"] = json!("LaunchFailed");
                row["observed"] = json!(text);
            }
        }
        report.emit(row, matched);
        if !clean {
            probe.reopen();
        }
    }
    Ok(())
}

/// Drive every independent descriptor slot mask, including the masks no
/// aligned fusion produces.
fn slot_mask_phase(
    probe: &mut Probe,
    chip: u8,
    identity: Identity,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    for peers in 0..8_u8 {
        let mask = (peers << 1) | 1;
        let task = transport::slot_mask_probe(peers << 1, SCRATCH, LANDING, RECORD)?;
        let scratch = scratch_bytes();
        let cleared = vec![0_u8; 256];
        let record = vec![0_u8; FUSION_RECORD_BYTES];
        let mut published = record.clone();
        let failure = probe.run(
            &task,
            &[(SCRATCH, &scratch), (LANDING, &cleared), (RECORD, &record)],
            RECORD,
            &mut published,
        );
        let mut row = json!({
            "case": format!("slot-mask-{mask}"),
            "phase": "slot-masks",
            "chip": chip,
            "slot_mask": mask,
            "active_peer_slots": (1..4)
                .filter(|slot| mask & (1 << slot) != 0)
                .collect::<Vec<i32>>(),
            "expected": "each active slot adds self_remote_base to its own \
                         descriptor address and each idle slot keeps the \
                         sentinel",
            "sentinel": format!("{DESCRIPTOR_SENTINEL:#x}"),
        });
        let mut matched = false;
        let mut clean = false;
        match failure {
            None => {
                let (fields, agreed, retired) =
                    request_row(&published, mask, &[], identity)?;
                merge(&mut row, fields);
                matched = agreed;
                clean = retired;
            }
            Some(text) => {
                row["outcome"] = json!("LaunchFailed");
                row["observed"] = json!(text);
            }
        }
        report.emit(row, matched);
        if !clean {
            probe.reopen();
        }
    }
    Ok(())
}

/// Copy every field of one JSON object into another.
fn merge(row: &mut serde_json::Value, fields: serde_json::Value) {
    if let (Some(target), Some(source)) = (row.as_object_mut(), fields.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    }
}

/// Exercise every trampoline operation the header names: the exit, the
/// controller wait and all 32 DMA completion identifiers.
fn trampoline_phase(
    probe: &mut Probe,
    chip: u8,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    for (name, status) in [("trampoline-exit-zero", 0_u8), ("trampoline-exit-status", 7)]
    {
        let task = task::exit(status);
        let cleared = vec![0_u8; 64];
        let mut published = cleared.clone();
        let failure = probe.run(&task, &[(RECORD, &cleared)], RECORD, &mut published);
        let succeeded = failure.is_none();
        report.emit(
            json!({
                "case": name,
                "phase": "trampoline",
                "chip": chip,
                "operation": "TRAMPOLINE_EXIT",
                "status": status,
                "expected": if status == 0 {
                    "the launch reports success"
                } else {
                    "the launch reports the nonzero status"
                },
                "observed": failure.clone().unwrap_or_else(|| "Launched".to_owned()),
            }),
            succeeded == (status == 0),
        );
    }
    let mut operations = vec![("trampoline-wait-for-tuc".to_owned(), TRAMPOLINE_WAIT_FOR_TUC)];
    for id in 0..DMA_COMPLETION_IDS {
        operations.push((
            format!("trampoline-complete-dma-id{id}"),
            TRAMPOLINE_COMPLETE_DMA | id,
        ));
    }
    for (name, operation) in operations {
        let task = transport::trampoline_probe(operation, RECORD)?;
        let cleared = vec![0_u8; CALL_RECORD_BYTES];
        let mut published = cleared.clone();
        let failure = probe.run(&task, &[(RECORD, &cleared)], RECORD, &mut published);
        let mut row = json!({
            "case": name,
            "phase": "trampoline",
            "chip": chip,
            "operation": format!("{operation:#x}"),
            "expected": "the trampoline answers and the task publishes its marker",
        });
        let mut matched = false;
        match failure {
            None => {
                row["returned_x0"] = json!(format!("{:#x}", word(&published, 0)));
                row["returned_x1"] = json!(format!("{:#x}", word(&published, 1)));
                row["observed"] = json!(word(&published, 2));
                matched = word(&published, 2) == 1
                    && word(&published, 3) == operation;
            }
            Some(text) => row["observed"] = json!(text),
        }
        report.emit(row, matched);
    }
    Ok(())
}

/// Send one message to every PE of every addressable NPU entry.
fn send_phase(
    probe: &mut Probe,
    chip: u8,
    identity: Identity,
    peer_chip: u8,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    for target_npu in 0..ENTRIES {
        for pe in 0..PES {
            let payload = 0x5eed_0000_0000_0000 | (target_npu << 8) | pe;
            let task =
                transport::message_send_probe(target_npu, pe, payload, RECORD)?;
            let cleared = vec![0_u8; CALL_RECORD_BYTES];
            let mut published = cleared.clone();
            let failure =
                probe.run(&task, &[(RECORD, &cleared)], RECORD, &mut published);
            let role = if target_npu == identity.npu_id {
                "local-card"
            } else if target_npu == u64::from(peer_chip) {
                "peer-card"
            } else {
                "unpopulated-entry"
            };
            let mut row = json!({
                "case": format!("message-send-npu{target_npu}-pe{pe}"),
                "phase": "message-send",
                "chip": chip,
                "target_npu": target_npu,
                "target_pe": pe,
                "card_role": role,
                "payload": format!("{payload:#x}"),
                "expected": "msg_send returns without waiting and the record \
                             echoes the peer it names",
            });
            let mut matched = false;
            match failure {
                None => {
                    row["observed"] = json!(word(&published, 0));
                    row["echoed_npu"] = json!(word(&published, 1));
                    row["echoed_pe"] = json!(word(&published, 2));
                    row["echoed_payload"] =
                        json!(format!("{:#x}", word(&published, 3)));
                    matched = word(&published, 0) == 1
                        && word(&published, 1) == target_npu
                        && word(&published, 2) == pe
                        && word(&published, 3) == payload;
                }
                Some(text) => row["observed"] = json!(text),
            }
            report.emit(row, matched);
        }
    }
    Ok(())
}

/// Send one message to the running PE and receive it in the same launch.
fn loopback_phase(
    probe: &mut Probe,
    chip: u8,
    identity: Identity,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    let payload = 0x10c0_0000_0000_0001;
    let selector = TRAMPOLINE_RECV_MESSAGE | (identity.npu_vid * PES + identity.pe_id);
    let peer = identity.npu_vid * PES + identity.pe_id;
    let task = transport::message_loopback_probe(
        identity.npu_id,
        identity.pe_id,
        selector,
        payload,
        RECORD,
    )?;
    let cleared = vec![0_u8; CALL_RECORD_BYTES];
    let mut published = cleared.clone();
    let failure = probe.run(&task, &[(RECORD, &cleared)], RECORD, &mut published);
    let mut row = json!({
        "case": "message-loopback",
        "phase": "message-loopback",
        "chip": chip,
        "npu_id": identity.npu_id,
        "npu_vid": identity.npu_vid,
        "pe_id": identity.pe_id,
        "selector": format!("{selector:#x}"),
        "peer_id": peer,
        "payload": format!("{payload:#x}"),
        "expected": "the receive returns the sending peer id and the payload",
    });
    let mut matched = false;
    match failure {
        None => {
            row["observed_core_id"] = json!(word(&published, 0));
            row["observed_payload"] = json!(format!("{:#x}", word(&published, 1)));
            row["completed"] = json!(word(&published, 2));
            matched = identity.live
                && word(&published, 2) == 1
                && word(&published, 0) == peer
                && word(&published, 1) == payload;
        }
        Some(text) => row["observed"] = json!(text),
    }
    report.emit(row, matched);
    Ok(())
}

/// Every per-card phase, in one session that reopens around every failure.
fn card_phases(
    probe: &mut Probe,
    chip: u8,
    peer_chip: u8,
    report: &mut Report,
) -> Result<Identity, Box<dyn Error>> {
    let identity = identity_phase(probe, chip, report)?;
    helper_phase(probe, chip, identity, report)?;
    dram_phase(probe, chip, report)?;
    selector_phase(probe, chip, report)?;
    operand0_phase(probe, chip, report)?;
    window_phase(probe, chip, identity, report)?;
    fusion_phase(probe, chip, identity, report)?;
    slot_mask_phase(probe, chip, identity, report)?;
    trampoline_phase(probe, chip, report)?;
    send_phase(probe, chip, identity, peer_chip, report)?;
    loopback_phase(probe, chip, identity, report)?;
    Ok(identity)
}

/// Send from one card and receive on the other.
fn card_to_card(
    sender: &mut Probe,
    receiver: &mut Probe,
    from: Identity,
    to: Identity,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    let payload = 0xc2c0_0000_0000_0000 | (from.npu_id << 8) | to.npu_id;
    let peer = from.npu_vid * PES + from.pe_id;
    let selector = TRAMPOLINE_RECV_MESSAGE | peer;
    let send = transport::message_send_probe(to.npu_id, to.pe_id, payload, RECORD)?;
    let cleared = vec![0_u8; CALL_RECORD_BYTES];
    let mut sent = cleared.clone();
    let submitted = sender.run(&send, &[(RECORD, &cleared)], RECORD, &mut sent);
    let receive = transport::trampoline_probe(selector, RECORD)?;
    let mut taken = cleared.clone();
    let received = receiver.run(&receive, &[(RECORD, &cleared)], RECORD, &mut taken);
    let mut row = json!({
        "case": format!("card-to-card-npu{}-to-npu{}", from.npu_id, to.npu_id),
        "phase": "card-to-card",
        "from_npu_id": from.npu_id,
        "from_npu_vid": from.npu_vid,
        "from_pe_id": from.pe_id,
        "to_npu_id": to.npu_id,
        "to_pe_id": to.pe_id,
        "selector": format!("{selector:#x}"),
        "peer_id": peer,
        "payload": format!("{payload:#x}"),
        "expected": "the receiving card reports the sending peer id and payload",
    });
    let mut matched = false;
    match (submitted, received) {
        (None, None) => {
            row["send_completed"] = json!(word(&sent, 0));
            row["observed_core_id"] = json!(word(&taken, 0));
            row["observed_payload"] = json!(format!("{:#x}", word(&taken, 1)));
            row["receive_completed"] = json!(word(&taken, 2));
            matched = from.live
                && to.live
                && word(&sent, 0) == 1
                && word(&taken, 2) == 1
                && word(&taken, 0) == peer
                && word(&taken, 1) == payload;
        }
        (send_result, receive_result) => {
            row["observed"] = json!(format!(
                "send {} receive {}",
                send_result.unwrap_or_else(|| "Launched".to_owned()),
                receive_result.unwrap_or_else(|| "Launched".to_owned())
            ));
        }
    }
    report.emit(row, matched);
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !(3..=4).contains(&args.len()) {
        return Err("usage: rngd-multi-pe-probe CHIP BOOT FIRMWARE [PEER_CHIP]".into());
    }
    let chip: u8 = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let peer: u8 = args.get(3).map_or(Ok(chip ^ 1), |value| value.parse())?;
    if peer == chip {
        return Err("the two surviving chips carry distinct indices".into());
    }
    let mut report = Report {
        cases: 0,
        misses: 0,
    };
    let mut identities = Vec::new();
    for (card, other) in [(chip, peer), (peer, chip)] {
        let mut probe = Probe::new(card, &boot, &firmware);
        let identity = card_phases(&mut probe, card, other, &mut report)?;
        identities.push((card, identity));
        drop(probe);
        sleep(SETTLE_PAUSE);
    }
    let mut first = Probe::new(chip, &boot, &firmware);
    let mut second = Probe::new(peer, &boot, &firmware);
    if let [(_, one), (_, two)] = identities[..] {
        card_to_card(&mut first, &mut second, one, two, &mut report)?;
        card_to_card(&mut second, &mut first, two, one, &mut report)?;
    }
    drop(first);
    drop(second);
    println!(
        "{}",
        json!({
            "case": "run-summary",
            "phase": "summary",
            "cases": report.cases,
            "misses": report.misses,
            "expected": "every enumerated mode matches its model",
            "observed": report.misses,
            "matches_model": report.misses == 0,
        })
    );
    if report.misses > 0 {
        return Err(format!(
            "{} of {} multi-PE cases miss their model",
            report.misses, report.cases
        )
        .into());
    }
    Ok(())
}
