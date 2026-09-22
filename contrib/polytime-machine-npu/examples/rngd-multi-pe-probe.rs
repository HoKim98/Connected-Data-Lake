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
//!
//! PERT fills the callback half of the shared tail and leaves the task half
//! zero, so the identity task publishes `self_remote_base` and `pert_isr`
//! before it reads them and restores both before it exits. A Tensor DMA
//! request derives its own remote base the way `run_tdma_bulk` derives it,
//! from the live `npu_vid` and `pe_id`. A DMA completion selector rides a
//! request that carries the same tag. `msg_send` addresses its destination by
//! aperture entry, so an entry other than the running card's own posts and
//! returns while the running card's own entry returns once a PE of that card
//! drains the message. Every case names the rule it applies, so the next run
//! either matches its model or names a new rule.
use polytime_machine_npu::arch::furiosa::rngd::{
    image::{Chunk, Image},
    runtime::Session,
    task,
    transport::{
        self, Aperture, EntryRole, Fusion, HelperRow, QueueOutcome,
        CALL_RECORD_BYTES, DESCRIPTOR_SENTINEL, FUSION_DESCRIPTOR_BASE,
        FUSION_DESCRIPTOR_STRIDE, FUSION_RECORD_BYTES, HELPER_ROW_BYTES,
        OPERAND0_ROW_BYTES, PAIR_ROW_BYTES, PCIE_RECORD_BYTES,
        PDMA_REQUEST_IDS, SHARED_FIELD_RECORD_BYTES, SHARED_TAIL,
        SHARED_TAIL_BYTES, TRAMPOLINE_COMPLETE_DMA, TRAMPOLINE_RECV_MESSAGE,
        TRAMPOLINE_WAIT_FOR_TUC, UNROUTED_ENTRY_WORDS, WINDOW_SAMPLE_BYTES,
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
/// Firmware text stays below the shared fields, so a live callback pointer
/// lands inside this range.
const SHARED_FIELDS: u64 = 0x0_eb000;
/// Text the runtime answers with for a launch that never completes.
///
/// A task that waits inside firmware keeps the launch IPC outstanding until
/// the session timeout, and the runtime names that exact condition. A task
/// that runs to a nonzero exit answers "RNGD task launch failed" instead, so
/// the two outcomes stay apart and a model that predicts a wait names this
/// text.
const HELD: &str = "missing or mismatched IPC completion";
/// Text the runtime answers with for a launch that ends on a nonzero status.
///
/// PERT refuses a receive that names the running PE's own peer id, and the
/// refusal leaves the task with a nonzero exit, so the runtime answers this
/// text and the outstanding-completion text names a separate outcome.
const REFUSED: &str = "RNGD task launch failed";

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
///
/// A chip accepts a new reservation once the previous session releases it and
/// the chip settles, so every reopen releases first and waits before it
/// reserves.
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

    /// Release the chip and wait for it to go idle.
    fn release(&mut self) {
        self.session = None;
        sleep(SETTLE_PAUSE);
    }

    /// Release the chip, let it settle, and reserve it again with the bounded
    /// retry budget.
    fn reopen(&mut self) {
        self.release();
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

/// Byte offset of the interrupt service routine the identity task publishes
/// inside its own image.
fn handler_offset() -> u64 {
    u64::try_from(transport::SHARED_FIELD_HANDLER).expect("handler offset")
}

/// A loaded task image starts at the first byte past `shared_field_t`.
///
/// The runtime stages every task one megabyte above the firmware base, so a
/// task that publishes its own position records
/// [`transport::TASK_IMAGE_BASE`] exactly.
fn is_image_base(value: u64) -> bool {
    value == transport::TASK_IMAGE_BASE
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
    num_peers: u64,
}

/// Publish and check the twenty live `shared_field_t` tail fields.
///
/// PERT fills the callback half of the tail and leaves the task half zero, so
/// the identity task publishes the two slots the task owns and the record then
/// carries a live value for every field.
fn identity_phase(
    probe: &mut Probe,
    chip: u8,
    report: &mut Report,
) -> Result<Identity, Box<dyn Error>> {
    let task = transport::shared_field_probe(RECORD)?;
    let zeros = vec![0_u8; SHARED_FIELD_RECORD_BYTES];
    let mut tail = vec![0_u8; SHARED_FIELD_RECORD_BYTES];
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
    let image_base = word(&tail, SHARED_TAIL_BYTES / 8);
    let identity = Identity {
        live,
        npu_id: value(transport::SHARED_NPU_ID),
        npu_vid,
        pe_id,
        self_remote_base: value(transport::SHARED_SELF_REMOTE_BASE),
        num_peers: value(transport::SHARED_NUM_PEERS),
    };
    let expected_self = entry_base(APERTURE_DATA, npu_vid, pe_id & 3);
    let expected_handler = image_base.wrapping_add(handler_offset());
    let fields: [(&str, u64, String, bool, &str); 20] = [
        ("is_any_valid", transport::SHARED_IS_ANY_VALID,
         "zero while the task publishes no sparse axis".into(),
         value(transport::SHARED_IS_ANY_VALID) == 0,
         "task-half-slot-starts-at-zero"),
        ("dma_desc", transport::SHARED_DMA_DESC,
         "zero while the task allocates no arena descriptor".into(),
         value(transport::SHARED_DMA_DESC) == 0,
         "task-half-slot-starts-at-zero"),
        ("self_remote_base", transport::SHARED_SELF_REMOTE_BASE,
         format!("{expected_self:#x}"),
         identity.self_remote_base == expected_self,
         "task-publishes-self-cluster-pe-base"),
        ("profile_count", transport::SHARED_PROFILE_COUNT,
         "zero while profiling stays disabled".into(),
         value(transport::SHARED_PROFILE_COUNT) == 0,
         "task-half-slot-starts-at-zero"),
        ("num_peers", transport::SHARED_NUM_PEERS,
         "one peer for a single-PE session".into(),
         value(transport::SHARED_NUM_PEERS) == 1,
         "pert-publishes-the-peer-count"),
        ("prepare_tuc_clock_control", transport::SHARED_PREPARE_TUC_CLOCK_CONTROL,
         "a live firmware callback".into(),
         is_callback(value(transport::SHARED_PREPARE_TUC_CLOCK_CONTROL)),
         "pert-publishes-its-callbacks"),
        ("dma_send", transport::SHARED_DMA_SEND, "a live firmware callback".into(),
         is_callback(value(transport::SHARED_DMA_SEND)),
         "pert-publishes-its-callbacks"),
        ("msg_send", transport::SHARED_MSG_SEND, "a live firmware callback".into(),
         is_callback(value(transport::SHARED_MSG_SEND)),
         "pert-publishes-its-callbacks"),
        ("tuc_profile_level", transport::SHARED_TUC_PROFILE_LEVEL,
         "zero while profiling stays disabled".into(),
         value(transport::SHARED_TUC_PROFILE_LEVEL) == 0,
         "pert-publishes-the-profile-level"),
        ("panic_message_ptr", transport::SHARED_PANIC_MESSAGE,
         "zero on a healthy PE".into(),
         value(transport::SHARED_PANIC_MESSAGE) == 0,
         "panic-slots-stay-zero-on-a-healthy-pe"),
        ("panic_lr", transport::SHARED_PANIC_LR, "zero on a healthy PE".into(),
         value(transport::SHARED_PANIC_LR) == 0,
         "panic-slots-stay-zero-on-a-healthy-pe"),
        ("panic", transport::SHARED_PANIC, "a live firmware callback".into(),
         is_callback(value(transport::SHARED_PANIC)),
         "pert-publishes-its-callbacks"),
        ("trampoline", transport::SHARED_TRAMPOLINE,
         "a live firmware callback".into(),
         is_callback(value(transport::SHARED_TRAMPOLINE)),
         "pert-publishes-its-callbacks"),
        ("span_enter", transport::SHARED_SPAN_ENTER,
         "a live firmware callback".into(),
         is_callback(value(transport::SHARED_SPAN_ENTER)),
         "pert-publishes-its-callbacks"),
        ("span_leave", transport::SHARED_SPAN_LEAVE,
         "a live firmware callback".into(),
         is_callback(value(transport::SHARED_SPAN_LEAVE)),
         "pert-publishes-its-callbacks"),
        ("npu_id", transport::SHARED_NPU_ID, format!("chip {chip}"),
         identity.npu_id == u64::from(chip),
         "pert-publishes-the-card-identity"),
        ("npu_vid", transport::SHARED_NPU_VID,
         "entry zero of a single-chip image".into(), npu_vid == 0,
         "pert-publishes-the-card-identity"),
        ("pe_id", transport::SHARED_PE_ID, "PE zero of the booted chip".into(),
         pe_id == 0,
         "pert-publishes-the-card-identity"),
        ("commit_fn", transport::SHARED_COMMIT_FN,
         "zero in the deprecated slot".into(),
         value(transport::SHARED_COMMIT_FN) == 0,
         "task-half-slot-starts-at-zero"),
        ("pert_isr", transport::SHARED_PERT_ISR,
         format!("{expected_handler:#x}"),
         value(transport::SHARED_PERT_ISR) == expected_handler
             && is_image_base(image_base),
         "task-publishes-its-interrupt-service-routine"),
    ];
    for (name, address, expected, matched, rule) in fields {
        let mut row = json!({
            "case": format!("shared-field-{name}"),
            "phase": "shared-fields",
            "chip": chip,
            "field": name,
            "address": format!("{address:#x}"),
            "expected": expected,
            "observed": format!("{:#x}", value(address)),
            "image_base": format!("{image_base:#x}"),
            "rule": rule,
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
            "rule": "helpers-follow-the-header-entry-arithmetic",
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
            "rule": "dram-entries-follow-the-header-partition",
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
            "rule": "receive-selector-packs-the-peer-id",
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
            "rule": "request-word-packs-its-four-header-fields",
        });
        if let Some(text) = failure.as_ref() {
            row["launch_error"] = json!(text);
        }
        report.emit(row, failure.is_none() && observed == case.expected);
    }
    Ok(())
}

/// Read every aperture entry through a live Tensor DMA.
///
/// `get_base_raw` and `get_base_raw_dram` share the sixteen entries of the
/// data aperture. The first `num_peers` entries serve the remote PE windows of
/// the cards the image runs, and every entry above them serves a 4 GiB slice
/// of a card's DRAM. A window serves the addressed PE through its own offset
/// space, so a tag the sender plants at its local `shared_area` address stays
/// outside every window sample and each window read returns zero words. A
/// DRAM-partition entry carries the card's own DRAM, so the same launch reads
/// the DRAM address the partition names and the two samples agree word for
/// word. The core aperture keeps the window layout across all sixteen entries,
/// so it carries no DRAM partition.
fn window_phase(
    probe: &mut Probe,
    chip: u8,
    identity: Identity,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    let peers = identity.num_peers.clamp(1, ENTRIES);
    let running = identity.npu_vid.min(peers - 1);
    for (aperture, base) in
        [(Aperture::Data, APERTURE_DATA), (Aperture::Core, APERTURE_CORE)]
    {
        for npu in 0..ENTRIES {
            for pe in 0..PES {
                let candidate = entry_base(base, npu, pe);
                let source = candidate + transport::SHARED_AREA;
                let role = if aperture == Aperture::Data {
                    transport::data_entry_role(npu, peers, running)?
                } else {
                    EntryRole::Window
                };
                let alias = if role == EntryRole::Dram {
                    Some(transport::dram_alias(
                        npu,
                        pe,
                        transport::SHARED_AREA,
                        peers,
                    )?)
                } else {
                    None
                };
                let tag = 0xa5a5_0000_0000_0000 | (npu << 8) | pe;
                let aliases = candidate == identity.self_remote_base;
                let task =
                    transport::remote_window_probe(source, alias, tag, SAMPLE, RECORD)?;
                // The samples land one aligned cache line past the record, so
                // a single readback returns the record and both of them.
                let cleared = vec![0_u8; 64 + 2 * WINDOW_SAMPLE_BYTES];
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
                    "source": format!("{source:#x}"),
                    "entry_role": role.name(),
                    "num_peers": peers,
                    "alias": alias.map(|address| format!("{address:#x}")),
                    "tag": format!("{tag:#x}"),
                    "expected": match role {
                        EntryRole::Window => {
                            "the sample returns four zero words"
                        }
                        EntryRole::Dram => {
                            "the aperture sample repeats the DRAM the \
                             partition places behind the entry"
                        }
                        EntryRole::Unrouted => {
                            "the aperture sample repeats the fixed response \
                             an unrouted entry answers with"
                        }
                    },
                    "unrouted_words": hex_list(&UNROUTED_ENTRY_WORDS),
                    "aliases_self_remote_base": aliases,
                    "rule": match role {
                        EntryRole::Window => {
                            "a-window-serves-its-own-offset-space"
                        }
                        EntryRole::Dram => {
                            "a-companion-card-entry-serves-that-card-dram"
                        }
                        EntryRole::Unrouted => {
                            "the-running-card-own-partition-entry-stays-unrouted"
                        }
                    },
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
                        let mirror: Vec<u64> =
                            (0..4).map(|slot| word(&published, 12 + slot)).collect();
                        let tagged = sample.iter().all(|value| *value == tag);
                        let alias_outcome = word(&published, 4);
                        row["outcome"] = json!(outcome);
                        row["unspent_poll_budget"] = json!(word(&published, 1));
                        row["queue_head"] = json!(word(&published, 2));
                        row["observed"] = hex_list(&sample);
                        row["alias_sample"] = hex_list(&mirror);
                        row["alias_outcome"] = json!(alias_outcome);
                        row["sample_carries_tag"] = json!(tagged);
                        matched = identity.live
                            && outcome == "Retired"
                            && match role {
                                EntryRole::Window => {
                                    alias_outcome == transport::ALIAS_ABSENT
                                        && sample.iter().all(|value| *value == 0)
                                }
                                EntryRole::Dram => {
                                    alias_outcome == 0 && sample == mirror
                                }
                                EntryRole::Unrouted => {
                                    alias_outcome == transport::ALIAS_ABSENT
                                        && sample[..] == UNROUTED_ENTRY_WORDS[..]
                                }
                            };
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
    // Every peer slot adds `self_cluster_pe_base`, which masks the PE index
    // with three. A PE inside the first four positions therefore reads its own
    // aperture window back, every slot lands in the descriptor arena of the
    // running image, and the controller retires the request whatever the mask
    // names. A PE at index four through seven reaches a companion PE, so the
    // request waits for the peer that session carries.
    let retires = identity.pe_id < CLUSTER_PES;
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
                         peer slots add the self cluster PE base, idle slots \
                         keep the sentinel, and a PE inside the first four \
                         cluster positions retires every mask",
            "rule": "a-request-derives-its-base-from-the-live-identity",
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
            "expected": "each active slot adds the self cluster PE base to \
                         its own descriptor address, each idle slot keeps the \
                         sentinel, and a PE inside the first four cluster \
                         positions retires every mask",
            "sentinel": format!("{DESCRIPTOR_SENTINEL:#x}"),
            "rule": "a-request-derives-its-base-from-the-live-identity",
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
///
/// `TRAMPOLINE_COMPLETE_DMA | id` answers for a completion identifier an
/// outstanding `DMA_W` carries in its request word, so every completion case
/// stages a Tensor DMA request under that identifier and then enters the
/// trampoline.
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
                "rule": "the-exit-selector-carries-the-launch-status",
            }),
            succeeded == (status == 0),
        );
    }
    let task = transport::trampoline_probe(TRAMPOLINE_WAIT_FOR_TUC, RECORD)?;
    let cleared = vec![0_u8; CALL_RECORD_BYTES];
    let mut published = cleared.clone();
    let failure = probe.run(&task, &[(RECORD, &cleared)], RECORD, &mut published);
    let mut row = json!({
        "case": "trampoline-wait-for-tuc",
        "phase": "trampoline",
        "chip": chip,
        "operation": format!("{TRAMPOLINE_WAIT_FOR_TUC:#x}"),
        "expected": "the trampoline answers and the task publishes its marker",
        "rule": "the-controller-wait-answers-on-an-idle-queue",
    });
    let mut matched = false;
    match failure {
        None => {
            row["returned_x0"] = json!(format!("{:#x}", word(&published, 0)));
            row["returned_x1"] = json!(format!("{:#x}", word(&published, 1)));
            row["observed"] = json!(word(&published, 2));
            matched = word(&published, 2) == 1
                && word(&published, 3) == TRAMPOLINE_WAIT_FOR_TUC;
        }
        Some(text) => row["observed"] = json!(text),
    }
    report.emit(row, matched);
    for id in 0..PDMA_REQUEST_IDS {
        let operation = TRAMPOLINE_COMPLETE_DMA | id;
        let sends = id + 1;
        let task = transport::pcie_completion_probe(
            sends,
            SCRATCH,
            LANDING,
            u64::try_from(WINDOW_SAMPLE_BYTES)?,
            RECORD,
        )?;
        let scratch = scratch_bytes();
        let landing = vec![0_u8; 256];
        let cleared = vec![0_u8; PCIE_RECORD_BYTES];
        let mut published = cleared.clone();
        let failure = probe.run(
            &task,
            &[(SCRATCH, &scratch), (LANDING, &landing), (RECORD, &cleared)],
            RECORD,
            &mut published,
        );
        let mut row = json!({
            "case": format!("trampoline-complete-dma-id{id}"),
            "phase": "trampoline",
            "chip": chip,
            "operation": format!("{operation:#x}"),
            "dma_tag_id": id,
            "sends": sends,
            "expected": "PERT answers identifier n for the nth dma_send of a \
                         fresh session, so the last identifier names this \
                         case and the trampoline completes every identifier \
                         the run puts in flight",
            "rule": "a-completion-id-names-a-pcie-request-pert-issues",
        });
        let mut matched = false;
        match failure {
            None => {
                let identifiers: Vec<u64> = (0..sends)
                    .map(|slot| word(&published, 8 + usize::try_from(slot).unwrap_or(0)))
                    .collect();
                let ordered = identifiers
                    .iter()
                    .enumerate()
                    .all(|(slot, value)| u64::try_from(slot) == Ok(*value));
                row["returned_x0"] = json!(format!("{:#x}", word(&published, 0)));
                row["returned_x1"] = json!(format!("{:#x}", word(&published, 1)));
                row["observed"] = json!(word(&published, 2));
                row["selector_base"] = json!(format!("{:#x}", word(&published, 3)));
                row["request_count"] = json!(word(&published, 4));
                row["completed_id"] = json!(word(&published, 5));
                row["completed_selector"] =
                    json!(format!("{:#x}", word(&published, 6)));
                row["identifiers"] = json!(identifiers);
                matched = word(&published, 2) == 1
                    && word(&published, 3) == TRAMPOLINE_COMPLETE_DMA
                    && word(&published, 4) == sends
                    && word(&published, 5) == id
                    && word(&published, 6) == operation
                    && ordered;
            }
            Some(text) => row["observed"] = json!(text),
        }
        report.emit(row, matched);
        if !matched {
            probe.reopen();
        }
    }
    Ok(())
}

/// Send one message to every PE of every addressable aperture entry.
///
/// `msg_send` selects its destination by aperture entry, so an entry other
/// than the running card's own posts the message into that entry's remote
/// window and returns, while the running card's own entry hands the message to
/// a PE of the same card and returns once that PE drains it.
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
            let returns = transport::send_returns_without_waiting(
                identity.npu_vid,
                target_npu,
                pe,
            )?;
            let failure =
                probe.run(&task, &[(RECORD, &cleared)], RECORD, &mut published);
            let role = if target_npu == identity.npu_vid {
                "own-entry"
            } else {
                "remote-entry"
            };
            let mut row = json!({
                "case": format!("message-send-npu{target_npu}-pe{pe}"),
                "phase": "message-send",
                "chip": chip,
                "peer_chip": peer_chip,
                "npu_vid": identity.npu_vid,
                "num_peers": identity.num_peers,
                "target_npu": target_npu,
                "target_pe": pe,
                "card_role": role,
                "payload": format!("{payload:#x}"),
                "expected": if returns {
                    "msg_send posts into the entry window and the record \
                     echoes the peer it names"
                } else {
                    "msg_send waits for a PE of the running card to drain the \
                     message, so a one-PE session holds the launch"
                },
                "rule": "a-send-returns-from-every-entry-but-the-running-card",
            });
            let matched;
            match failure {
                None => {
                    row["observed"] = json!(word(&published, 0));
                    row["echoed_npu"] = json!(word(&published, 1));
                    row["echoed_pe"] = json!(word(&published, 2));
                    row["echoed_payload"] =
                        json!(format!("{:#x}", word(&published, 3)));
                    matched = returns
                        && word(&published, 0) == 1
                        && word(&published, 1) == target_npu
                        && word(&published, 2) == pe
                        && word(&published, 3) == payload;
                }
                Some(text) => {
                    matched = !returns && text == HELD;
                    row["observed"] = json!(text);
                }
            }
            report.emit(row, matched);
        }
    }
    Ok(())
}

/// Send one message to the running card and receive it in the same launch.
///
/// The loop names the running card's own aperture entry, so the send waits for
/// a PE of that card to drain the message. A session that runs one PE leaves
/// the sending PE itself as the only drain, and that PE reaches its receive
/// after the send returns, so the launch holds until the session carries a
/// second PE.
fn loopback_phase(
    probe: &mut Probe,
    chip: u8,
    identity: Identity,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    let payload = 0x10c0_0000_0000_0001;
    let selector = TRAMPOLINE_RECV_MESSAGE | (identity.npu_vid * PES + identity.pe_id);
    let peer = identity.npu_vid * PES + identity.pe_id;
    let drains = identity.num_peers > 1;
    let task = transport::message_loopback_probe(
        identity.npu_vid,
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
        "num_peers": identity.num_peers,
        "selector": format!("{selector:#x}"),
        "peer_id": peer,
        "payload": format!("{payload:#x}"),
        "expected": if drains {
            "the receive returns the sending peer id and the payload"
        } else {
            "the send waits for a second PE of the running card, so a one-PE \
             session holds the launch"
        },
        "rule": "a-send-returns-from-every-entry-but-the-running-card",
    });
    let matched;
    match failure {
        None => {
            row["observed_core_id"] = json!(word(&published, 0));
            row["observed_payload"] = json!(format!("{:#x}", word(&published, 1)));
            row["completed"] = json!(word(&published, 2));
            matched = identity.live
                && drains
                && word(&published, 2) == 1
                && word(&published, 0) == peer
                && word(&published, 1) == payload;
        }
        Some(text) => {
            matched = identity.live && !drains && text == HELD;
            row["observed"] = json!(text);
        }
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
///
/// `npu_base_id` folds `npu_vid` to the first entry of the group one image
/// occupies, so the cards of one image hold distinct entries of a shared space
/// and address each other by entry. Two cards booted as separate single-chip
/// sessions each hold entry zero of their own space, so the send names the
/// sender's own entry space and the receive waits for a peer the session
/// leaves absent.
///
/// Both cards start the direction from a session this run reopens, which puts
/// the two directions on one PERT state and gives the receive the same answer
/// each way.
fn card_to_card(
    sender: &mut Probe,
    receiver: &mut Probe,
    from: Identity,
    to: Identity,
    report: &mut Report,
) -> Result<(), Box<dyn Error>> {
    // The holder starts every other case from a session it reopens, and the
    // pair follows that discipline for both cards, so the two directions read
    // one PERT state and the send and the receive of each direction answer
    // from a card the run just reserved.
    sender.reopen();
    receiver.reopen();
    let payload = 0xc2c0_0000_0000_0000 | (from.npu_id << 8) | to.npu_id;
    let peer = from.npu_vid * PES + from.pe_id;
    let selector = TRAMPOLINE_RECV_MESSAGE | peer;
    let reaches = transport::cards_reach_each_other(from.npu_vid, to.npu_vid);
    let running = transport::peer_id(to.npu_vid, to.pe_id)?;
    let receive_waits = transport::receive_waits_for_peer(running, peer)?;
    let send = transport::message_send_probe(to.npu_vid, to.pe_id, payload, RECORD)?;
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
        "to_npu_vid": to.npu_vid,
        "to_pe_id": to.pe_id,
        "selector": format!("{selector:#x}"),
        "peer_id": peer,
        "running_peer": running,
        "receive_waits": receive_waits,
        "payload": format!("{payload:#x}"),
        "expected": if reaches {
            "the receiving card reports the sending peer id and payload"
        } else {
            "each single-chip session holds entry zero of its own space, so \
             the send names the sender's own entry and holds, and the receive \
             names the receiving PE's own peer id, which PERT refuses"
        },
        "rule": "cards-reach-each-other-inside-one-image",
    });
    let matched;
    match (submitted, received) {
        (None, None) => {
            row["send_completed"] = json!(word(&sent, 0));
            row["observed_core_id"] = json!(word(&taken, 0));
            row["observed_payload"] = json!(format!("{:#x}", word(&taken, 1)));
            row["receive_completed"] = json!(word(&taken, 2));
            matched = from.live
                && to.live
                && reaches
                && word(&sent, 0) == 1
                && word(&taken, 2) == 1
                && word(&taken, 0) == peer
                && word(&taken, 1) == payload;
        }
        (send_result, receive_result) => {
            row["observed"] = json!(format!(
                "send {} receive {}",
                send_result
                    .clone()
                    .unwrap_or_else(|| "Launched".to_owned()),
                receive_result
                    .clone()
                    .unwrap_or_else(|| "Launched".to_owned())
            ));
            // Both sessions hold entry zero of their own space, so the send
            // names the sender's own entry and waits for a PE of that card to
            // drain it, and the launch stays outstanding until the session
            // timeout. The receive folds the sender into the peer id the
            // receiving PE itself carries, so it names the receiver's own
            // mailbox: PERT refuses that self-wait and the task exits nonzero.
            let receive_text = if receive_waits { HELD } else { REFUSED };
            matched = from.live
                && to.live
                && !reaches
                && send_result.as_deref() == Some(HELD)
                && receive_result.as_deref() == Some(receive_text);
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
        probe.release();
        drop(probe);
    }
    let mut first = Probe::new(chip, &boot, &firmware);
    let mut second = Probe::new(peer, &boot, &firmware);
    if let [(_, one), (_, two)] = identities[..] {
        card_to_card(&mut first, &mut second, one, two, &mut report)?;
        card_to_card(&mut second, &mut first, two, one, &mut report)?;
    }
    first.release();
    second.release();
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
            "rule": "every-case-carries-the-rule-it-applies",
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
