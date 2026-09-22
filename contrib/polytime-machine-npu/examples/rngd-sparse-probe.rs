//! Enumerate every sparse hardware addressing mode of the RNGD Tensor DMA in
//! one session run.
//!
//! The embedded `dma_desc_t` gives each side eight iterator indexers with a
//! `uint16_t` limit and a signed `int32_t` stride, a two-bit `metadata`
//! opcode whose bit 0 names the source side and bit 1 the destination side,
//! an indirect dimension in `indirect_access` bits [2:0], an entry kind in
//! bit 8, and 32 signed `indirect_indices`. The embedded `run_parallel_dma`
//! pairs a contiguous 32-byte axis 0 with a slice-spaced axis 1, which fixes
//! the flat iteration order: axis 0 advances fastest. The additive index
//! contract places iteration `i` of an indirect side at `base + i * stride +
//! indices[i]`, so `indices[i] = (target - i) * stride` bends a walk onto any
//! granule the caller names.
//!
//! This run covers the dense iterator dimensions, descending and replaying
//! strides on every indexer, the mixed-radix order three active indexers
//! carry, gather and scatter through both entry kinds on every dimension,
//! indirect walks nested under an outer indexer in both directions, the full
//! 32-slot index table, tables that repeat a target and tables counted off a
//! granule boundary, the dual opcode that drives both sides from one table,
//! CSR row walks and CSC column walks over one sparse matrix, both
//! dense expansions, and the sparse matrix-vector products the gathered
//! operands feed into the dot engine. Each case prints one JSON line carrying
//! its mode identity, the result an independent model in this example
//! computes, the observed result, and a match flag.
use polytime_machine_npu::arch::furiosa::rngd::{
    addressing::{
        CompressedAxis, IteratorLoop, dual_indirect, permutation_indices,
        tensor_dma,
    },
    runtime::Session,
    task,
    tuc::{IndirectDma, IndirectEntry, Indirection},
};
use std::{error::Error, thread::sleep, time::Duration};

/// Probe window, distinct from every window the other probes reach.
const WINDOW: u64 = 0xc010_9e00_00;
/// Bytes one Tensor DMA iteration moves.
const GRANULE: usize = 32;
/// Tagged granules the addressing-mode cases read.
const TAGS: usize = 0x0000;
const TAG_GRANULES: usize = 32;
/// Vector lanes the CSR row walks gather.
const VECTOR: usize = 0x0800;
/// Matrix values in row-major storage order.
const ROW_VALUES: usize = 0x0a00;
/// The same matrix values in column-major storage order.
const COLUMN_VALUES: usize = 0x0e00;
/// Destination slab every case writes.
const DESTINATION: usize = 0x2000;
const DESTINATION_BYTES: usize = 0x1000;
/// Bytes the probe uploads before every launch.
const IMAGE_BYTES: usize = 0x3000;
/// Destination granules each JSON line reports, which is the whole slab the
/// match flag compares.
const REPORTED_GRANULES: usize = DESTINATION_BYTES / GRANULE;

const ORDER: usize = 8;
/// Granule order the gather and scatter sweeps walk.
const PERMUTATION: [u16; 8] = [5, 3, 7, 1, 6, 0, 4, 2];
/// Block order the nested indirect cases walk.
const BLOCKS: [u16; 4] = [2, 0, 3, 1];
/// Granule order the full 32-slot table walks, which reaches every index slot
/// the descriptor carries.
const FULL: [u16; 32] = [
    7, 12, 17, 22, 27, 0, 5, 10, 15, 20, 25, 30, 3, 8, 13, 18, 23, 28, 1, 6,
    11, 16, 21, 26, 31, 4, 9, 14, 19, 24, 29, 2,
];
/// Granule order a gather whose table names one granule four times walks.
const REPEATED_SOURCE: [u16; 8] = [3, 3, 3, 3, 5, 5, 5, 5];
/// Granule order a scatter whose table names one destination twice walks.
const REPEATED_DESTINATION: [u16; 8] = [0, 1, 0, 1, 2, 3, 2, 3];
/// Bytes an unaligned index adds, which is half a granule.
const HALF_GRANULE: i32 = 16;
/// Granule order the dual-opcode cases walk. Every sum `i + DUAL[i]` differs,
/// so a doubled destination stride separates the two indexed sides.
const DUAL: [u16; 8] = [0, 2, 4, 6, 1, 3, 5, 7];
/// Axis triples the mixed-radix cases drive, fastest axis first.
const TRIPLES: [(usize, usize, usize); 6] = [
    (0, 1, 2),
    (0, 2, 3),
    (0, 3, 4),
    (0, 4, 5),
    (0, 5, 6),
    (0, 6, 7),
];
/// The sparse matrix under test, with an empty row 4.
const DENSE: [[f32; ORDER]; ORDER] = [
    [1.0, 0.0, 0.0, 2.0, 0.0, 3.0, 0.0, 0.0],
    [0.0, 4.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 6.0],
    [7.0, 8.0, 9.0, 10.0, 0.0, 0.0, 0.0, 0.0],
    [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    [0.0, 0.0, 0.0, 0.0, 11.0, 0.0, 12.0, 0.0],
    [0.0, 0.0, 13.0, 0.0, 0.0, 14.0, 0.0, 15.0],
    [16.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 17.0],
];
/// The dense vector the products multiply.
const VALUES: [f32; ORDER] = [
    256.0, 512.0, 1024.0, 2048.0, 4096.0, 8192.0, 16384.0, 32768.0,
];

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

/// BF16 bits of a value the eight-bit significand holds exactly.
fn bf16(value: f32) -> u16 {
    u16::try_from(value.to_bits() >> 16).expect("bf16 bits occupy a halfword")
}

/// Granule stride as the signed word the descriptor carries.
fn stride() -> i32 {
    i32::try_from(GRANULE).expect("granule stride fits a signed word")
}

/// Descriptor sides that read `indirect_indices`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sides {
    /// A TensorLoop descriptor, opcode 0.
    Loop,
    /// One indexed side, opcode 1 or 2.
    One(Indirection),
    /// Both indexed sides, opcode 3.
    Both,
}

impl Sides {
    /// Whether the named side reads the index table.
    fn indexed(self, side: Indirection) -> bool {
        match self {
            Self::Loop => false,
            Self::One(one) => one == side,
            Self::Both => true,
        }
    }

    /// The `metadata` opcode the descriptor carries.
    fn opcode(self) -> u64 {
        match self {
            Self::Loop => 0,
            Self::One(one) => one.opcode(),
            Self::Both => 3,
        }
    }

    /// Name for the printed line.
    fn name(self) -> &'static str {
        match self {
            Self::Loop => "none",
            Self::One(Indirection::Source) => "source",
            Self::One(Indirection::Destination) => "destination",
            Self::Both => "both",
        }
    }
}

/// One descriptor under test, with everything the model needs.
struct Transfer {
    source: usize,
    source_walk: IteratorLoop,
    destination: usize,
    destination_walk: IteratorLoop,
    sides: Sides,
    dimension: usize,
    entry: IndirectEntry,
    indices: [i32; 32],
}

impl Transfer {
    /// A direct TensorLoop transfer.
    fn direct(
        source: usize,
        source_walk: IteratorLoop,
        destination: usize,
        destination_walk: IteratorLoop,
    ) -> Self {
        Self {
            source,
            source_walk,
            destination,
            destination_walk,
            sides: Sides::Loop,
            dimension: 0,
            entry: IndirectEntry::Address,
            indices: [0; 32],
        }
    }

    /// The same transfer with the named sides reading `indirect_indices`.
    fn indirect(
        mut self,
        sides: Sides,
        dimension: usize,
        entry: IndirectEntry,
        indices: [i32; 32],
    ) -> Self {
        self.sides = sides;
        self.dimension = dimension;
        self.entry = entry;
        self.indices = indices;
        self
    }

    /// The 256 descriptor bytes the TUC reads.
    fn descriptor(&self) -> Result<[u8; 256], Box<dyn Error>> {
        if self.source_walk.iterations() != self.destination_walk.iterations() {
            return Err("the two sides run one iteration count".into());
        }
        let loops = tensor_dma(
            WINDOW + u64::try_from(self.source)?,
            self.source_walk,
            WINDOW + u64::try_from(self.destination)?,
            self.destination_walk,
        );
        let dimension = u8::try_from(self.dimension)?;
        match self.sides {
            Sides::Loop => Ok(loops.encode()?),
            Sides::One(indirection) => Ok(IndirectDma {
                loop_descriptor: loops,
                indirection,
                dimension,
                entry: self.entry,
                indices: self.indices,
            }
            .encode()?),
            Sides::Both => {
                Ok(dual_indirect(loops, dimension, self.entry, self.indices)?)
            }
        }
    }

    /// Byte offset one side reaches at flat iteration `step`.
    fn reach(
        &self,
        base: usize,
        walk: IteratorLoop,
        side: Indirection,
        step: u64,
    ) -> Option<usize> {
        let indexed =
            self.sides.indexed(side) && self.entry == IndirectEntry::Address;
        let delta = if indexed {
            walk.reached(step, self.dimension, &self.indices).ok()?
        } else {
            walk.offset(step).ok()?
        };
        usize::try_from(i64::try_from(base).ok()?.checked_add(delta)?).ok()
    }

    /// The image the additive model leaves behind, with the iterations the
    /// model places outside the uploaded window. Iteration `step` moves one
    /// granule from the source address to the destination address, and a list
    /// entry keeps the loop addresses the pinned indirect run records for
    /// that kind.
    fn model(&self, image: &[u8]) -> (Vec<u8>, u64) {
        let mut result = image.to_vec();
        let mut outside = 0;
        for step in 0..self.source_walk.iterations() {
            let (Some(from), Some(to)) = (
                self.reach(
                    self.source,
                    self.source_walk,
                    Indirection::Source,
                    step,
                ),
                self.reach(
                    self.destination,
                    self.destination_walk,
                    Indirection::Destination,
                    step,
                ),
            ) else {
                outside += 1;
                continue;
            };
            if from + GRANULE <= image.len() && to + GRANULE <= result.len() {
                let granule: Vec<u8> = image[from..from + GRANULE].to_vec();
                result[to..to + GRANULE].copy_from_slice(&granule);
            } else {
                outside += 1;
            }
        }
        (result, outside)
    }

    /// Mode identity for the printed line.
    fn identity(&self) -> serde_json::Value {
        let slots: &[i32] = match self.sides {
            Sides::Loop => &[],
            _ => &self.indices,
        };
        serde_json::json!({
            "descriptor_opcode": self.sides.opcode(),
            "indirect_dimension": self.dimension,
            "indirect_entry": match self.entry {
                IndirectEntry::Address => "address",
                IndirectEntry::ListAddress => "list_address",
            },
            "indirection": self.sides.name(),
            "source_limits": self.source_walk.limits,
            "source_strides": self.source_walk.strides,
            "destination_limits": self.destination_walk.limits,
            "destination_strides": self.destination_walk.strides,
            "indices": slots,
            "iterations": self.source_walk.iterations(),
        })
    }
}

/// Uploaded granule one destination granule carries: its index in the source
/// regions, -1 for an untouched zero granule, -2 for anything else.
fn fingerprint(image: &[u8], granule: &[u8]) -> i32 {
    if granule.iter().all(|byte| *byte == 0) {
        return -1;
    }
    for (index, candidate) in
        image[..DESTINATION].chunks_exact(GRANULE).enumerate()
    {
        if candidate == granule {
            return i32::try_from(index).unwrap_or(-2);
        }
    }
    -2
}

/// Signature of the destination granules each line reports.
fn signature(image: &[u8], slab: &[u8]) -> Vec<i32> {
    slab.chunks_exact(GRANULE)
        .take(REPORTED_GRANULES)
        .map(|granule| fingerprint(image, granule))
        .collect()
}

/// The uploaded image: tagged granules, vector lanes, both value orders, and
/// a zeroed destination slab.
fn image(rows: &CompressedAxis, columns: &CompressedAxis) -> Vec<u8> {
    let mut bytes = vec![0_u8; IMAGE_BYTES];
    for (index, chunk) in bytes[TAGS..TAGS + TAG_GRANULES * GRANULE]
        .chunks_exact_mut(GRANULE)
        .enumerate()
    {
        chunk.fill(u8::try_from(index + 1).expect("granule tag"));
    }
    for (lane, value) in VALUES.iter().enumerate() {
        let at = VECTOR + lane * GRANULE;
        bytes[at..at + 2].copy_from_slice(&bf16(*value).to_le_bytes());
    }
    let mut place = |base: usize, order: &CompressedAxis, transposed: bool| {
        for slice in 0..order.slices() {
            let start = order.start(slice).expect("slice start");
            for (step, coordinate) in
                order.slice(slice).expect("slice").iter().enumerate()
            {
                let minor = usize::from(*coordinate);
                let value = if transposed {
                    DENSE[minor][slice]
                } else {
                    DENSE[slice][minor]
                };
                let at = base + (start + step) * GRANULE;
                bytes[at..at + 2].copy_from_slice(&bf16(value).to_le_bytes());
            }
        }
    };
    place(ROW_VALUES, rows, false);
    place(COLUMN_VALUES, columns, true);
    bytes
}

/// The sparse matrix-vector product an independent host model computes.
fn product_model() -> [f32; ORDER] {
    let mut result = [0.0; ORDER];
    for (row, cells) in DENSE.iter().enumerate() {
        for (column, value) in cells.iter().enumerate() {
            result[row] += value * VALUES[column];
        }
    }
    result
}

/// Session state the whole sweep shares.
struct Probe {
    chip: u8,
    boot: Vec<u8>,
    firmware: Vec<u8>,
    session: Option<Session>,
    image: Vec<u8>,
    cases: u32,
    misses: u32,
}

impl Probe {
    /// Drop a session a held task poisoned and reopen with bounded retries.
    /// A task the controller holds leaves the queue occupied, so the chip
    /// reboots before the next case publishes its descriptor.
    fn recover(&mut self) -> Result<(), Box<dyn Error>> {
        self.session = None;
        self.session = Some(open(self.chip, &self.boot, &self.firmware)?);
        Ok(())
    }

    /// The open session this case runs on.
    fn active(&mut self) -> Result<&mut Session, Box<dyn Error>> {
        self.session
            .as_mut()
            .ok_or_else(|| "the sparse probe holds an open session".into())
    }

    /// Publish one line and count a case that misses its model.
    fn publish(
        &mut self,
        row: serde_json::Value,
        clean: bool,
    ) -> Result<(), Box<dyn Error>> {
        self.cases += 1;
        if row["matches_model"] != serde_json::json!(true) {
            self.misses += 1;
        }
        println!("{row}");
        if !clean {
            self.recover()?;
        }
        Ok(())
    }

    /// Launch one descriptor and compare the whole destination slab.
    fn transfer(
        &mut self,
        case: &str,
        family: &str,
        transfer: &Transfer,
    ) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
        let descriptor = transfer.descriptor()?;
        let code = task::dma_descriptor_task(&descriptor)?;
        let (expected, outside) = transfer.model(&self.image);
        let expected =
            expected[DESTINATION..DESTINATION + DESTINATION_BYTES].to_vec();
        let mut observed = vec![0_u8; DESTINATION_BYTES];
        let output = WINDOW + u64::try_from(DESTINATION)?;
        let launched = {
            let image = &self.image;
            let session = self
                .session
                .as_mut()
                .ok_or("the sparse probe holds an open session")?;
            unsafe {
                session.execute_task(
                    &code,
                    &[(WINDOW, image)],
                    output,
                    &mut observed,
                )
            }
        };
        let mut row = transfer.identity();
        row["case"] = serde_json::json!(case);
        row["family"] = serde_json::json!(family);
        row["unmodelled_iterations"] = serde_json::json!(outside);
        row["expected_granules"] =
            serde_json::json!(signature(&self.image, &expected));
        match launched {
            Ok(()) => {
                row["observed_granules"] =
                    serde_json::json!(signature(&self.image, &observed));
                // A model that leaves an iteration unplaced names no image,
                // so the case counts as a miss whatever the slab holds.
                let matched = observed == expected && outside == 0;
                row["matches_model"] = serde_json::json!(matched);
                self.publish(row, true)?;
                Ok(Some(observed))
            }
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                row["matches_model"] = serde_json::json!(false);
                self.publish(row, false)?;
                Ok(None)
            }
        }
    }

    /// Launch a task that moves nothing, which is what an empty compressed
    /// slice asks for, and read the destination slab back. The line also
    /// carries the encoder's answer to the zero-limit walk such a slice
    /// names, which is what keeps an empty slice off the hardware.
    fn idle(
        &mut self,
        case: &str,
        family: &str,
    ) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
        let code = task::exit(0);
        let expected =
            self.image[DESTINATION..DESTINATION + DESTINATION_BYTES].to_vec();
        let mut observed = vec![0_u8; DESTINATION_BYTES];
        let output = WINDOW + u64::try_from(DESTINATION)?;
        let launched = {
            let image = &self.image;
            let session = self
                .session
                .as_mut()
                .ok_or("the sparse probe holds an open session")?;
            unsafe {
                session.execute_task(
                    &code,
                    &[(WINDOW, image)],
                    output,
                    &mut observed,
                )
            }
        };
        let mut row = serde_json::json!({
            "case": case,
            "family": family,
            "descriptor_opcode": serde_json::Value::Null,
            "iterations": 0,
            "unmodelled_iterations": 0,
            "zero_limit_rejected": IteratorLoop::linear(0).is_err(),
            "expected_granules": signature(&self.image, &expected),
        });
        match launched {
            Ok(()) => {
                row["observed_granules"] =
                    serde_json::json!(signature(&self.image, &observed));
                row["matches_model"] = serde_json::json!(
                    observed == expected
                        && row["zero_limit_rejected"]
                            == serde_json::json!(true)
                );
                self.publish(row, true)?;
                Ok(Some(observed))
            }
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                row["matches_model"] = serde_json::json!(false);
                self.publish(row, false)?;
                Ok(None)
            }
        }
    }

    /// Multiply gathered sparse operands on the dot engine. A case whose
    /// operand an earlier launch left unpublished keeps its line and counts
    /// as a miss, so every enumerated mode reaches the run.
    fn product(
        &mut self,
        case: &str,
        family: &str,
        input: Option<[u16; 16]>,
        weights: Option<[[u16; 16]; 8]>,
        expected: [f32; ORDER],
    ) -> Result<(), Box<dyn Error>> {
        let mut row = serde_json::json!({
            "case": case,
            "family": family,
            "input_lanes": input,
            "weight_lanes": weights,
            "expected": expected,
        });
        let (Some(input), Some(weights)) = (input, weights) else {
            row["error"] =
                serde_json::json!("an earlier case leaves the operand unread");
            row["matches_model"] = serde_json::json!(false);
            return self.publish(row, true);
        };
        let launched = self.active()?.matvec(&input, &weights);
        match launched {
            Ok(observed) => {
                row["observed"] = serde_json::json!(observed);
                row["matches_model"] = serde_json::json!(observed == expected);
                self.publish(row, true)
            }
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                row["matches_model"] = serde_json::json!(false);
                self.publish(row, false)
            }
        }
    }
}

/// BF16 lane each gathered granule carries.
fn lanes(slab: &[u8], count: usize) -> [u16; 16] {
    let mut input = [0_u16; 16];
    for (lane, granule) in slab.chunks_exact(GRANULE).take(count).enumerate() {
        input[lane] = u16::from_le_bytes([granule[0], granule[1]]);
    }
    input
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-sparse-probe CHIP BOOT FIRMWARE".into());
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let present: Vec<bool> = DENSE
        .iter()
        .flat_map(|row| row.iter().map(|value| *value != 0.0))
        .collect();
    let rows = CompressedAxis::compress_rows(ORDER, ORDER, &present)?;
    let columns = CompressedAxis::compress_columns(ORDER, ORDER, &present)?;
    let session = open(chip, &boot, &firmware)?;
    let mut probe = Probe {
        chip,
        boot,
        firmware,
        session: Some(session),
        image: image(&rows, &columns),
        cases: 0,
        misses: 0,
    };
    let model = product_model();

    // Dense iterator indexers: axis 0 alone, then axis 0 nested inside every
    // other indexer, which establishes the flat iteration order each sparse
    // walk rides on.
    for dimension in 0..8 {
        let (source_walk, destination_walk) = if dimension == 0 {
            (IteratorLoop::linear(8)?, IteratorLoop::linear(8)?)
        } else {
            (
                IteratorLoop::nested(2, dimension, 4, 4 * stride())?,
                IteratorLoop::nested(2, dimension, 4, 2 * stride())?,
            )
        };
        let transfer =
            Transfer::direct(TAGS, source_walk, DESTINATION, destination_walk);
        let _ = probe.transfer(
            &format!("dense-indexer-{dimension}"),
            "dense-iterator",
            &transfer,
        )?;
    }

    // A negative stride on each indexer walks the tagged granules backwards
    // while the destination advances, which reverses the eight granules.
    for dimension in 0..8 {
        let transfer = Transfer::direct(
            TAGS + 7 * GRANULE,
            IteratorLoop::on_dimension(dimension, 8, -stride())?,
            DESTINATION,
            IteratorLoop::linear(8)?,
        );
        let _ = probe.transfer(
            &format!("descending-{dimension}"),
            "descending-stride",
            &transfer,
        )?;
    }

    // A zero stride on each indexer replays one granule across every
    // iteration while the destination advances.
    for dimension in 0..8 {
        let transfer = Transfer::direct(
            TAGS,
            IteratorLoop::on_dimension(dimension, 8, 0)?,
            DESTINATION,
            IteratorLoop::linear(8)?,
        );
        let _ = probe.transfer(
            &format!("replay-{dimension}"),
            "replaying-stride",
            &transfer,
        )?;
    }

    // Three active indexers carry a mixed-radix flat order: the source reads
    // granules 0,1,4,5,2,3,6,7 while the destination advances by one.
    for (index, (fast, middle, slow)) in TRIPLES.iter().enumerate() {
        let source_walk = IteratorLoop::over_axes(&[
            (*fast, 2, stride()),
            (*middle, 2, 4 * stride()),
            (*slow, 2, 2 * stride()),
        ])?;
        let destination_walk = IteratorLoop::over_axes(&[
            (*fast, 2, stride()),
            (*middle, 2, 2 * stride()),
            (*slow, 2, 4 * stride()),
        ])?;
        let transfer =
            Transfer::direct(TAGS, source_walk, DESTINATION, destination_walk);
        let _ = probe.transfer(
            &format!("triple-{index}"),
            "triple-indexer",
            &transfer,
        )?;
    }

    // Gather and scatter on every indirect dimension, through both entry
    // kinds. An address entry reorders the walk; the pinned indirect run
    // records a list entry keeping the loop addresses.
    let permutation = permutation_indices(&PERMUTATION, stride())?;
    for dimension in 0..8 {
        let walk = IteratorLoop::on_dimension(dimension, 8, stride())?;
        for (indirection, side) in [
            (Indirection::Source, "gather"),
            (Indirection::Destination, "scatter"),
        ] {
            for (entry, kind) in [
                (IndirectEntry::Address, "address"),
                (IndirectEntry::ListAddress, "list"),
            ] {
                let transfer = Transfer::direct(TAGS, walk, DESTINATION, walk)
                    .indirect(
                        Sides::One(indirection),
                        dimension,
                        entry,
                        permutation,
                    );
                let _ = probe.transfer(
                    &format!("{side}-{kind}-{dimension}"),
                    &format!("{side}-{kind}"),
                    &transfer,
                )?;
            }
        }
    }

    // An indirect walk under an outer indexer: the index follows the
    // coordinate along the named dimension, so an outer step reuses it. The
    // gather indexes the source side and the scatter the destination side.
    for dimension in 0..8 {
        let (inner, outer, indices) = if dimension == 0 {
            (
                IteratorLoop::nested(4, 1, 2, 4 * stride())?,
                IteratorLoop::nested(4, 1, 2, 4 * stride())?,
                permutation_indices(&BLOCKS, stride())?,
            )
        } else {
            (
                IteratorLoop::nested(2, dimension, 4, 2 * stride())?,
                IteratorLoop::nested(2, dimension, 4, 4 * stride())?,
                permutation_indices(&BLOCKS, 4 * stride())?,
            )
        };
        let gather = Transfer::direct(TAGS, outer, DESTINATION, inner)
            .indirect(
                Sides::One(Indirection::Source),
                dimension,
                IndirectEntry::Address,
                indices,
            );
        let _ = probe.transfer(
            &format!("nested-gather-{dimension}"),
            "nested-gather",
            &gather,
        )?;
        let scatter = Transfer::direct(TAGS, inner, DESTINATION, outer)
            .indirect(
                Sides::One(Indirection::Destination),
                dimension,
                IndirectEntry::Address,
                indices,
            );
        let _ = probe.transfer(
            &format!("nested-scatter-{dimension}"),
            "nested-scatter",
            &scatter,
        )?;
    }

    // The full 32-slot index table, which reaches every slot the descriptor
    // carries, in both directions.
    let full = permutation_indices(&FULL, stride())?;
    let wide = IteratorLoop::linear(u16::try_from(FULL.len())?)?;
    for (indirection, side) in [
        (Indirection::Source, "gather"),
        (Indirection::Destination, "scatter"),
    ] {
        let transfer = Transfer::direct(TAGS, wide, DESTINATION, wide)
            .indirect(Sides::One(indirection), 0, IndirectEntry::Address, full);
        let _ = probe.transfer(
            &format!("full-{side}-32"),
            "full-index-table",
            &transfer,
        )?;
    }

    // Index tables that repeat a target and tables counted off a granule
    // boundary: a repeated source replays one granule, a repeated destination
    // keeps the last write of each slot, and a half-granule index lands a
    // destination granule that straddles two tagged granules.
    let walk = IteratorLoop::linear(8)?;
    let repeated_source = Transfer::direct(TAGS, walk, DESTINATION, walk)
        .indirect(
            Sides::One(Indirection::Source),
            0,
            IndirectEntry::Address,
            permutation_indices(&REPEATED_SOURCE, stride())?,
        );
    let _ = probe.transfer(
        "duplicate-source",
        "index-aliasing",
        &repeated_source,
    )?;
    let repeated_destination = Transfer::direct(TAGS, walk, DESTINATION, walk)
        .indirect(
            Sides::One(Indirection::Destination),
            0,
            IndirectEntry::Address,
            permutation_indices(&REPEATED_DESTINATION, stride())?,
        );
    let _ = probe.transfer(
        "duplicate-destination",
        "index-aliasing",
        &repeated_destination,
    )?;
    let unaligned = Transfer::direct(TAGS, walk, DESTINATION, walk).indirect(
        Sides::One(Indirection::Source),
        0,
        IndirectEntry::Address,
        [HALF_GRANULE; 32],
    );
    let _ = probe.transfer("unaligned-index", "index-aliasing", &unaligned)?;

    // The fourth encodable metadata opcode drives both sides from one table.
    // The destination stride doubles the source stride, so an address entry
    // lands granule DUAL[i] at destination granule i + DUAL[i] and a list
    // entry leaves both loop addresses in place.
    let dual = permutation_indices(&DUAL, stride())?;
    for (entry, kind) in [
        (IndirectEntry::Address, "address"),
        (IndirectEntry::ListAddress, "list"),
    ] {
        let transfer = Transfer::direct(
            TAGS,
            IteratorLoop::linear(8)?,
            DESTINATION,
            IteratorLoop::on_dimension(0, 8, 2 * stride())?,
        )
        .indirect(Sides::Both, 0, entry, dual);
        let _ = probe.transfer(
            &format!("dual-{kind}"),
            "dual-indirect",
            &transfer,
        )?;
    }

    // CSR row walks gather the vector lanes the row's columns name.
    let mut gathered = Vec::new();
    for row in 0..rows.slices() {
        let count = rows.slice(row)?.len();
        let case = format!("csr-row-{row}");
        let slab = if count == 0 {
            probe.idle(&case, "csr-row-walk")?
        } else {
            let walk = IteratorLoop::linear(u16::try_from(count)?)?;
            let transfer = Transfer::direct(VECTOR, walk, DESTINATION, walk)
                .indirect(
                    Sides::One(Indirection::Source),
                    0,
                    IndirectEntry::Address,
                    rows.walk_indices(row, stride())?,
                );
            probe.transfer(&case, "csr-row-walk", &transfer)?
        };
        gathered.push(slab.map(|slab| lanes(&slab, count)));
    }

    // CSC column walks scatter the column's values into the row slots the
    // column's row indices name.
    for column in 0..columns.slices() {
        let count = columns.slice(column)?.len();
        let case = format!("csc-column-{column}");
        if count == 0 {
            let _ = probe.idle(&case, "csc-column-walk")?;
            continue;
        }
        let walk = IteratorLoop::linear(u16::try_from(count)?)?;
        let source = COLUMN_VALUES + columns.start(column)? * GRANULE;
        let transfer = Transfer::direct(source, walk, DESTINATION, walk)
            .indirect(
                Sides::One(Indirection::Destination),
                0,
                IndirectEntry::Address,
                columns.walk_indices(column, stride())?,
            );
        let _ = probe.transfer(&case, "csc-column-walk", &transfer)?;
    }

    // Both expansions scatter every stored entry into a dense image, one in
    // row-major order and one in column-major order.
    let walk = IteratorLoop::linear(u16::try_from(rows.entries())?)?;
    let row_expansion = Transfer::direct(ROW_VALUES, walk, DESTINATION, walk)
        .indirect(
            Sides::One(Indirection::Destination),
            0,
            IndirectEntry::Address,
            rows.expansion_indices(ORDER, stride())?,
        );
    let dense = probe.transfer("csr-expansion", "expansion", &row_expansion)?;
    let column_expansion =
        Transfer::direct(COLUMN_VALUES, walk, DESTINATION, walk).indirect(
            Sides::One(Indirection::Destination),
            0,
            IndirectEntry::Address,
            columns.expansion_indices(ORDER, stride())?,
        );
    let _ = probe.transfer("csc-expansion", "expansion", &column_expansion)?;

    // One sparse product per row: the gathered lanes meet the row's values in
    // the dot engine, and every other result row stays zero.
    for row in 0..rows.slices() {
        let mut weights = [[0_u16; 16]; 8];
        for (lane, coordinate) in rows.slice(row)?.iter().enumerate() {
            weights[row][lane] = bf16(DENSE[row][usize::from(*coordinate)]);
        }
        let mut expected = [0.0_f32; ORDER];
        expected[row] = model[row];
        let input = gathered.get(row).copied().flatten();
        probe.product(
            &format!("product-row-{row}"),
            "sparse-product",
            input,
            Some(weights),
            expected,
        )?;
    }

    // The dense image the hardware expansion built multiplies the whole
    // vector, and the result matches the sparse model row for row.
    let expanded = dense.map(|dense| {
        let mut weights = [[0_u16; 16]; 8];
        for (row, row_lanes) in weights.iter_mut().enumerate() {
            for (column, lane) in row_lanes[..ORDER].iter_mut().enumerate() {
                let at = (row * ORDER + column) * GRANULE;
                *lane = u16::from_le_bytes([dense[at], dense[at + 1]]);
            }
        }
        weights
    });
    let mut input = [0_u16; 16];
    for (lane, value) in VALUES.iter().enumerate() {
        input[lane] = bf16(*value);
    }
    probe.product(
        "product-expanded",
        "sparse-product",
        Some(input),
        expanded,
        model,
    )?;

    eprintln!("sparse cases {} misses {}", probe.cases, probe.misses);
    if probe.misses > 0 {
        return Err(format!(
            "{} of {} sparse addressing cases miss their model",
            probe.misses, probe.cases
        )
        .into());
    }
    Ok(())
}
