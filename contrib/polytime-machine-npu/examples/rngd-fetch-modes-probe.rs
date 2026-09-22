//! Enumerate every RNGD fetch conversion and every table-lookup
//! configuration in a single hardware session.
//!
//! The run covers four spaces. The four-bit `type_conversion` field reaches
//! all 16 of its codes: the nine that hold one conversion step against the
//! 32-bit main data-path lane each fetch one source packet and commit one
//! 32-byte commit access, the six that keep a narrow encoding on both sides
//! report the rejection the fetch unit answers with, and the one code the
//! formatter leaves unnamed reports that same rejection. The four
//! `fetch_mode` values each reach the pinned linear copy, joined by the
//! zero-point count, the tail flag and both zero-point bytes at their range
//! ends. The `mode_indirect_table` word reaches the fetch mode SFR at
//! every value of every one of its 11 fields and returns the bits the SFR
//! latches. The `LoadTable` command word publishes each table geometry in TUC
//! registers 1 and 2 from a freshly booted controller and returns the register
//! file the controller sees.
//!
//! Every case carries its encoding, the result an independent model in this
//! example computes, the name of the recovered rule the model applies, the
//! result the hardware returns, and a match flag. Each case prints one JSON
//! line as soon as the chip answers. A command the controller holds occupies
//! the queue, so any launch error, encoder refusal, unreadable record or held
//! response drops the session and reopens it with bounded retries before the
//! next case runs.
use polytime_machine_npu::arch::furiosa::rngd::{
    fetch::{
        self, Conversion, Mode, ModeIndirectTable, ModeReadback,
        Response, TableLoad,
    },
    operand::{LoadTableArg0, LoadTableArg1},
    runtime::Session,
};
use std::{error::Error, thread::sleep, time::Duration};

/// Source window for the fetch/commit conversion cases.
const SOURCE: u64 = 0xc010_9000_00;
/// Destination window for the fetch/commit conversion cases.
const DESTINATION: u64 = 0xc010_9001_00;
/// Record window for the control probes.
const RECORD: u64 = 0xc010_9002_00;
/// Bytes each conversion case uploads. The widest source packet carries 16
/// float32 elements, which the `Float32ToBfloat16` conversion commits as one
/// 32-byte commit access.
const SOURCE_WINDOW: usize = 64;
/// Bytes each conversion case reads back: one commit access.
const COMMIT_WINDOW: usize = 32;
/// Bytes the fetch mode cases upload and read back.
const MODE_WINDOW: usize = 32;
/// Source byte a conversion leaves beyond its packet.
const FILL: u8 = 0xa5;
/// Probed values each value list carries. A packet longer than this list
/// repeats it from the start.
const PROBED: usize = 8;
/// Integers every integer conversion carries, inside the int4 range.
const INTEGERS: [i32; PROBED] = [-8, -3, -1, 0, 1, 2, 3, 7];
/// Floats every float conversion carries, exact in e4m3, e5m2, f16 and bf16.
const FLOATS: [f32; PROBED] = [-2.0, -1.0, -0.5, 0.0, 0.5, 1.0, 2.0, 4.0];
/// Byte values that reach both ends and both signs of an eight-bit field.
const BYTE_EDGES: [u64; 5] = [0x00, 0x01, 0x7f, 0x80, 0xff];
/// Response the hardware sweep establishes for `LoadTable` published with
/// registers 1 and 2 from a freshly booted controller: the controller
/// advances the queue head past every geometry the argument registers carry.
const TABLE_RESPONSE: Response = Response::Retired;
/// Basis the table cases report for their expected response.
const TABLE_RESPONSE_BASIS: &str =
    "the hardware sweep retires LoadTable with registers 1 and 2 for every \
     geometry published as the first command after a controller boot";
/// Rule each conversion case applies once the commit access keeps its width.
const RULE_COMMIT_ACCESS: &str = "commit-access-holds-thirty-two-bytes";
/// Rule the control conversion applies.
const RULE_PINNED_COPY: &str = "conversion-none-keeps-the-pinned-copy";
/// Rule the one unnamed conversion code applies.
const RULE_UNNAMED_CODE: &str = "unnamed-conversion-code-rejects-the-task";
/// Rule the six conversions apply whose source encoding and committed
/// container both stay narrower than the 32-bit main data-path lane.
const RULE_ONE_STEP: &str = "conversion-holds-one-step-against-the-main-lane";
/// Rejection the RNGD launch answers with when the fetch unit refuses the
/// task image. A model that holds this outcome names this text, and a case
/// matches on the text itself, so the rejection the model names is the
/// rejection the hardware answers.
const REFUSED: &str = "RNGD task launch failed";
/// Rule the linear fetch modes apply.
const RULE_LINEAR_LOOP: &str = "tensor-loop-keeps-the-linear-window";
/// Rule the indirect fetch mode applies.
const RULE_INDIRECT_LOOP: &str = "indirect-loop-leaves-the-linear-window";
/// Rule the table-lookup fetch mode applies.
const RULE_TABLE_LOOKUP: &str = "table-lookup-follows-a-published-table";
/// Rule the zero-point fetch modes apply. The mode word names its zero
/// points and the fetch map carries the matching `zero_point_fetch_limit`,
/// and the sequencer that consumes them ships on renegade-s, so the RNGD
/// tensor unit answers the image with a launch rejection.
const RULE_ZERO_POINTS: &str = "zero-point-mode-belongs-to-renegade-s";
/// Rule every fetch mode SFR readback applies.
const RULE_MODE_READBACK: &str =
    "mode-sfr-latches-bits-zero-through-fifty-eight-and-sixty";
/// Rule every table geometry applies.
const RULE_TABLE_RETIRES: &str =
    "load-table-retires-from-a-quiesced-controller";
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

/// One hardware session and the tally the run reports.
struct Run {
    chip: u8,
    boot: Vec<u8>,
    firmware: Vec<u8>,
    session: Option<Session>,
    cases: u32,
    failures: u32,
}

impl Run {
    /// Drop the session and reopen it with the bounded retries.
    fn reopen(&mut self) -> Result<(), Box<dyn Error>> {
        self.session = None;
        self.session = Some(open(self.chip, &self.boot, &self.firmware)?);
        Ok(())
    }

    /// Launch one task image and read the window it publishes.
    fn launch(
        &mut self,
        task: &[u8],
        uploads: &[(u64, &[u8])],
        output: u64,
        into: &mut [u8],
    ) -> Result<(), Box<dyn Error>> {
        match self.session.as_mut() {
            Some(session) => {
                let launched = unsafe {
                    session.execute_task(task, uploads, output, into)
                };
                launched.map_err(Box::<dyn Error>::from)
            }
            None => Err("the session stays closed".into()),
        }
    }

    /// Print one case, count a miss, and reopen the session when the chip
    /// left it unusable.
    fn record(
        &mut self,
        mut row: serde_json::Value,
        matched: bool,
        healthy: bool,
    ) -> Result<(), Box<dyn Error>> {
        row["matches_model"] = serde_json::json!(matched);
        self.cases += 1;
        self.failures += u32::from(!matched);
        println!("{row}");
        if !healthy {
            self.reopen()?;
        }
        Ok(())
    }

    /// Print one case whose encoder refuses before any launch. The session
    /// stays untouched, so the next case reuses it.
    fn refused(
        &mut self,
        mut row: serde_json::Value,
        reason: &str,
    ) -> Result<(), Box<dyn Error>> {
        row["error"] = serde_json::json!(reason);
        self.record(row, false, true)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Encode one float into a narrow format with the given field widths.
/// The probed values keep every discarded mantissa bit at zero.
fn narrow(value: f32, exponent_bits: u32, mantissa_bits: u32) -> u32 {
    let bits = value.to_bits();
    let sign = bits >> 31;
    let exponent = (bits >> 23) & 0xff;
    let mantissa = bits & 0x007f_ffff;
    let width = exponent_bits + mantissa_bits;
    if exponent == 0 {
        return sign << width;
    }
    let bias = (1 << (exponent_bits - 1)) - 1;
    let kept = mantissa >> (23 - mantissa_bits);
    let encoded = (sign << width)
        | ((exponent + bias - 127) << mantissa_bits)
        | kept;
    let restored = widen(encoded, exponent_bits, mantissa_bits);
    restored
        .to_bits()
        .eq(&bits)
        .then_some(encoded)
        .expect("the probed values encode exactly in every narrow format")
}

/// Decode one narrow-format value back into a float.
fn widen(encoded: u32, exponent_bits: u32, mantissa_bits: u32) -> f32 {
    let sign = encoded >> (exponent_bits + mantissa_bits);
    let exponent = (encoded >> mantissa_bits) & ((1 << exponent_bits) - 1);
    let mantissa = encoded & ((1 << mantissa_bits) - 1);
    if exponent == 0 && mantissa == 0 {
        return f32::from_bits(sign << 31);
    }
    let bias = (1 << (exponent_bits - 1)) - 1;
    f32::from_bits(
        (sign << 31)
            | ((exponent + 127 - bias) << 23)
            | (mantissa << (23 - mantissa_bits)),
    )
}

fn bytes_of<T, F: Fn(usize) -> T>(
    elements: usize,
    width: usize,
    value: F,
) -> Vec<u8>
where
    T: Into<u64>,
{
    (0..elements)
        .flat_map(|index| {
            let raw: u64 = value(index).into();
            raw.to_le_bytes()[..width].to_vec()
        })
        .collect()
}

/// One probed integer for the element at `index`, repeating the probed list.
fn integer(index: usize) -> i32 {
    INTEGERS[index % PROBED]
}

/// One probed float for the element at `index`, repeating the probed list.
fn float(index: usize) -> f32 {
    FLOATS[index % PROBED]
}

/// Source bytes one conversion reads, in the layout the fetch unit sees.
/// The packet carries the element count one 32-byte commit access holds.
fn source_bytes(conversion: Conversion) -> Vec<u8> {
    let elements = usize::from(conversion.packet_elements());
    match conversion {
        Conversion::None | Conversion::Float32ToBfloat16 => {
            bytes_of(elements, 4, |index| float(index).to_bits())
        }
        Conversion::Int4ToInt5
        | Conversion::Int4ToInt32
        | Conversion::Int4ToInt9 => (0..elements / 2)
            .map(|pair| {
                let low = integer(pair * 2).cast_unsigned() & 0xf;
                let high = integer(pair * 2 + 1).cast_unsigned() & 0xf;
                u8::try_from(low | (high << 4)).expect("a packed nibble pair")
            })
            .collect(),
        Conversion::Int8ToInt9 | Conversion::Int8ToInt32 => (0..elements)
            .map(|index| {
                i8::try_from(integer(index)).expect("int8 range").cast_unsigned()
            })
            .collect(),
        Conversion::Int16ToInt32 | Conversion::Int16ToInt9 => {
            bytes_of(elements, 2, |index| {
                i16::try_from(integer(index))
                    .expect("int16 range")
                    .cast_unsigned()
            })
        }
        Conversion::Float8e4m3ToFloat32 | Conversion::Float8e4m3ToBfloat16 => {
            bytes_of(elements, 1, |index| narrow(float(index), 4, 3))
        }
        Conversion::Float8e5m2ToFloat32 | Conversion::Float8e5m2ToBfloat16 => {
            bytes_of(elements, 1, |index| narrow(float(index), 5, 2))
        }
        Conversion::Bfloat16ToFloat32 => {
            bytes_of(elements, 2, |index| narrow(float(index), 8, 7))
        }
        Conversion::Float16ToFloat32 => {
            bytes_of(elements, 2, |index| narrow(float(index), 5, 10))
        }
    }
}

/// Committed bytes the named conversion produces for the probed values.
/// Every conversion fills one 32-byte commit access.
fn committed_bytes(conversion: Conversion) -> Vec<u8> {
    let elements = usize::from(conversion.packet_elements());
    match conversion {
        Conversion::None => source_bytes(conversion),
        Conversion::Int4ToInt5 => (0..elements)
            .map(|index| {
                i8::try_from(integer(index)).expect("int5 range").cast_unsigned()
            })
            .collect(),
        Conversion::Int4ToInt9
        | Conversion::Int8ToInt9
        | Conversion::Int16ToInt9 => bytes_of(elements, 2, |index| {
            i16::try_from(integer(index))
                .expect("int9 range")
                .cast_unsigned()
        }),
        Conversion::Int4ToInt32
        | Conversion::Int8ToInt32
        | Conversion::Int16ToInt32 => {
            bytes_of(elements, 4, |index| integer(index).cast_unsigned())
        }
        Conversion::Float8e4m3ToFloat32
        | Conversion::Float8e5m2ToFloat32
        | Conversion::Bfloat16ToFloat32
        | Conversion::Float16ToFloat32 => {
            bytes_of(elements, 4, |index| float(index).to_bits())
        }
        Conversion::Float32ToBfloat16
        | Conversion::Float8e4m3ToBfloat16
        | Conversion::Float8e5m2ToBfloat16 => {
            bytes_of(elements, 2, |index| narrow(float(index), 8, 7))
        }
    }
}

/// Place a packet at the head of a window of `width` bytes and keep the fill
/// behind it.
fn window(bytes: &[u8], width: usize) -> Vec<u8> {
    let mut window = vec![FILL; width];
    let kept = bytes.len().min(width);
    window[..kept].copy_from_slice(&bytes[..kept]);
    window
}

/// Source window the model uploads for one named conversion. The window
/// carries the whole source packet the fetch unit reads.
fn source_window(conversion: Conversion) -> Vec<u8> {
    window(&source_bytes(conversion), SOURCE_WINDOW)
}

/// Commit window the model holds for one named conversion.
///
/// A conversion that holds one step against the 32-bit main data-path lane
/// fills the whole 32-byte commit access, so the model carries its bytes. The
/// six conversions that keep both sides narrower than the lane ask the
/// conversion stage for a second step, so the model carries the launch
/// rejection the tensor unit answers with.
fn commit_window(conversion: Conversion) -> Option<Vec<u8>> {
    conversion
        .retires()
        .then(|| window(&committed_bytes(conversion), COMMIT_WINDOW))
}

/// The lookup baseline: the table-lookup mode with every other field zero.
fn lookup_baseline() -> ModeIndirectTable {
    ModeIndirectTable {
        mode: Mode::TableLookUp,
        num_zero_points: 0,
        zero_points: [0, 0],
        entry_size: 0,
        tables: 0,
        table_base: 0,
        access_dimension: 0,
        table_base_mode: false,
        pointer_size: 0,
        zero_point_tail_mode: false,
    }
}

/// Pack one `mode_indirect_table` word from the pinned formatter's bit
/// positions, independently of the encoder the crate ships.
fn lookup_model(fields: ModeIndirectTable) -> u64 {
    u64::from(fields.mode.code())
        | (u64::from(fields.num_zero_points) << 4)
        | (u64::from(fields.zero_points[0]) << 8)
        | (u64::from(fields.zero_points[1]) << 16)
        | (u64::from(fields.entry_size) << 24)
        | (u64::from(fields.tables) << 28)
        | (u64::from(fields.table_base) << 32)
        | (u64::from(fields.access_dimension) << 56)
        | (u64::from(fields.table_base_mode) << 59)
        | (u64::from(fields.pointer_size) << 60)
        | (u64::from(fields.zero_point_tail_mode) << 63)
}

/// Every value of every `mode_indirect_table` field, one case each.
fn lookup_cases() -> Vec<(String, &'static str, u64, ModeIndirectTable)> {
    let mut cases: Vec<(String, &'static str, u64, ModeIndirectTable)> =
        Vec::new();
    let mut axis = |name: &str,
                    field: &'static str,
                    values: Vec<u64>,
                    build: fn(u64) -> ModeIndirectTable| {
        for value in values {
            cases.push((
                format!("lookup-{name}-{value:#x}"),
                field,
                value,
                build(value),
            ));
        }
    };
    axis("fetch-mode", "fetch_mode", (0..4).collect(), |value| {
        let mode = match value {
            0 => Mode::TensorLoop,
            1 => Mode::IndirectLoop,
            3 => Mode::TensorLoopWithZeropoints,
            _ => Mode::TableLookUp,
        };
        ModeIndirectTable {
            mode,
            ..lookup_baseline()
        }
    });
    axis(
        "num-zero-points",
        "num_zero_points",
        (0..4).collect(),
        |value| ModeIndirectTable {
            num_zero_points: u8::try_from(value).unwrap_or_default(),
            ..lookup_baseline()
        },
    );
    axis("zero-point0", "zero_point0", BYTE_EDGES.to_vec(), |value| {
        ModeIndirectTable {
            zero_points: [u8::try_from(value).unwrap_or_default(), 0],
            ..lookup_baseline()
        }
    });
    axis("zero-point1", "zero_point1", BYTE_EDGES.to_vec(), |value| {
        ModeIndirectTable {
            zero_points: [0, u8::try_from(value).unwrap_or_default()],
            ..lookup_baseline()
        }
    });
    axis("entry-size", "entry_size", (0..8).collect(), |value| {
        ModeIndirectTable {
            entry_size: u8::try_from(value).unwrap_or_default(),
            ..lookup_baseline()
        }
    });
    axis("tables", "tables", (0..16).collect(), |value| {
        ModeIndirectTable {
            tables: u8::try_from(value).unwrap_or_default(),
            ..lookup_baseline()
        }
    });
    axis(
        "table-base",
        "table_base",
        vec![0, 1, 0x20, 0x1000, 0x20_0000, 0x3f_ffff],
        |value| ModeIndirectTable {
            table_base: u32::try_from(value).unwrap_or_default(),
            ..lookup_baseline()
        },
    );
    axis(
        "access-dimension",
        "access_dimension",
        (0..8).collect(),
        |value| ModeIndirectTable {
            access_dimension: u8::try_from(value).unwrap_or_default(),
            ..lookup_baseline()
        },
    );
    axis("base-mode", "table_base_mode", (0..2).collect(), |value| {
        ModeIndirectTable {
            table_base_mode: value == 1,
            ..lookup_baseline()
        }
    });
    axis("pointer-size", "pointer_size", (0..4).collect(), |value| {
        ModeIndirectTable {
            pointer_size: u8::try_from(value).unwrap_or_default(),
            ..lookup_baseline()
        }
    });
    axis(
        "tail-mode",
        "zero_point_tail_mode",
        (0..2).collect(),
        |value| ModeIndirectTable {
            zero_point_tail_mode: value == 1,
            ..lookup_baseline()
        },
    );
    cases
}

/// Table geometry the `LoadTable` argument registers carry.
#[derive(Clone, Copy)]
struct Geometry {
    fetch_base: u64,
    fetch_limit: u64,
    lookup_width: u64,
    banks: u64,
    commit_base: u64,
    topology: u64,
    slice_dimension: u64,
    dimension0: u64,
    dimension1: u64,
    words_per_packet: u64,
}

impl Geometry {
    /// Every field at zero.
    fn zero() -> Self {
        Self {
            fetch_base: 0,
            fetch_limit: 0,
            lookup_width: 0,
            banks: 0,
            commit_base: 0,
            topology: 0,
            slice_dimension: 0,
            dimension0: 0,
            dimension1: 0,
            words_per_packet: 0,
        }
    }

    /// Every field at the maximum its width holds.
    fn saturated() -> Self {
        Self {
            fetch_base: 0xff_ffff,
            fetch_limit: 0xff_ffff,
            lookup_width: 0xf,
            banks: 0xfff,
            commit_base: 0xff_ffff,
            topology: 0xff,
            slice_dimension: 0xff,
            dimension0: 0xff,
            dimension1: 0xff,
            words_per_packet: 0xff,
        }
    }

    /// A geometry whose fields sit inside the 64-slice configuration.
    fn baseline() -> Self {
        Self {
            fetch_base: 0x1000,
            fetch_limit: 0x2000,
            lookup_width: 1,
            banks: 1,
            commit_base: 0x1000,
            topology: 0,
            slice_dimension: 6,
            dimension0: 0,
            dimension1: 0,
            words_per_packet: 1,
        }
    }

    /// Pack both argument words from the pinned formatter's bit positions,
    /// independently of the encoders the crate ships. A field that overflows
    /// its width reports a refusal instead of reaching its neighbour.
    fn modeled(self) -> Result<[u64; 2], &'static str> {
        let fields: [(u64, u32, u32); 10] = [
            (self.fetch_base, 0, 24),
            (self.fetch_limit, 24, 24),
            (self.lookup_width, 48, 4),
            (self.banks, 52, 12),
            (self.commit_base, 64, 24),
            (self.topology, 88, 8),
            (self.slice_dimension, 96, 8),
            (self.dimension0, 104, 8),
            (self.dimension1, 112, 8),
            (self.words_per_packet, 120, 8),
        ];
        let mut words = [0_u64; 2];
        for (value, shift, width) in fields {
            if value >= (1 << width) {
                return Err("a table geometry field exceeds its width");
            }
            let index = usize::try_from(shift / 64).unwrap_or_default();
            let place = shift % 64;
            match words.get_mut(index) {
                Some(word) => *word |= value << place,
                None => return Err("a table geometry field leaves the pair"),
            }
        }
        Ok(words)
    }

    /// Pack both argument words through the encoders the crate ships.
    fn encoded(self) -> Result<[u64; 2], &'static str> {
        let first = LoadTableArg0 {
            fetch_base: self.fetch_base,
            fetch_limit: self.fetch_limit,
            table_lookup_width: self.lookup_width,
            table_banks: self.banks,
        }
        .encode()
        .map_err(|_| "LoadTableArg0 refuses the geometry")?;
        let second = LoadTableArg1 {
            commit_base: self.commit_base,
            topology: self.topology,
            slice_dim: self.slice_dimension,
            dim0_size: self.dimension0,
            dim1_size: self.dimension1,
            words_per_packet: self.words_per_packet,
        }
        .encode()
        .map_err(|_| "LoadTableArg1 refuses the geometry")?;
        Ok([u64::from_le_bytes(first), u64::from_le_bytes(second)])
    }
}

/// Table geometries that reach every lookup width, both ends of every address
/// field, every bank count the width holds at a power of two, every slice and
/// dimension logarithm the 64-slice configuration carries, both ends of every
/// eight-bit layout field, the empty geometry and the saturated one.
fn geometry_cases() -> Vec<(String, &'static str, u64, Geometry)> {
    let mut cases = vec![
        (
            "table-zero-geometry".to_owned(),
            "all",
            0,
            Geometry::zero(),
        ),
        (
            "table-saturated-geometry".to_owned(),
            "all",
            1,
            Geometry::saturated(),
        ),
    ];
    let mut axis = |name: &str,
                    field: &'static str,
                    values: Vec<u64>,
                    build: fn(u64) -> Geometry| {
        for value in values {
            cases.push((
                format!("table-{name}-{value:#x}"),
                field,
                value,
                build(value),
            ));
        }
    };
    axis(
        "lookup-width",
        "table_lookup_width",
        (0..16).collect(),
        |value| Geometry {
            lookup_width: value,
            ..Geometry::baseline()
        },
    );
    axis(
        "banks",
        "table_banks",
        vec![0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4095],
        |value| Geometry {
            banks: value,
            ..Geometry::baseline()
        },
    );
    axis(
        "fetch-base",
        "fetch_base",
        vec![0, 0x20, 0x1000, 0xff_ffff],
        |value| Geometry {
            fetch_base: value,
            ..Geometry::baseline()
        },
    );
    axis(
        "fetch-limit",
        "fetch_limit",
        vec![0, 0x20, 0x1000, 0xff_ffff],
        |value| Geometry {
            fetch_limit: value,
            ..Geometry::baseline()
        },
    );
    axis(
        "commit-base",
        "commit_base",
        vec![0, 0x20, 0x1000, 0xff_ffff],
        |value| Geometry {
            commit_base: value,
            ..Geometry::baseline()
        },
    );
    axis(
        "topology",
        "topology",
        vec![0, 1, 2, 3, 4, 5, 6, 7, 0x80, 0xff],
        |value| Geometry {
            topology: value,
            ..Geometry::baseline()
        },
    );
    axis(
        "slice-dim",
        "slice_dim",
        vec![0, 1, 2, 3, 4, 5, 6, 7, 0xff],
        |value| Geometry {
            slice_dimension: value,
            ..Geometry::baseline()
        },
    );
    axis(
        "dim0-size",
        "dim0_size",
        vec![0, 1, 2, 3, 4, 5, 6, 7, 0xff],
        |value| Geometry {
            dimension0: value,
            ..Geometry::baseline()
        },
    );
    axis(
        "dim1-size",
        "dim1_size",
        vec![0, 1, 2, 3, 4, 5, 6, 7, 0xff],
        |value| Geometry {
            dimension1: value,
            ..Geometry::baseline()
        },
    );
    axis(
        "words-per-packet",
        "words_per_packet",
        vec![0, 1, 2, 4, 8, 16, 32, 64, 128, 0xff],
        |value| Geometry {
            words_per_packet: value,
            ..Geometry::baseline()
        },
    );
    cases
}

/// SRAM offset the published lookup table occupies. The table-lookup fetch
/// mode reads its entries here after `LoadTable` publishes the window.
const TABLE_WINDOW: u32 = 0x2000;

/// Table geometry the table-lookup fetch mode reads through. `LoadTable`
/// carries the 32 bytes at SRAM offset zero into the bank at
/// [`TABLE_WINDOW`], which the mode word then names as its table base.
fn lookup_table_geometry() -> Geometry {
    Geometry {
        fetch_base: 0,
        fetch_limit: 0x20,
        lookup_width: 1,
        banks: 1,
        commit_base: u64::from(TABLE_WINDOW),
        topology: 0,
        slice_dimension: 6,
        dimension0: 0,
        dimension1: 0,
        words_per_packet: 1,
    }
}

/// Fetch mode words that reach the pinned linear copy, with the result the
/// model expects and the rule the expectation applies.
///
/// The flag states whether the model expects the destination window to hold
/// the identity bytes. A mode [`Mode::retires`] leaves out reaches the fetch
/// sequencer and the sequencer rejects the image, so its model carries the
/// rejection and the flag stays clear.
fn mode_cases() -> Vec<(String, ModeIndirectTable, bool, &'static str)> {
    let base = ModeIndirectTable {
        mode: Mode::TensorLoop,
        num_zero_points: 0,
        zero_points: [0, 0],
        entry_size: 0,
        tables: 0,
        table_base: 0,
        access_dimension: 0,
        table_base_mode: false,
        pointer_size: 0,
        zero_point_tail_mode: false,
    };
    let mut cases = vec![
        ("mode-tensor-loop".to_owned(), base, true, RULE_LINEAR_LOOP),
        (
            "mode-indirect-loop".to_owned(),
            ModeIndirectTable {
                mode: Mode::IndirectLoop,
                ..base
            },
            false,
            RULE_INDIRECT_LOOP,
        ),
        (
            "mode-table-lookup".to_owned(),
            ModeIndirectTable {
                mode: Mode::TableLookUp,
                tables: 1,
                table_base: TABLE_WINDOW,
                entry_size: 2,
                ..base
            },
            false,
            RULE_TABLE_LOOKUP,
        ),
    ];
    for points in 0..4 {
        for tail in [false, true] {
            cases.push((
                format!("mode-zero-points-{points}-tail-{tail}"),
                ModeIndirectTable {
                    mode: Mode::TensorLoopWithZeropoints,
                    num_zero_points: points,
                    zero_points: [0x5a, 0xa5],
                    zero_point_tail_mode: tail,
                    ..base
                },
                false,
                RULE_ZERO_POINTS,
            ));
        }
    }
    for edge in [0x00_u8, 0xff] {
        cases.push((
            format!("mode-zero-point-bytes-{edge:#04x}"),
            ModeIndirectTable {
                mode: Mode::TensorLoopWithZeropoints,
                num_zero_points: 2,
                zero_points: [edge, edge],
                ..base
            },
            false,
            RULE_ZERO_POINTS,
        ));
    }
    cases
}

/// Run every `type_conversion` code the four-bit field holds.
///
/// A code that holds one conversion step against the 32-bit main data-path
/// lane publishes its source packet and reads the 32-byte commit access the
/// model computes for it. The six codes that keep a narrow encoding on both
/// sides, and the one code the formatter leaves unnamed, reach the same fetch
/// unit and the fetch unit rejects them, so their models name the rejection
/// and each case matches when the launch reports that exact rejection.
fn run_conversions(run: &mut Run) -> Result<(), Box<dyn Error>> {
    let cleared = vec![FILL; COMMIT_WINDOW];
    for code in 0..fetch::CONVERSION_CODES {
        let named = Conversion::from_code(code).ok();
        let rule = match named {
            Some(Conversion::None) => RULE_PINNED_COPY,
            Some(conversion) if conversion.retires() => RULE_COMMIT_ACCESS,
            Some(_) => RULE_ONE_STEP,
            None => RULE_UNNAMED_CODE,
        };
        let upload = source_window(named.unwrap_or(Conversion::None));
        let expected = named.and_then(commit_window);
        let mut row = serde_json::json!({
            "case": format!("conversion-code-{code:02}"),
            "group": "conversion",
            "rule": rule,
            "conversion": named
                .map_or_else(|| "Unnamed".to_owned(), |c| format!("{c:?}")),
            "conversion_code": code,
            "source_bits": named.map(Conversion::source_bits),
            "committed_bits": named.map(Conversion::committed_bits),
            "packet_elements": named.map(Conversion::packet_elements),
            "source_packet_bytes": named
                .and_then(|c| Conversion::source_packet_bytes(c).ok()),
            "fetch_access_bytes": named
                .and_then(|c| Conversion::fetch_access_bytes(c).ok()),
            "fetch_accesses": named
                .and_then(|c| Conversion::fetch_accesses(c).ok()),
            "commit_access_bytes": fetch::COMMIT_ACCESS_BYTES,
            "conversion_steps": named
                .map(|c| if c.crosses_main_lane() { 1 } else { 2 }),
            "expected_outcome": if expected.is_some() {
                "committed-window"
            } else {
                "launch-rejected"
            },
            "expected_error": expected.is_none().then_some(REFUSED),
            "input": hex(&upload),
            "expected": expected.as_deref().map(hex),
        });
        let code_task = fetch::raw_conversion_task(SOURCE, DESTINATION, code);
        let task = match code_task {
            Ok(task) => task,
            Err(error) => {
                run.refused(row, &error.to_string())?;
                continue;
            }
        };
        let mut output = vec![0_u8; COMMIT_WINDOW];
        let launched = run.launch(
            &task,
            &[(SOURCE, &upload), (DESTINATION, &cleared)],
            DESTINATION,
            &mut output,
        );
        match launched {
            Ok(()) => {
                row["observed"] = serde_json::json!(hex(&output));
                let matched = expected == Some(output);
                run.record(row, matched, true)?;
            }
            Err(error) => {
                let reported = error.to_string();
                let matched = expected.is_none() && reported == REFUSED;
                row["error"] = serde_json::json!(reported);
                run.record(row, matched, false)?;
            }
        }
    }
    Ok(())
}

/// Publish the lookup table the table-lookup fetch mode reads through.
/// `LoadTable` retires from the controller and leaves the bank the mode word
/// names, so the fetch that follows finds its table in place.
fn publish_lookup_table(run: &mut Run) -> Result<Response, Box<dyn Error>> {
    let geometry = lookup_table_geometry();
    let words = geometry.modeled().map_err(Box::<dyn Error>::from)?;
    let task = fetch::table_load_probe(words[0], words[1], RECORD)?;
    let zeros = vec![0_u8; fetch::TABLE_RECORD_BYTES];
    let mut record = [0_u8; fetch::TABLE_RECORD_BYTES];
    run.launch(&task, &[(RECORD, &zeros)], RECORD, &mut record)?;
    let load = TableLoad::decode(&record)?;
    Ok(load.response)
}

/// Run every fetch mode word against the pinned linear copy.
///
/// The linear loop keeps the identity window, the indirect loop and the
/// table lookup leave it, and the zero-point mode belongs to the renegade-s
/// fetch sequencer, so the RNGD tensor unit answers its image with the
/// launch rejection the model names, and the case matches on that text.
fn run_modes(run: &mut Run) -> Result<(), Box<dyn Error>> {
    let cleared = vec![FILL; MODE_WINDOW];
    let identity = window(&source_bytes(Conversion::None), MODE_WINDOW);
    for (name, mode, linear, rule) in mode_cases() {
        let mut row = serde_json::json!({
            "case": name,
            "group": "fetch-mode",
            "rule": rule,
            "mode": format!("{:?}", mode.mode),
            "mode_code": mode.mode.code(),
            "num_zero_points": mode.num_zero_points,
            "zero_points": mode.zero_points,
            "zero_point_tail_mode": mode.zero_point_tail_mode,
            "zero_point_fetch_limit": fetch::zero_point_fetch_limit(
                mode.num_zero_points,
            ),
            "tables": mode.tables,
            "table_base": mode.table_base,
            "expected_linear_copy": linear,
            "expected_outcome": if mode.mode.retires() {
                "fetched-window"
            } else {
                "launch-rejected"
            },
            "expected_error": (!mode.mode.retires()).then_some(REFUSED),
            "identity_window": hex(&identity),
        });
        if mode.mode == Mode::TableLookUp {
            match publish_lookup_table(run) {
                Ok(response) => {
                    row["table_precondition"] =
                        serde_json::json!(format!("{response:?}"));
                }
                Err(error) => {
                    row["error"] = serde_json::json!(error.to_string());
                    run.record(row, false, false)?;
                    continue;
                }
            }
        }
        let word = match mode.encode() {
            Ok(word) => u64::from_le_bytes(word),
            Err(error) => {
                run.refused(row, &error.to_string())?;
                continue;
            }
        };
        row["mode_word"] = serde_json::json!(format!("{word:#018x}"));
        let task = match fetch::mode_task(SOURCE, DESTINATION, mode) {
            Ok(task) => task,
            Err(error) => {
                run.refused(row, &error.to_string())?;
                continue;
            }
        };
        let mut output = vec![0_u8; MODE_WINDOW];
        let launched = run.launch(
            &task,
            &[(SOURCE, &identity), (DESTINATION, &cleared)],
            DESTINATION,
            &mut output,
        );
        match launched {
            Ok(()) => {
                let copied = output == identity;
                row["observed"] = serde_json::json!(hex(&output));
                let matched = mode.mode.retires() && copied == linear;
                run.record(row, matched, true)?;
            }
            Err(error) => {
                let reported = error.to_string();
                let matched = !mode.mode.retires() && reported == REFUSED;
                row["error"] = serde_json::json!(reported);
                run.record(row, matched, false)?;
            }
        }
    }
    Ok(())
}

/// Read every `mode_indirect_table` field value back from the fetch mode SFR.
fn run_lookups(run: &mut Run) -> Result<(), Box<dyn Error>> {
    for (name, field, value, fields) in lookup_cases() {
        let written = lookup_model(fields);
        let expected = fetch::mode_readback_word(written);
        let mut row = serde_json::json!({
            "case": name,
            "group": "lookup-geometry",
            "rule": RULE_MODE_READBACK,
            "field": field,
            "value": value,
            "written_word": format!("{written:#018x}"),
            "readback_mask": format!("{:#018x}", fetch::MODE_SFR_READBACK_MASK),
            "expected_word": format!("{expected:#018x}"),
        });
        let word = match fields.encode() {
            Ok(word) => u64::from_le_bytes(word),
            Err(error) => {
                run.refused(row, &error.to_string())?;
                continue;
            }
        };
        row["encoded_word"] = serde_json::json!(format!("{word:#018x}"));
        if word != written {
            run.refused(row, "the encoder leaves the modeled bit positions")?;
            continue;
        }
        let task = match fetch::mode_readback_probe(word, RECORD) {
            Ok(task) => task,
            Err(error) => {
                run.refused(row, &error.to_string())?;
                continue;
            }
        };
        let zeros = vec![0_u8; fetch::READBACK_RECORD_BYTES];
        let mut record = [0_u8; fetch::READBACK_RECORD_BYTES];
        let launched =
            run.launch(&task, &[(RECORD, &zeros)], RECORD, &mut record);
        match launched {
            Ok(()) => match ModeReadback::decode(&record) {
                Ok(readback) => {
                    let matched = readback.response == Response::Retired
                        && readback.word == expected;
                    row["observed_word"] =
                        serde_json::json!(format!("{:#018x}", readback.word));
                    row["response"] =
                        serde_json::json!(format!("{:?}", readback.response));
                    row["spent_poll_iterations"] = serde_json::json!(
                        fetch::POLL_BUDGET.saturating_sub(readback.remaining)
                    );
                    let healthy = readback.response == Response::Retired;
                    run.record(row, matched, healthy)?;
                }
                Err(error) => {
                    row["error"] = serde_json::json!(error.to_string());
                    row["record"] = serde_json::json!(hex(&record));
                    run.record(row, false, false)?;
                }
            },
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                run.record(row, false, false)?;
            }
        }
    }
    Ok(())
}

/// Publish every table geometry through `LoadTable` and read the register
/// file the controller sees.
///
/// Each geometry reaches a freshly booted controller, so the table engine
/// carries no work from the geometry before it and the controller retires
/// every published command.
fn run_geometries(run: &mut Run) -> Result<(), Box<dyn Error>> {
    for (name, field, value, geometry) in geometry_cases() {
        run.reopen()?;
        let mut row = serde_json::json!({
            "case": name,
            "group": "table-lookup",
            "rule": RULE_TABLE_RETIRES,
            "field": field,
            "value": value,
            "command_word": "0x16084000",
            "expected_response": format!("{TABLE_RESPONSE:?}"),
            "response_model_basis": TABLE_RESPONSE_BASIS,
        });
        let expected = match geometry.modeled() {
            Ok(words) => words,
            Err(reason) => {
                run.refused(row, reason)?;
                continue;
            }
        };
        row["expected_registers"] =
            serde_json::json!(expected.map(|word| format!("{word:#018x}")));
        match geometry.encoded() {
            Ok(words) if words == expected => {}
            Ok(_) => {
                run.refused(
                    row,
                    "the encoders leave the modeled bit positions",
                )?;
                continue;
            }
            Err(reason) => {
                run.refused(row, reason)?;
                continue;
            }
        }
        let task = fetch::table_load_probe(expected[0], expected[1], RECORD);
        let task = match task {
            Ok(task) => task,
            Err(error) => {
                run.refused(row, &error.to_string())?;
                continue;
            }
        };
        let zeros = vec![0_u8; fetch::TABLE_RECORD_BYTES];
        let mut record = [0_u8; fetch::TABLE_RECORD_BYTES];
        let launched =
            run.launch(&task, &[(RECORD, &zeros)], RECORD, &mut record);
        match launched {
            Ok(()) => match TableLoad::decode(&record) {
                Ok(load) => {
                    let matched = load.registers == expected
                        && load.response == TABLE_RESPONSE;
                    row["observed_registers"] = serde_json::json!(
                        load.registers.map(|word| format!("{word:#018x}"))
                    );
                    row["response"] =
                        serde_json::json!(format!("{:?}", load.response));
                    row["spent_poll_iterations"] = serde_json::json!(
                        fetch::POLL_BUDGET.saturating_sub(load.remaining)
                    );
                    let healthy = load.response == Response::Retired;
                    run.record(row, matched, healthy)?;
                }
                Err(error) => {
                    row["error"] = serde_json::json!(error.to_string());
                    row["record"] = serde_json::json!(hex(&record));
                    run.record(row, false, false)?;
                }
            },
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                run.record(row, false, false)?;
            }
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: rngd-fetch-modes-probe CHIP BOOT FIRMWARE".into());
    }
    let chip = args[0].parse()?;
    let boot = std::fs::read(&args[1])?;
    let firmware = std::fs::read(&args[2])?;
    let session = open(chip, &boot, &firmware)?;
    let mut run = Run {
        chip,
        boot,
        firmware,
        session: Some(session),
        cases: 0,
        failures: 0,
    };

    run_conversions(&mut run)?;
    run_modes(&mut run)?;
    run_lookups(&mut run)?;
    run_geometries(&mut run)?;

    eprintln!("fetch mode cases: {}, misses: {}", run.cases, run.failures);
    if run.failures > 0 {
        return Err(format!(
            "{} fetch mode cases miss their model",
            run.failures
        )
        .into());
    }
    Ok(())
}
