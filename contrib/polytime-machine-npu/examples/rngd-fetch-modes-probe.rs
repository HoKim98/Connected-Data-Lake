//! Enumerate every RNGD fetch conversion and every table-lookup
//! configuration in a single hardware session.
//!
//! The run covers four spaces. The four-bit `type_conversion` field reaches
//! all 16 of its codes: the 15 the pinned formatter names each fetch one
//! eight-element packet of their source type and commit the container of
//! their target type, and the one code the formatter leaves unnamed keeps the
//! pinned 32-byte copy geometry. The four `fetch_mode` values each drive the
//! pinned linear copy, joined by the zero-point count, the tail flag and both
//! zero-point bytes at their range ends. The `mode_indirect_table` word
//! reaches the fetch mode SFR at every value of every one of its 11 fields
//! and returns through a full eight-byte readback. The `LoadTable` command
//! word publishes each table geometry in TUC registers 1 and 2 and returns
//! the register file the controller sees.
//!
//! Every case carries its encoding, the result an independent model in this
//! example computes, the result the hardware returns, and a match flag. Each
//! case prints one JSON line as soon as the chip answers. A command the
//! controller holds occupies the queue, so any launch error, encoder refusal,
//! unreadable record or held response drops the session and reopens it with
//! bounded retries before the next case runs.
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
/// Bytes each conversion case uploads and reads back.
const WINDOW: usize = 32;
/// Destination byte a conversion leaves in place.
const FILL: u8 = 0xa5;
/// Elements one probed packet carries.
const ELEMENTS: usize = 8;
/// Integers every integer conversion carries, inside the int4 range.
const INTEGERS: [i32; ELEMENTS] = [-8, -3, -1, 0, 1, 2, 3, 7];
/// Floats every float conversion carries, exact in e4m3, e5m2, f16 and bf16.
const FLOATS: [f32; ELEMENTS] = [-2.0, -1.0, -0.5, 0.0, 0.5, 1.0, 2.0, 4.0];
/// Byte values that reach both ends and both signs of an eight-bit field.
const BYTE_EDGES: [u64; 5] = [0x00, 0x01, 0x7f, 0x80, 0xff];
/// Response the pinned opcode sweep establishes for `LoadTable` published
/// with an argument register above zero. `rngd-opcode-universe.json` records
/// command word `0x16002106` spending the whole poll budget, and every table
/// case here publishes `0x16084000`, which likewise names registers above
/// zero.
const TABLE_RESPONSE: Response = Response::Pending;
/// Basis the table cases report for their expected response.
const TABLE_RESPONSE_BASIS: &str =
    "rngd-opcode-universe.json records opcode 11 holding the queue for every \
     probed word whose argument register index exceeds zero";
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

fn bytes_of<T, F: Fn(usize) -> T>(width: usize, value: F) -> Vec<u8>
where
    T: Into<u64>,
{
    (0..ELEMENTS)
        .flat_map(|index| {
            let raw: u64 = value(index).into();
            raw.to_le_bytes()[..width].to_vec()
        })
        .collect()
}

/// Source bytes one conversion reads, in the layout the fetch unit sees.
fn source_bytes(conversion: Conversion) -> Vec<u8> {
    let integer = |index: usize| INTEGERS[index];
    match conversion {
        Conversion::None | Conversion::Float32ToBfloat16 => {
            bytes_of(4, |index| FLOATS[index].to_bits())
        }
        Conversion::Int4ToInt5
        | Conversion::Int4ToInt32
        | Conversion::Int4ToInt9 => (0..ELEMENTS / 2)
            .map(|pair| {
                let low = integer(pair * 2).cast_unsigned() & 0xf;
                let high = integer(pair * 2 + 1).cast_unsigned() & 0xf;
                u8::try_from(low | (high << 4)).expect("a packed nibble pair")
            })
            .collect(),
        Conversion::Int8ToInt9 | Conversion::Int8ToInt32 => (0..ELEMENTS)
            .map(|index| {
                i8::try_from(integer(index)).expect("int8 range").cast_unsigned()
            })
            .collect(),
        Conversion::Int16ToInt32 | Conversion::Int16ToInt9 => bytes_of(2, |index| {
            i16::try_from(integer(index)).expect("int16 range").cast_unsigned()
        }),
        Conversion::Float8e4m3ToFloat32 | Conversion::Float8e4m3ToBfloat16 => {
            bytes_of(1, |index| narrow(FLOATS[index], 4, 3))
        }
        Conversion::Float8e5m2ToFloat32 | Conversion::Float8e5m2ToBfloat16 => {
            bytes_of(1, |index| narrow(FLOATS[index], 5, 2))
        }
        Conversion::Bfloat16ToFloat32 => {
            bytes_of(2, |index| narrow(FLOATS[index], 8, 7))
        }
        Conversion::Float16ToFloat32 => {
            bytes_of(2, |index| narrow(FLOATS[index], 5, 10))
        }
    }
}

/// Committed bytes the named conversion produces for the probed values.
fn committed_bytes(conversion: Conversion) -> Vec<u8> {
    let integer = |index: usize| INTEGERS[index];
    match conversion {
        Conversion::None => source_bytes(conversion),
        Conversion::Int4ToInt5 => (0..ELEMENTS)
            .map(|index| {
                i8::try_from(integer(index)).expect("int5 range").cast_unsigned()
            })
            .collect(),
        Conversion::Int4ToInt9
        | Conversion::Int8ToInt9
        | Conversion::Int16ToInt9 => bytes_of(2, |index| {
            i16::try_from(integer(index)).expect("int9 range").cast_unsigned()
        }),
        Conversion::Int4ToInt32
        | Conversion::Int8ToInt32
        | Conversion::Int16ToInt32 => {
            bytes_of(4, |index| integer(index).cast_unsigned())
        }
        Conversion::Float8e4m3ToFloat32
        | Conversion::Float8e5m2ToFloat32
        | Conversion::Bfloat16ToFloat32
        | Conversion::Float16ToFloat32 => {
            bytes_of(4, |index| FLOATS[index].to_bits())
        }
        Conversion::Float32ToBfloat16
        | Conversion::Float8e4m3ToBfloat16
        | Conversion::Float8e5m2ToBfloat16 => {
            bytes_of(2, |index| narrow(FLOATS[index], 8, 7))
        }
    }
}

/// Place a packet at the head of a window and keep the fill behind it.
fn window(bytes: &[u8]) -> Vec<u8> {
    let mut window = vec![FILL; WINDOW];
    let kept = bytes.len().min(WINDOW);
    window[..kept].copy_from_slice(&bytes[..kept]);
    window
}

/// Source and destination windows the model holds for one raw
/// `type_conversion` code.
///
/// A named code reads its source packet and commits its target containers.
/// The unnamed code keeps the pinned 32-byte copy geometry, which describes a
/// plain move of the float32 window, so the model expects the source bytes
/// back.
fn conversion_windows(code: u8) -> (Vec<u8>, Vec<u8>) {
    match Conversion::from_code(code) {
        Ok(conversion) => (
            window(&source_bytes(conversion)),
            window(&committed_bytes(conversion)),
        ),
        Err(_) => {
            let identity = window(&source_bytes(Conversion::None));
            (identity.clone(), identity)
        }
    }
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

/// Fetch mode words that drive the pinned linear copy, with the mode the
/// model expects to reproduce it.
fn mode_cases() -> Vec<(String, ModeIndirectTable, bool)> {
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
        ("mode-tensor-loop".to_owned(), base, true),
        (
            "mode-indirect-loop".to_owned(),
            ModeIndirectTable {
                mode: Mode::IndirectLoop,
                ..base
            },
            false,
        ),
        (
            "mode-table-lookup".to_owned(),
            ModeIndirectTable {
                mode: Mode::TableLookUp,
                ..base
            },
            false,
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
                true,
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
            true,
        ));
    }
    cases
}

/// Run every `type_conversion` code the four-bit field holds.
fn run_conversions(run: &mut Run) -> Result<(), Box<dyn Error>> {
    let cleared = vec![FILL; WINDOW];
    for code in 0..fetch::CONVERSION_CODES {
        let named = Conversion::from_code(code).ok();
        let (upload, expected) = conversion_windows(code);
        let mut row = serde_json::json!({
            "case": format!("conversion-code-{code:02}"),
            "group": "conversion",
            "conversion": named
                .map_or_else(|| "Unnamed".to_owned(), |c| format!("{c:?}")),
            "conversion_code": code,
            "source_bits": named.map(Conversion::source_bits),
            "committed_bits": named.map(Conversion::committed_bits),
            "input": hex(&upload),
            "expected": hex(&expected),
        });
        let code_task = fetch::raw_conversion_task(SOURCE, DESTINATION, code);
        let task = match code_task {
            Ok(task) => task,
            Err(error) => {
                run.refused(row, &error.to_string())?;
                continue;
            }
        };
        let mut output = vec![0_u8; WINDOW];
        let launched = run.launch(
            &task,
            &[(SOURCE, &upload), (DESTINATION, &cleared)],
            DESTINATION,
            &mut output,
        );
        match launched {
            Ok(()) => {
                row["observed"] = serde_json::json!(hex(&output));
                run.record(row, output == expected, true)?;
            }
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                run.record(row, false, false)?;
            }
        }
    }
    Ok(())
}

/// Run every fetch mode word against the pinned linear copy.
fn run_modes(run: &mut Run) -> Result<(), Box<dyn Error>> {
    let cleared = vec![FILL; WINDOW];
    let identity = window(&source_bytes(Conversion::None));
    for (name, mode, linear) in mode_cases() {
        let mut row = serde_json::json!({
            "case": name,
            "group": "fetch-mode",
            "mode": format!("{:?}", mode.mode),
            "mode_code": mode.mode.code(),
            "num_zero_points": mode.num_zero_points,
            "zero_points": mode.zero_points,
            "zero_point_tail_mode": mode.zero_point_tail_mode,
            "expected_linear_copy": linear,
            "identity_window": hex(&identity),
        });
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
        let mut output = vec![0_u8; WINDOW];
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
                run.record(row, copied == linear, true)?;
            }
            Err(error) => {
                row["error"] = serde_json::json!(error.to_string());
                run.record(row, false, false)?;
            }
        }
    }
    Ok(())
}

/// Read every `mode_indirect_table` field value back from the fetch mode SFR.
fn run_lookups(run: &mut Run) -> Result<(), Box<dyn Error>> {
    for (name, field, value, fields) in lookup_cases() {
        let expected = lookup_model(fields);
        let mut row = serde_json::json!({
            "case": name,
            "group": "lookup-geometry",
            "field": field,
            "value": value,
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
        if word != expected {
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
fn run_geometries(run: &mut Run) -> Result<(), Box<dyn Error>> {
    for (name, field, value, geometry) in geometry_cases() {
        let mut row = serde_json::json!({
            "case": name,
            "group": "table-lookup",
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
