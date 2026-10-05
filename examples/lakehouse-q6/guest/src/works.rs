//! The lakehouse-q6 pods as wasm-direct works (feature `works`).
//!
//! Each work runs in the process working directory, which the polylogy node
//! agent sets from the container's `workingDir` through its volume mounts.
//!
//! | Work | Working directory | Effect |
//! |---|---|---|
//! | `lakehouse/prepare-volume` | the volume root | `lakehouse/` and `control/`; the completion marker of an earlier materialization leaves |
//! | `lakehouse/generate` | the volume root | `lakehouse/lineitem-<n>.parquet` with the four Q6 columns of TPC-H `lineitem` over their value domains, and `control/generated.json` |
//! | `lakehouse/materialize` | the volume root | `control/materialization.json`, then `control/MATERIALIZATION_COMPLETE` |
//! | `lakehouse/result-return` | `lakehouse/` | Q6 over the materialization once it completes and again whenever it changes, answered on standard output; the volume stays read-only |

use alloc::{format, string::String, vec::Vec};
use core::time::Duration;

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    export,
    fs::{self, File, FileOptions},
    path::PathBuf,
    print,
    result::Result,
};

use crate::{InputFile, invalid_data, q6_files};

/// The data files of one materialization.
pub(crate) const FILE_COUNT: u32 = 50;
/// The rows of one data file: TPC-H scale factor 1 over [`FILE_COUNT`] files.
pub(crate) const FILE_ROWS: u32 = 120_000;
/// TPC-H scale factor 1 parts, the domain of `l_partkey`.
const PARTS: u64 = 200_000;
/// 1992-01-01 and 1998-08-02 as days since the epoch, the `o_orderdate`
/// domain.
const ORDER_FIRST_DAY: i32 = 8_035;
const ORDER_LAST_DAY: i32 = 10_440;
/// Ranged reads in flight per file.
const READ_DEPTH: u32 = 4;
/// Milliseconds between two looks at the materialization.
const POLL_MS: u64 = 2_000;

const COMPLETE: &str = "control/MATERIALIZATION_COMPLETE";
const GENERATED: &str = "control/generated.json";
const MANIFEST: &str = "control/materialization.json";
const DATA_DIR: &str = "lakehouse";

fn path(text: &str) -> Result<PathBuf> {
    PathBuf::try_from(text.as_bytes())
}

async fn mkdir(text: &str) -> Result<()> {
    match builtins::fs::mkdir(&path(text)?, 0o755, true).await {
        Err(error) if *error.kind() == ErrorKind::AlreadyExists => Ok(()),
        other => other,
    }
}

async fn unlink(text: &str) -> Result<()> {
    match builtins::fs::unlink(&path(text)?).await {
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Writes a whole file through a sibling and a rename.
async fn replace(text: &str, bytes: Vec<u8>) -> Result<()> {
    let staged = format!("{text}.part");
    let count = bytes.len();
    let options = FileOptions::default().create().write_only().append();
    let file = File::open(&path(&staged)?, options).await?;
    let written = file.write_all(bytes).await;
    let closed = file.close().await;
    if usize::try_from(written?).ok() != Some(count) {
        return Err(invalid_data("short write"));
    }
    closed?;
    builtins::fs::rename(&path(&staged)?, &path(text)?).await
}

async fn now_ms() -> Result<i64> {
    Ok(builtins::clock::wall_clock_now().await?.as_millisecond())
}

fn json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    ::serde_json::to_vec(value).map_err(|_| invalid_data("JSON encoding"))
}

/// Thrift compact protocol, the encoding of Parquet page headers and
/// footers.
#[derive(Default)]
struct Compact {
    out: Vec<u8>,
    last: i16,
    stack: Vec<i16>,
}

const T_I32: u8 = 5;
const T_I64: u8 = 6;
const T_BINARY: u8 = 8;
const T_LIST: u8 = 9;
const T_STRUCT: u8 = 12;

impl Compact {
    fn varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.out.push((value as u8) | 0x80);
            value >>= 7;
        }
        self.out.push(value as u8);
    }

    fn zigzag(&mut self, value: i64) {
        self.varint(((value << 1) ^ (value >> 63)) as u64);
    }

    fn field(&mut self, id: i16, kind: u8) {
        let delta = id - self.last;
        if (1..=15).contains(&delta) {
            self.out.push(((delta as u8) << 4) | kind);
        } else {
            self.out.push(kind);
            self.zigzag(i64::from(id));
        }
        self.last = id;
    }

    fn i32(&mut self, id: i16, value: i32) {
        self.field(id, T_I32);
        self.zigzag(i64::from(value));
    }

    fn i64(&mut self, id: i16, value: i64) {
        self.field(id, T_I64);
        self.zigzag(value);
    }

    fn binary(&mut self, id: i16, value: &[u8]) {
        self.field(id, T_BINARY);
        self.bytes(value);
    }

    fn bytes(&mut self, value: &[u8]) {
        self.varint(value.len() as u64);
        self.out.extend_from_slice(value);
    }

    fn list(&mut self, id: i16, kind: u8, len: usize) {
        self.field(id, T_LIST);
        self.list_header(kind, len);
    }

    fn list_header(&mut self, kind: u8, len: usize) {
        if len < 15 {
            self.out.push(((len as u8) << 4) | kind);
        } else {
            self.out.push(0xf0 | kind);
            self.varint(len as u64);
        }
    }

    fn begin(&mut self) {
        self.stack.push(self.last);
        self.last = 0;
    }

    fn begin_field(&mut self, id: i16) {
        self.field(id, T_STRUCT);
        self.begin();
    }

    fn end(&mut self) {
        self.out.push(0);
        self.last = self.stack.pop().unwrap_or(0);
    }
}

/// One required column: its name, physical type, converted type, decimal
/// scale and precision, and its PLAIN values.
struct Column {
    name: &'static str,
    physical: i32,
    converted: i32,
    decimal: Option<(i32, i32)>,
    values: Vec<u8>,
}

const INT32: i32 = 1;
const INT64: i32 = 2;
const DECIMAL: i32 = 5;
const DATE: i32 = 6;
const PLAIN: i32 = 0;
const RLE: i32 = 3;

/// A Parquet file of one row group with one uncompressed PLAIN data page
/// per required column.
fn parquet(columns: &[Column], rows: u32) -> Vec<u8> {
    let mut file = Vec::from(&b"PAR1"[..]);
    let mut chunks = Vec::with_capacity(columns.len());
    for column in columns {
        let mut header = Compact::default();
        header.begin();
        header.i32(1, 0);
        header.i32(2, column.values.len() as i32);
        header.i32(3, column.values.len() as i32);
        header.begin_field(5);
        header.i32(1, rows as i32);
        header.i32(2, PLAIN);
        header.i32(3, RLE);
        header.i32(4, RLE);
        header.end();
        header.end();
        let offset = file.len() as i64;
        file.extend_from_slice(&header.out);
        file.extend_from_slice(&column.values);
        chunks.push((offset, file.len() as i64 - offset));
    }
    let mut footer = Compact::default();
    footer.begin();
    footer.i32(1, 1);
    footer.list(2, T_STRUCT, columns.len() + 1);
    footer.begin();
    footer.binary(4, b"schema");
    footer.i32(5, columns.len() as i32);
    footer.end();
    for column in columns {
        footer.begin();
        footer.i32(1, column.physical);
        footer.i32(3, 0);
        footer.binary(4, column.name.as_bytes());
        footer.i32(6, column.converted);
        if let Some((scale, precision)) = column.decimal {
            footer.i32(7, scale);
            footer.i32(8, precision);
        }
        footer.end();
    }
    footer.i64(3, i64::from(rows));
    footer.list(4, T_STRUCT, 1);
    footer.begin();
    footer.list(1, T_STRUCT, columns.len());
    for (column, (offset, size)) in columns.iter().zip(&chunks) {
        footer.begin();
        footer.i64(2, offset + size);
        footer.begin_field(3);
        footer.i32(1, column.physical);
        footer.list(2, T_I32, 2);
        footer.zigzag(i64::from(PLAIN));
        footer.zigzag(i64::from(RLE));
        footer.list(3, T_BINARY, 1);
        footer.bytes(column.name.as_bytes());
        footer.i32(4, 0);
        footer.i64(5, i64::from(rows));
        footer.i64(6, *size);
        footer.i64(7, *size);
        footer.i64(9, *offset);
        footer.end();
        footer.end();
    }
    footer.i64(2, chunks.iter().map(|(_, size)| size).sum());
    footer.i64(3, i64::from(rows));
    footer.end();
    footer.binary(6, b"lakehouse-q6 generate");
    footer.end();
    file.extend_from_slice(&footer.out);
    file.extend_from_slice(&(footer.out.len() as u32).to_le_bytes());
    file.extend_from_slice(b"PAR1");
    file
}

/// SplitMix64.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A uniform value of `low..=high`.
    fn range(&mut self, low: u64, high: u64) -> u64 {
        low + self.next() % (high - low + 1)
    }
}

/// The Q6 columns of `rows` lineitem rows: quantity in 1..=50, the extended
/// price of the part's retail price, discount in 0.00..=0.10, and the ship
/// date 1..=121 days after an order date.
fn lineitem(seed: u64, rows: u32) -> Vec<Column> {
    let mut random = Random(seed);
    let capacity = rows as usize;
    let mut quantity = Vec::with_capacity(capacity * 8);
    let mut price = Vec::with_capacity(capacity * 8);
    let mut discount = Vec::with_capacity(capacity * 8);
    let mut shipdate = Vec::with_capacity(capacity * 4);
    for _ in 0..rows {
        let units = random.range(1, 50) as i64;
        let part = random.range(1, PARTS) as i64;
        let retail = 90_000 + (part / 10) % 20_001 + 100 * (part % 1_000);
        let order =
            random.range(ORDER_FIRST_DAY as u64, ORDER_LAST_DAY as u64) as i32;
        quantity.extend_from_slice(&(units * 100).to_le_bytes());
        price.extend_from_slice(&(units * retail).to_le_bytes());
        discount.extend_from_slice(&(random.range(0, 10) as i64).to_le_bytes());
        shipdate.extend_from_slice(
            &(order + random.range(1, 121) as i32).to_le_bytes(),
        );
    }
    let decimal = |name, values| Column {
        name,
        physical: INT64,
        converted: DECIMAL,
        decimal: Some((2, 15)),
        values,
    };
    alloc::vec![
        decimal("l_quantity", quantity),
        decimal("l_extendedprice", price),
        decimal("l_discount", discount),
        Column {
            name: "l_shipdate",
            physical: INT32,
            converted: DATE,
            decimal: None,
            values: shipdate,
        },
    ]
}

#[derive(Debug, Serialize, Deserialize)]
struct DataFile {
    path: String,
    rows: u64,
    bytes: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Generated {
    schema_version: String,
    row_count: u64,
    files: Vec<DataFile>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Materialization {
    schema_version: String,
    file_count: u64,
    row_count: u64,
    bytes: u64,
    files: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Answer {
    schema_version: &'static str,
    canonical_scaled_integer: String,
    file_count: u64,
    row_count: u64,
    millis: i64,
}

#[export(namespace = "lakehouse", name = "prepare-volume")]
async fn prepare_volume() -> Result<()> {
    mkdir(DATA_DIR).await?;
    mkdir("control").await?;
    unlink(COMPLETE).await?;
    print::println!(
        "{{\"prepared\":[\"{DATA_DIR}\",\"control\"],\"removed\":\"{COMPLETE}\"}}"
    );
    Ok(())
}

#[export(namespace = "lakehouse", name = "generate")]
async fn generate() -> Result<()> {
    write_lineitem(FILE_COUNT, FILE_ROWS).await
}

/// Writes `count` lineitem files of `rows` rows each under `lakehouse/` and
/// `control/generated.json`; file `n` draws its values from seed `n + 1`.
pub(crate) async fn write_lineitem(count: u32, rows: u32) -> Result<()> {
    let started = now_ms().await?;
    mkdir(DATA_DIR).await?;
    mkdir("control").await?;
    let mut files = Vec::with_capacity(count as usize);
    for index in 0..count {
        let bytes = parquet(&lineitem(u64::from(index) + 1, rows), rows);
        let name = format!("lineitem-{index:03}.parquet");
        let size = bytes.len() as u64;
        replace(&format!("{DATA_DIR}/{name}"), bytes).await?;
        files.push(DataFile {
            path: name,
            rows: u64::from(rows),
            bytes: size,
        });
    }
    let generated = Generated {
        schema_version: String::from("lakehouse.generated.v1"),
        row_count: files.iter().map(|file| file.rows).sum(),
        files,
    };
    replace(GENERATED, json(&generated)?).await?;
    print::println!(
        "{{\"files\":{},\"rows\":{},\"bytes\":{},\"millis\":{}}}",
        generated.files.len(),
        generated.row_count,
        generated.files.iter().map(|file| file.bytes).sum::<u64>(),
        now_ms().await? - started
    );
    Ok(())
}

#[export(namespace = "lakehouse", name = "materialize")]
async fn materialize() -> Result<()> {
    let generated: Generated =
        ::serde_json::from_slice(&fs::read(&path(GENERATED)?).await?)
            .map_err(|_| invalid_data("generated files"))?;
    let manifest = Materialization {
        schema_version: String::from("lakehouse.materialization.v1"),
        file_count: generated.files.len() as u64,
        row_count: generated.row_count,
        bytes: generated.files.iter().map(|file| file.bytes).sum(),
        files: generated.files.into_iter().map(|file| file.path).collect(),
    };
    let body = json(&manifest)?;
    replace(MANIFEST, body.clone()).await?;
    replace(COMPLETE, Vec::new()).await?;
    print::println!("{}", String::from_utf8_lossy(&body));
    Ok(())
}

/// A file's bytes, or `None` while it is absent.
async fn read_present(text: &str) -> Result<Option<Vec<u8>>> {
    match fs::read(&path(text)?).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The materialization manifest once its completion marker stands.
async fn completed() -> Result<Option<Vec<u8>>> {
    if read_present(&format!("../{COMPLETE}")).await?.is_none() {
        return Ok(None);
    }
    read_present(&format!("../{MANIFEST}")).await
}

#[export(namespace = "lakehouse", name = "result-return")]
async fn result_return() -> Result<()> {
    let mut answered: Option<Vec<u8>> = None;
    loop {
        if let Some(bytes) = completed().await?
            && answered.as_ref() != Some(&bytes)
        {
            let manifest: Materialization = ::serde_json::from_slice(&bytes)
                .map_err(|_| invalid_data("materialization manifest"))?;
            let files: Vec<InputFile> = manifest
                .files
                .iter()
                .map(|file| InputFile {
                    file: file.clone(),
                    path: file.clone(),
                })
                .collect();
            let started = now_ms().await?;
            let (revenue, _) = q6_files(&files, READ_DEPTH).await?;
            let answer = Answer {
                schema_version: "lakehouse.result-return.v1",
                canonical_scaled_integer: format!("{revenue}"),
                file_count: manifest.file_count,
                row_count: manifest.row_count,
                millis: now_ms().await? - started,
            };
            let body = json(&answer)?;
            print::println!("{}", String::from_utf8_lossy(&body));
            answered = Some(bytes);
        }
        builtins::time::sleep(Duration::from_millis(POLL_MS)).await?;
    }
}
