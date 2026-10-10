//! The lakehouse-q6 pods as wasm-direct works (feature `works`).
//!
//! Each work runs in the process working directory its pod's `workingDir`
//! names, and keeps its files in the wasm-direct-fs table rooted there.
//!
//! | Work | Table root | Effect |
//! |---|---|---|
//! | `lakehouse/prepare-volume` | the volume root | the completion marker of an earlier materialization leaves |
//! | `lakehouse/generate` | the volume root | `lakehouse/lineitem-<n>.parquet` with the four Q6 columns of TPC-H `lineitem` over their value domains, and `control/generated.json` |
//! | `lakehouse/materialize` | the volume root | `control/materialization.json`, then `control/MATERIALIZATION_COMPLETE` |
//! | `lakehouse/result-return` | the parent of `lakehouse/` | Q6 over the materialization once it completes and again whenever it changes, answered on standard output; the table stays read-only |

use alloc::{format, string::String, vec::Vec};
use core::time::Duration;

use serde::{Deserialize, Serialize};
use wasm_direct_core::{builtins, error::bail, export, result::Result};
use wasm_direct_fs::{Filesystem, Values, encode_rows, missing};

use crate::{
    consts::{
        READ_DEPTH, RESULT_RETURN_SCHEMA,
        works::{
            COMPLETE, DATA_DIR, DECIMAL_PRECISION, DECIMAL_SCALE, FILE_COUNT,
            FILE_ROWS, GENERATED, GENERATED_SCHEMA, MANIFEST, MANIFEST_SCHEMA,
            ORDER_FIRST_DAY, ORDER_LAST_DAY, PARTS, POLL_MS, RESULT_ROOT,
            VOLUME_ROOT,
        },
    },
    invalid_data, q6_files,
};

/// Writes `line` and a line feed to standard output in one write.
pub(crate) async fn write_line(mut line: Vec<u8>) -> Result<()> {
    line.push(b'\n');
    let mut rest = line.as_slice();
    while !rest.is_empty() {
        let count = u64::try_from(rest.len()).unwrap_or(u64::MAX);
        let written = builtins::pipe::write(rest, 1, count, false).await?;
        let Some(next) = usize::try_from(written)
            .ok()
            .filter(|written| *written > 0)
            .and_then(|written| rest.get(written..))
        else {
            bail!(WriteZero, "standard output took zero bytes");
        };
        rest = next;
    }
    Ok(())
}

async fn now_ms() -> Result<i64> {
    Ok(builtins::clock::wall_clock_now().await?.as_millisecond())
}

/// Answers `value` as `T`, and an invalid-data error outside `T`'s range.
fn fit<T: TryFrom<U>, U>(value: U) -> Result<T> {
    T::try_from(value).map_err(|_| invalid_data("integer range"))
}

/// The JSON encoding of `value`.
pub(crate) fn json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    ::serde_json::to_vec(value).map_err(|_| invalid_data("JSON encoding"))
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
fn lineitem(seed: u64, rows: u32) -> Result<[(&'static str, Values); 4]> {
    let mut random = Random(seed);
    let capacity: usize = fit(rows)?;
    let mut quantity = Vec::with_capacity(capacity);
    let mut price = Vec::with_capacity(capacity);
    let mut discount = Vec::with_capacity(capacity);
    let mut shipdate = Vec::with_capacity(capacity);
    for _ in 0..rows {
        let units: i64 = fit(random.range(1, 50))?;
        let part: i64 = fit(random.range(1, PARTS))?;
        let retail = 90_000 + (part / 10) % 20_001 + 100 * (part % 1_000);
        let order: i32 =
            fit(random.range(fit(ORDER_FIRST_DAY)?, fit(ORDER_LAST_DAY)?))?;
        quantity.push(units * 100);
        price.push(units * retail);
        discount.push(fit::<i64, _>(random.range(0, 10))?);
        shipdate.push(order + fit::<i32, _>(random.range(1, 121))?);
    }
    let decimal = |values| Values::Decimal {
        values,
        scale: DECIMAL_SCALE,
        precision: DECIMAL_PRECISION,
    };
    Ok([
        ("l_quantity", decimal(quantity)),
        ("l_extendedprice", decimal(price)),
        ("l_discount", decimal(discount)),
        ("l_shipdate", Values::Date(shipdate)),
    ])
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
    match Filesystem::new(VOLUME_ROOT).delete(COMPLETE).await {
        Err(error) if !missing(&error) => return Err(error),
        _ => {}
    }
    write_line(format!("{{\"removed\":\"{COMPLETE}\"}}").into_bytes()).await
}

#[export(namespace = "lakehouse", name = "generate")]
async fn generate() -> Result<()> {
    write_lineitem(Filesystem::new(VOLUME_ROOT), FILE_COUNT, FILE_ROWS).await
}

/// Writes `count` lineitem files of `rows` rows each under `lakehouse/` and
/// `control/generated.json` into `fs`; file `n` draws its values from seed
/// `n + 1`.
pub(crate) async fn write_lineitem(
    fs: Filesystem,
    count: u32,
    rows: u32,
) -> Result<()> {
    let started = now_ms().await?;
    let mut files = Vec::with_capacity(fit(count)?);
    for index in 0..count {
        let bytes = encode_rows(&lineitem(u64::from(index) + 1, rows)?)?;
        let name = format!("lineitem-{index:03}.parquet");
        let size = fit(bytes.len())?;
        fs.write(&format!("{DATA_DIR}/{name}"), &bytes).await?;
        files.push(DataFile {
            path: name,
            rows: u64::from(rows),
            bytes: size,
        });
    }
    let generated = Generated {
        schema_version: String::from(GENERATED_SCHEMA),
        row_count: files.iter().map(|file| file.rows).sum(),
        files,
    };
    fs.write(GENERATED, &json(&generated)?).await?;
    write_line(
        format!(
            "{{\"files\":{},\"rows\":{},\"bytes\":{},\"millis\":{}}}",
            generated.files.len(),
            generated.row_count,
            generated.files.iter().map(|file| file.bytes).sum::<u64>(),
            now_ms().await? - started
        )
        .into_bytes(),
    )
    .await
}

#[export(namespace = "lakehouse", name = "materialize")]
async fn materialize() -> Result<()> {
    let fs = Filesystem::new(VOLUME_ROOT);
    let generated: Generated =
        ::serde_json::from_slice(&fs.read(GENERATED).await?)
            .map_err(|_| invalid_data("generated files"))?;
    let manifest = Materialization {
        schema_version: String::from(MANIFEST_SCHEMA),
        file_count: fit(generated.files.len())?,
        row_count: generated.row_count,
        bytes: generated.files.iter().map(|file| file.bytes).sum(),
        files: generated.files.into_iter().map(|file| file.path).collect(),
    };
    let body = json(&manifest)?;
    fs.write(MANIFEST, &body).await?;
    fs.write(COMPLETE, &[]).await?;
    write_line(body).await
}

/// The object key of a file while it stands, and `None` otherwise: one
/// table row read, the contents left unread.
async fn standing(fs: Filesystem, name: &str) -> Result<Option<String>> {
    match fs.stat(name).await {
        Ok(stat) => Ok(Some(stat.object)),
        Err(error) if missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The object key of the materialization manifest once its completion
/// marker stands.
async fn completed(fs: Filesystem) -> Result<Option<String>> {
    if standing(fs, COMPLETE).await?.is_none() {
        return Ok(None);
    }
    standing(fs, MANIFEST).await
}

#[export(namespace = "lakehouse", name = "result-return")]
async fn result_return() -> Result<()> {
    let fs = Filesystem::new(RESULT_ROOT);
    let mut answered: Option<String> = None;
    loop {
        if let Some(key) = completed(fs).await?
            && answered.as_ref() != Some(&key)
        {
            let (bytes, key) = fs.read_keyed(MANIFEST).await?;
            let manifest: Materialization = ::serde_json::from_slice(&bytes)
                .map_err(|_| invalid_data("materialization manifest"))?;
            let names: Vec<String> = manifest
                .files
                .iter()
                .map(|file| format!("{DATA_DIR}/{file}"))
                .collect();
            let started = now_ms().await?;
            let revenue = q6_files(fs, &names, READ_DEPTH).await?;
            let answer = Answer {
                schema_version: RESULT_RETURN_SCHEMA,
                canonical_scaled_integer: format!("{revenue}"),
                file_count: manifest.file_count,
                row_count: manifest.row_count,
                millis: now_ms().await? - started,
            };
            write_line(json(&answer)?).await?;
            answered = Some(key);
        }
        builtins::time::sleep(Duration::from_millis(POLL_MS)).await?;
    }
}
