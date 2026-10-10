//! Q6 over a wasm-direct-fs table (feature `fs`).
//!
//! | Work | Request (standard input) | Answer (standard output) |
//! |---|---|---|
//! | `lakehouse/generate-fs` | `{root?, files?, rows?}` | `{files, rows, bytes, millis}`: `lakehouse/generate` at that size into the table at `root` (the working directory by default) |
//! | `lakehouse/import-fs` | `{volume, root}` | `{files, bytes, skipped, micros}`: `<volume>/lakehouse` copied into the table at `root` under `lakehouse` |
//! | `lakehouse/q6-fs` | `{root, directory, arrow?, width?}` | `{revenue, files, rows, bytes, micros, footer_micros, read_micros, scan_micros}`, plus `arrow: {revenue, micros}` when `arrow` is `true` |
//!
//! `q6-fs` lists the table directory, finds the column extents of each
//! file from its footer, reads the four Q6 column chunks of each file side
//! by side into four reused buffers and runs [`scan::q6`] over their PLAIN
//! values. The `arrow` arm runs `q6_files` over the same files through the
//! Arrow decoder under the same clock.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{future::Future, ops::Range, pin::Pin};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins, export, futures::TryStreamExt, result::Result,
};
use wasm_direct_fs::{ColumnExtent, Columns, Filesystem, Physical};

use crate::{
    consts::{
        READ_DEPTH,
        columns::{COLUMNS, STDIN_CHUNK, WIDTH},
        works::{FILE_COUNT, FILE_ROWS, VOLUME_ROOT},
    },
    interned, invalid_data, q6_files, scan,
};

/// One column read in flight, as [`Filesystem::side_by_side`] takes it.
type ColumnRead<'a> = Pin<Box<dyn Future<Output = Result<Range<usize>>> + 'a>>;

/// The wall clock in microseconds since the epoch.
pub(crate) async fn micros() -> Result<i64> {
    Ok(builtins::clock::wall_clock_now().await?.as_microsecond())
}

/// Reads one JSON request from standard input.
async fn request<T: for<'de> Deserialize<'de>>() -> Result<T> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, STDIN_CHUNK, false).await? > 0 {}
    ::serde_json::from_slice(&input)
        .map_err(|_| invalid_data("invalid request"))
}

async fn answer<T: Serialize>(value: &T) -> Result<()> {
    crate::works::write_line(crate::works::json(value)?).await
}

#[derive(Deserialize)]
struct GenerateRequest {
    root: Option<String>,
    files: Option<u32>,
    rows: Option<u32>,
}

/// `lakehouse/generate` at a chosen size: `files` lineitem files of `rows`
/// rows each (50 and 120000 when left out) into the table at `root`.
#[export(namespace = "lakehouse", name = "generate-fs")]
async fn generate_fs() -> Result<()> {
    let GenerateRequest { root, files, rows } = request().await?;
    let root = root.map_or(VOLUME_ROOT, interned);
    crate::works::write_lineitem(
        Filesystem::new(root),
        files.unwrap_or(FILE_COUNT),
        rows.unwrap_or(FILE_ROWS),
    )
    .await
}

#[derive(Deserialize)]
struct ImportRequest {
    volume: String,
    root: String,
}

#[derive(Serialize)]
struct Imported {
    files: u64,
    bytes: u64,
    skipped: u64,
    micros: i64,
}

#[export(namespace = "lakehouse", name = "import-fs")]
async fn import_fs() -> Result<()> {
    let ImportRequest { volume, root } = request().await?;
    let fs = Filesystem::new(interned(root));
    let started = micros().await?;
    let tally = fs
        .import(&format!("{volume}/lakehouse"), "lakehouse", &[], false)
        .await;
    let flushed = fs.flush().await;
    let tally = tally?;
    flushed?;
    answer(&Imported {
        files: tally["files"].as_u64().unwrap_or_default(),
        bytes: tally["bytes"].as_u64().unwrap_or_default(),
        skipped: tally["skipped"].as_u64().unwrap_or_default(),
        micros: micros().await? - started,
    })
    .await
}

#[derive(Deserialize)]
struct Q6Request {
    root: String,
    directory: String,
    #[serde(default)]
    arrow: bool,
    width: Option<usize>,
}

#[derive(Serialize)]
struct Arm {
    revenue: i64,
    micros: i64,
}

#[derive(Serialize)]
struct Q6Answer {
    revenue: i64,
    files: u64,
    rows: u64,
    bytes: u64,
    micros: i64,
    footer_micros: i64,
    read_micros: i64,
    scan_micros: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    arrow: Option<Arm>,
}

/// The table path of the file `name` of `directory`.
pub(crate) fn table_path(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        String::from(name)
    } else {
        format!("{directory}/{name}")
    }
}

/// The extent of one Q6 column and its decimal scale.
fn extent<'a>(
    columns: &'a Columns,
    (name, physical): (&str, Physical),
) -> Result<(&'a ColumnExtent, i8)> {
    let extent = columns
        .extents
        .iter()
        .find(|extent| extent.name == name)
        .ok_or_else(|| invalid_data("TPC-H Q6 column is missing"))?;
    if extent.physical != physical {
        return Err(invalid_data("TPC-H Q6 column type mismatch"));
    }
    let scale = i8::try_from(extent.scale)
        .map_err(|_| invalid_data("decimal scale overflow"))?;
    Ok((extent, scale))
}

/// The extents of the four Q6 columns of `columns` in [`COLUMNS`] order and
/// the scan bounds of their decimal scales.
pub(crate) fn q6_extents(
    columns: &Columns,
) -> Result<([&ColumnExtent; 4], scan::Bounds)> {
    let [shipdate, discount, quantity, price] =
        COLUMNS.map(|wanted| extent(columns, wanted));
    let (shipdate, _) = shipdate?;
    let (discount, discount_scale) = discount?;
    let (quantity, quantity_scale) = quantity?;
    let (price, price_scale) = price?;
    let bounds =
        scan::Bounds::new(discount_scale, quantity_scale, price_scale)?;
    Ok(([shipdate, discount, quantity, price], bounds))
}

/// Reads the column chunks of `extents` side by side into `buffers`, at
/// most `width` reads in flight, and answers the range of each buffer that
/// holds its PLAIN values.
pub(crate) async fn read_q6(
    fs: Filesystem,
    columns: &Columns,
    extents: &[&ColumnExtent; 4],
    buffers: &mut [Vec<u8>; 4],
    width: usize,
) -> Result<[Range<usize>; 4]> {
    let reads: Vec<ColumnRead<'_>> = extents
        .iter()
        .zip(buffers.iter_mut())
        .map(|(extent, buffer)| {
            let read: ColumnRead<'_> =
                Box::pin(fs.read_column(columns, extent, buffer));
            read
        })
        .collect();
    let ranges: Vec<Range<usize>> =
        Filesystem::side_by_side(reads, width).try_collect().await?;
    ranges
        .try_into()
        .map_err(|_| invalid_data("Q6 column count"))
}

/// What one table pass found and where its time went.
#[derive(Default)]
struct Pass {
    revenue: i128,
    files: u64,
    rows: u64,
    bytes: u64,
    footer_micros: i64,
    read_micros: i64,
    scan_micros: i64,
}

/// The Q6 revenue of the files of one table directory, and the table paths
/// of those files.
async fn q6_table(
    fs: Filesystem,
    directory: &str,
    width: usize,
) -> Result<(Vec<String>, Pass)> {
    let paths: Vec<String> = fs
        .names(directory)
        .await?
        .iter()
        .map(|name| table_path(directory, name))
        .collect();
    let mut buffers: [Vec<u8>; 4] = Default::default();
    let mut pass = Pass {
        files: u64::try_from(paths.len()).unwrap_or(u64::MAX),
        ..Pass::default()
    };
    for path in &paths {
        let started = micros().await?;
        let columns = fs.columns(path).await?;
        let footer = micros().await?;
        let (extents, bounds) = q6_extents(&columns)?;
        let ranges =
            read_q6(fs, &columns, &extents, &mut buffers, width).await?;
        let read = micros().await?;
        let [shipdate, discount, quantity, price] = &buffers;
        pass.revenue = pass
            .revenue
            .checked_add(scan::q6(
                &shipdate[ranges[0].clone()],
                &discount[ranges[1].clone()],
                &quantity[ranges[2].clone()],
                &price[ranges[3].clone()],
                &bounds,
            )?)
            .ok_or_else(|| invalid_data("Q6 revenue overflow"))?;
        let scanned = micros().await?;
        pass.footer_micros += footer - started;
        pass.read_micros += read - footer;
        pass.scan_micros += scanned - read;
        pass.rows += extents[0].rows;
        pass.bytes += extents.iter().map(|extent| extent.length).sum::<u64>();
    }
    Ok((paths, pass))
}

#[export(namespace = "lakehouse", name = "q6-fs")]
async fn q6_fs() -> Result<()> {
    let Q6Request {
        root,
        directory,
        arrow,
        width,
    } = request().await?;
    let fs = Filesystem::new(interned(root));
    let started = micros().await?;
    let table = q6_table(fs, &directory, width.unwrap_or(WIDTH)).await;
    let finished = micros().await?;
    let flushed = fs.flush().await;
    let (paths, pass) = table?;
    flushed?;
    let revenue = i64::try_from(pass.revenue)
        .map_err(|_| invalid_data("Q6 result exceeds i64"))?;
    let arrow = if arrow {
        let started = micros().await?;
        let revenue = q6_files(fs, &paths, READ_DEPTH).await?;
        Some(Arm {
            revenue,
            micros: micros().await? - started,
        })
    } else {
        None
    };
    answer(&Q6Answer {
        revenue,
        files: pass.files,
        rows: pass.rows,
        bytes: pass.bytes,
        micros: finished - started,
        footer_micros: pass.footer_micros,
        read_micros: pass.read_micros,
        scan_micros: pass.scan_micros,
        arrow,
    })
    .await
}
