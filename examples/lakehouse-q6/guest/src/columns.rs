//! Q6 over a wasm-direct-fs table (feature `fs`).
//!
//! | Work | Request (standard input) | Answer (standard output) |
//! |---|---|---|
//! | `lakehouse/import-fs` | `{volume, root}` | `{files, bytes, skipped, micros}`: `<volume>/lakehouse` copied into the table at `root` under `lakehouse` |
//! | `lakehouse/q6-fs` | `{root, directory, arrow?}` | `{revenue, files, rows, bytes, micros, footer_micros, read_micros, scan_micros}`, plus `arrow: {revenue, micros}` when `arrow` names the host directory of the same files |
//!
//! `q6-fs` lists the table directory, finds the column extents of each
//! file from its footer, reads the four Q6 column chunks of each file side
//! by side into four reused buffers and runs [`scan::q6`] over their PLAIN
//! values. The `arrow` arm runs `q6_files` over the host files under the
//! same clock.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{future::Future, ops::Range, pin::Pin};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins, export, futures::TryStreamExt, print, result::Result,
};
use wasm_direct_fs::{ColumnExtent, Columns, Filesystem, Physical};

use crate::{InputFile, invalid_data, q6_files, scan};

/// Ranged reads in flight per file on the `arrow` arm.
const READ_DEPTH: u32 = 4;
/// The four Q6 columns in the order [`scan::q6`] takes them.
pub(crate) const COLUMNS: [(&str, Physical); 4] = [
    ("l_shipdate", Physical::Int32),
    ("l_discount", Physical::Int64),
    ("l_quantity", Physical::Int64),
    ("l_extendedprice", Physical::Int64),
];

async fn micros() -> Result<i64> {
    Ok(builtins::clock::wall_clock_now().await?.as_microsecond())
}

/// Reads one JSON request from standard input.
async fn request<T: for<'de> Deserialize<'de>>() -> Result<T> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, 1 << 16, false).await? > 0 {}
    ::serde_json::from_slice(&input)
        .map_err(|_| invalid_data("invalid request"))
}

async fn answer<T: Serialize>(value: &T) -> Result<()> {
    let body = ::serde_json::to_vec(value)
        .map_err(|_| invalid_data("JSON encoding"))?;
    print::println!("{}", String::from_utf8_lossy(&body));
    Ok(())
}

#[derive(Deserialize)]
struct GenerateRequest {
    files: Option<u32>,
    rows: Option<u32>,
}

/// `lakehouse/generate` at a chosen size: `files` lineitem files of `rows`
/// rows each (50 and 120000 when left out) in the working directory.
#[export(namespace = "lakehouse", name = "generate-fs")]
async fn generate_fs() -> Result<()> {
    let GenerateRequest { files, rows } = request().await?;
    crate::works::write_lineitem(
        files.unwrap_or(crate::works::FILE_COUNT),
        rows.unwrap_or(crate::works::FILE_ROWS),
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
    let fs = Filesystem::new(root.leak());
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
    arrow: Option<String>,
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

/// The extent of one Q6 column and its decimal scale.
pub(crate) fn extent<'a>(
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

/// The Q6 revenue of the files of one table directory.
async fn q6_table(
    fs: Filesystem,
    directory: &str,
    width: usize,
) -> Result<Pass> {
    let names = fs.names(directory).await?;
    let mut buffers: [Vec<u8>; 4] = Default::default();
    let mut pass = Pass {
        files: u64::try_from(names.len()).unwrap_or(u64::MAX),
        ..Pass::default()
    };
    for name in &names {
        let path = if directory.is_empty() {
            name.clone()
        } else {
            format!("{directory}/{name}")
        };
        let started = micros().await?;
        let columns = fs.columns(&path).await?;
        let footer = micros().await?;
        let mut extents = Vec::with_capacity(COLUMNS.len());
        for wanted in COLUMNS {
            extents.push(extent(&columns, wanted)?);
        }
        let bounds =
            scan::Bounds::new(extents[1].1, extents[2].1, extents[3].1)?;
        let reads: Vec<
            Pin<Box<dyn Future<Output = Result<Range<usize>>> + '_>>,
        > = extents
            .iter()
            .zip(buffers.iter_mut())
            .map(|((extent, _), buffer)| {
                Box::pin(fs.read_column(&columns, extent, buffer))
                    as Pin<Box<dyn Future<Output = _> + '_>>
            })
            .collect();
        let ranges: Vec<Range<usize>> =
            Filesystem::side_by_side(reads, width).try_collect().await?;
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
        pass.rows += extents[0].0.rows;
        pass.bytes +=
            extents.iter().map(|(extent, _)| extent.length).sum::<u64>();
    }
    Ok(pass)
}

#[export(namespace = "lakehouse", name = "q6-fs")]
async fn q6_fs() -> Result<()> {
    let Q6Request {
        root,
        directory,
        arrow,
        width,
    } = request().await?;
    let fs = Filesystem::new(root.leak());
    let started = micros().await?;
    let table = q6_table(fs, &directory, width.unwrap_or(COLUMNS.len())).await;
    let finished = micros().await?;
    let flushed = fs.flush().await;
    let pass = table?;
    flushed?;
    let revenue = i64::try_from(pass.revenue)
        .map_err(|_| invalid_data("Q6 result exceeds i64"))?;
    let arrow = match arrow {
        Some(host) => {
            let files: Vec<InputFile> = fs
                .names(&directory)
                .await?
                .into_iter()
                .map(|name| InputFile {
                    path: format!("{host}/{name}"),
                    file: name,
                })
                .collect();
            let started = micros().await?;
            let (revenue, _) = q6_files(&files, READ_DEPTH).await?;
            Some(Arm {
                revenue,
                micros: micros().await? - started,
            })
        }
        None => None,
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
