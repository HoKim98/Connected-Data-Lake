//! The gateway route `GET /q6-fs` (feature `gateway-fs`): Q6 over a
//! wasm-direct-fs table whose column buffers stay resident between queries
//! ([`content`]).
//!
//! | Query | Answer (JSON) |
//! |---|---|
//! | `root`, `directory`, `width` (reads in flight, default 4), `evict` (read every file again) | `revenue`, `files`, `resident` (files answered from resident buffers), `rows`, `bytes`, `micros`, `stat_micros`, `read_micros`, `scan_micros` |
//!
//! Each file of the directory answers its object key, its four Q6 columns
//! come from the resident buffers of that key or from one side-by-side read
//! of the table, and [`scan::q6`] runs over them.

use alloc::{collections::BTreeMap, format, string::String};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{builtins, export, result::Result};
use wasm_direct_fs::Filesystem;
use wasm_direct_http::{HttpHandle, HttpResponse, LazyHttpHandle, offload};

use crate::{
    content::{Content, Resident},
    invalid_data, scan,
};

#[derive(Deserialize)]
struct Query {
    root: String,
    directory: String,
    width: Option<usize>,
    #[serde(default)]
    evict: bool,
}

#[derive(Default, Serialize)]
struct Answer {
    revenue: i64,
    files: u64,
    resident: u64,
    rows: u64,
    bytes: u64,
    micros: i64,
    stat_micros: i64,
    read_micros: i64,
    scan_micros: i64,
}

async fn micros() -> Result<i64> {
    Ok(builtins::clock::wall_clock_now().await?.as_microsecond())
}

/// One Q6 pass over the files of `directory`: the columns of each key come
/// from `content` or from the table, and the keys of this pass stay.
async fn pass(
    content: &mut Content,
    directory: &str,
    width: usize,
    answer: &mut Answer,
) -> Result<i128> {
    let fs = Filesystem::new(content.root);
    let names = fs.names(directory).await?;
    let mut kept = BTreeMap::new();
    let mut revenue = 0_i128;
    for name in &names {
        let path = if directory.is_empty() {
            name.clone()
        } else {
            format!("{directory}/{name}")
        };
        let started = micros().await?;
        let mut key = fs.stat(&path).await?.object;
        let stated = micros().await?;
        if kept.contains_key(&key) {
            answer.resident += 1;
        } else if let Some(resident) = content.by_key.remove(&key) {
            answer.resident += 1;
            kept.insert(key.clone(), resident);
        } else {
            let (object, resident) = Resident::load(fs, &path, width).await?;
            key = object;
            kept.entry(key.clone()).or_insert(resident);
        }
        let read = micros().await?;
        let resident = kept
            .get(&key)
            .ok_or_else(|| invalid_data("resident Q6 columns"))?;
        let [shipdate, discount, quantity, price] = resident.columns();
        revenue = revenue
            .checked_add(scan::q6(
                shipdate,
                discount,
                quantity,
                price,
                &resident.bounds,
            )?)
            .ok_or_else(|| invalid_data("Q6 revenue overflow"))?;
        let scanned = micros().await?;
        answer.stat_micros += stated - started;
        answer.read_micros += read - stated;
        answer.scan_micros += scanned - read;
        answer.rows += resident.rows;
        answer.bytes += resident.bytes;
    }
    answer.files = u64::try_from(names.len()).unwrap_or(u64::MAX);
    content.by_key = kept;
    Ok(revenue)
}

#[offload(
    route = r"^/q6-fs$",
    method = "GET",
    arch = "CPU",
    protocol = "L7/http"
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    let Query {
        root,
        directory,
        width,
        evict,
    } = handle.query()?;
    let mut content = Content::take(root, evict);
    let mut answer = Answer::default();
    let started = micros().await?;
    let revenue =
        pass(&mut content, &directory, width.unwrap_or(4), &mut answer).await;
    answer.micros = micros().await? - started;
    content.keep();
    answer.revenue = i64::try_from(revenue?)
        .map_err(|_| invalid_data("Q6 result exceeds i64"))?;
    let body = ::serde_json::to_vec(&answer)
        .map_err(|_| invalid_data("JSON encoding"))?;
    let mut response = handle.ok().await?;
    response.append_header("content-type", "application/json");
    response.body(body).await
}
