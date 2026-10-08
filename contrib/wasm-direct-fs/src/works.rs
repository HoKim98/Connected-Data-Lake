//! The works (`#[export]`, namespace `wasm-direct-fs`).
//!
//! Each work reads one JSON request from standard input, runs one command
//! on the [`Filesystem`] rooted at the request's `root`, publishes the stats
//! rows of the instance and prints `{"ok": …}` or `{"error": {"kind": …}}`
//! on standard output.

use alloc::{format, string::String, vec::Vec};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    export,
    result::Result,
};

use crate::Filesystem;
use crate::consts::works::CHUNK;

/// Reads standard input to its end.
async fn read_stdin() -> Result<Vec<u8>> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, CHUNK, false).await? > 0 {}
    Ok(input)
}

/// Writes all bytes to standard output.
async fn write_stdout(bytes: &[u8]) -> Result<()> {
    let mut rest = bytes;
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

/// The string field `key` of the request.
fn text<'a>(request: &'a Value, key: &str) -> Result<&'a str> {
    match request.get(key).and_then(Value::as_str) {
        Some(value) => Ok(value),
        None => bail!(InvalidInput, "the request requires `{key}`"),
    }
}

/// The integer field `key` of the request, `default` when absent.
fn number(request: &Value, key: &str, default: u64) -> Result<u64> {
    match request.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => {
            value.as_u64().ok_or_else(|| ErrorKind::InvalidInput.into())
        }
    }
}

/// The contents the request carries: `text` as UTF-8 bytes, or `base64`.
fn payload(request: &Value) -> Result<Vec<u8>> {
    if let Some(text) = request.get("text").and_then(Value::as_str) {
        return Ok(text.as_bytes().to_vec());
    }
    STANDARD
        .decode(text(request, "base64")?)
        .map_err(|_| ErrorKind::InvalidInput.into())
}

/// The JSON form of read bytes: `text` for UTF-8, `base64` otherwise.
fn contents(bytes: Vec<u8>) -> Value {
    let size = bytes.len();
    match String::from_utf8(bytes) {
        Ok(text) => json!({ "size": size, "text": text }),
        Err(error) => {
            json!({ "size": size, "base64": STANDARD.encode(error.as_bytes()) })
        }
    }
}

/// Runs one command on the Filesystem the request roots, publishes the
/// stats rows and prints the answer.
async fn run(
    command: impl AsyncFnOnce(Filesystem, Value) -> Result<Value>,
) -> Result<()> {
    let mut flushed = Ok(());
    let result = async {
        let input = read_stdin().await?;
        let request: Value = ::serde_json::from_slice(&input)?;
        let root = String::from(text(&request, "root")?).leak();
        let fs = Filesystem::new(root);
        let answer = command(fs, request).await;
        flushed = fs.flush().await;
        answer
    }
    .await;
    let answer = match result.and_then(|value| flushed.map(|()| value)) {
        Ok(value) => json!({ "ok": value }),
        Err(error) => {
            json!({ "error": { "kind": format!("{:?}", error.kind()) } })
        }
    };
    let mut bytes = ::serde_json::to_vec(&answer)?;
    bytes.push(b'\n');
    write_stdout(&bytes).await
}

/// `put`: `{root, name, text | base64, expected?}` writes the file;
/// `expected` (an object key, or `null` for an absent name) makes the write
/// conditional. Answers the row.
#[export(namespace = "wasm-direct-fs", name = "put")]
pub async fn put() -> Result<()> {
    run(async |fs, request| {
        let name = text(&request, "name")?;
        let bytes = payload(&request)?;
        match request.get("expected") {
            None => fs.write(name, &bytes).await,
            Some(Value::Null) => fs.write_if(name, &bytes, None).await,
            Some(Value::String(expected)) => {
                fs.write_if(name, &bytes, Some(expected)).await
            }
            Some(_) => {
                bail!(InvalidInput, "`expected` names an object key or null")
            }
        }
    })
    .await
}

/// `read`: `{root, name}` answers `{object, size, text | base64}`.
#[export(namespace = "wasm-direct-fs", name = "read")]
pub async fn read() -> Result<()> {
    run(async |fs, request| {
        let (bytes, object) = fs.read_keyed(text(&request, "name")?).await?;
        let mut answer = contents(bytes);
        answer["object"] = Value::String(object);
        Ok(answer)
    })
    .await
}

/// `read-range`: `{root, name, offset, length}` answers `{size, text |
/// base64}`.
#[export(namespace = "wasm-direct-fs", name = "read-range")]
pub async fn read_range() -> Result<()> {
    run(async |fs, request| {
        let name = text(&request, "name")?;
        let offset = number(&request, "offset", 0)?;
        let length = number(&request, "length", u64::MAX)?;
        Ok(contents(fs.read_range(name, offset, length).await?))
    })
    .await
}

/// `list`: `{root, directory?}` answers `[{name, directory, file, symlink}]`.
#[export(namespace = "wasm-direct-fs", name = "list")]
pub async fn list() -> Result<()> {
    run(async |fs, request| {
        let directory = request
            .get("directory")
            .and_then(Value::as_str)
            .unwrap_or_default();
        Ok(Value::Array(fs.list(directory).await?))
    })
    .await
}

/// `metadata`: `{root, name}` answers the row.
#[export(namespace = "wasm-direct-fs", name = "metadata")]
pub async fn metadata() -> Result<()> {
    run(async |fs, request| fs.metadata(text(&request, "name")?).await).await
}

/// `rename`: `{root, from, to}` moves a file or a directory.
#[export(namespace = "wasm-direct-fs", name = "rename")]
pub async fn rename() -> Result<()> {
    run(async |fs, request| {
        fs.rename(text(&request, "from")?, text(&request, "to")?)
            .await?;
        Ok(Value::Null)
    })
    .await
}

/// `remove`: `{root, name, expected?}` removes a file or a directory;
/// `expected` (an object key) makes the removal conditional.
#[export(namespace = "wasm-direct-fs", name = "remove")]
pub async fn remove() -> Result<()> {
    run(async |fs, request| {
        let name = text(&request, "name")?;
        match request.get("expected").and_then(Value::as_str) {
            Some(expected) => fs.delete_if(name, expected).await?,
            None => fs.delete(name).await?,
        }
        Ok(Value::Null)
    })
    .await
}

/// `columns`: `{root, name}` answers `{object, size, columns}`, each
/// column `{name, physical, scale, rows, offset, length}` of the stored
/// Parquet file.
#[export(namespace = "wasm-direct-fs", name = "columns")]
pub async fn columns() -> Result<()> {
    run(async |fs, request| {
        let columns = fs.columns(text(&request, "name")?).await?;
        let extents: Vec<Value> = columns
            .extents
            .iter()
            .map(|extent| {
                json!({
                    "name": extent.name,
                    "physical": extent.physical.name(),
                    "scale": extent.scale,
                    "rows": extent.rows,
                    "offset": extent.offset,
                    "length": extent.length,
                })
            })
            .collect();
        Ok(json!({ "object": columns.object, "size": columns.size, "columns": extents }))
    })
    .await
}

/// `import`: `{root, source, name, skip?, remove?}` copies the host file or
/// tree `source` into the table under `name`; `skip` lists `exact`,
/// `*suffix` and `prefix*` patterns. Answers `{files, bytes, skipped}`.
#[export(namespace = "wasm-direct-fs", name = "import")]
pub async fn import() -> Result<()> {
    run(async |fs, request| {
        let skip: Vec<&str> = match request.get("skip") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(patterns)) => {
                patterns.iter().filter_map(Value::as_str).collect()
            }
            Some(_) => bail!(InvalidInput, "`skip` lists patterns"),
        };
        let remove = request
            .get("remove")
            .and_then(Value::as_bool)
            .unwrap_or_default();
        fs.import(
            text(&request, "source")?,
            text(&request, "name")?,
            &skip,
            remove,
        )
        .await
    })
    .await
}

/// `collect`: `{root}` removes unreferenced objects past the retention
/// window and answers `{objects, bytes, referenced}`.
#[export(namespace = "wasm-direct-fs", name = "collect")]
pub async fn collect() -> Result<()> {
    run(async |fs, _| fs.collect().await).await
}
