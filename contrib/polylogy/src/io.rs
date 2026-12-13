//! Standard input and output of the works: one optional JSON request in,
//! one JSON answer out.

use alloc::vec::Vec;

use polylogy_graph::{AcceleratorClass, Path};
pub use polylogy_kube::io::write_stdout;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use wasm_direct_core::builtins;

use crate::{Fault, Result, consts::io::CHUNK, node::Node, settings::Settings};

/// Reads standard input to its end.
pub async fn read_stdin() -> Result<Vec<u8>> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, CHUNK, false).await? > 0 {}
    Ok(input)
}

/// One work's request: the JSON object on standard input, whose `config`
/// field overrides the service or account configuration.
pub struct Input {
    value: Value,
}

/// Reads the request on standard input; blank input is an empty object.
pub async fn input() -> Result<Input> {
    let bytes = read_stdin().await?;
    let value = if bytes.iter().all(u8::is_ascii_whitespace) {
        Value::Object(::serde_json::Map::new())
    } else {
        ::serde_json::from_slice(&bytes)?
    };
    Ok(Input { value })
}

impl Input {
    /// The configuration file the request names.
    pub fn config(&self) -> Option<&str> {
        self.value.get("config").and_then(Value::as_str)
    }

    /// The node over the named configuration, with the classes the
    /// request's `classes` field names in place of those on file with their
    /// names.
    pub async fn node(&self) -> Result<Node> {
        let classes = match self.value.get("classes") {
            Some(classes) => Vec::<AcceleratorClass>::deserialize(classes)?,
            None => Vec::new(),
        };
        let node = match self.config() {
            Some(path) => Node::load_from(path).await?,
            None => Node::load().await?,
        };
        Ok(node.with_classes(&classes))
    }

    /// The settings of the named configuration.
    pub async fn settings(&self) -> Result<Settings> {
        match self.config() {
            Some(path) => Settings::load_from(path).await,
            None => Settings::load().await,
        }
    }

    /// The request as one type.
    pub fn parse<T: DeserializeOwned>(&self) -> Result<T> {
        Ok(T::deserialize(&self.value)?)
    }

    /// The raw request.
    pub const fn value(&self) -> &Value {
        &self.value
    }
}

/// The answer of one work: `{"ok": …}` or `{"error": {kind, message}}`.
pub fn answer<T: Serialize>(result: Result<T>) -> Value {
    match result.and_then(|value| Ok(::serde_json::to_value(value)?)) {
        Ok(value) => json!({ "ok": value }),
        Err(fault) => json!({ "error": error(&fault) }),
    }
}

/// The JSON answer of one path: whether every hop is solid, the dotted hop
/// count, the text form and the hops.
pub fn path_answer(path: &Path) -> Value {
    json!({
        "solid": path.solid(),
        "dotted": path.dotted(),
        "text": path.text(),
        "path": path,
    })
}

/// The JSON form of one failure.
pub fn error(fault: &Fault) -> Value {
    json!({
        "kind": alloc::format!("{:?}", fault.kind()),
        "message": fault.message(),
    })
}

/// Prints the answer of one work on its own line.
pub async fn print<T: Serialize>(
    result: Result<T>,
) -> wasm_direct_core::result::Result<()> {
    let mut bytes =
        ::serde_json::to_vec(&answer(result)).map_err(Fault::from)?;
    bytes.push(b'\n');
    write_stdout(&bytes).await
}
