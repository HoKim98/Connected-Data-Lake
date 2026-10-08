//! Standard input and output of the works: one optional JSON request in,
//! one JSON answer out.

use alloc::vec::Vec;

use polylogy_graph::AcceleratorClass;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use wasm_direct_core::{builtins, error::ErrorKind};

use crate::consts::io::CHUNK;
use crate::{
    Fault, Result,
    node::Node,
    settings::{CONFIG_PATH, Settings},
};

/// Reads standard input to its end.
pub async fn read_stdin() -> Result<Vec<u8>> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, CHUNK, false).await? > 0 {}
    Ok(input)
}

/// One work's request: the JSON object on standard input, whose `config`
/// field names the configuration file in place of
/// `/etc/polylogy/config.json`.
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
    pub fn config(&self) -> &str {
        self.value
            .get("config")
            .and_then(Value::as_str)
            .unwrap_or(CONFIG_PATH)
    }

    /// The node over the named configuration, with the classes the
    /// request's `classes` field names in place of those on file with their
    /// names.
    pub async fn node(&self) -> Result<Node> {
        let classes: Vec<AcceleratorClass> = match self.value.get("classes") {
            Some(classes) => ::serde_json::from_value(classes.clone())?,
            None => Vec::new(),
        };
        Ok(Node::load_from(self.config()).await?.with_classes(&classes))
    }

    /// The settings of the named configuration.
    pub async fn settings(&self) -> Result<Settings> {
        Settings::load_from(self.config()).await
    }

    /// The request as one type.
    pub fn parse<T: DeserializeOwned>(&self) -> Result<T> {
        Ok(::serde_json::from_value(self.value.clone())?)
    }

    /// The raw request.
    pub const fn value(&self) -> &Value {
        &self.value
    }
}

/// Writes all bytes to standard output.
pub async fn write_stdout(bytes: &[u8]) -> Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let count = u64::try_from(rest.len()).unwrap_or(u64::MAX);
        let written = builtins::pipe::write(rest, 1, count, false).await?;
        let Some(next) = usize::try_from(written)
            .ok()
            .filter(|written| *written > 0)
            .and_then(|written| rest.get(written..))
        else {
            return Err(Fault::from(ErrorKind::WriteZero));
        };
        rest = next;
    }
    Ok(())
}

/// The answer of one work: `{"ok": …}` or `{"error": {kind, message}}`.
pub fn answer<T: Serialize>(result: Result<T>) -> Value {
    match result.and_then(|value| Ok(::serde_json::to_value(value)?)) {
        Ok(value) => json!({ "ok": value }),
        Err(fault) => json!({ "error": error(&fault) }),
    }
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
    write_stdout(&bytes).await.map_err(Into::into)
}
