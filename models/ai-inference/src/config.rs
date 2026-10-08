//! `config.json`: the [`Config`] every model crate's `XxxConfig` implements,
//! and the field readers a translated config reads through.

use alloc::vec::Vec;

pub use serde_json::Value;

/// The decoder shape one checkpoint's `config.json` states.
pub trait Config: Sized {
    /// Reads the fields from a parsed `config.json`.
    fn parse(value: &Value) -> Option<Self>;
}

/// One unsigned integer field.
pub fn size(value: &Value, key: &str) -> Option<usize> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|size| usize::try_from(size).ok())
}

/// One number field.
pub fn real(value: &Value, key: &str) -> Option<f64> {
    value.get(key).and_then(Value::as_f64)
}

/// One boolean field.
pub fn flag(value: &Value, key: &str) -> Option<bool> {
    value.get(key).and_then(Value::as_bool)
}

/// One list of strings.
pub fn strings<'a>(value: &'a Value, key: &str) -> Option<Vec<&'a str>> {
    value
        .get(key)?
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect()
}

/// One token id or list of token ids, such as `eos_token_id`.
pub fn tokens(value: &Value, key: &str) -> Option<Vec<usize>> {
    let field = value.get(key)?;
    match field.as_array() {
        Some(ids) => ids
            .iter()
            .map(|id| id.as_u64().and_then(|id| usize::try_from(id).ok()))
            .collect(),
        None => Some(alloc::vec![usize::try_from(field.as_u64()?).ok()?]),
    }
}
