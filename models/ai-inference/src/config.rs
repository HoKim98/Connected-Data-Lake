//! Source coordinates of the line notes: CONFIG = transformers 5.1.0
//! `configuration_utils.py` and GENCONFIG = furiosa-llm 2026.3.0
//! `generation_config.py`. The second line of each note names where the
//! call runs: `CPU` is the host, which reads `config.json` once while the
//! checkpoint is placed.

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
        // CONFIG:265-267 for key, value in kwargs.items(): setattr(...)
        // CPU: one key of the parsed config.json map.
        .get(key)
        // CONFIG:767 config_dict = json.loads(text)  (a JSON integer)
        // CPU: the value's u64 reading.
        .and_then(Value::as_u64)
        // CONFIG:711 config = cls(**config_dict)  (an int attribute)
        // CPU: the u64 narrowed to usize.
        .and_then(|size| usize::try_from(size).ok())
}

/// One number field.
pub fn real(value: &Value, key: &str) -> Option<f64> {
    // CONFIG:265-267 setattr(self, key, value)  (a JSON number)
    // CPU: the key's lookup and f64 reading.
    value.get(key).and_then(Value::as_f64)
}

/// One boolean field.
pub fn flag(value: &Value, key: &str) -> Option<bool> {
    // CONFIG:265-267 setattr(self, key, value)  (a JSON boolean)
    // CPU: the key's lookup and bool reading.
    value.get(key).and_then(Value::as_bool)
}

/// One list of strings.
pub fn strings<'a>(value: &'a Value, key: &str) -> Option<Vec<&'a str>> {
    value
        // CONFIG:236 self.architectures = architectures  (list[str])
        // CPU: the key's lookup.
        .get(key)?
        // CONFIG:767 config_dict = json.loads(text)  (a JSON list)
        // CPU: the value as an array.
        .as_array()?
        // CONFIG:236 self.architectures = architectures
        // CPU: the array's iteration.
        .iter()
        // CONFIG:767 json.loads(text)  (each JSON string)
        // CPU: each element as a borrowed str.
        .map(Value::as_str)
        // CONFIG:236 self.architectures = architectures
        // CPU: the strings gathered into a Vec.
        .collect()
}

/// One token id or list of token ids, such as `eos_token_id`.
pub fn tokens(value: &Value, key: &str) -> Option<Vec<usize>> {
    // GENCONFIG:53 eos_token_id = diff.get("eos_token_id")
    // CPU: the key's lookup.
    let field = value.get(key)?;
    // GENCONFIG:56 isinstance(eos_token_id, (list, tuple))
    // CPU: the value read as an array.
    match field.as_array() {
        Some(ids) => ids
            // GENCONFIG:56 list(eos_token_id)
            // CPU: the array's iteration.
            .iter()
            // GENCONFIG:56 list(eos_token_id)  (each int id)
            // CPU: each id's u64 reading and usize narrowing.
            .map(|id| id.as_u64().and_then(|id| usize::try_from(id).ok()))
            // GENCONFIG:56 list(eos_token_id)
            // CPU: the ids gathered into a Vec.
            .collect(),
        // GENCONFIG:56 [eos_token_id]
        // CPU: one id's u64 reading in a one-element Vec.
        None => Some(alloc::vec![usize::try_from(field.as_u64()?).ok()?]),
    }
}
