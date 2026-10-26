//! The original modec schema and encoded-JSON contract checks.

use alloc::{boxed::Box, vec::Vec};
use core::fmt;
use serde_json::Value;

pub use jsonschema::{ValidationError, Validator, validator_for};

#[derive(Debug)]
pub enum Error {
    Schema(Box<ValidationError<'static>>),
    Value(Box<ValidationError<'static>>),
    EncodedJson(serde_json::Error),
    EncodedJsonType,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema(error) => error.fmt(formatter),
            Self::Value(error) => {
                write!(formatter, "{} at {}", error, error.instance_path)
            }
            Self::EncodedJson(_) => {
                formatter.write_str("Encoded JSON is not valid JSON")
            }
            Self::EncodedJsonType => {
                formatter.write_str("Encoded JSON must be a string")
            }
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Schema(error) | Self::Value(error) => Some(&**error),
            Self::EncodedJson(error) => Some(error),
            Self::EncodedJsonType => None,
        }
    }
}

impl From<ValidationError<'static>> for Error {
    fn from(error: ValidationError<'static>) -> Self {
        Self::Schema(Box::new(error))
    }
}

/// Desktop/modec/src/router.rs:154-182. Preserve the selected oneOf branch
/// diagnostic and the original explicit encoded-JSON checks.
pub fn validate_value(schema: &Value, value: &Value) -> Result<(), Error> {
    if let Err(error) = validator_for(schema)?.validate(value) {
        if let Some(branches) = schema.get("oneOf").and_then(Value::as_array) {
            for branch in branches {
                let constants: Vec<_> = branch
                    .get("properties")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flat_map(|fields| fields.iter())
                    .filter_map(|(key, schema)| {
                        schema.get("const").map(|constant| (key, constant))
                    })
                    .collect();
                if !constants.is_empty()
                    && constants.iter().all(|(key, constant)| {
                        value.get(*key) == Some(*constant)
                    })
                {
                    if let Err(detail) = validator_for(branch)?.validate(value)
                    {
                        return Err(Error::Value(Box::new(detail.to_owned())));
                    }
                }
            }
        }
        return Err(Error::Value(Box::new(error.to_owned())));
    }
    validate_encoded_json(schema, value)
}

fn validate_encoded_json(schema: &Value, value: &Value) -> Result<(), Error> {
    if schema["contentMediaType"] == "application/json" {
        let text = value.as_str().ok_or(Error::EncodedJsonType)?;
        let decoded: Value =
            serde_json::from_str(text).map_err(Error::EncodedJson)?;
        if let Some(content) = schema.get("contentSchema") {
            validate_value(content, &decoded)?;
        }
    }
    if let (Some(properties), Some(object)) =
        (schema["properties"].as_object(), value.as_object())
    {
        for (name, property) in properties {
            if let Some(value) = object.get(name) {
                validate_encoded_json(property, value)?;
            }
        }
    }
    if let (Some(items), Some(array)) = (schema.get("items"), value.as_array())
    {
        for item in array {
            validate_encoded_json(items, item)?;
        }
    }
    for combinator in ["oneOf", "anyOf", "allOf"] {
        if let Some(branches) = schema[combinator].as_array() {
            for branch in branches {
                if validator_for(branch)?.is_valid(value) {
                    validate_encoded_json(branch, value)?;
                }
            }
        }
    }
    Ok(())
}
