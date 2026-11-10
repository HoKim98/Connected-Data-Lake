//! Stored relations, scalar values, and SQL results.

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use core::fmt;

use serde::{Deserialize, Serialize};

use crate::syntax::{DataType, Expr, Query, TableConstraint};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Decimal { coefficient: i128, scale: u32 },
    Real(f64),
    Text(String),
    Bytes(Vec<u8>),
}

impl Value {
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Column {
    pub name: String,
    pub data_type: DataType,
    pub nullable: bool,
    pub default: Option<Expr>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Table {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Value>>,
    pub constraints: Vec<TableConstraint>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Context {
    pub user: String,
    pub date: String,
    pub time: String,
    pub timestamp: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Catalog {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub context: Context,
    pub tables: BTreeMap<String, Arc<Table>>,
    pub views: BTreeMap<String, Query>,
    #[serde(default)]
    pub indexes: BTreeMap<String, Index>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Index {
    pub table: String,
    pub columns: Vec<String>,
    pub unique: bool,
    pub rows: Arc<Vec<usize>>,
    #[serde(default)]
    pub integer_columns: Arc<Vec<bool>>,
    #[serde(default)]
    pub integer_ranges: Arc<Vec<(i64, usize, usize)>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ResultSet {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatementResult {
    pub command: String,
    pub affected_rows: u64,
    pub data: Option<ResultSet>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlError {
    pub code: String,
    pub message: String,
}

impl SqlError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for SqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl core::error::Error for SqlError {}

pub type SqlResult<T> = core::result::Result<T, SqlError>;

pub fn encode_name(parts: &[String]) -> String {
    let mut name = String::new();
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            name.push('.');
        }
        let mut chars = part.chars();
        let simple = chars
            .next()
            .is_some_and(|c| c == '_' || c.is_ascii_lowercase())
            && chars.all(|c| {
                c == '_'
                    || c == '$'
                    || c.is_ascii_lowercase()
                    || c.is_ascii_digit()
            });
        if simple {
            name.push_str(part);
        } else {
            name.push('"');
            for character in part.chars() {
                name.push(character);
                if character == '"' {
                    name.push('"');
                }
            }
            name.push('"');
        }
    }
    name
}

pub fn name_parts(name: &str) -> SqlResult<Vec<String>> {
    let mut characters = name.chars().peekable();
    let mut parts = Vec::new();
    loop {
        let mut part = String::new();
        if characters.peek() == Some(&'"') {
            characters.next();
            loop {
                match characters.next() {
                    Some('"') if characters.peek() == Some(&'"') => {
                        characters.next();
                        part.push('"');
                    }
                    Some('"') => break,
                    Some('\0') => {
                        return Err(SqlError::new(
                            "42601",
                            "identifier requires SQL text characters",
                        ));
                    }
                    Some(character) => part.push(character),
                    None => {
                        return Err(SqlError::new(
                            "42601",
                            "quoted identifier requires a closing quote",
                        ));
                    }
                }
            }
        } else {
            while let Some(&character) = characters.peek() {
                if character == '.' {
                    break;
                }
                let allowed = character == '_'
                    || character.is_alphabetic()
                    || (!part.is_empty()
                        && (character == '$' || character.is_ascii_digit()));
                if !allowed {
                    return Err(SqlError::new(
                        "42601",
                        "identifier requires SQL identifier characters or double quotes",
                    ));
                }
                part.push(character.to_ascii_lowercase());
                characters.next();
            }
        }
        if part.is_empty() {
            return Err(SqlError::new("42601", "identifier requires a name"));
        }
        parts.push(part);
        match characters.next() {
            Some('.') => {}
            None => break,
            Some(_) => {
                return Err(SqlError::new(
                    "42601",
                    "qualified identifier requires a dot between names",
                ));
            }
        }
    }
    Ok(parts)
}

pub fn relation_key(name: &str) -> SqlResult<String> {
    let mut parts = name_parts(name)?;
    match parts.len() {
        1 => parts.insert(0, "public".into()),
        2 => {}
        _ => {
            return Err(SqlError::new(
                "0A000",
                "relation names support schema and relation components",
            ));
        }
    }
    Ok(encode_name(&parts))
}
