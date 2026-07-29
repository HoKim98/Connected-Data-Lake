extern crate alloc;

use alloc::{string::String, vec::Vec};

use jiff::Timestamp;

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct CommonPrefix {
    pub prefix: String,
}

#[derive(Copy, Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub enum Delimiter {
    #[default]
    #[cfg_attr(feature = "serde", serde(rename = ""))]
    None,
    #[cfg_attr(feature = "serde", serde(rename = "/"))]
    Slash,
}

impl Delimiter {
    #[cfg(feature = "serde")]
    const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "SCREAMING_SNAKE_CASE"))]
pub enum StorageClass {
    #[default]
    Standard,
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct ObjectContent {
    pub key: String,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub last_modified: Option<Timestamp>,
    #[cfg_attr(
        feature = "serde",
        serde(
            default,
            rename = "ETag",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub etag: Option<String>,
    pub size: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub storage_class: StorageClass,
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct ListObjectsResult {
    pub name: String,
    pub prefix: String,
    pub key_count: usize,
    pub max_keys: usize,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Delimiter::is_none")
    )]
    pub delimiter: Delimiter,
    pub is_truncated: bool,
    pub contents: Vec<ObjectContent>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub common_prefixes: Option<Vec<CommonPrefix>>,
}
