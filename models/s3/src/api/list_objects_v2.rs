//! `ListObjectsV2` response bodies.

use alloc::{string::String, vec::Vec};

use jiff::Timestamp;

/// A key prefix that groups the keys between a prefix and a delimiter.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct CommonPrefix {
    /// The grouped key prefix.
    pub prefix: String,
}

/// The character that groups keys into common prefixes.
#[derive(Copy, Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub enum Delimiter {
    /// Every key stands alone.
    #[default]
    #[cfg_attr(feature = "serde", serde(rename = ""))]
    None,
    /// A `/` ends each common prefix.
    #[cfg_attr(feature = "serde", serde(rename = "/"))]
    Slash,
}

impl Delimiter {
    /// Returns `true` for [`Delimiter::None`].
    #[cfg(feature = "serde")]
    const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

/// The storage class of an object.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "SCREAMING_SNAKE_CASE"))]
pub enum StorageClass {
    /// The standard storage class.
    #[default]
    Standard,
}

/// An object a `ListObjectsV2` response lists.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct ObjectContent {
    /// The object key.
    pub key: String,
    /// The modification time of the object.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub last_modified: Option<Timestamp>,
    /// The entity tag of the object.
    #[cfg_attr(
        feature = "serde",
        serde(
            default,
            rename = "ETag",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub etag: Option<String>,
    /// The object size in bytes.
    pub size: u64,
    /// The storage class of the object.
    #[cfg_attr(feature = "serde", serde(default))]
    pub storage_class: StorageClass,
}

/// The result of a `ListObjectsV2` request.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct ListObjectsResult {
    /// The bucket name.
    pub name: String,
    /// The key prefix the listing covers.
    pub prefix: String,
    /// The number of keys the response lists.
    pub key_count: usize,
    /// The largest number of keys a response lists.
    pub max_keys: usize,
    /// The character that groups keys into common prefixes.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Delimiter::is_none")
    )]
    pub delimiter: Delimiter,
    /// `true` when further keys follow this response.
    pub is_truncated: bool,
    /// The listed objects.
    pub contents: Vec<ObjectContent>,
    /// The common prefixes of the listed keys.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub common_prefixes: Option<Vec<CommonPrefix>>,
}
