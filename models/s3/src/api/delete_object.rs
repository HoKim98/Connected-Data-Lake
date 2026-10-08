//! `DeleteObjects` request and response bodies.

use alloc::{string::String, vec::Vec};

/// An object a `DeleteObjects` request names.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct Object {
    /// The object key.
    pub key: String,
}

/// The body of a `DeleteObjects` request.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct Delete {
    /// Reports failed deletions alone when `true`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub quiet: bool,

    /// The objects to delete.
    #[cfg_attr(feature = "serde", serde(default))]
    pub object: Vec<Object>,
}

/// An object a `DeleteObjects` request deleted.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct Deleted {
    /// The object key.
    pub key: String,
}

/// The result of a `DeleteObjects` request.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct DeleteResult {
    /// The deleted objects.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Vec::is_empty")
    )]
    pub deleted: Vec<Deleted>,
}
