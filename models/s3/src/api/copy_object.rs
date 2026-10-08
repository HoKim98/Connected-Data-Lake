//! `CopyObject` response bodies.

use alloc::string::String;

use jiff::Timestamp;

/// The result of a `CopyObject` request.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct CopyObjectResult {
    /// The entity tag of the copied object.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub etag: Option<String>,

    /// The modification time of the copied object.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub last_modified: Option<Timestamp>,
}
