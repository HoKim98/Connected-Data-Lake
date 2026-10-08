//! S3 principals.

use alloc::string::String;

/// The owner of a bucket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct BucketOwner {
    /// The canonical user ID.
    #[cfg_attr(feature = "serde", serde(rename = "ID"))]
    pub id: String,
    /// The display name of the owner.
    pub display_name: Option<String>,
}
