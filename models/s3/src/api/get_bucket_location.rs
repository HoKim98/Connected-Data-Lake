//! `GetBucketLocation` response bodies.

use alloc::string::String;

/// The region a bucket resides in.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct LocationConstraint {
    /// The region name; `None` names `us-east-1`.
    #[cfg_attr(feature = "serde", serde(rename = "$value"))]
    pub region: Option<String>,
}
