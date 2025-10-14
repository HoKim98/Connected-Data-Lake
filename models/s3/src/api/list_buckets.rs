use alloc::{string::String, vec::Vec};

use chrono::{DateTime, Utc};

use crate::user::BucketOwner;

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct BucketInfo {
    pub name: String,
    pub creation_date: DateTime<Utc>,
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct BucketContainer {
    #[cfg_attr(feature = "serde", serde(default))]
    pub bucket: Vec<BucketInfo>,
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct ListAllMyBucketsResult {
    pub owner: BucketOwner,
    pub buckets: BucketContainer,
}
