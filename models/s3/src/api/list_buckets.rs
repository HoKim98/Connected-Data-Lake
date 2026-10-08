//! `ListBuckets` response bodies.

use alloc::{string::String, vec::Vec};

use jiff::Timestamp;

use crate::user::BucketOwner;

/// A bucket a `ListBuckets` response lists.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct BucketInfo<Name = String> {
    /// The bucket name.
    pub name: Name,
    /// The creation time of the bucket.
    pub creation_date: Timestamp,
}

/// The bucket list of a `ListBuckets` response.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct BucketContainer<Name = String> {
    /// The listed buckets.
    #[cfg_attr(feature = "serde", serde(default))]
    pub bucket: Vec<BucketInfo<Name>>,
}

/// The result of a `ListBuckets` request.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct ListAllMyBucketsResult<Name = String>
where
    Name: Default,
{
    /// The owner of the listed buckets.
    pub owner: BucketOwner,
    /// The listed buckets.
    pub buckets: BucketContainer<Name>,
}
