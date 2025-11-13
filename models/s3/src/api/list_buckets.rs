extern crate alloc;

use alloc::{string::String, vec::Vec};

use jiff::Timestamp;

use crate::user::BucketOwner;

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct BucketInfo<Name = String> {
    pub name: Name,
    pub creation_date: Timestamp,
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct BucketContainer<Name = String> {
    #[cfg_attr(feature = "serde", serde(default))]
    pub bucket: Vec<BucketInfo<Name>>,
}

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct ListAllMyBucketsResult<Name = String>
where
    Name: Default,
{
    pub owner: BucketOwner,
    pub buckets: BucketContainer<Name>,
}
