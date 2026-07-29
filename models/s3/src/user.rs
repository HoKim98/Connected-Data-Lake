extern crate alloc;

use alloc::string::String;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct BucketOwner {
    #[cfg_attr(feature = "serde", serde(rename = "ID"))]
    pub id: String,
    pub display_name: Option<String>,
}
