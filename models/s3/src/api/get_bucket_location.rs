extern crate alloc;

use alloc::string::String;

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct LocationConstraint {
    #[cfg_attr(feature = "serde", serde(rename = "$value"))]
    pub region: Option<String>,
}
