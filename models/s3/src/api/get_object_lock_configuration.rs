//! `GetObjectLockConfiguration` response bodies.

/// The object lock state of a bucket.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub enum ObjectLockEnabled {
    /// The bucket locks its objects.
    #[default]
    Enabled,
}

/// The object lock configuration of a bucket.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct ObjectLockConfiguration {
    /// The object lock state.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub enabled: Option<ObjectLockEnabled>,
}
