//! `GetBucketVersioning` response bodies.

/// The object version state of a bucket.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub enum Status {
    /// The bucket keeps every object version.
    Enabled,
    /// The bucket keeps the latest object version alone.
    Suspended,
}

/// The multi-factor authentication delete state of a bucket.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub enum MfaDelete {
    /// Deletions take a second factor.
    Enabled,
    /// Deletions take credentials alone.
    Disabled,
}

/// The object version configuration of a bucket.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "PascalCase"))]
pub struct VersioningConfiguration {
    /// The object version state.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub status: Option<Status>,

    /// The multi-factor authentication delete state.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub mfa_delete: Option<MfaDelete>,
}
