pub(super) const RELEASE_BYTES: usize = 64 << 20;
pub(super) const REDIRECTS: usize = 6;
#[cfg(unix)]
pub(super) const EXECUTABLE_BIT: u32 = 0o100;
#[cfg(windows)]
pub(super) const MSI_PROPERTY_UNITS: usize = 512;
#[cfg(windows)]
pub(super) const MSI_CODE_QUERY: &str =
    "SELECT `Value` FROM `Property` WHERE `Property`='ProductCode'";
#[cfg(windows)]
pub(super) const MSI_VERSION_QUERY: &str =
    "SELECT `Value` FROM `Property` WHERE `Property`='ProductVersion'";
#[cfg(windows)]
pub(super) const MSI_INSTALLED_VERSION: &str = "VersionString";
#[cfg(windows)]
pub(super) const TRUSTED_PUBLISHER: &str = "TrustedPublisher";
