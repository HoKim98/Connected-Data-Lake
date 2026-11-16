// 교시: "최초 설치 이후에는 반드시 자동 업데이트를 통해 업데이트해야만
// 한다." Release packages include their offline runtime dependencies.
pub(super) const RELEASE_BYTES: usize = usize::MAX;
pub(super) const REDIRECTS: usize = 6;
// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
pub(super) const MANIFEST_MS: u64 = 10_000;
pub(super) const DOWNLOAD_MS: u64 = 900_000;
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
