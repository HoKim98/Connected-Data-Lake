pub(super) const PATH_UNITS: usize = 32768;
pub(super) const REPOSITORY_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx";
pub(super) const REPOSITORY_VALUE: &str = "PackageRepositoryRoot";
pub(super) const FAMILIES: &str = "Families/ApplicationData";
pub(super) const MACHINE: &str = "Machine";
pub(super) const TEMPLATE: &str = "configuration.json";
#[cfg(feature = "lifecycle")]
pub(super) const LIFECYCLE: &str = "/v1/lifecycle";
#[cfg(feature = "lifecycle")]
pub(super) const STOP: &[u8] = br#"{"operation":"shutdown"}"#;
