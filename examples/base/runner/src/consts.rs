//! Every constant this crate defines.

/// Architecture the runner is built for.
pub const ARCH: &str = cfg_select! {
    target_arch = "x86_64" => "x86_64",
    target_arch = "aarch64" => "aarch64",
    _ => "unknown",
};

/// Operating system family the runner is built for.
pub const FAMILY: &str = "unix";

/// Operating system the runner is built for.
pub const OS: &str = cfg_select! {
    target_os = "linux" => "linux",
    _ => "unknown",
};
