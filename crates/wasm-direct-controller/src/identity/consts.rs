//! The identity of the controller and of its machine.

use wasm_direct_console::{arch::Arch, platform::Platform};

/// The processor architecture of the machine, chosen at build time.
pub(super) const ARCH: Arch = cfg_select! {
    target_arch = "aarch64" => Arch::AARCH64,
    target_arch = "x86_64" => Arch::X86_64,
};

/// The independent usage sampling route of the HTTP controller.
pub(super) const CAPABILITIES: [&str; 1] = ["telemetry"];

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The mark of a controller in the answer of `GET /v1/info`, which the
/// console reads before it takes the answering one as a controller.
pub(super) const CONTROLLER: bool = true;

/// The dash of the UUID form (RFC 9562 clause 4).
pub(super) const DASH: char = '-';

/// The places of the dashes of the UUID form, `8-4-4-4-12` (RFC 9562 clause
/// 4).
pub(super) const DASHES: [usize; 4] = [8, 12, 16, 20];

/// The media type of the identity (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The operating system of the machine, chosen at build time.
pub(super) const PLATFORM: Platform = cfg_select! {
    target_os = "linux" => Platform::LINUX,
    target_os = "macos" => Platform::MACOS,
    windows => Platform::WINDOWS,
};

/// The route of the identity on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/info$";

/// Routing is registered whenever the HTTP controller is available.
pub(super) const ROUTING: &str = "routing";

/// Console subsystem names provided by each controller switch.
pub(super) const SUBSYSTEMS: [(&str, &[&str]); 4] = [
    ("workspace", &["inventory", "modec"]),
    ("filesystem", &["filesystem"]),
    ("desktop", &["desktop"]),
    ("vpn", &["vpn"]),
];
