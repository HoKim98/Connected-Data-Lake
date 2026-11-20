/// The status of the answer of a route the controller serves with its
/// switch off, the count zero.
pub(super) const ABSENT: u16 = 404;

/// The route of the drives the local controller holds mounted.
pub(super) const MOUNTS: &str = "/v1/mounts";

/// The codicon of VS Code beside the count of the mounts.
pub(super) const MOUNTS_ICON: &str = "$(folder)";

/// The route of the count of the VPN pairs of the local controller.
pub(super) const PAIRS: &str = "/v1/vpn/pairs";

/// The codicon of VS Code beside the count of the VPN connections.
pub(super) const PAIRS_ICON: &str = "$(shield)";

/// The codicon of VS Code beside the count of the remote desktop sessions.
pub(super) const SESSIONS_ICON: &str = "$(device-desktop)";

/// The route of the telemetry of the local controller, the console `Sample`
/// of its machine.
pub(super) const TELEMETRY: &str = "/v1/telemetry";
