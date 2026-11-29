//! The stop of the controller.

/// The last byte of the JSON object of a handover, ahead of which the drives
/// join it.
#[cfg(all(feature = "mount", windows))]
pub(super) const CLOSE: u8 = b'}';

/// The header of the type of the body of the stop that carries a handover.
#[cfg(feature = "vpn")]
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The field of the drives of the mount owner within the JSON object of a
/// handover, behind the separator of its last field.
#[cfg(all(feature = "mount", windows))]
pub(super) const DRIVES: &[u8] = b",\"drives\":";

/// The type of that body.
#[cfg(feature = "vpn")]
pub(super) const JSON: &str = "application/json";

/// The route of the stop on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/stop$";
