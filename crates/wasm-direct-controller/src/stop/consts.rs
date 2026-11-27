//! The stop of the controller.

/// The header of the type of the body of the stop that carries a handover.
#[cfg(feature = "vpn")]
pub(super) const CONTENT_TYPE: &str = "content-type";

/// The type of that body.
#[cfg(feature = "vpn")]
pub(super) const JSON: &str = "application/json";

/// The route of the stop on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/stop$";
