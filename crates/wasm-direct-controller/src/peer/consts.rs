//! The reach of the controller to the other machines of the account.

use core::time::Duration;

/// The status of the answer of a machine that the reach carries.
pub(super) const OK: u16 = 200;

/// The path of the HTTP owners of the other machines on the local HTTP
/// owner, the key of a machine right after it.
pub(super) const PREFIX: &str = "/v1/peers/";

/// The question mark that opens the query of a path.
pub(super) const QUERY: char = '?';

/// The path of a route of the machine of a key on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/peers/[0-9a-f-]+/v1/.+$";

/// The slash that ends the key of a machine in the path.
pub(super) const SLASH: char = '/';

/// The time the HTTP owner of another machine takes at most to answer.
pub(super) const WAIT: Duration = Duration::from_secs(10);
