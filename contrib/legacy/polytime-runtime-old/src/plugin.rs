//! The single place a check is selected.
//!
//! Every other module names [`Plugin`] alone, so nothing above this line
//! knows which check was assembled -- or that one was assembled at all. The
//! selection is a dependency choice made here and nowhere else, which is why
//! it is the only `cfg` in the runtime besides logging.
//!
//! Off, the alias resolves to `polytime-core`'s own no-op, whose every
//! answer is the trait's inline default. A lowering that consults it carries
//! no branch for the check and no plugin crate is linked, which is what
//! keeps a measurement a measurement of the lane rather than of its price.
//!
//! That is also why a build assembled this way offloads nothing. Nothing walks
//! the IR, so `polytime_core::plugin::Guard::proven` answers the empty set for
//! every record, and every machine that demands a proved condition declines
//! every one of them -- a benchmark reaches an accelerator only if something
//! verified the body, and nothing here did.

pub use ::polytime_core::plugin::{ChainPlugin, Plugin};

/// The check every compilation this runtime assembles is decided by.
///
/// A build that turns a check on names the crate that answers it here and
/// chains it onto whatever already stands, through
/// [`ChainPlugin`]. Nothing else in the workspace may name such a crate.
pub type SelectedPlugin = ();

/// Answers the check this runtime was assembled with.
#[inline]
#[must_use]
pub const fn selected() -> SelectedPlugin {
    ()
}
