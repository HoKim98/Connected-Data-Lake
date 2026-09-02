//! Every `static` this crate defines.
//!
//! There are none, and that is worth stating rather than leaving a reader to
//! search for it. An encoder writes into the arena the caller sized and the
//! slice the caller lends, so nothing it produces outlives a call or is
//! shared between two of them; a second image encoded beside the first sees
//! none of it.
