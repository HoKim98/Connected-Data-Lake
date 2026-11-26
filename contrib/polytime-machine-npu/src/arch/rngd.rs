//! The RNGD branch: the four command sets of the card.
//!
//! The Tensor Unit Controller command set carries the commands a core submits
//! to the command ring of a cluster: the schedule of every stage writes them.
//! The management command set carries the commands the driver submits to the
//! management queue of a card, the PE queue command set the stage task frames
//! the node posts to the first core of a cluster, and the channel command set
//! the transfers between node memory and card memory; the card session sends
//! these three.

#[cfg(feature = "linux")]
pub(crate) mod channel;
pub(crate) mod core;
#[cfg(feature = "linux")]
pub(crate) mod dpe;
#[cfg(feature = "linux")]
pub(crate) mod management;
#[cfg(feature = "linux")]
pub(crate) mod queue;
pub(crate) mod tuc;
#[cfg(feature = "linux")]
pub(crate) mod vector;
