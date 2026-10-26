//! OS counters sampled in the resident Host; reports do not republish topology.
mod consts;
mod native;
// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
pub(crate) use native::now;

#[cfg(feature = "inventory")]
mod sampler;
#[cfg(feature = "inventory")]
pub(crate) use sampler::disks;
#[cfg(feature = "inventory")]
pub use sampler::{Sampler, disk_snapshot};
