//! OS counters sampled in the resident Host; reports do not republish topology.
mod consts;
#[cfg(all(target_os = "linux", feature = "inventory"))]
pub(crate) mod linux;
mod native;
// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
pub(crate) use native::now;

#[cfg(feature = "inventory")]
mod sampler;
#[cfg(feature = "inventory")]
pub use sampler::Sampler;
#[cfg(all(feature = "inventory", not(target_os = "linux")))]
pub(crate) use sampler::Counters;
#[cfg(all(feature = "inventory", not(target_os = "linux")))]
pub use sampler::disk_snapshot;
#[cfg(all(feature = "inventory", not(any(target_os = "linux", windows))))]
pub(crate) use sampler::disks;
#[cfg(all(feature = "inventory", not(target_os = "linux")))]
pub(crate) use sampler::refresh;
#[cfg(all(feature = "inventory", target_os = "linux"))]
pub(crate) use sampler::volumes;
