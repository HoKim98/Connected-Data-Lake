extern crate alloc;

mod closing;
mod demand;
mod liveness;
mod measured;
mod model;
mod partitioner;
#[cfg(test)]
mod tests;

#[cfg(test)]
use self::closing::close_region;

pub(crate) use self::measured::apply_function_invocation_demand;
pub use self::{
    measured::apply_measured_region_counters,
    model::{GraphPlan, Region},
    partitioner::GraphPartitioner,
};
