//! The request the guest reads, built from the runner's settings.

use std::path::PathBuf;

use clap::Args;
use wasm_direct_core::result::Result;
use wasm_direct_example_placement_cost_guest::{
    measure::Request,
    medium::Medium,
    workload::{Dimensions, Mutations},
};

use crate::{
    consts::{
        DEFAULT_CHANGED, DEFAULT_CYCLES, DEFAULT_KEYS, DEFAULT_LEFT,
        DEFAULT_RIGHT, DEFAULT_ROOT,
    },
    store,
};

/// Every setting of one measurement.
#[derive(Clone, Debug, Args)]
pub(crate) struct Settings {
    /// Left rows of the generated relations.
    #[arg(long, env = "PLACEMENT_LEFT", default_value_t = DEFAULT_LEFT)]
    left: u64,

    /// Right rows of the generated relations.
    #[arg(long, env = "PLACEMENT_RIGHT", default_value_t = DEFAULT_RIGHT)]
    right: u64,

    /// Distinct keys of the generated relations and of every mutation.
    #[arg(long, env = "PLACEMENT_KEYS", default_value_t = DEFAULT_KEYS)]
    keys: u64,

    /// Mutation cycles after the bootstrap.
    #[arg(long, env = "PLACEMENT_CYCLES", default_value_t = DEFAULT_CYCLES)]
    cycles: u64,

    /// Left rows one spread cycle rewrites.
    #[arg(long, env = "PLACEMENT_CHANGED", default_value_t = DEFAULT_CHANGED)]
    changed: u64,

    /// The mutation cycles.
    #[arg(long, env = "PLACEMENT_MUTATIONS", value_enum, default_value_t)]
    mutations: Mutations,

    /// The medium every movement travels over.
    #[arg(long, env = "PLACEMENT_MEDIUM", value_enum, default_value_t)]
    medium: Medium,

    /// The wasm-direct-fs root of the stored snapshot and of the store
    /// medium.
    #[arg(long, env = "PLACEMENT_ROOT", default_value = DEFAULT_ROOT)]
    root: PathBuf,

    /// A stored snapshot under the root the relations start from, in place
    /// of the generated relations.
    #[arg(long, env = "PLACEMENT_SNAPSHOT")]
    snapshot: Option<String>,
}

impl Settings {
    /// Answers the request of these settings, its store medium writing into
    /// a fresh directory of the root.
    pub(crate) fn request(&self) -> Result<Request> {
        Ok(Request {
            dimensions: Dimensions {
                left: self.left,
                right: self.right,
                keys: self.keys,
            },
            mutations: self.mutations,
            changed: self.changed,
            cycles: self.cycles,
            medium: self.medium,
            root: store::root(&self.root)?,
            directory: store::directory(),
            snapshot: self.snapshot.clone(),
        })
    }
}
