#![no_std]

extern crate alloc;
extern crate std;

mod work;

pub use self::work::{
    PolytimeWork, PolytimeWorkInstance, PolytimeWorkModule,
    PolytimeWorkTemplate,
};

#[cfg(feature = "clap")]
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use std::{fs, path::Path};

use polytime_runtime::{Limits, Workload};
use wasm_direct_core::{default::TryDefault, result::Result};

/// A global Polytime work engine builder.
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct PolytimeEngineBuilder {
    /// Polytime guest call-depth ceiling.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-call-depth",
            env = "POLYTIME_CALL_DEPTH",
            default_value_t = Self::default_call_depth(),
        )
    )]
    call_depth: u32,

    /// Polytime guest instruction ceiling for one invocation.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-fuel",
            env = "POLYTIME_FUEL",
            default_value_t = Self::default_fuel(),
        )
    )]
    fuel: u64,

    /// Polytime repeated-query count every placement is solved for.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-queries",
            env = "POLYTIME_QUERIES",
            default_value_t = Self::default_queries(),
        )
    )]
    queries: u64,
}

impl PolytimeEngineBuilder {
    #[inline]
    fn default_call_depth() -> u32 {
        Limits::default().call_depth
    }

    #[inline]
    fn default_fuel() -> u64 {
        Limits::default().fuel
    }

    #[inline]
    const fn default_queries() -> u64 {
        1
    }
}

impl Default for PolytimeEngineBuilder {
    #[inline]
    fn default() -> Self {
        Self {
            call_depth: Self::default_call_depth(),
            fuel: Self::default_fuel(),
            queries: Self::default_queries(),
        }
    }
}

impl PolytimeEngineBuilder {
    /// Creates a new [`PolytimeEngine`].
    pub fn build(&self) -> Result<PolytimeEngine> {
        let &Self {
            call_depth,
            fuel,
            queries,
        } = self;
        Ok(PolytimeEngine {
            limits: Limits { call_depth, fuel },
            workload: Workload::queries(queries),
        })
    }
}

/// A global Polytime work engine.
///
/// Polytime owns its own placement, compilation and execution, so the engine
/// carries only the deterministic envelope every guest invocation is held to.
/// Nothing here binds a guest to the host's asynchronous runtime.
#[derive(Copy, Clone, Debug)]
pub struct PolytimeEngine {
    limits: Limits,
    workload: Workload,
}

impl TryDefault for PolytimeEngine {
    #[inline]
    fn try_default() -> Result<Self> {
        PolytimeEngineBuilder::default().build()
    }
}

impl PolytimeEngine {
    /// Returns the repeated-query workload every placement is solved for.
    #[inline]
    pub const fn workload(&self) -> Workload {
        self.workload
    }

    /// Creates a new [`PolytimeWorkModule`] with given file.
    pub fn load(
        &self,
        filename: impl AsRef<Path> + fmt::Debug,
    ) -> Result<PolytimeWorkModule> {
        let bytes = fs::read(filename)?;
        self.load_bytes(&bytes)
    }

    /// Creates a new [`PolytimeWorkModule`] from exact loaded bytes.
    pub fn load_bytes(&self, bytes: &[u8]) -> Result<PolytimeWorkModule> {
        self::work::load(*self, self.limits, bytes)
    }
}

/// Returns every execution-authoritative numeric work identity.
///
/// PolyASM deleted `export` and `import`, so a work carries neither a
/// namespace nor a name: the artifact addresses its table by number alone.
#[inline]
pub(crate) fn collect(ids: impl Iterator<Item = u32>) -> Vec<u32> {
    ids.collect()
}
