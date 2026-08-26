#![no_std]

extern crate alloc;
extern crate std;

mod abi;
mod work;

pub use self::abi::LinkedCoreAbi;
pub use self::work::{
    PolytimeWork, PolytimeWorkInstance, PolytimeWorkModule,
    PolytimeWorkTemplate,
};

#[cfg(feature = "clap")]
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use std::{fs, path::Path};

use polytime_host::map_result;
use polytime_runtime::{Limits, PortableLane, WorkDemand, Workload};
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
    ///
    /// The default leaves the ceiling unreachable, exactly as the Wasmtime
    /// engine leaves `consume_fuel` off: a ceiling low enough to be reached
    /// would be a cost this engine pays and the one it is compared against
    /// does not.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-fuel",
            env = "POLYTIME_FUEL",
            default_value_t = Self::default_fuel(),
        )
    )]
    fuel: u64,

    /// Polytime guest heap-allocation call ceiling for one query.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-heap-alloc-calls",
            env = "POLYTIME_HEAP_ALLOC_CALLS",
            default_value_t = Self::default_heap_alloc_calls(),
        )
    )]
    heap_alloc_calls: u64,

    /// Polytime guest heap-deallocation call ceiling for one query.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-heap-dealloc-calls",
            env = "POLYTIME_HEAP_DEALLOC_CALLS",
            default_value_t = Self::default_heap_dealloc_calls(),
        )
    )]
    heap_dealloc_calls: u64,

    /// Whether a guest may retire its instructions on the switch loop.
    ///
    /// A run that quietly drops from the Cranelift lane to the interpreter
    /// reports interpreted time under the compiled lane's name, so the lane is
    /// declared rather than discovered. Turning this off refuses the
    /// interpreter outright: a guest the compiled lane cannot take fails with
    /// `LaneUnavailable` instead of being answered by the other lane. The
    /// `interpreter` cargo feature decides whether the switch loop's machine
    /// code exists at all; this decides whether a build that has it may use
    /// it.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-interpreter",
            env = "POLYTIME_INTERPRETER",
            default_value_t = Self::default_interpreter(),
        )
    )]
    interpreter: bool,

    /// Polytime guest Poll-role service ceiling for one query.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-poll-calls",
            env = "POLYTIME_POLL_CALLS",
            default_value_t = Self::default_poll_calls(),
        )
    )]
    poll_calls: u64,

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

    /// Whether a lane must show region telemetry before it may be placed on.
    ///
    /// Wasmtime demands no telemetry before it compiles, so leaving this on by
    /// default makes the two engines answer different questions: one is asked
    /// to prove a lane was measured, the other is not. The default is
    /// therefore off, and a caller who wants the telemetry-gated placement
    /// asks for it.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-region-telemetry",
            env = "POLYTIME_REGION_TELEMETRY",
            default_value_t = Self::default_region_telemetry(),
        )
    )]
    region_telemetry: bool,
}

impl PolytimeEngineBuilder {
    /// The auditable authority every enforced demand bound is declared under.
    ///
    /// A guest reaches the host through `wasm-direct-core`, whose service work
    /// is bounded per query rather than by request bytes, so the bound is a
    /// fixed service budget rather than an affine byte equation.
    const EQUATION_NAME: &'static str = "wasm-direct-service-budget";

    /// The generation of [`Self::EQUATION_NAME`] this build enforces.
    const EQUATION_VERSION: u32 = 1;

    /// The call-depth ceiling one guest invocation is held to.
    ///
    /// Wasmtime bounds a guest by its native stack rather than by a counted
    /// depth, and the runtime default of 64 traps every ePipe guest measured
    /// here with `CallDepthExceeded`. This ceiling is therefore raised until
    /// it is unreachable for a real guest, while still bounding the host
    /// stack the portable machine recurses on.
    #[inline]
    const fn default_call_depth() -> u32 {
        1 << 10
    }

    #[inline]
    const fn default_fuel() -> u64 {
        u64::MAX
    }

    /// The sentinel that leaves one enforced demand ceiling unreachable.
    ///
    /// Wasmtime counts neither heap calls nor polls, so a reachable ceiling
    /// is a cost this engine pays and the one it is placed beside does not.
    /// The enforced limit is the ceiling multiplied by the declared query
    /// count, so `build` spreads this sentinel over that count rather than
    /// overflowing it.
    const UNBOUNDED: u64 = u64::MAX;

    #[inline]
    const fn default_heap_alloc_calls() -> u64 {
        Self::UNBOUNDED
    }

    #[inline]
    const fn default_heap_dealloc_calls() -> u64 {
        Self::UNBOUNDED
    }

    #[inline]
    const fn default_poll_calls() -> u64 {
        Self::UNBOUNDED
    }

    /// Returns one enforced ceiling that the declared queries cannot overflow.
    #[inline]
    const fn spread(calls: u64, queries: u64) -> u64 {
        if calls == Self::UNBOUNDED && queries != 0 {
            u64::MAX / queries
        } else {
            calls
        }
    }

    /// Whether the switch loop is offered when this build compiled it.
    ///
    /// A build without the `interpreter` feature has no switch loop to offer,
    /// so the default follows the build rather than contradicting it.
    #[inline]
    const fn default_interpreter() -> bool {
        cfg!(feature = "interpreter")
    }

    #[inline]
    const fn default_queries() -> u64 {
        1
    }

    /// Whether placement withholds a lane that has shown no region telemetry.
    #[inline]
    const fn default_region_telemetry() -> bool {
        false
    }
}

impl Default for PolytimeEngineBuilder {
    #[inline]
    fn default() -> Self {
        Self {
            call_depth: Self::default_call_depth(),
            fuel: Self::default_fuel(),
            heap_alloc_calls: Self::default_heap_alloc_calls(),
            heap_dealloc_calls: Self::default_heap_dealloc_calls(),
            interpreter: Self::default_interpreter(),
            poll_calls: Self::default_poll_calls(),
            queries: Self::default_queries(),
            region_telemetry: Self::default_region_telemetry(),
        }
    }
}

impl PolytimeEngineBuilder {
    /// Creates a new [`PolytimeEngine`].
    pub fn build(&self) -> Result<PolytimeEngine> {
        let &Self {
            call_depth,
            fuel,
            heap_alloc_calls,
            heap_dealloc_calls,
            interpreter,
            poll_calls,
            queries,
            region_telemetry,
        } = self;
        // A lane this build never compiled cannot be offered, and answering
        // the request on the other lane is exactly the substitution these
        // knobs exist to prevent.
        let lane = if interpreter {
            PortableLane::Interpreter
        } else {
            PortableLane::Native
        };
        map_result(lane.compiled())?;
        Ok(PolytimeEngine {
            demand: WorkDemand::service_budget(
                Self::EQUATION_NAME,
                Self::EQUATION_VERSION,
                Self::spread(poll_calls, queries),
                Self::spread(heap_alloc_calls, queries),
                Self::spread(heap_dealloc_calls, queries),
            ),
            lane,
            // `consume_fuel` is off here exactly as it is off on the engine
            // this one is placed beside, and it is said once, as a flag. The
            // sentinel is only how this engine spells "off" on its own
            // command line: nothing below it re-derives the answer from the
            // number, because a domain call hands its callee the remaining
            // budget and that is never the sentinel it started at.
            limits: Limits {
                call_depth,
                fuel,
                metered: fuel != Self::default_fuel(),
            },
            region_telemetry,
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
    demand: WorkDemand,
    lane: PortableLane,
    limits: Limits,
    region_telemetry: bool,
    workload: Workload,
}

impl TryDefault for PolytimeEngine {
    #[inline]
    fn try_default() -> Result<Self> {
        PolytimeEngineBuilder::default().build()
    }
}

impl PolytimeEngine {
    /// Returns the enforced per-query demand bound every work is held to.
    #[inline]
    pub const fn demand(&self) -> WorkDemand {
        self.demand
    }

    /// Returns the lane every guest of this engine retires its work on.
    #[inline]
    pub const fn lane(&self) -> PortableLane {
        self.lane
    }

    /// Returns whether placement withholds a lane with no region telemetry.
    #[inline]
    pub const fn region_telemetry(&self) -> bool {
        self.region_telemetry
    }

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
