extern crate alloc;
extern crate std;

use alloc::vec::Vec;
use core::{ffi::c_void, ops};

use polytime_host::{CorePortableHost, map_result};
use polytime_runtime::{
    LaneMeasurements, Limits, PlacementEnvironment,
    PolytimeWorkModule as RawWorkModule, UnsupportedPortableHost,
    publish_lane_measurements,
};
use wasm_direct_core::{
    dylib::{
        abi::{GuestFutureLayout, GuestPoll},
        handle::GuestWorkHandle,
    },
    error::bail,
    result::Result,
};

/// The fail-closed numeric host provider bound to one fixed-memory work.
///
/// Polytime carries its own runtime, so a guest reaches the core ABI only
/// through the link stage: this provider installs no host scheduler.
type WorkHost = CorePortableHost<super::LinkedCoreAbi>;

/// A global Polytime work module.
///
/// Placement is priced against one environment this module owns, so a lane
/// measured by [`PolytimeWorkModule::measure`] stays priced for every later
/// work rather than being solved again from an unmeasured default.
#[derive(Clone)]
pub struct PolytimeWorkModule {
    engine: super::PolytimeEngine,
    environment: PlacementEnvironment,
    module: RawWorkModule<UnsupportedPortableHost>,
}

/// Creates a new [`PolytimeWorkModule`] from exact loaded bytes.
#[inline]
pub(super) fn load(
    engine: super::PolytimeEngine,
    limits: Limits,
    bytes: &[u8],
) -> Result<PolytimeWorkModule> {
    let module = map_result(RawWorkModule::decode(bytes))?
        .with_limits(limits)
        .with_region_telemetry(engine.region_telemetry());
    let module = map_result(module.with_lane(engine.lane()))?;
    let environment = map_result(
        ::polytime_runtime::local_host_bound_environment(engine.workload()),
    )?;

    #[cfg(feature = "tracing")]
    ::tracing::debug!(
        "Decoded a Polytime module: {} bytes, works={:?}, imports={:?}",
        bytes.len(),
        super::collect(module.ids()),
        module.imports(),
    );
    Ok(PolytimeWorkModule {
        engine,
        environment,
        module,
    })
}

impl PolytimeWorkModule {
    /// Returns every execution-authoritative numeric work identity.
    ///
    /// PolyASM deleted `export` and `import`, so a work carries neither a
    /// namespace nor a name: the artifact addresses its table by number.
    #[inline]
    pub fn ids(&self) -> Vec<u32> {
        super::collect(self.module.ids())
    }

    /// Creates a disposable work whose one query prices every lane.
    ///
    /// An unmeasured environment leaves every region on its reference-only
    /// internal-Wasm candidate, so a guest that is never measured never
    /// reaches the Cranelift-compiled lane at all. The caller drives exactly
    /// one complete query on this work, hands the epoch it returns to
    /// [`PolytimeWorkModule::publish`], and discards it.
    pub fn measure(&self, id: u32) -> Result<PolytimeWork> {
        #[cfg(feature = "tracing")]
        ::tracing::debug!("Measuring the Polytime lanes: id={id:#010x}");

        let template = self.template(id)?;
        let work = map_result(template.instantiate_for_lane_measurement(
            self.engine.workload(),
            self.engine.demand(),
            self::elapsed,
        ))?;
        Ok(PolytimeWork(work))
    }

    /// Publishes one measured lane epoch into this module's environment.
    ///
    /// Every later placement is solved against real elapsed times rather than
    /// the unmeasured default, so a region only leaves the internal-Wasm
    /// candidate on a lane this host actually ran.
    pub fn publish(&mut self, measured: &LaneMeasurements) -> Result<()> {
        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            "Publishing a Polytime lane epoch: measured={} unavailable={}",
            measured.measurements.len(),
            measured.unavailable.len(),
        );

        map_result(publish_lane_measurements(&mut self.environment, measured))
    }

    /// Solves one placement and installs the link-stage host on it.
    fn template(
        &self,
        id: u32,
    ) -> Result<::polytime_runtime::PolytimeWorkTemplate<WorkHost>> {
        let module = map_result(
            self.module
                .clone()
                .with_placement_environment(self.environment.clone())
                .with_host(CorePortableHost::with_abi(
                    super::LinkedCoreAbi::new(),
                )?),
        )?;
        map_result(module.get(id))
    }

    /// Creates a new [`PolytimeWorkTemplate`] with its own host provider.
    pub fn get(&self, id: u32) -> Result<PolytimeWorkTemplate> {
        #[cfg(feature = "tracing")]
        ::tracing::debug!("Solving a Polytime placement: id={id:#010x}");

        let template = self.template(id)?;

        #[cfg(feature = "tracing")]
        ::tracing::debug!("Resolved a Polytime work: {id:#010x}");
        Ok(PolytimeWorkTemplate {
            engine: self.engine,
            template,
        })
    }
}

/// A reusable Polytime guest-work template.
pub struct PolytimeWorkTemplate {
    engine: super::PolytimeEngine,
    template: ::polytime_runtime::PolytimeWorkTemplate<WorkHost>,
}

impl PolytimeWorkTemplate {
    /// Reads the work's published manifest without instantiating it.
    ///
    /// A module publishes one work per offloadable graph unit, so a caller
    /// looking for one of them has to read every manifest. Allocating a fixed
    /// memory for each candidate only to discard it is a cost the reader does
    /// not owe, and the manifest is a property of the work, not of a work
    /// instance.
    pub fn manifest<T>(&self) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned,
    {
        let Some(s) = self.template.manifest_str() else {
            bail!(InvalidData, "PolyASM work publishes no manifest")
        };
        match ::serde_json::from_slice(s.to_bytes()) {
            Ok(value) => Ok(value),
            Err(error) => bail!(InvalidData, "invalid manifest: {error}"),
        }
    }

    /// Creates one work over a newly allocated, permanently fixed memory.
    #[inline]
    pub fn instantiate(&self) -> Result<PolytimeWork> {
        let demand = self.engine.demand();
        let workload = self.engine.workload();

        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            "Instantiating a Polytime work: queries={}",
            workload.queries,
        );

        let work = match self
            .template
            .instantiate_with_workload_and_demand(workload, demand)
        {
            Ok(work) => work,
            Err(error) => {
                #[cfg(feature = "tracing")]
                ::tracing::debug!("Polytime refused an instantiation: {error}");
                return map_result(Err(error));
            }
        };

        #[cfg(feature = "tracing")]
        {
            let prepared =
                work.region_preparations().iter().filter(|r| r.ready).count();
            ::tracing::debug!(
                "Instantiated a Polytime work: hybrid={} regions={} \
                 offloaded={prepared}",
                work.is_hybrid(),
                work.region_preparations().len(),
            );
            for record in work.candidate_availability() {
                ::tracing::debug!(
                    "Polytime priced a candidate: function={} block={} \
                     target={:?} lane={:?} available={} reason={:?}",
                    record.function,
                    record.block,
                    record.activation.target,
                    record.activation.lane,
                    record.available,
                    record.reason,
                );
            }
            for region in work.region_preparations() {
                ::tracing::debug!(
                    "Polytime placed a region: function={} block={} \
                     target={:?} ready={} visits={}",
                    region.function,
                    region.block,
                    region.target,
                    region.ready,
                    region.visits,
                );
            }
        }
        Ok(PolytimeWork(work))
    }
}

/// Returns monotonic nanoseconds for one lane measurement.
///
/// A measurement times real lane execution, so the reading must never move
/// backwards: this is the process-monotonic clock, never a wall clock.
fn elapsed() -> ::polytime_runtime::Result<u64> {
    use std::time::Instant;

    static ORIGIN: ::std::sync::LazyLock<Instant> =
        ::std::sync::LazyLock::new(Instant::now);

    u64::try_from(ORIGIN.elapsed().as_nanos()).map_err(|_| {
        ::polytime_runtime::Error::new(
            ::polytime_runtime::ErrorKind::NumericOverflow,
            u32::MAX,
            u32::MAX,
        )
    })
}

/// A running Polytime guest work.
///
/// The generic guest bridge reports only a category, so a trap would reach a
/// caller as a bare panic. This wrapper is where the exact PolyASM failure,
/// with its function and instruction, is published before that happens.
pub struct PolytimeWork(::polytime_runtime::PolytimeWork<WorkHost>);

impl ops::Deref for PolytimeWork {
    type Target = ::polytime_runtime::PolytimeWork<WorkHost>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ops::DerefMut for PolytimeWork {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl PolytimeWork {
    /// Reports the exact failure behind a trapped poll, then forwards it.
    #[inline]
    fn report(&self, poll: GuestPoll) -> GuestPoll {
        #[cfg(feature = "tracing")]
        if poll == GuestPoll::Trap
            && let Some(error) = self.0.trap()
        {
            ::tracing::error!("Polytime trapped a guest work: {error}");
        }
        poll
    }
}

impl GuestWorkHandle for PolytimeWork {
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        self.0.layout()
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        self.0.params()
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        self.0.ret()
    }

    #[inline]
    fn start(&mut self) -> GuestPoll {
        let poll = self.0.start();
        self.report(poll)
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        let poll = self.0.poll();
        self.report(poll)
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        self.0.manifest_ptr()
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        self.0.manifest_len()
    }
}

/// One instantiated Polytime guest work.
pub type PolytimeWorkInstance = PolytimeWork;
