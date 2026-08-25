extern crate alloc;

use alloc::vec::Vec;

use polytime_host::{CorePortableHost, map_result};
use polytime_runtime::{
    Limits, PolytimeWorkModule as RawWorkModule, UnsupportedPortableHost,
    Workload,
};
use wasm_direct_core::result::Result;

/// The fail-closed numeric host provider bound to one fixed-memory work.
///
/// Polytime carries its own runtime, so a guest reaches the core ABI only
/// through the link stage: this provider installs no host scheduler.
type WorkHost = CorePortableHost;

/// A global Polytime work module.
#[derive(Clone)]
pub struct PolytimeWorkModule {
    engine: super::PolytimeEngine,
    module: RawWorkModule<UnsupportedPortableHost>,
}

/// Creates a new [`PolytimeWorkModule`] from exact loaded bytes.
#[inline]
pub(super) fn load(
    engine: super::PolytimeEngine,
    limits: Limits,
    bytes: &[u8],
) -> Result<PolytimeWorkModule> {
    let module = map_result(RawWorkModule::decode(bytes))?.with_limits(limits);
    Ok(PolytimeWorkModule { engine, module })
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

    /// Creates a new [`PolytimeWorkTemplate`] with its own host provider.
    pub fn get(&self, id: u32) -> Result<PolytimeWorkTemplate> {
        let environment =
            map_result(::polytime_runtime::local_host_bound_environment(
                self.engine.workload(),
            ))?;
        let module = map_result(
            self.module
                .clone()
                .with_placement_environment(environment)
                .with_host(CorePortableHost::new()?),
        )?;
        let template = map_result(module.get(id))?;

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
    /// Creates one work over a newly allocated, permanently fixed memory.
    #[inline]
    pub fn instantiate(&self) -> Result<PolytimeWork> {
        let workload = self.engine.workload();

        #[cfg(feature = "tracing-debug")]
        ::tracing::trace!(
            "Instantiating a Polytime work: queries={}",
            workload.queries,
        );

        map_result(self.template.instantiate_with_workload(workload))
    }
}

/// A running Polytime guest work.
pub type PolytimeWork = ::polytime_runtime::PolytimeWork<WorkHost>;

/// One instantiated Polytime guest work.
pub type PolytimeWorkInstance = PolytimeWork;
