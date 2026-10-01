extern crate alloc;
extern crate std;

use alloc::vec::Vec;
use core::{ffi::c_void, ops};

use crate::core_host::{CorePortableHost, map_result};
use polytime::RuntimeWorkModule as RawWorkModule;
use polytime_machine_host::UnsupportedPortableHost;
use wasm_direct_core::{
    dylib::{
        abi::{GuestFutureLayout, GuestPoll},
        handle::GuestWorkHandle,
    },
    result::Result,
};

/// The fail-closed numeric host provider bound to one fixed-memory work.
///
/// Polytime carries its own runtime, so a guest reaches the core ABI only
/// through the link stage: this provider installs no host scheduler.
type WorkHost = CorePortableHost<super::LinkedCoreAbi>;

/// One decoded container, as the in-process lane holds it.
///
/// Placement is priced against one environment this module owns, so a lane
/// priced here stays priced for every later work rather than being solved
/// again from an unmeasured default.
///
/// Held behind [`crate::PolytimeModule`], which is the one type a host names.
/// A caller that reached this directly would be naming one of the two lanes
/// and would have to write the other one out beside it.
#[derive(Clone)]
pub(crate) struct JitModule {
    module: RawWorkModule<UnsupportedPortableHost>,
}

/// Creates a new [`JitModule`] from exact loaded bytes.
///
/// Which lane a guest retires on is the combination `polytime` is
/// named with, so an engine that is refused its lane at build time never
/// reaches here and nothing is re-selected per module.
///
/// What the shape passes decide is the one thing about a module a caller does
/// decide, and it is taken here rather than defaulted deeper down: the module
/// carries the backend every one of its works is entered through, so a policy
/// that arrived after the decode would arrive after the body it was about.
#[cfg(feature = "runtime-interpreter")]
#[inline]
pub(super) fn load(
    bytes: &[u8],
    shape: ::polytime_backend_jit::analysis::ShapeOptions,
) -> Result<JitModule> {
    let module = map_result(RawWorkModule::decode_shaped(bytes, shape))?;

    #[cfg(feature = "tracing")]
    ::tracing::debug!(
        "Decoded a Polytime module: {} bytes, works={:?}, imports={:?}",
        bytes.len(),
        super::collect(module.ids()),
        module.imports(),
    );
    Ok(JitModule { module })
}

/// Creates a new [`JitModule`] from exact loaded bytes.
///
/// The build with no switch loop, which shapes no body on this path: what a
/// pass would decide is decided by nothing here, so nothing is taken.
#[cfg(not(feature = "runtime-interpreter"))]
#[inline]
pub(super) fn load(bytes: &[u8]) -> Result<JitModule> {
    let module = map_result(RawWorkModule::decode(bytes))?;

    #[cfg(feature = "tracing")]
    ::tracing::debug!(
        "Decoded a Polytime module: {} bytes, works={:?}, imports={:?}",
        bytes.len(),
        super::collect(module.ids()),
        module.imports(),
    );
    Ok(JitModule { module })
}

impl JitModule {
    /// Returns every execution-authoritative numeric work identity.
    ///
    /// PolyASM deleted `export` and `import`, so a work carries neither a
    /// namespace nor a name: the artifact addresses its table by number.
    #[inline]
    pub(crate) fn ids(&self) -> Vec<u32> {
        super::collect(self.module.ids())
    }

    /// Solves one placement and installs the link-stage host on it.
    fn template(
        &self,
        id: u32,
    ) -> Result<::polytime::RuntimeWorkTemplate<WorkHost>> {
        let module = map_result(self.module.clone().with_host(
            CorePortableHost::with_abi(super::LinkedCoreAbi::new())?,
        ))?;
        map_result(module.get(id))
    }

    /// Creates a new [`JitTemplate`] with its own host provider.
    #[inline]
    pub(crate) fn get(&self, id: u32) -> Result<JitTemplate> {
        #[cfg(feature = "tracing")]
        ::tracing::debug!("Solving a Polytime placement: id={id:#010x}");

        let template = self.template(id)?;

        #[cfg(feature = "tracing")]
        ::tracing::debug!("Resolved a Polytime work: {id:#010x}");
        Ok(JitTemplate { template })
    }
}

/// One work of a decoded container, on the in-process lane.
pub(crate) struct JitTemplate {
    template: ::polytime::RuntimeWorkTemplate<WorkHost>,
}

impl JitTemplate {
    /// Reads the declaration carried by this work before a guest memory is
    /// reserved. The AOT lane retains these bytes beside its native symbol.
    pub(crate) fn manifest_bytes(&self) -> Result<&[u8]> {
        let Some(s) = self.template.manifest_str() else {
            refuse!(InvalidData, "PolyASM work publishes no manifest")
        };
        Ok(s.to_bytes())
    }

    /// Reads the work's published manifest without instantiating it.
    ///
    /// A module publishes one work per offloadable graph unit, so a caller
    /// looking for one of them has to read every manifest. Allocating a fixed
    /// memory for each candidate only to discard it is a cost the reader does
    /// not owe, and the manifest is a property of the work, not of a work
    /// instance.
    pub(crate) fn manifest<T>(&self) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned,
    {
        match ::serde_json::from_slice(self.manifest_bytes()?) {
            Ok(value) => Ok(value),
            Err(error) => refuse!(InvalidData, "invalid manifest: {error}"),
        }
    }

    /// Answers the namespace and the name this work is entered under.
    ///
    /// A work's numeric identity is a hash of the two and cannot be read back,
    /// so the name is read off one of the records the lifecycle points at: the
    /// compiler names those after the work, and the linker keeps a body's name
    /// beside its bytes. It is the same reading the object writer does when it
    /// publishes a symbol for a work, which is what makes a name asked of a
    /// container and the same name asked of the shared object beside it name
    /// one work and not two.
    ///
    /// The manifest is not read here and cannot be. A work publishes there
    /// whatever its guest declared — a route pattern, for the works a gateway
    /// serves — and a declaration is not a symbol.
    ///
    /// A work whose record carries no such name, or leaves either half of it
    /// empty, answers nothing. That is a work no name selects rather than a
    /// container that cannot be read: a module publishes one work per
    /// offloadable graph unit and a caller asking for a name is asking which
    /// of them, not whether all of them are named.
    #[must_use]
    pub(crate) fn named(
        &self,
    ) -> Option<(alloc::string::String, alloc::string::String)> {
        let role = ::polyasm_format::work::Role::Start;
        let record = self.template.record_name(role)?;
        let (namespace, name) = crate::symbol::work_label(record, role)?;
        Some((
            alloc::string::String::from(namespace),
            alloc::string::String::from(name),
        ))
    }

    /// Creates one work over a newly allocated, permanently fixed memory.
    #[inline]
    pub(crate) fn instantiate(&self) -> Result<JitWork> {
        match self.template.instantiate() {
            Ok(work) => Ok(JitWork(work)),
            Err(error) => {
                #[cfg(feature = "tracing")]
                ::tracing::error!("Polytime refused a placement: {error}");
                map_result(Err(error))
            }
        }
    }
}

/// One running work of a decoded container, on the in-process lane.
///
/// The generic guest bridge reports only a category, so a trap would reach a
/// caller as a bare panic. This wrapper is where the exact PolyASM failure,
/// with its function and instruction, is published before that happens.
pub(crate) struct JitWork(::polytime::RuntimeWork<WorkHost>);

impl ops::Deref for JitWork {
    type Target = ::polytime::RuntimeWork<WorkHost>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ops::DerefMut for JitWork {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl JitWork {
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

/// The two entries stay out of line and off the straight path.
///
/// [`crate::PolytimeWork`] answers both lanes through one match. A record
/// invocation inlined into that match brings its frame, its callee-saved
/// registers and its branch layout into every entry of the image lane, whose
/// own entry is a handful of instructions. Behind one cold call, the image
/// arm falls straight through to the entry the native lane makes, and this
/// lane pays one jump in front of a whole record invocation.
impl GuestWorkHandle for JitWork {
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

    #[cold]
    #[inline(never)]
    fn start(&mut self) -> GuestPoll {
        let poll = self.0.start();
        self.report(poll)
    }

    #[cold]
    #[inline(never)]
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
