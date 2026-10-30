extern crate alloc;
extern crate std;

use alloc::{string::String, vec::Vec};
use core::{
    ffi::c_void,
    ops,
    pin::Pin,
    task::{Context, Poll},
};

use crate::core_host::{CorePortableHost, map_result};
use polytime::RuntimeWorkModule as RawWorkModule;
use polytime_machine_host::UnsupportedPortableHost;
use wasm_direct_core::{
    dylib::{
        Symbol,
        abi::{GuestFutureLayout, GuestPoll},
        handle::{GuestWorkHandle, GuestWorkHandleExt, TypedGuestWork},
    },
    edma::result::Return,
    error::bail,
    result::Result,
    runtime::WorkHandle,
};

/// Starts one exported unit work inside the calling runtime's work tree.
/// The guest owns its state and I/O. This driver holds the guest mapping
/// until the scheduler has retired every child operation borrowing it.
pub(crate) fn startup(
    module: &crate::PolytimeModule,
    symbol: &Symbol<String>,
) -> Result<()> {
    let work = module.get(symbol)?.instantiate()?.typed()?;
    wasm_direct_core::runtime::spawn_local_work(Startup {
        work,
        symbol: symbol.clone(),
        started: false,
    });
    Ok(())
}

struct Startup {
    work: TypedGuestWork<(), (), crate::PolytimeWork>,
    symbol: Symbol<String>,
    started: bool,
}

impl Future for Startup {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let state = if this.started {
            this.work.poll()
        } else {
            this.started = true;
            // SAFETY: `typed` established the unit parameter layout and
            // this work owns the parameter block for its whole lifetime.
            unsafe { this.work.params().cast::<()>().write(()) };
            this.work.start()
        };
        match state {
            GuestPoll::Pending => Poll::Pending,
            GuestPoll::Ready => {
                // SAFETY: the guest finished and `typed` established this
                // result slot. The work remains owned through retirement.
                let answer = unsafe {
                    (*this.work.ret().cast::<Return<()>>()).take()
                };
                match answer {
                    Ok(()) => wasm_direct_core::tracing::info!(
                        "Guest startup work completed: {}::{}",
                        this.symbol.namespace,
                        this.symbol.name,
                    ),
                    Err(error) => wasm_direct_core::tracing::error!(
                        "Guest startup work failed: {}::{}: {error}",
                        this.symbol.namespace,
                        this.symbol.name,
                    ),
                }
                Poll::Ready(())
            }
            GuestPoll::Trap => {
                wasm_direct_core::tracing::error!(
                    "Guest startup work trapped: {}::{}",
                    this.symbol.namespace,
                    this.symbol.name,
                );
                Poll::Ready(())
            }
        }
    }
}

impl WorkHandle for Startup {}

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

cfg_select! {
    feature = "runtime-interpreter" => {
        /// Creates a new [`JitModule`] from exact loaded bytes.
        ///
        /// Which lane a guest retires on is the combination `polytime` is
        /// named with, so an engine stopped at its lane at build time stops
        /// ahead of here and every module keeps the lane it was built with.
        ///
        /// What the shape passes decide is the one thing about a module a
        /// caller decides, and it is taken here rather than defaulted deeper
        /// down: the module carries the backend every one of its works is
        /// entered through, so a policy that arrived after the decode would
        /// arrive after the body it was about.
        #[inline]
        pub(super) fn load(
            bytes: &[u8],
            shape: ::polytime_backend_jit::analysis::ShapeOptions,
        ) -> Result<JitModule> {
            let module =
                map_result(RawWorkModule::decode_shaped(bytes, shape))?;
            Ok(self::decoded(bytes, module))
        }
    }
    _ => {
        /// Creates a new [`JitModule`] from exact loaded bytes.
        ///
        /// The build with no switch loop shapes every body as the decode
        /// leaves it, so this path takes the bytes alone.
        #[inline]
        pub(super) fn load(bytes: &[u8]) -> Result<JitModule> {
            let module = map_result(RawWorkModule::decode(bytes))?;
            Ok(self::decoded(bytes, module))
        }
    }
}

/// Wraps one decoded module and records what it publishes.
#[inline]
fn decoded(
    bytes: &[u8],
    module: RawWorkModule<UnsupportedPortableHost>,
) -> JitModule {
    ::wasm_direct_core::tracing::debug!(
        "Decoded a Polytime module: {} bytes, works={:?}, imports={:?}",
        bytes.len(),
        super::collect(module.ids()),
        module.imports(),
    );
    JitModule { module }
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
        ::wasm_direct_core::tracing::debug!(
            "Solving a Polytime placement: id={id:#010x}"
        );

        let template = self.template(id)?;

        ::wasm_direct_core::tracing::debug!(
            "Resolved a Polytime work: {id:#010x}"
        );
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
            bail!(InvalidData, "PolyASM work publishes no manifest")
        };
        Ok(s.to_bytes())
    }

    /// Reads the work's published manifest without instantiating it.
    ///
    /// A module publishes one work per offloadable graph unit, so a caller
    /// looking for one of them reads every manifest. The manifest is a
    /// property of the work itself, so the read skips the fixed memory an
    /// instance takes.
    pub(crate) fn manifest<T>(&self) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned,
    {
        match ::serde_json::from_slice(self.manifest_bytes()?) {
            Ok(value) => Ok(value),
            Err(error) => bail!(InvalidData, "invalid manifest: {error}"),
        }
    }

    /// Answers the namespace and the name this work is entered under.
    ///
    /// A work's numeric identity is folded one-way from the two, so the name is
    /// read off one of the records the lifecycle points at: the compiler names
    /// those after the work, and the linker keeps a body's name beside its
    /// bytes. The object writer reads the same name when it publishes a symbol
    /// for a work, so a name asked of a container and the same name asked of
    /// the shared object beside it name one work.
    ///
    /// The manifest holds whatever its guest declared (a route pattern, for
    /// the works a gateway serves), so the name comes from the record alone.
    ///
    /// A work whose record carries no such name, or leaves either half of it
    /// empty, answers `None`: a work no name selects, in a container that
    /// still reads whole.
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
                ::wasm_direct_core::tracing::error!(
                    "Polytime stopped a placement: {error}"
                );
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
        if poll == GuestPoll::Trap
            && let Some(error) = self.0.trap()
        {
            ::wasm_direct_core::tracing::error!(
                "Polytime trapped a guest work: {error}"
            );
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
