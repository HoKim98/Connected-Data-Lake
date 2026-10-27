//! One program, one chosen combination of components, and every polytime
//! component crate redistributed in one place.
//!
//! A program runs `source -> Frontend -> Plugin -> Backend -> Machine`, and a
//! placement decides which record goes to which machine. Each boundary is one
//! `polytime-core` trait, and each component crate implements its own:
//! `polytime-frontend-*` implement [`::polytime_core::frontend::Frontend`],
//! `polytime-plugin-*` implement [`::polytime_core::plugin::Plugin`],
//! `polytime-backend-*` implement [`::polytime_core::backend::Backend`],
//! `polylogy-graph` implements [`::polytime_core::placement::Placement`], and
//! `polytime-machine-*` implement [`::polytime_core::machine::Machine`] or
//! [`::polytime_core::environment::Environment`]. [`Runtime`] is the
//! combination of those components, written as types.
//!
//! # Redistribution
//!
//! Every component crate is an optional dependency behind a feature named
//! after its role, and the crate is re-exported as a module of the same name,
//! so a consumer names one dependency and reaches every component through it:
//!
//! | Feature | Module | Crate | Boundary |
//! |---|---|---|---|
//! | (always) | [`core`] | `polytime-core` | the traits, their shared types and the `()` identities |
//! | `frontend-c` | `frontend_c` | `polytime-frontend-c` | `Frontend` for C and C++ |
//! | `frontend-cranelift` | `frontend_cranelift` | `polytime-frontend-cranelift` (`polysrc`) | `Frontend` for polysrc |
//! | `frontend-llvm` | `frontend_llvm` | `polytime-frontend-llvm` | `Frontend` for LLVM IR |
//! | `frontend-polyasm` | `frontend_polyasm` | `polytime-frontend-polyasm` | `Frontend` for `.poly` |
//! | `plugin-admission` | `plugin_admission` | `polytime-plugin-admission` | `Plugin` |
//! | `plugin-bounds` | `plugin_bounds` | `polytime-plugin-bounds` | `Plugin` |
//! | `plugin-cost` | `plugin_cost` | `polytime-plugin-cost` | `Plugin` |
//! | `plugin-fuel` | `plugin_fuel` | `polytime-plugin-fuel` | `Plugin` |
//! | `plugin-loops` | `plugin_loops` | `polytime-plugin-loops` | `Plugin` |
//! | `placement` | `placement` | `polylogy-graph` | `Placement` |
//! | `backend-aot` | `backend_aot` | `polytime-backend-aot` | `Backend` |
//! | `backend-interpret` | `backend_interpret` | `polytime-backend-interpret` | `Backend` |
//! | `backend-jit` | `backend_jit` | `polytime-backend-jit` | `Backend` |
//! | `machine-device` | `machine_device` | `polytime-machine-device` | `Environment` |
//! | `machine-dpu` | `machine_dpu` | `polytime-machine-dpu` | `Machine` |
//! | `machine-ebpf` | `machine_ebpf` | `polytime-machine-ebpf` | `Machine` |
//! | `machine-gpu` | `machine_gpu` | `polytime-machine-gpu` | `Machine` |
//! | `machine-host` | `machine_host` | `polytime-machine-host` | `Machine`, `Environment` |
//! | `machine-linux` | `machine_linux` | `polytime-machine-linux` | `Environment` |
//! | `machine-npu` | `machine_npu`, `rngd` | `polytime-machine-npu` | `Machine`, and the card a deployment opens |
//! | `machine-polyasm` | `machine_polyasm` | `polytime-machine-polyasm` | `Machine` |
//! | `machine-qemu` | `machine_qemu` | `polytime-machine-qemu` | `Environment` |
//! | `machine-shader` | `machine_shader` | `polytime-machine-shader` | `Machine` |
//! | `machine-shader-engine` | `machine_shader` | `polytime-machine-shader` (`engine`) | `Machine` and its wgpu engine |
//! | `machine-ubpf` | `machine_ubpf` | `polytime-machine-ubpf` | `Machine` |
//! | `machine-verilog` | `machine_verilog` | `polytime-machine-verilog` | `Machine` |
//! | `machine-wasm` | `machine_wasm` | `polytime-machine-wasm` | `Machine` |
//!
//! Three lane features name the lanes a host runs: `runtime-interpreter`
//! steps a record where it stands (the interpret backend over the host
//! machine's stepped environment, guarded by the admission plugin),
//! `runtime-jit` compiles every record ahead of time (the ahead-of-time
//! backend), and `runtime-portable` opens a `.poly` that publishes works on the
//! host (the host machine, the PolyASM frontend and the placement crate).
//!
//! # A combination is a type
//!
//! `Runtime<F, G, B, L>` names a frontend, a plugin, a backend and a
//! placement, in the order the pipeline runs. `()` implements every boundary
//! as the identity and every type parameter defaults to `()`, so
//! `Runtime::default()` is the baseline that moves and checks nothing, the
//! measurement every other combination is held against. [`Runtime::new`]
//! names a whole combination at once, and [`Runtime::with_frontend`] and its
//! three siblings answer a `Runtime` of a new type, so the compiler checks
//! that the four components fit together.
//!
//! # The machine arrives at the call
//!
//! A machine borrows the buffers it emits into, so it arrives at the call:
//! [`Runtime::reach`] and [`Runtime::run`] take one machine, and
//! [`Runtime::compile`] takes the backend's `Machines` tuple, which the
//! backend directs record by record under this runtime's placement.
//!
//! # A machine names the plugins it stands on
//!
//! [`::polytime_core::capability::Capabilities::requires`] names the plugin
//! roles a machine's emission depends on. Every call that meets a machine
//! checks those roles against [`::polytime_core::plugin::Guard::names`] of the
//! runtime's plugin once, and a role the chain lacks stops the call with that
//! role named.
//!
//! # The stepping lane
//!
//! [`RuntimeWorkModule`] runs a `.poly` that publishes works on the host. The
//! PolyASM frontend reads the image, `polylogy_graph::placement::Stepping`
//! decides which records the lane runs and the admission plugin denies the
//! rest at entry, the interpret backend prepares the
//! program once per module through [`Runtime::compile`], and every record is
//! entered through [`Runtime::reach`] over the host machine's stepped
//! environment.
//!
//! # The warm-up
//!
//! A machine that lowers a record whole reads the calls the record takes.
//! `warming` answers the observer factory a process names through `observe`
//! before `warm_up` steps every work of a container once on the stepping
//! lane: each entry into a record the placement leaves to that machine
//! reaches it through [`::polytime_core::machine::Machine::warmed`], and a
//! [`Runtime::compile`] that follows lowers those records from the entries
//! they took. With `machine-npu`, `rngd::open` opens the RNGD card's machine
//! from what a deployment states about it.

#![feature(macro_attr)]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod consts;
mod global;
#[cfg(all(feature = "machine-npu", feature = "std"))]
pub mod rngd;
#[cfg(all(feature = "runtime-interpreter", feature = "std"))]
mod warm;

#[cfg(feature = "placement")]
pub use ::polylogy_graph as placement;
#[cfg(feature = "backend-aot")]
pub use ::polytime_backend_aot as backend_aot;
#[cfg(feature = "backend-interpret")]
pub use ::polytime_backend_interpret as backend_interpret;
#[cfg(feature = "backend-jit")]
pub use ::polytime_backend_jit as backend_jit;
pub use ::polytime_core as core;
#[cfg(feature = "frontend-c")]
pub use ::polytime_frontend_c as frontend_c;
#[cfg(feature = "frontend-cranelift")]
pub use ::polytime_frontend_cranelift as frontend_cranelift;
#[cfg(feature = "frontend-llvm")]
pub use ::polytime_frontend_llvm as frontend_llvm;
#[cfg(feature = "frontend-polyasm")]
pub use ::polytime_frontend_polyasm as frontend_polyasm;
#[cfg(feature = "machine-device")]
pub use ::polytime_machine_device as machine_device;
#[cfg(feature = "machine-dpu")]
pub use ::polytime_machine_dpu as machine_dpu;
#[cfg(feature = "machine-ebpf")]
pub use ::polytime_machine_ebpf as machine_ebpf;
#[cfg(feature = "machine-gpu")]
pub use ::polytime_machine_gpu as machine_gpu;
#[cfg(feature = "machine-host")]
pub use ::polytime_machine_host as machine_host;
#[cfg(feature = "machine-linux")]
pub use ::polytime_machine_linux as machine_linux;
#[cfg(feature = "machine-npu")]
pub use ::polytime_machine_npu as machine_npu;
#[cfg(feature = "machine-polyasm")]
pub use ::polytime_machine_polyasm as machine_polyasm;
#[cfg(feature = "machine-qemu")]
pub use ::polytime_machine_qemu as machine_qemu;
#[cfg(feature = "machine-shader")]
pub use ::polytime_machine_shader as machine_shader;
#[cfg(feature = "machine-sigbpf")]
pub use ::polytime_machine_sigbpf as machine_sigbpf;
#[cfg(feature = "machine-ubpf")]
pub use ::polytime_machine_ubpf as machine_ubpf;
#[cfg(feature = "machine-verilog")]
pub use ::polytime_machine_verilog as machine_verilog;
#[cfg(feature = "machine-wasm")]
pub use ::polytime_machine_wasm as machine_wasm;
#[cfg(feature = "plugin-admission")]
pub use ::polytime_plugin_admission as plugin_admission;
#[cfg(feature = "plugin-bounds")]
pub use ::polytime_plugin_bounds as plugin_bounds;
#[cfg(feature = "plugin-cost")]
pub use ::polytime_plugin_cost as plugin_cost;
#[cfg(feature = "plugin-fuel")]
pub use ::polytime_plugin_fuel as plugin_fuel;
#[cfg(feature = "plugin-loops")]
pub use ::polytime_plugin_loops as plugin_loops;
#[cfg(feature = "plugin-signal")]
pub use ::polytime_plugin_signal as plugin_signal;

#[cfg(all(feature = "runtime-interpreter", feature = "std"))]
pub use self::global::observe;
#[cfg(all(feature = "runtime-interpreter", feature = "std"))]
pub use self::warm::{warm_up, warming};
#[cfg(all(feature = "runtime-interpreter", feature = "std"))]
pub use ::polytime_core::warm::ObserverFactory;

use ::alloc::vec::Vec;

use ::polyasm_format::ir::Program;
use ::polyasm_format::plugin::Role as PluginRole;
#[cfg(feature = "runtime-portable")]
use ::polyasm_format::work::{Role, Work};
use ::polytime_core::{
    Result,
    backend::{Backend, Compiling, Directing, Extending, Extent, Reach},
    capability::Capabilities,
    frontend::Frontend,
    machine::{Machine, Machines},
    placement::Placement,
    plugin::{Guard, Plugin, Transforming},
};
#[cfg(feature = "runtime-portable")]
use ::polytime_core::{
    ir::Image,
    portable::error::{Error, ErrorKind, InFunction, Result as PortableResult},
};
use ::wasm_direct_core::error::bail;

/// Answers the width every guest address of one `.poly` container is
/// spelled at, read from its executable section.
///
/// A caller that links a container states the heap ceiling of that width
/// (`::polytime_core::geometry::stack_base_for`), so it reads the width
/// here before it names a frontend.
#[cfg(feature = "frontend-polyasm")]
#[track_caller]
pub fn pointer_width(
    bytes: &[u8],
) -> ::polytime_core::portable::error::Result<
    ::polyasm_format::syscall::PointerWidth,
> {
    let origin = ::core::panic::Location::caller();
    ::polytime_core::portable::container::decode(bytes)?
        .sections
        .iter()
        .find(|section| {
            section.standardized_kind()
                == ::polyasm_format::SectionKind::PolytimeExecutable
        })
        .and_then(|section| ::polyasm_format::executable::decode(section).ok())
        .and_then(|image| image.pointer_width())
        .ok_or_else(|| {
            ::polytime_core::portable::error::Error::in_module(
                ::polytime_core::portable::error::ErrorKind::InvalidModule,
            )
            .from_origin(origin)
        })
}

/// One combination of the four boundaries the facade composes.
///
/// The four type parameters are the four arrows of
/// `source -> Frontend -> Plugin -> Backend -> Machine` with the placement
/// beside the backend, ordered as the pipeline runs, and the machine arrives
/// at the call for the reason the module documentation gives.
///
/// Every parameter defaults to `()`, the identity of each boundary:
/// `Runtime::default()` translates, checks and reaches the empty program and
/// keeps every record on the default machine. That is a runnable baseline, and
/// a caller assembles a combination one [`Runtime::with_frontend`] at a time
/// from it.
///
/// `Copy` and `Clone` are derived because a combination is a description: it
/// owns options and policies, and handing one combination to two compilations
/// copies those. The derives carry their own bounds, so a component that is
/// `Clone` alone makes this `Runtime` `Clone` alone.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Runtime<F = (), G = (), B = (), L = ()> {
    /// The execution strategy every record is reached through.
    backend: B,

    /// The source language this combination accepts.
    frontend: F,

    /// The policy that answers which machine each record runs on.
    placement: L,

    /// The check-and-rewrite stage, which the backend also reads as its
    /// [`::polytime_core::plugin::Guard`].
    plugin: G,
}

impl<F, G, B, L> Runtime<F, G, B, L> {
    /// Names one combination of the four boundaries, in pipeline order.
    #[inline]
    pub const fn new(frontend: F, plugin: G, backend: B, placement: L) -> Self {
        Self {
            backend,
            frontend,
            placement,
            plugin,
        }
    }

    /// Answers the execution strategy this combination reaches records
    /// through, borrowed so a caller reads its options in place.
    #[inline]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Answers the frontend this combination accepts source through.
    #[inline]
    pub const fn frontend(&self) -> &F {
        &self.frontend
    }

    /// Answers the policy that decides where each record runs.
    #[inline]
    pub const fn placement(&self) -> &L {
        &self.placement
    }

    /// Answers the check-and-rewrite stage this combination runs.
    #[inline]
    pub const fn plugin(&self) -> &G {
        &self.plugin
    }

    /// Answers the same combination with another execution strategy.
    ///
    /// The answer is a `Runtime` of a new type: a strategy is part of the
    /// name of the combination, so the compiler rechecks that the four fit
    /// together.
    #[inline]
    pub fn with_backend<T>(self, backend: T) -> Runtime<F, G, T, L> {
        Runtime {
            backend,
            frontend: self.frontend,
            placement: self.placement,
            plugin: self.plugin,
        }
    }

    /// Answers the same combination reading another source language.
    #[inline]
    pub fn with_frontend<T>(self, frontend: T) -> Runtime<T, G, B, L> {
        Runtime {
            backend: self.backend,
            frontend,
            placement: self.placement,
            plugin: self.plugin,
        }
    }

    /// Answers the same combination under another placement policy.
    #[inline]
    pub fn with_placement<T>(self, placement: T) -> Runtime<F, G, B, T> {
        Runtime {
            backend: self.backend,
            frontend: self.frontend,
            placement,
            plugin: self.plugin,
        }
    }

    /// Answers the same combination under another check-and-rewrite stage.
    ///
    /// [`::polytime_core::plugin::ChainPlugin`] is itself a plugin and `()`
    /// is its identity, so this installs a whole chain as readily as one
    /// stage.
    #[inline]
    pub fn with_plugin<T>(self, plugin: T) -> Runtime<F, T, B, L> {
        Runtime {
            backend: self.backend,
            frontend: self.frontend,
            placement: self.placement,
            plugin,
        }
    }
}

impl<F, G, B, L> Runtime<F, G, B, L>
where
    G: Guard,
{
    /// Stops where a machine names a plugin role this combination lacks.
    ///
    /// [`Capabilities::requires`] names the roles a machine's emission stands
    /// on, and [`Guard::names`] visits every role of the chain in chain
    /// order, so one walk of the chain answers every role at once. The stop
    /// names the role and the machine's instruction set, which tells the
    /// caller exactly which plugin to add.
    pub fn require(&self, capabilities: &Capabilities) -> Result<()> {
        if capabilities.requires.is_empty() {
            return Ok(());
        }
        let mut named: Vec<PluginRole> = Vec::new();
        self.plugin.names(&mut |role| named.push(role));
        for role in capabilities.requires {
            if !named.contains(role) {
                bail!(
                    Unsupported,
                    "the {:?} machine stands on the {} plugin, and this \
                     combination chains {named:?}",
                    capabilities.arch,
                    role.as_str()
                );
            }
        }
        Ok(())
    }
}

impl<F, G, B, L> Runtime<F, G, B, L>
where
    F: Frontend,
    G: Plugin<F::Output>,
    B: Backend<F::Output>,
    L: Placement<F::Output>,
{
    /// Answers exactly what [`Runtime::reach`] asks of a machine.
    ///
    /// Forwarded to the backend, which knows how many records and directives
    /// survive its own decisions; a caller sizes the buffers it lends a
    /// machine from this answer.
    #[inline]
    pub fn extent(
        &self,
        program: &F::Output,
        reach: Reach,
        capabilities: &Capabilities,
    ) -> Result<Extent> {
        self.backend.extent_ir(Extending {
            capabilities,
            plugin: &self.plugin,
            program,
            reach,
        })
    }

    /// Makes whatever `reach` names runnable on one machine.
    ///
    /// The IR arrives translated and rewritten, so a caller that reaches
    /// record by record, which is what a lazy or a stepping backend is,
    /// translates the program once. [`Runtime::run`] is the whole path for a
    /// caller that enters once.
    #[inline]
    pub fn reach<M>(
        &self,
        program: &F::Output,
        reach: Reach,
        machine: &mut M,
    ) -> Result<usize>
    where
        M: Machine + ?Sized,
    {
        self.require(&machine.capabilities())?;
        self.backend.reach_ir(Directing {
            machine,
            plugin: &self.plugin,
            program,
            reach,
        })
    }

    /// Runs one source unit through the whole combination.
    ///
    /// Three delegations: the frontend answers the IR, the plugin checks and
    /// rewrites it against the machine's own capabilities, and the backend
    /// reaches it on the machine.
    #[inline]
    #[::wasm_direct_core::tracing::instrument(
        name = "runtime_run",
        level = "debug"
    )]
    pub fn run<M>(
        &self,
        source: &[u8],
        reach: Reach,
        machine: &mut M,
    ) -> Result<usize>
    where
        M: Machine + ?Sized,
    {
        let mut program = self.translate(source)?;
        let capabilities = machine.capabilities();
        self.transform(&mut program, &capabilities)?;
        self.reach::<M>(&program, reach, machine)
    }

    /// Answers the PolyASM program one source unit means.
    ///
    /// A program translated once is entered many times, and a caller that
    /// inspects the IR reads it here with no machine named.
    #[inline]
    pub fn translate(&self, source: &[u8]) -> Result<F::Output> {
        self.frontend.translate(source)
    }
}

impl<F, G, B, L> Runtime<F, G, B, L>
where
    F: Frontend,
{
    /// Checks and rewrites one program in place, before any of it is lowered.
    ///
    /// An `Err` stops the whole compilation; a stop at one site inside a
    /// body is [`::polytime_core::plugin::Stop`] and reaches the caller from
    /// the walk.
    #[inline]
    pub fn transform<P>(
        &self,
        program: &mut P,
        capabilities: &Capabilities,
    ) -> Result<()>
    where
        P: Program + ?Sized,
        G: Plugin<P>,
        B: Backend<P>,
        L: Placement<P>,
    {
        self.plugin.transform(Transforming {
            capabilities,
            ir: program,
        })
    }

    /// Shapes the whole program once and directs it at the backend's
    /// machines under this runtime's placement.
    ///
    /// The backend settles where every record goes with this runtime's own
    /// placement, then directs each record at the machine it settled on, so a
    /// combination's placement reaches the walk through this one call. Every
    /// machine of the tuple meets the requirement check first.
    #[::wasm_direct_core::tracing::instrument(
        name = "runtime_compile",
        level = "debug",
        skip_all
    )]
    pub fn compile<P>(
        &self,
        program: &P,
        machines: &mut B::Machines,
    ) -> Result<B::Artifact>
    where
        P: Program + ?Sized,
        G: Plugin<P>,
        B: Backend<P, Placement = L>,
        L: Placement<P>,
    {
        for index in 0..<B::Machines as Machines<P>>::COUNT {
            if let Some(capabilities) = machines.capabilities(index) {
                self.require(&capabilities)?;
            }
        }
        self.backend.compile(Compiling {
            machines,
            placement: &self.placement,
            plugin: &self.plugin,
            program,
        })
    }
}

#[cfg(feature = "backend-jit")]
impl<F, G, M, L> Runtime<F, G, ::polytime_backend_jit::JitBackend<M, L>, L>
where
    F: Frontend,
    G: Plugin<F::Output>,
    L: Placement<F::Output>,
{
    /// Answers where every record of `program` goes among `offers`, under
    /// this runtime's placement and plugin, before any machine is built.
    ///
    /// The offers are what each available machine says of itself, in the
    /// order an answer of [`::polytime_core::placement::Placed::Machine`]
    /// indexes. The program is shaped once under the backend's policy, so the
    /// placement weighs the bodies a machine would be handed, and the walk is
    /// the one [`Runtime::compile`] settles through.
    pub fn place(
        &self,
        program: &F::Output,
        offers: &[Capabilities],
    ) -> Result<Vec<::polytime_core::placement::Placed>> {
        let bodies = self.backend.shape_ir(program)?;
        let mut placed = ::alloc::vec![
            ::polytime_core::placement::Placed::Interpreted;
            ::wasm_direct_core::primitive::ShortPrimitive::to_usize(
                program.records()
            )
        ];
        ::polytime_backend_jit::settle_offered(
            ::polytime_backend_jit::Offering {
                bodies: &bodies,
                program,
                offers,
                placement: &self.placement,
                plugin: &self.plugin,
                into: &mut placed,
            },
        )?;
        Ok(placed)
    }
}

#[cfg(feature = "backend-aot")]
impl<F, G, M, L>
    Runtime<
        F,
        G,
        ::polytime_backend_aot::AotBackend<
            ::polytime_backend_jit::JitBackend<M, L>,
        >,
        L,
    >
where
    F: Frontend,
    G: Plugin<F::Output>,
{
    /// Answers the program shaped once under the ahead-of-time backend's
    /// policy.
    ///
    /// The encoded container where the program carries one, and the IR
    /// itself otherwise, so a `.poly` and a frontend's own IR shape alike.
    /// A caller that rewrites the shape for its machine (a register
    /// allocation over the machine's own map) rewrites this answer and hands
    /// it to [`Runtime::lay`].
    pub fn shape(
        &self,
        program: &F::Output,
    ) -> Result<::polytime_backend_jit::analysis::Bodies> {
        match program.encoded() {
            Some(encoded) => self.backend.jit.shape(encoded),
            None => self.backend.jit.shape_ir(program),
        }
    }

    /// Lays every record a call reaches from `entry` into one machine, in
    /// the order the calls reach them.
    ///
    /// The ahead-of-time backend collects the call closure of `entry` over
    /// the shaped program and lays each record of it under the backend's
    /// stopping option; a strict backend stops at the first record the
    /// machine stops. This is the walk a machine that takes one entry and
    /// its callees (a kernel program, a device image, a synthesised design,
    /// a standalone executable) is built from. The machine meets the
    /// requirement check first.
    pub fn lay<D>(
        &self,
        laying: Laying<'_, '_, D>,
    ) -> Result<::polytime_backend_aot::Laid>
    where
        D: ::polytime_core::machine::Emitter + ?Sized,
    {
        let Laying {
            bodies,
            entry,
            machine,
        } = laying;
        self.require(&machine.capabilities())?;
        let records =
            self.backend.reachable(::polytime_backend_aot::Reaching {
                addressed: false,
                bodies,
                entry,
            })?;
        self.backend.lay(::polytime_backend_aot::Laying {
            bodies,
            here: ::wasm_direct_core::primitive::ShortPrimitive::to_usize(
                ::polytime_core::consts::DEFAULT_MACHINE,
            ),
            keeping: &mut (),
            machine,
            placed: &[],
            plugin: &self.plugin,
            records: ::polytime_backend_aot::Records::Listed(&records),
            trial: &mut (),
        })
    }
}

/// What [`Runtime::lay`] lays: a shaped program, the record its closure
/// starts at, and the machine it lays into.
#[cfg(feature = "backend-aot")]
pub struct Laying<'a, 'm, D: ?Sized> {
    /// The program, shaped by [`Runtime::shape`] and rewritten as the
    /// machine asks.
    pub bodies: &'a ::polytime_backend_jit::analysis::Bodies,

    /// The record the call closure starts at.
    pub entry: u32,

    /// The machine every record of the closure is laid into.
    pub machine: &'m mut D,
}

#[cfg(feature = "runtime-jit")]
impl Runtime<(), (), ::polytime_backend_aot::AheadOfTime, ()> {
    /// Names the combination that compiles every record before any is
    /// entered.
    ///
    /// The frontend, the plugin and the placement are `()`, the baseline the
    /// benchmarks are taken under: no stage rewrites, and every record stays
    /// on the default machine. A caller names any of the three with
    /// [`Runtime::with_frontend`] and its siblings, so what a measurement
    /// turned on reads off one type.
    #[inline]
    pub fn ahead_of_time() -> Self {
        Self::new((), (), ::polytime_backend_aot::AheadOfTime::default(), ())
    }
}

#[cfg(feature = "runtime-interpreter")]
impl Runtime<(), (), ::polytime_backend_interpret::InterpretBackend, ()> {
    /// Names the combination that steps a record where it stands.
    ///
    /// The final fallback of the design: an interpreter reads the
    /// environment half of the machine it is handed and emits nothing.
    #[inline]
    pub fn interpreting() -> Self {
        Self::new(
            (),
            (),
            ::polytime_backend_interpret::InterpretBackend::default(),
            (),
        )
    }
}

#[cfg(feature = "frontend-polyasm")]
impl Runtime<::polytime_frontend_polyasm::PolyasmFrontend> {
    /// Names the combination that reads a `.poly` through the PolyASM
    /// frontend, linked against the heap ceiling `heap_end`.
    ///
    /// [`Runtime::translate`] answers the linked
    /// [`::polytime_core::ir::Image`], the program every lane of a host
    /// steps, lays or lowers. The plugin, the backend and the placement are
    /// `()`, and a caller names any of them with [`Runtime::with_plugin`] and
    /// its siblings.
    #[inline]
    pub const fn polyasm(heap_end: Option<u64>) -> Self {
        Self::new(
            ::polytime_frontend_polyasm::PolyasmFrontend {
                heap_end,
                width: None,
            },
            (),
            (),
            (),
        )
    }
}

/// The combination the stepping lane runs every record of a module through.
///
/// The PolyASM frontend reads the image, the admission plugin is the guard
/// that keeps the records the lane leaves to another target out of a capture,
/// the interpret backend steps every record over the host machine's stepped
/// environment, and `polylogy_graph::placement::Stepping` is the lane's
/// placement.
#[cfg(feature = "runtime-interpreter")]
type Lane = Runtime<
    ::polytime_frontend_polyasm::PolyasmFrontend,
    ::polytime_plugin_admission::AdmissionPlugin,
    ::polytime_backend_interpret::InterpretBackend<
        ::polylogy_graph::placement::Stepping,
    >,
    ::polylogy_graph::placement::Stepping,
>;

/// The stop this crate raises where a container fails to hold together.
///
/// It carries no record and no program counter, because it arises before any
/// body is entered. It carries the coordinate of the line that asked, which
/// [`::core::panic::Location::caller`] under `#[track_caller]` answers at no
/// cost to a call that succeeds.
#[cfg(feature = "runtime-portable")]
#[inline]
#[track_caller]
fn module_error(kind: ErrorKind) -> Error {
    Error::in_module(kind).from_origin(::core::panic::Location::caller())
}

/// Reads one `.poly` through the PolyASM frontend, linked against the heap
/// ceiling the caller names.
#[cfg(feature = "runtime-portable")]
#[track_caller]
fn translated(bytes: &[u8], heap_end: Option<u64>) -> PortableResult<Image> {
    let origin = ::core::panic::Location::caller();
    Runtime::polyasm(heap_end).translate(bytes).map_err(|_| {
        Error::in_module(ErrorKind::InvalidModule).from_origin(origin)
    })
}

/// A `.poly` that publishes works, bound to the host they reach.
///
/// The module pairs an image with a host: [`RuntimeWorkModule::with_host`]
/// binds a host that serves every import, before a work is instantiated.
/// The image and the lane are shared by [`::alloc::sync::Arc`], so every
/// template and every work of one module reads the same relocated bytes and
/// steps the same prepared program.
#[cfg(feature = "runtime-portable")]
#[derive(Clone)]
pub struct RuntimeWorkModule<
    H = ::polytime_machine_host::UnsupportedPortableHost,
> {
    /// The host every work of this module reaches for an imported operation.
    host: H,

    /// The decoded, linked `.poly` every template and work of this module
    /// reads.
    image: ::alloc::sync::Arc<Image>,

    /// The combination every record of every work of this module is entered
    /// through, prepared once when the module is read.
    #[cfg(feature = "runtime-interpreter")]
    lane: ::alloc::sync::Arc<Lane>,
}

#[cfg(feature = "runtime-portable")]
impl RuntimeWorkModule<::polytime_machine_host::UnsupportedPortableHost> {
    /// Reads one `.poly` that publishes a work lifecycle table.
    ///
    /// An artifact with no table stops here with
    /// [`ErrorKind::InvalidModule`]: "this is a module with zero works" and
    /// "this artifact publishes no work table" are two facts, and a caller
    /// looking for a work to serve tells them apart.
    ///
    /// The host it starts bound to serves nothing, so a module read this way
    /// is inspected until [`RuntimeWorkModule::with_host`] gives it one. The
    /// shape passes run under this crate's preference;
    /// [`RuntimeWorkModule::decode_shaped`] carries a caller's own.
    pub fn decode(bytes: &[u8]) -> PortableResult<Self> {
        let image = Self::opened(bytes, true)?;
        Ok(Self {
            host: ::polytime_machine_host::UnsupportedPortableHost,
            #[cfg(feature = "runtime-interpreter")]
            lane: lane(
                &image,
                ::polytime_backend_interpret::InterpretBackend::from(
                    ::polylogy_graph::placement::Stepping,
                ),
            )?,
            image,
        })
    }

    /// Reads one `.poly` whose bodies are shaped the way `shape` asks.
    ///
    /// The same container and the same checks as
    /// [`RuntimeWorkModule::decode`], with the shape passes under the
    /// caller's policy: a caller measuring what one pass decides changes
    /// exactly that.
    #[cfg(feature = "runtime-interpreter")]
    pub fn decode_shaped(
        bytes: &[u8],
        shape: ::polytime_backend_jit::analysis::ShapeOptions,
    ) -> PortableResult<Self> {
        let image = Self::opened(bytes, true)?;
        let mut backend = ::polytime_backend_interpret::InterpretBackend::from(
            ::polylogy_graph::placement::Stepping,
        );
        backend.shape = shape;
        Ok(Self {
            host: ::polytime_machine_host::UnsupportedPortableHost,
            lane: lane(&image, backend)?,
            image,
        })
    }

    /// Reads, links and checks one container, and answers the image.
    ///
    /// Both doors share this, so what makes a container a module is answered
    /// in one place. The heap ceiling is the stack boundary of the image's
    /// own width, capped at the 32-bit guest window.
    fn opened(
        bytes: &[u8],
        require_lifecycle: bool,
    ) -> PortableResult<::alloc::sync::Arc<Image>> {
        let width = pointer_width(bytes)?;
        let heap_end =
            ::polytime_machine_host::portable::memory::stack_base_for(width)
                .map(|edge| edge.min(u64::from(u32::MAX)));
        let image = translated(bytes, heap_end)?;
        if require_lifecycle && image.lifecycle().is_none() {
            return Err(module_error(ErrorKind::InvalidModule));
        }
        let Some(pages) = ::polytime_machine_host::portable::guest_pages(
            image.memory_bytes(),
        ) else {
            return Err(module_error(ErrorKind::InvalidModule));
        };
        if !::polytime_machine_host::portable::memory::private_stack_pages_for(
            pages, width,
        ) {
            return Err(module_error(ErrorKind::InvalidModule));
        }
        Ok(::alloc::sync::Arc::new(image))
    }

    /// Binds a host straight to an offline record capture.
    ///
    /// The capture alone receives an image that carries accelerator
    /// requests; a normal work keeps the lane's admission rule.
    #[cfg(feature = "runtime-interpreter")]
    pub fn record_capture_with_host<T>(
        self,
        host: T,
    ) -> PortableResult<RuntimeRecordCapture<T>>
    where
        T: Clone
            + ::polytime_machine_host::Host
            + ::polytime_machine_host::PortableHost,
    {
        RuntimeWorkModule {
            host,
            image: self.image,
            lane: self.lane,
        }
        .record_capture()
    }

    /// Opens an offline constructor snapshot straight from a PolyASM image.
    ///
    /// A constructor-only image publishes no work lifecycle, so this entry
    /// opens a guarded record capture over the low guest window, with the
    /// guest allocator owning the low quarter and capture spans reserved
    /// downward from the top.
    #[cfg(feature = "runtime-interpreter")]
    pub fn decode_for_record_capture(
        bytes: &[u8],
    ) -> PortableResult<
        RuntimeRecordCapture<::polytime_machine_host::UnsupportedPortableHost>,
    > {
        let image = Self::opened_capture(bytes)?;
        let ceiling =
            ::polytime_machine_host::portable::memory::stack_base_for(
                image.pointer_width(),
            )
            .ok_or_else(|| module_error(ErrorKind::MemoryUnavailable))?
            .min(u64::from(u32::MAX) + 1);
        RuntimeRecordCapture::over(image, ceiling)
    }

    /// Opens an offline constructor snapshot over the full PolyASM64 guest
    /// aperture, for checkpoint shards wider than four gigabytes. Every
    /// capture address this answers is a `u64`.
    #[cfg(feature = "runtime-interpreter")]
    pub fn decode_for_wide_record_capture(
        bytes: &[u8],
    ) -> PortableResult<
        RuntimeRecordCapture<::polytime_machine_host::UnsupportedPortableHost>,
    > {
        let image = Self::opened_capture(bytes)?;
        let ceiling =
            ::polytime_machine_host::portable::memory::stack_base_for(
                image.pointer_width(),
            )
            .ok_or_else(|| module_error(ErrorKind::MemoryUnavailable))?;
        RuntimeRecordCapture::over(image, ceiling)
    }

    /// Reads one constructor image for a capture, linked with its heap
    /// ceiling at the top of the guest allocator's low quarter.
    #[cfg(feature = "runtime-interpreter")]
    fn opened_capture(
        bytes: &[u8],
    ) -> PortableResult<::alloc::sync::Arc<Image>> {
        let low_ceiling =
            ::polytime_machine_host::portable::memory::stack_base_for(
                ::polyasm_format::syscall::PointerWidth::Bits32,
            )
            .ok_or_else(|| module_error(ErrorKind::MemoryUnavailable))?;
        let heap_end = low_ceiling / 4;
        let image = translated(bytes, Some(heap_end))?;
        if image.memory_bytes() > heap_end {
            return Err(module_error(ErrorKind::InvalidModule));
        }
        let pages = ::polytime_machine_host::portable::guest_pages(
            image.memory_bytes(),
        )
        .ok_or_else(|| module_error(ErrorKind::InvalidModule))?;
        if !::polytime_machine_host::portable::memory::private_stack_pages_for(
            pages,
            image.pointer_width(),
        ) {
            return Err(module_error(ErrorKind::InvalidModule));
        }
        Ok(::alloc::sync::Arc::new(image))
    }
}

/// Prepares the stepping lane of one image once.
///
/// [`Runtime::compile`] hands the program to the interpret backend, which
/// shapes it, settles the lane's placement over it and keeps the prepared
/// program for every later [`Runtime::reach`].
#[cfg(feature = "runtime-interpreter")]
#[track_caller]
fn lane(
    image: &Image,
    backend: ::polytime_backend_interpret::InterpretBackend<
        ::polylogy_graph::placement::Stepping,
    >,
) -> PortableResult<::alloc::sync::Arc<Lane>> {
    let origin = ::core::panic::Location::caller();
    let lane = Runtime::new(
        ::polytime_frontend_polyasm::PolyasmFrontend::default(),
        ::polytime_plugin_admission::AdmissionPlugin::default(),
        backend,
        ::polylogy_graph::placement::Stepping,
    );
    lane.compile(image, &mut ()).map_err(|_| {
        Error::in_module(ErrorKind::InvalidModule).from_origin(origin)
    })?;
    Ok(::alloc::sync::Arc::new(lane))
}

#[cfg(feature = "runtime-portable")]
impl<H> RuntimeWorkModule<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// Answers every host operation this module's code reaches for.
    ///
    /// An installer reads this before [`RuntimeWorkModule::with_host`], so
    /// it anticipates a stop as well as reporting one.
    #[inline]
    pub fn imports(&self) -> &[::polyasm_format::syscall::Id] {
        self.image.imports()
    }

    /// Answers every execution-authoritative numeric work identity.
    ///
    /// A work carries a number alone, so the table is addressed by number.
    #[inline]
    pub fn ids(&self) -> impl ExactSizeIterator<Item = u32> + '_ {
        self.image
            .lifecycle()
            .map_or(&[][..], |table| table.works.as_slice())
            .iter()
            .map(|work| work.id)
    }

    /// Answers this module bound to a host that serves every import.
    ///
    /// The check runs at binding time, so "this host serves this module" is
    /// a fact the type carries before a guest runs any part of itself. The
    /// lane's placement is asked about every record with the instruction
    /// sets the stepping lane stands in for, and a record it leaves to a
    /// device class stops the binding with [`ErrorKind::LaneUnavailable`].
    pub fn with_host<T>(self, host: T) -> PortableResult<RuntimeWorkModule<T>>
    where
        T: ::polytime_machine_host::Host
            + ::polytime_machine_host::PortableHost,
    {
        if self.image.imports().iter().any(|id| !host.supports(*id)) {
            return Err(module_error(ErrorKind::UnsupportedSyscall));
        }
        if !::polylogy_graph::placement::Stepping
            .keeps_every(&self.image, &self::consts::STEPPED_OFFERS)
        {
            return Err(module_error(ErrorKind::LaneUnavailable));
        }
        Ok(RuntimeWorkModule {
            host,
            image: self.image,
            #[cfg(feature = "runtime-interpreter")]
            lane: self.lane,
        })
    }
}

#[cfg(feature = "runtime-portable")]
impl<H> RuntimeWorkModule<H>
where
    H: Clone
        + ::polytime_machine_host::Host
        + ::polytime_machine_host::PortableHost,
{
    /// Answers the template for one published work.
    ///
    /// A template holds no guest memory, so a caller reads every manifest of
    /// a module at the cost of reading it.
    pub fn get(&self, id: u32) -> PortableResult<RuntimeWorkTemplate<H>> {
        let table = self
            .image
            .lifecycle()
            .ok_or_else(|| module_error(ErrorKind::InvalidModule))?;
        let work = table
            .get(id)
            .cloned()
            .ok_or_else(|| module_error(ErrorKind::InvalidModule))?;
        Ok(RuntimeWorkTemplate {
            heap_alloc: table.heap_alloc,
            heap_dealloc: table.heap_dealloc,
            host: self.host.clone(),
            image: self.image.clone(),
            #[cfg(feature = "runtime-interpreter")]
            lane: self.lane.clone(),
            work,
        })
    }
}

/// One published work, ready to be instantiated as many times as asked.
///
/// It holds no guest memory: a manifest is a property of the work, so
/// reading one costs no allocation, and [`RuntimeWorkTemplate::instantiate`]
/// allocates the memory of one running instance.
#[cfg(feature = "runtime-portable")]
#[derive(Clone)]
pub struct RuntimeWorkTemplate<H> {
    /// The record the guest's own allocator answers an allocation from.
    heap_alloc: u32,

    /// The record the guest's own allocator returns an allocation to.
    heap_dealloc: u32,

    /// The host this work reaches for an imported operation.
    host: H,

    /// The image this work's records are read from.
    image: ::alloc::sync::Arc<Image>,

    /// The combination every record of every work cut from this template is
    /// entered through, shared with the module.
    #[cfg(feature = "runtime-interpreter")]
    lane: ::alloc::sync::Arc<Lane>,

    /// The lifecycle roles this work publishes.
    work: Work,
}

#[cfg(feature = "runtime-portable")]
impl<H> RuntimeWorkTemplate<H>
where
    H: Clone
        + ::polytime_machine_host::Host
        + ::polytime_machine_host::PortableHost,
{
    /// Answers the work's published manifest, where it publishes one.
    ///
    /// A `CStr`, because the guest publishes the manifest with its
    /// terminator and the caller reads its bytes in whatever format it
    /// expects.
    #[inline]
    pub fn manifest_str(&self) -> Option<&::core::ffi::CStr> {
        let manifest = &self.work.manifest;
        if manifest.is_empty() {
            None
        } else {
            ::core::ffi::CStr::from_bytes_with_nul(manifest).ok()
        }
    }

    /// Answers the name the image gave the record one lifecycle role enters.
    ///
    /// The five records a work names are named after the work, so this is
    /// the symbol a work is entered under. The answer is `None` for a record
    /// the image leaves undefined.
    #[inline]
    pub fn record_name(&self, role: Role) -> Option<&str> {
        let record = self.work.function(role);
        self.image
            .functions()
            .iter()
            .find(|function| function.record == record)
            .map(|function| function.name.as_str())
    }

    /// Creates one work over a newly allocated, permanently fixed memory.
    ///
    /// The allocation stays at its base for the work's whole life, because
    /// the guest addresses it by offset from a fixed base.
    pub fn instantiate(&self) -> PortableResult<RuntimeWork<H>> {
        let instance = RuntimeInstance::new(self)?;
        let width = self.image.pointer_width();
        RuntimeWork::open(
            instance,
            self.heap_alloc,
            self.heap_dealloc,
            self.work.clone(),
            width,
        )
    }
}

/// One offline snapshot of an unmarked PolyASM constructor invocation.
///
/// Guest memory belongs to this object and keeps every allocation after each
/// call, so a compiler inspects the resulting object graph. Every record this
/// enters runs on a lane whose guard stops the records the lane's placement
/// leaves to another target.
#[cfg(feature = "runtime-interpreter")]
pub struct RuntimeRecordCapture<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// The guest the capture runs.
    instance: RuntimeInstance<H>,

    /// The guest's own allocator record, where the image publishes one.
    heap_alloc: Option<u32>,

    /// The lowest address a capture span has taken so far.
    capture_top: u64,

    /// The address capture spans stay above.
    capture_floor: u64,
}

#[cfg(feature = "runtime-interpreter")]
impl<H> RuntimeWorkModule<H>
where
    H: Clone
        + ::polytime_machine_host::Host
        + ::polytime_machine_host::PortableHost,
{
    /// Allocates an offline guest snapshot through the image's own allocator.
    ///
    /// The lane's placement is asked about every record once, here, and the
    /// records it leaves to another target stop at entry for the whole
    /// capture.
    pub fn record_capture(&self) -> PortableResult<RuntimeRecordCapture<H>> {
        let id = self
            .ids()
            .next()
            .ok_or_else(|| module_error(ErrorKind::InvalidModule))?;
        let template = RuntimeWorkTemplate {
            lane: capturing(&self.lane, &self.image),
            ..self.get(id)?
        };
        Ok(RuntimeRecordCapture {
            instance: RuntimeInstance::new(&template)?,
            heap_alloc: Some(template.heap_alloc),
            capture_top: 0,
            capture_floor: 0,
        })
    }
}

/// Answers the lane a capture runs on: the module's prepared lane, guarded
/// against every record the lane's placement leaves to another target.
#[cfg(feature = "runtime-interpreter")]
fn capturing(lane: &Lane, image: &Image) -> ::alloc::sync::Arc<Lane> {
    ::alloc::sync::Arc::new(lane.clone().with_plugin(
        ::polytime_plugin_admission::AdmissionPlugin::from(
            ::polylogy_graph::placement::Stepping.left(image, &[]),
        ),
    ))
}

#[cfg(feature = "runtime-interpreter")]
impl RuntimeRecordCapture<::polytime_machine_host::UnsupportedPortableHost> {
    /// Opens a capture over one constructor image, with capture spans
    /// reserved downward from `ceiling` and kept above the image and the
    /// guest allocator's quarter.
    fn over(
        image: ::alloc::sync::Arc<Image>,
        ceiling: u64,
    ) -> PortableResult<Self> {
        let floor = (ceiling / 4).max(image.memory_bytes());
        let prepared = lane(
            &image,
            ::polytime_backend_interpret::InterpretBackend::from(
                ::polylogy_graph::placement::Stepping,
            ),
        )?;
        let instance = RuntimeInstance::new_from_parts(Parts {
            host: ::polytime_machine_host::UnsupportedPortableHost,
            lane: capturing(&prepared, &image),
            image,
        })?;
        Ok(Self {
            instance,
            heap_alloc: None,
            capture_top: ceiling,
            capture_floor: floor,
        })
    }
}

#[cfg(feature = "runtime-interpreter")]
impl<H> RuntimeRecordCapture<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// Allocates an object whose pointer a PolyASM record receives.
    pub fn allocate(
        &mut self,
        bytes: usize,
        alignment: usize,
    ) -> PortableResult<u32> {
        let address = self.allocate_wide(bytes, alignment)?;
        u32::try_from(address)
            .map_err(|_| module_error(ErrorKind::NumericOverflow))
    }

    /// Reserves a guest object at the image's pointer width, which admits a
    /// source checkpoint capture whose one file exceeds four gigabytes.
    pub fn allocate_wide(
        &mut self,
        bytes: usize,
        alignment: usize,
    ) -> PortableResult<u64> {
        let layout = ::core::alloc::Layout::from_size_align(bytes, alignment)
            .map_err(|_| module_error(ErrorKind::InvalidArgument))?;
        if let Some(heap_alloc) = self.heap_alloc {
            return allocate(&mut self.instance, heap_alloc, layout)
                .map(|(address, _)| u64::from(address));
        }
        let length = u64::try_from(layout.size())
            .map_err(|_| module_error(ErrorKind::NumericOverflow))?;
        let mask = u64::try_from(layout.align() - 1)
            .map_err(|_| module_error(ErrorKind::NumericOverflow))?;
        let start = self
            .capture_top
            .checked_sub(length)
            .map(|value| value & !mask)
            .filter(|value| *value >= self.capture_floor)
            .ok_or_else(|| module_error(ErrorKind::MemoryUnavailable))?;
        self.capture_top = start;
        Ok(start)
    }

    /// Writes exact guest bytes into the snapshot before constructor entry.
    pub fn write_guest(
        &mut self,
        address: u32,
        value: &[u8],
    ) -> PortableResult<()> {
        self.write_guest_wide(u64::from(address), value)
    }

    /// Writes exact guest bytes at a guest address of the image's width.
    pub fn write_guest_wide(
        &mut self,
        address: u64,
        value: &[u8],
    ) -> PortableResult<()> {
        let target = ::polytime_machine_host::PortableGuestMemory::write(
            &mut self.instance.memory,
            address,
            value.len(),
            None,
        )?;
        target.copy_from_slice(value);
        Ok(())
    }

    /// Reads the constructor's return object or one of its referenced fields.
    pub fn read_guest(
        &mut self,
        address: u32,
        bytes: usize,
    ) -> PortableResult<::alloc::vec::Vec<u8>> {
        self.read_guest_wide(u64::from(address), bytes)
    }

    /// Reads guest bytes at a guest address of the image's width.
    pub fn read_guest_wide(
        &mut self,
        address: u64,
        bytes: usize,
    ) -> PortableResult<::alloc::vec::Vec<u8>> {
        let source = ::polytime_machine_host::PortableGuestMemory::read(
            &self.instance.memory,
            address,
            bytes,
            None,
        )?;
        Ok(source.to_vec())
    }

    /// Enters a record when its whole direct-call closure stays on the
    /// stepping lane.
    ///
    /// A closure that reaches a record the lane's placement leaves to
    /// another target answers [`ErrorKind::LaneUnavailable`] before anything
    /// runs, so the marked model invocation stays on its device path while
    /// ordinary setup code runs during compilation.
    pub fn invoke(&mut self, record: u32, args: &[u64]) -> PortableResult<u64> {
        let program = self.instance.image.program();
        let admission = self.instance.lane.plugin();
        let mut pending = ::alloc::vec![record];
        let mut seen = ::alloc::collections::BTreeSet::new();
        while let Some(next) = pending.pop() {
            if !seen.insert(next) {
                continue;
            }
            if !admission.admits_record(next) {
                return Err(module_error(ErrorKind::LaneUnavailable));
            }
            let function = program
                .function_by_record(next)
                .ok_or_else(|| module_error(ErrorKind::InvalidModule))?;
            for index in 0..function.count {
                let step = function
                    .first
                    .checked_add(index)
                    .and_then(|at| program.at(at))
                    .ok_or_else(|| module_error(ErrorKind::InvalidModule))?;
                if matches!(
                    step.opcode,
                    ::polyasm_format::executable::Opcode::Call
                        | ::polyasm_format::executable::Opcode::Call1
                        | ::polyasm_format::executable::Opcode::Call2
                        | ::polyasm_format::executable::Opcode::Call3
                        | ::polyasm_format::executable::Opcode::Call4
                        | ::polyasm_format::operator_rows!()
                ) {
                    let callee = program
                        .callee(::polyasm_format::ir::Site {
                            record: next,
                            index,
                        })
                        .ok_or_else(|| {
                            module_error(ErrorKind::InvalidModule)
                        })?;
                    pending.push(callee);
                }
            }
        }
        self.instance.invoke_record_kind(record, args, true)
    }
}

/// The parts one instance opens over.
#[cfg(feature = "runtime-portable")]
struct Parts<H> {
    /// The host every imported operation reaches.
    host: H,

    /// The image the instance's records are read from.
    image: ::alloc::sync::Arc<Image>,

    /// The combination every record of the instance is entered through.
    #[cfg(feature = "runtime-interpreter")]
    lane: ::alloc::sync::Arc<Lane>,
}

/// One `.poly` running over one fixed allocation and one host.
///
/// The host machine answers the guest's state through
/// [`::polytime_machine_host::portable::Stepped`], and the stepping lane
/// answers what entering a record means; this is where the two meet.
#[cfg(feature = "runtime-portable")]
struct RuntimeInstance<H> {
    /// The geometry every stepped invocation of this instance runs under.
    #[cfg(feature = "runtime-interpreter")]
    capabilities: Capabilities,

    /// The host every imported operation reaches.
    host: H,

    /// The image this instance's records are read from.
    image: ::alloc::sync::Arc<Image>,

    /// The combination every record of this instance is entered through.
    #[cfg(feature = "runtime-interpreter")]
    lane: ::alloc::sync::Arc<Lane>,

    /// The guest's linear memory and private stack.
    memory: ::polytime_machine_host::portable::memory::Memory<
        ::polytime_machine_host::portable::Linear,
    >,

    /// What every stepped invocation of this instance reports to, where a
    /// process asked for one through [`observe`].
    #[cfg(all(feature = "runtime-interpreter", feature = "std"))]
    observer: Option<
        ::alloc::boxed::Box<dyn ::polytime_core::observe::Observer + Send>,
    >,
}

#[cfg(feature = "runtime-portable")]
impl<H> RuntimeInstance<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    cfg_select! {
        feature = "runtime-interpreter" => {
            /// Enters one record and answers what it returned.
            ///
            /// The record ordinal is the one the lifecycle table names,
            /// which is what the stepping lane enters by. The arguments land
            /// and the result reads back through the entered body's own
            /// declared signature ([`::polytime_core::portable::abi`]), so a
            /// float argument lands in a float register and a result reads
            /// from the bank the body leaves it in.
            ///
            /// The private stack is cleared down to the lowest mark the last
            /// entry reached, so one work's stack bytes stay with that work.
            /// Every stop carries the line that entered.
            #[track_caller]
            fn invoke_record(
                &mut self,
                record: u32,
                args: &[u64],
            ) -> PortableResult<u64> {
                self.invoke_record_kind(record, args, false)
            }
        }
        _ => {
            /// Stops with [`ErrorKind::LaneUnavailable`], because this build
            /// links the stepping lane out.
            ///
            /// A module still decodes and a manifest still reads; entering a
            /// body names the lane it needs. The ahead-of-time lane enters a
            /// guest once its bytes are a loaded object, which is a door
            /// above this crate, so each lane reports under its own name.
            #[track_caller]
            fn invoke_record(
                &mut self,
                record: u32,
                _args: &[u64],
            ) -> PortableResult<u64> {
                let _image_held = &self.image;
                Err(Error::in_function(InFunction {
                    function: record,
                    kind: ErrorKind::LaneUnavailable,
                })
                .from_origin(::core::panic::Location::caller()))
            }
        }
    }

    /// Opens one instance over a freshly allocated guest window.
    ///
    /// Everything an instance is entered with is the template's answer: the
    /// image, the host and the module's prepared lane.
    fn new(template: &RuntimeWorkTemplate<H>) -> PortableResult<Self>
    where
        H: Clone,
    {
        Self::new_from_parts(Parts {
            host: template.host.clone(),
            image: template.image.clone(),
            #[cfg(feature = "runtime-interpreter")]
            lane: template.lane.clone(),
        })
    }

    /// Opens one instance over the guest window the host machine lays the
    /// image into.
    fn new_from_parts(parts: Parts<H>) -> PortableResult<Self> {
        let Parts {
            host,
            image,
            #[cfg(feature = "runtime-interpreter")]
            lane,
        } = parts;
        let ::polytime_machine_host::portable::Window {
            memory,
            capabilities,
        } = ::polytime_machine_host::portable::window(
            ::polytime_machine_host::portable::Windowing {
                data: image.data(),
                memory_bytes: image.memory_bytes(),
                read_only: image.read_only(),
                width: image.pointer_width(),
            },
        )?;
        #[cfg(not(feature = "runtime-interpreter"))]
        let _stepped_geometry = capabilities;
        Ok(Self {
            #[cfg(feature = "runtime-interpreter")]
            capabilities,
            host,
            #[cfg(all(feature = "runtime-interpreter", feature = "std"))]
            observer: self::global::observer(&image),
            image,
            #[cfg(feature = "runtime-interpreter")]
            lane,
            memory,
        })
    }

    /// Enters one record, its arguments landed the way a capture or a work
    /// call lands them.
    #[cfg(feature = "runtime-interpreter")]
    #[track_caller]
    fn invoke_record_kind(
        &mut self,
        record: u32,
        args: &[u64],
        capture_sret: bool,
    ) -> PortableResult<u64> {
        use ::polytime_machine_host::portable::{Stepped, SteppedMachine};

        let entered = ::core::panic::Location::caller();
        let image = &*self.image;
        let Some(function) = image.program().function_by_record(record) else {
            return Err(module_error(ErrorKind::InvalidModule));
        };
        self.memory.reset_stack(None).map_err(|stopped| {
            Error::in_function(InFunction {
                function: record,
                kind: stopped.kind(),
            })
            .from_origin(entered)
        })?;
        let mut environment = Stepped::opened_over(
            &mut self.memory,
            &mut self.host,
            self.capabilities,
        );
        let initialized = if capture_sret {
            environment.initialize_capture(function, args)
        } else {
            environment.initialize(function, args)
        };
        let Ok(result) = initialized else {
            return Err(Error::in_function(InFunction {
                function: record,
                kind: ErrorKind::InvalidArgument,
            })
            .from_origin(entered));
        };
        let trapped = || {
            Error::in_function(InFunction {
                function: record,
                kind: ErrorKind::Trap,
            })
            .from_origin(entered)
        };
        let reach = Reach::Entered(record);
        let lane = &*self.lane;
        #[cfg(feature = "std")]
        let observer = self.observer.as_deref_mut().filter(|_| !capture_sret);
        let run = cfg_select! {
            feature = "std" => match observer {
                Some(observer) => lane.reach(
                    image,
                    reach,
                    &mut SteppedMachine::new(
                        &mut ::polytime_core::observe::Observed {
                            inner: &mut environment,
                            observer,
                        },
                    ),
                ),
                None => lane.reach(
                    image,
                    reach,
                    &mut SteppedMachine::new(&mut environment),
                ),
            },
            _ => lane.reach(
                image,
                reach,
                &mut SteppedMachine::new(&mut environment),
            ),
        };
        if run.is_err() {
            return Err(trapped());
        }
        environment.result(result).map_err(|_| trapped())
    }
}

/// How far one work has got, which decides what the next poll does.
///
/// One enumeration of the three states "started", "finished" and "trapped,
/// with a cancellation owed", so every combination it spells is a real one.
#[cfg(feature = "runtime-portable")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Lifecycle {
    /// Started and running, so a poll enters the poll role.
    Pending,

    /// Finished, so every further poll answers the same value.
    Ready,

    /// Trapped. `live` says whether the guest still holds a future that its
    /// drop role cancels.
    Trapped {
        /// Whether a cancellation is still owed to the guest.
        live: bool,
    },

    /// Allocated and waiting for its start, so a poll here is a stop.
    Unstarted,
}

#[cfg(feature = "runtime-portable")]
impl Lifecycle {
    /// Answers whether the guest still holds a future to be cancelled.
    #[inline]
    const fn is_live(self) -> bool {
        matches!(self, Self::Pending | Self::Trapped { live: true })
    }
}

/// One instantiated work, with its guest state allocated and its roles bound.
///
/// The poll protocol is what this type adds over [`RuntimeInstance`]: a guest
/// future is entered once through its start role and then driven through its
/// poll role until it answers ready, and [`Lifecycle`] says which is next.
#[cfg(feature = "runtime-portable")]
pub struct RuntimeWork<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// Whether the guest's deallocate role has run, so the state block
    /// returns to the guest's allocator once.
    deallocated: bool,

    /// The record the guest's own allocator answers an allocation from.
    heap_alloc: u32,

    /// Whether the host holds word that the work is over, so the host's
    /// authority over guest memory ends once.
    host_finalized: bool,

    /// The guest running this work.
    instance: RuntimeInstance<H>,

    /// The future, parameter and return layouts the guest published.
    layout: ::wasm_direct_core::dylib::abi::GuestFutureLayout,

    /// How far this work has got.
    lifecycle: Lifecycle,

    /// The manifest bytes this work publishes, copied once, so the pointer a
    /// caller reads stays valid for as long as the work does.
    manifest: ::alloc::vec::Vec<u8>,

    /// The host address of the guest's own state block.
    state_phy: *mut ::core::ffi::c_void,

    /// The guest address of the guest's own state block.
    state_virt: u32,

    /// The exact failure that produced the current trapped lifecycle, with
    /// the record and the program counter the guest failed at.
    trap: Option<Error>,

    /// The lifecycle roles this work publishes.
    work: Work,
}

#[cfg(feature = "runtime-portable")]
impl<H> RuntimeWork<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// Allocates the guest's state block and reads back the layout it
    /// published.
    ///
    /// Three guest calls: the guest's allocator answers a block for the
    /// layout descriptor, the work's allocate role fills it and answers its
    /// own state, and the descriptor block returns. The layout is the
    /// guest's own statement, read from the guest.
    fn open(
        mut instance: RuntimeInstance<H>,
        heap_alloc: u32,
        heap_dealloc: u32,
        work: Work,
        width: ::polyasm_format::syscall::PointerWidth,
    ) -> PortableResult<Self> {
        let wire = ::core::alloc::Layout::from_size_align(
            ::polytime_core::consts::guest_layout_bytes(width),
            ::polytime_core::consts::guest_layout_align(width),
        )
        .map_err(|_| module_error(ErrorKind::InvalidModule))?;
        let (layout_virt, _) = allocate(&mut instance, heap_alloc, wire)?;
        let state = instance.invoke_record(
            work.function(Role::Alloc),
            &[u64::from(layout_virt)],
        );
        let published = read_layout(&mut instance, layout_virt, width);
        let released =
            deallocate(&mut instance, heap_dealloc, layout_virt, wire);
        let state = state?;
        let state_virt = u32::try_from(state)
            .map_err(|_| module_error(ErrorKind::NumericOverflow))?;
        let prepared = (|| {
            let published = published?;
            released?;
            let layout = decode_layout(&published, width)?;
            let allocation = layout
                .validate()
                .map_err(|_| module_error(ErrorKind::InvalidModule))?;
            ensure_disjoint(state_virt, allocation, layout_virt, wire)?;
            let state_phy = pointer(&mut instance, state_virt, allocation)?;
            Ok((layout, state_phy))
        })();
        let (layout, state_phy) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                let _deallocated = instance.invoke_record(
                    work.function(Role::Dealloc),
                    &[u64::from(state_virt)],
                );
                return Err(error);
            }
        };
        let manifest = work.manifest.to_vec();
        Ok(Self {
            deallocated: false,
            heap_alloc,
            host_finalized: false,
            instance,
            layout,
            lifecycle: Lifecycle::Unstarted,
            manifest,
            state_phy,
            state_virt,
            trap: None,
            work,
        })
    }

    /// Allocates one uninitialised host-visible object of `V` through the
    /// guest's own heap.
    ///
    /// The size and the alignment are `V`'s, so the block holds a `V`. The
    /// answer is the guest address and the host pointer together: the guest
    /// stores the first and the host writes through the second.
    pub fn alloc_uninit<V>(&mut self) -> PortableResult<(u32, *mut V)> {
        let size = u32::try_from(::core::mem::size_of::<V>())
            .map_err(|_| module_error(ErrorKind::NumericOverflow))?;
        let align = u32::try_from(::core::mem::align_of::<V>())
            .map_err(|_| module_error(ErrorKind::NumericOverflow))?;
        let (virt, phy) = self.alloc_raw(size, align)?;
        Ok((virt, phy.cast()))
    }

    /// Allocates one block of the named size and alignment through the
    /// guest's own heap, for a caller that computes a layout at run time.
    pub fn alloc_raw(
        &mut self,
        size: u32,
        align: u32,
    ) -> PortableResult<(u32, *mut ::core::ffi::c_void)> {
        let layout = ::core::alloc::Layout::from_size_align(
            ::wasm_direct_core::primitive::ShortPrimitive::to_usize(size),
            ::wasm_direct_core::primitive::ShortPrimitive::to_usize(align),
        )
        .map_err(|_| module_error(ErrorKind::InvalidModule))?;
        let (virt, phy) =
            allocate(&mut self.instance, self.heap_alloc, layout)?;
        Ok((virt, phy.cast()))
    }

    /// Answers the host provider this work reaches, for request-local policy.
    #[inline]
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.instance.host
    }

    /// Answers the future, parameter and return layouts the guest published.
    #[inline]
    pub const fn layout(
        &self,
    ) -> &::wasm_direct_core::dylib::abi::GuestFutureLayout {
        &self.layout
    }

    /// Answers how many bytes of manifest this work publishes.
    #[inline]
    pub fn manifest_len(&mut self) -> usize {
        self.manifest.len()
    }

    /// Answers the manifest bytes, or null where the work publishes none.
    ///
    /// Null for an empty manifest, because the caller reads the length beside
    /// it and dereferences a pointer to real bytes alone.
    #[inline]
    pub fn manifest_ptr(&mut self) -> *const u8 {
        if self.manifest.is_empty() {
            ::core::ptr::null()
        } else {
            self.manifest.as_ptr()
        }
    }

    /// Answers the host address of the guest's parameter slot.
    #[inline]
    pub fn params(&mut self) -> *mut ::core::ffi::c_void {
        // SAFETY: `open` checked the layout against the whole state block and
        // stopped the work where the block held less, so the offset this
        // applies lies inside an allocation that is still alive.
        unsafe { self.layout.params_unchecked(self.state_phy) }
    }

    /// Drives one started future one step further.
    ///
    /// A poll before a start traps: a future polled before its start is a
    /// caller's error, and the trap names which of the two ran.
    pub fn poll(&mut self) -> ::wasm_direct_core::dylib::abi::GuestPoll {
        match self.lifecycle {
            Lifecycle::Pending => self.enter(Role::Poll),
            Lifecycle::Ready => {
                ::wasm_direct_core::dylib::abi::GuestPoll::Ready
            }
            Lifecycle::Trapped { .. } => {
                ::wasm_direct_core::dylib::abi::GuestPoll::Trap
            }
            Lifecycle::Unstarted => {
                self.lifecycle = Lifecycle::Trapped { live: false };
                ::wasm_direct_core::dylib::abi::GuestPoll::Trap
            }
        }
    }

    /// Answers the host address of the guest's return slot.
    #[inline]
    pub fn ret(&self) -> *const ::core::ffi::c_void {
        // SAFETY: as in `params`, the layout holds against the whole state
        // block, checked before this work reaches a caller.
        unsafe { self.layout.ret_unchecked(self.state_phy) }
    }

    /// Enters the future for the first time.
    ///
    /// A start on a finished work starts a new invocation of the same work;
    /// a start on a pending work answers pending and keeps the one body
    /// running.
    pub fn start(&mut self) -> ::wasm_direct_core::dylib::abi::GuestPoll {
        match self.lifecycle {
            Lifecycle::Pending => {
                ::wasm_direct_core::dylib::abi::GuestPoll::Pending
            }
            Lifecycle::Trapped { .. } => {
                ::wasm_direct_core::dylib::abi::GuestPoll::Trap
            }
            Lifecycle::Ready | Lifecycle::Unstarted => self.enter(Role::Start),
        }
    }

    /// Answers the exact failure that trapped this work, with its location,
    /// for a caller that reads more than the bridge's category.
    #[inline]
    pub const fn trap(&self) -> Option<Error> {
        self.trap
    }

    /// Runs one lifecycle role over the guest's own state block.
    ///
    /// The lifecycle reads trapped-and-live while the role runs and moves on
    /// once it returns, so a role that runs forever leaves the work owing a
    /// cancellation.
    fn enter(
        &mut self,
        role: Role,
    ) -> ::wasm_direct_core::dylib::abi::GuestPoll {
        self.lifecycle = Lifecycle::Trapped { live: true };
        let record = self.work.function(role);
        match self
            .instance
            .invoke_record(record, &[u64::from(self.state_virt)])
        {
            Ok(0) => {
                self.lifecycle = Lifecycle::Pending;
                ::wasm_direct_core::dylib::abi::GuestPoll::Pending
            }
            Ok(_) => {
                self.lifecycle = Lifecycle::Ready;
                ::wasm_direct_core::dylib::abi::GuestPoll::Ready
            }
            Err(error) => {
                self.trap = Some(error);
                ::wasm_direct_core::dylib::abi::GuestPoll::Trap
            }
        }
    }

    /// Tells the host the work is over, once.
    ///
    /// A provider that answers `TerminationPending` still holds authority,
    /// so that one result reaches the caller and the next call asks again.
    fn finalize_host(&mut self, cancelled: bool) -> PortableResult<()> {
        if self.host_finalized {
            return Ok(());
        }
        let result = ::polytime_machine_host::Host::finalize_work(
            &mut self.instance.host,
            cancelled,
        );
        if matches!(
            result,
            Err(error) if error.kind() == ErrorKind::TerminationPending
        ) {
            return result;
        }
        self.host_finalized = true;
        result
    }
}

#[cfg(feature = "runtime-portable")]
impl<H> Drop for RuntimeWork<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// Cancels a live future, finalises the host, then returns the guest's
    /// state block to the guest's own allocator, in that order.
    ///
    /// A guest with a live future runs its drop role before its state is
    /// freed, and the state is freed once the host gives up its authority
    /// over the guest's memory.
    fn drop(&mut self) {
        let cancelled = self.lifecycle.is_live();
        if cancelled {
            self.lifecycle = Lifecycle::Trapped { live: false };
            let record = self.work.function(Role::Drop);
            let _dropped = self
                .instance
                .invoke_record(record, &[u64::from(self.state_virt)]);
        }
        let result = self.finalize_host(cancelled);
        if matches!(
            result,
            Err(error) if error.kind() == ErrorKind::TerminationPending
        ) {
            let _finalized = self.finalize_host(true);
        }
        if !self.host_finalized {
            return;
        }
        if !self.deallocated {
            self.deallocated = true;
            let record = self.work.function(Role::Dealloc);
            let _deallocated = self
                .instance
                .invoke_record(record, &[u64::from(self.state_virt)]);
        }
    }
}

/// Asks the guest's own allocator for one block, and resolves it.
///
/// The guest allocates its own memory, because the guest's allocator knows
/// where it places things.
#[cfg(feature = "runtime-portable")]
fn allocate<H>(
    instance: &mut RuntimeInstance<H>,
    record: u32,
    layout: ::core::alloc::Layout,
) -> PortableResult<(u32, *mut u8)>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    let size = u32::try_from(layout.size())
        .map_err(|_| module_error(ErrorKind::NumericOverflow))?;
    let align = u32::try_from(layout.align())
        .map_err(|_| module_error(ErrorKind::NumericOverflow))?;
    let virt =
        instance.invoke_record(record, &[u64::from(size), u64::from(align)])?;
    let virt = u32::try_from(virt)
        .map_err(|_| module_error(ErrorKind::NumericOverflow))?;
    let phy = pointer(instance, virt, layout)?.cast();
    Ok((virt, phy))
}

/// Reads the six words the guest wrote into its layout descriptor block.
///
/// Little-endian and field by field, because the block is an ABI the guest
/// writes and this side reads, and the encoding is what the two agree on.
#[cfg(feature = "runtime-portable")]
fn decode_layout(
    bytes: &[u8],
    width: ::polyasm_format::syscall::PointerWidth,
) -> PortableResult<::wasm_direct_core::dylib::abi::GuestFutureLayout> {
    let stride = ::polytime_core::consts::guest_layout_field_bytes(width);
    let field = |index: usize| -> PortableResult<usize> {
        let start = index
            .checked_mul(stride)
            .ok_or_else(|| module_error(ErrorKind::InvalidModule))?;
        let end = start
            .checked_add(stride)
            .ok_or_else(|| module_error(ErrorKind::InvalidModule))?;
        let word = bytes
            .get(start..end)
            .ok_or_else(|| module_error(ErrorKind::InvalidModule))?;
        let mut held = [0_u8; ::core::mem::size_of::<u64>()];
        held.get_mut(..word.len())
            .ok_or_else(|| module_error(ErrorKind::InvalidModule))?
            .copy_from_slice(word);
        usize::try_from(u64::from_le_bytes(held))
            .map_err(|_| module_error(ErrorKind::NumericOverflow))
    };
    let sized = |size: usize, align: usize| {
        ::core::alloc::Layout::from_size_align(size, align)
            .map_err(|_| module_error(ErrorKind::InvalidModule))
    };
    let future = sized(field(0)?, field(1)?)?;
    let params = sized(field(2)?, field(3)?)?;
    let ret = sized(field(4)?, field(5)?)?;
    let layout = ::wasm_direct_core::dylib::abi::GuestFutureLayout::new(
        future, params, ret,
    );
    layout
        .validate()
        .map_err(|_| module_error(ErrorKind::InvalidModule))?;
    Ok(layout)
}

/// Returns one block to the guest's own allocator.
#[cfg(feature = "runtime-portable")]
fn deallocate<H>(
    instance: &mut RuntimeInstance<H>,
    record: u32,
    virt: u32,
    layout: ::core::alloc::Layout,
) -> PortableResult<()>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    let size = u32::try_from(layout.size())
        .map_err(|_| module_error(ErrorKind::NumericOverflow))?;
    let align = u32::try_from(layout.align())
        .map_err(|_| module_error(ErrorKind::NumericOverflow))?;
    instance.invoke_record(
        record,
        &[u64::from(virt), u64::from(size), u64::from(align)],
    )?;
    Ok(())
}

/// Stops where the guest's state block overlaps the descriptor block.
///
/// The guest answers both addresses itself, and the two blocks hold two
/// different things, so they stand apart.
#[cfg(feature = "runtime-portable")]
fn ensure_disjoint(
    first_virt: u32,
    first: ::core::alloc::Layout,
    second_virt: u32,
    second: ::core::alloc::Layout,
) -> PortableResult<()> {
    let length = |layout: ::core::alloc::Layout| {
        u64::try_from(layout.size())
            .map_err(|_| module_error(ErrorKind::NumericOverflow))
    };
    let first_start = u64::from(first_virt);
    let second_start = u64::from(second_virt);
    let first_end = first_start
        .checked_add(length(first)?)
        .ok_or_else(|| module_error(ErrorKind::NumericOverflow))?;
    let second_end = second_start
        .checked_add(length(second)?)
        .ok_or_else(|| module_error(ErrorKind::NumericOverflow))?;
    if first_start < second_end && second_start < first_end {
        return Err(module_error(ErrorKind::InvalidModule));
    }
    Ok(())
}

/// Resolves one guest address to a host pointer, alignment checked against
/// the guest address the guest's allocator promised it for.
#[cfg(feature = "runtime-portable")]
fn pointer<H>(
    instance: &mut RuntimeInstance<H>,
    virt: u32,
    layout: ::core::alloc::Layout,
) -> PortableResult<*mut ::core::ffi::c_void>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    let address = ::wasm_direct_core::primitive::ShortPrimitive::to_usize(virt);
    if !address.is_multiple_of(layout.align()) {
        return Err(module_error(ErrorKind::InvalidModule));
    }
    let bytes = ::polytime_machine_host::PortableGuestMemory::write(
        &mut instance.memory,
        u64::from(virt),
        layout.size(),
        None,
    )?;
    Ok(bytes.as_mut_ptr().cast())
}

/// Reads the guest's layout descriptor block back out of guest memory.
#[cfg(feature = "runtime-portable")]
fn read_layout<H>(
    instance: &mut RuntimeInstance<H>,
    virt: u32,
    width: ::polyasm_format::syscall::PointerWidth,
) -> PortableResult<::alloc::vec::Vec<u8>>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    let bytes = ::polytime_machine_host::PortableGuestMemory::read(
        &instance.memory,
        u64::from(virt),
        ::polytime_core::consts::guest_layout_bytes(width),
        None,
    )?;
    Ok(bytes.to_vec())
}

/// The generic guest bridge, answered by the work this crate runs.
///
/// Implemented once here, so every consumer reaches the same seven
/// delegations. A caller that reads more than a category out of a trap reads
/// [`RuntimeWork::trap`].
#[cfg(feature = "runtime-portable")]
impl<H> ::wasm_direct_core::dylib::handle::GuestWorkHandle for RuntimeWork<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// Answers what the guest published, unchanged.
    #[inline]
    fn layout(&self) -> &::wasm_direct_core::dylib::abi::GuestFutureLayout {
        Self::layout(self)
    }

    /// Answers how many bytes of manifest this work publishes.
    #[inline]
    fn manifest_len(&mut self) -> usize {
        Self::manifest_len(self)
    }

    /// Answers the manifest bytes, or null where the work publishes none.
    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        Self::manifest_ptr(self)
    }

    /// Answers the host address of the guest's parameter slot.
    #[inline]
    fn params(&mut self) -> *mut ::core::ffi::c_void {
        Self::params(self)
    }

    /// Drives one started future one step further.
    #[inline]
    fn poll(&mut self) -> ::wasm_direct_core::dylib::abi::GuestPoll {
        Self::poll(self)
    }

    /// Answers the host address of the guest's return slot.
    #[inline]
    fn ret(&self) -> *const ::core::ffi::c_void {
        Self::ret(self)
    }

    /// Enters the future for the first time.
    #[inline]
    fn start(&mut self) -> ::wasm_direct_core::dylib::abi::GuestPoll {
        Self::start(self)
    }
}
