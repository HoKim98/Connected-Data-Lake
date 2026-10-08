//! One `.poly`, one chosen combination, and nothing else.
//!
//! This crate is the facade `DESIGN.md` names. It defines no execution, no
//! encoding and no policy: choosing how a program is reached belongs to a
//! `polytime-backend-*`, the assembly and the running state of a device
//! belong to a `polytime-machine-*`, deciding which record goes to which
//! device belongs to [`::polytime_core::placement::Placement`], and checking
//! and rewriting the IR belongs to a `polytime-plugin-*`. What is left over
//! is the act of naming four of those together and walking them in order, and
//! that is the whole of [`Runtime`].
//!
//! Which is why nothing but [`Runtime`] lives here. A name that appears both
//! in a facade and in the crate that defines it has two definitions, one of
//! them stale, and a feature combination decides which one a build gets. So
//! this crate re-exports nothing: a caller that needs
//! [`::polytime_core::backend::Reach`] or `polytime-machine-host`'s virtual
//! memory names the crate that owns it, and there is one place to read when
//! it changes.
//!
//! # A combination is a type
//!
//! `Runtime<F, G, B, L>` is the combination, written down. `()` implements
//! every boundary as the no-op, [`::polytime_core::plugin::ChainPlugin`]
//! carries order, and every type parameter here defaults to `()`, so
//! `Runtime::default()` is the baseline that moves nothing and checks nothing,
//! the measurement every other combination has to beat. Building up from it is
//! [`Runtime::with_frontend`] and its three siblings, each of which answers a
//! `Runtime` of a *different type*: the combination is not a field to
//! set, it is the type the compiler now holds, and a combination that does not
//! fit together fails to compile rather than failing to run.
//!
//! # Why the machine is an argument and not a parameter
//!
//! A machine borrows the buffers it emits into (`NativeMachine::new(.., &mut
//! code, &mut map, ..)`), so a `Runtime` that held one would carry that borrow
//! for its whole life and could not be built before the buffers it will write.
//! The design's answer to a set of unlike machines is the `Machines<P>` tuple,
//! which [`::polytime_core::backend::Backend::place`] does not yet take: that
//! method is written against `&mut [&mut M]`, one machine type at a time. Until
//! the tuple lands, the machine is handed to [`Runtime::reach`] and
//! [`Runtime::run`] at the call, which is the same shape the backend boundary
//! itself has.
//!
//! # Features
//!
//! The `cfg` branches here are the only ones the design allows anywhere, and
//! each is the feature-or-no-op selection and nothing more:
//! `runtime-interpreter` links the stepping backend, `runtime-jit` the
//! ahead-of-time one, `runtime-portable` the host machine. A feature that is
//! off leaves `()` in the type parameter it would have filled, so no caller
//! asks with a `cfg` whether a boundary exists.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod consts;
mod global;

#[cfg(feature = "runtime-portable")]
use ::polyasm_format::work::{Role, Work};
#[cfg(feature = "runtime-portable")]
use ::polyasm_format::SectionKind;
use ::polyasm_format::{Header, syscall::Id, work::Table};
#[cfg(feature = "runtime-portable")]
use ::polyasm_format::ir::Program as _;
/// Named only where a body is entered, which is the one place a failure
/// has a record to name. A build with no portable lane enters none, so
/// importing it unconditionally would name a type this crate never spells.
#[cfg(feature = "runtime-portable")]
use ::polytime_core::portable::error::InFunction;
use ::polytime_core::{
    Result,
    backend::{Backend, Directing, Extending, Extent, Reach},
    capability::Capabilities,
    environment::Environment,
    frontend::Frontend,
    machine::Machine,
    placement::Placement,
    plugin::{Plugin, Transforming},
    portable::{
        container, decode,
        error::{Error, ErrorKind, Result as PortableResult},
        link::{self, LinkedImage},
    },
};

/// One combination of the four boundaries, and the only item this crate has.
///
/// The four type parameters are the four arrows of
/// `source -> Frontend -> Plugin -> Backend -> Machine`, minus the machine,
/// which is handed over at the call for the reason the module documentation
/// gives. They are ordered as the pipeline runs so that a combination reads
/// in the direction it executes.
///
/// Every parameter defaults to `()`, which is the no-op implementation of
/// each boundary itself: `Runtime::default()`
/// translates nothing, checks nothing, reaches nothing and moves no record
/// off the default machine. That is a runnable baseline and not an error
/// state, which is what lets a caller assemble a combination one
/// [`Runtime::with_frontend`] at a time from something that
/// type-checks on its own.
///
/// `Copy` and `Clone` are derived because a combination is a description and
/// not a resource: nothing here owns a buffer, a mapping or a file, so
/// handing the same combination to two compilations must not require
/// building it twice. The derives carry their own bounds, so a boundary that
/// is not `Copy` simply makes this `Runtime` not `Copy` rather than failing
/// to compile.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Runtime<F = (), G = (), B = (), L = ()> {
    /// The execution strategy every record is reached through.
    backend: B,

    /// The source language this combination accepts.
    frontend: F,

    /// The policy that answers which machine each record runs on.
    placement: L,

    /// The check-and-rewrite stage, which is also what the backend reads as
    /// its [`::polytime_core::plugin::Guard`].
    plugin: G,
}

impl<F, G, B, L> Runtime<F, G, B, L> {
    /// Names one combination of the four boundaries.
    ///
    /// The arguments are in pipeline order, because
    /// the order they run in is the one thing a reader has to get right
    /// about a combination and a call site is where it is easiest to get
    /// wrong.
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
    /// through.
    ///
    /// Borrowed rather than copied: a backend may carry its options, and a
    /// caller that wants to read `AheadOfTime::triple` should not have to
    /// clone the whole strategy to do it.
    #[inline]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Answers the frontend this combination accepts source through.
    #[inline]
    pub const fn frontend(&self) -> &F {
        &self.frontend
    }

    /// Reads one `.poly` the whole way down to the records a walk directs.
    ///
    /// Four steps and no shortcut: the envelope, the section table, the linker,
    /// the instruction decoder. Stopping earlier answers something that looks
    /// like a program and is not one (relocations unapplied, bodies still
    /// per-record byte strings, calls naming a relocation target where a
    /// program counter belongs), so a walk over it reaches nothing a real
    ///
    /// It is a method of `Runtime` and not a free function because reading a
    /// `.poly` is the whole of what this crate does. It carries no
    /// bound on the four boundaries, since a container is a container before
    /// any of them is chosen: a caller may read an image to inspect it and
    /// never reach it at all.
    ///
    /// The failure type is the decoder's own, which carries the record and
    /// the program counter it happened at. A refusal the decoder raised and
    /// one a machine raised are then the same type and compare as one, which
    /// is the whole point of that type living in `polytime-core` rather than
    /// in either end.
    #[inline]
    #[cfg_attr(
        feature = "tracing",
        ::tracing::instrument(
            name = "runtime_image",
            level = "debug",
            skip_all
        )
    )]
    pub fn image(
        &self,
        bytes: &[u8],
        heap_end: Option<u64>,
    ) -> PortableResult<RuntimeImage> {
        let container::ExecutableContainer { header, sections } =
            container::decode(bytes)?;
        let linked = link::link(link::Linkable {
            header,
            heap_end,
            sections: &sections,
        })?;
        let program = decode::decode_linked(&linked)?;
        for id in program.host_calls() {
            if !linked.imports.contains(&id) {
                return Err(refusal(ErrorKind::InvalidModule));
            }
        }
        Ok(RuntimeImage {
            header,
            linked,
            program,
        })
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

    /// Answers the same combination with a different execution strategy.
    ///
    /// The answer is a `Runtime` of a different type, which is the point: a
    /// strategy is not a field to reassign, it is part of the name of
    /// the combination, so swapping it renames the whole thing and the
    /// compiler rechecks that the four still fit together.
    #[inline]
    pub fn with_backend<T>(self, backend: T) -> Runtime<F, G, T, L> {
        Runtime {
            backend,
            frontend: self.frontend,
            placement: self.placement,
            plugin: self.plugin,
        }
    }

    /// Answers the same combination reading a different source language.
    #[inline]
    pub fn with_frontend<T>(self, frontend: T) -> Runtime<T, G, B, L> {
        Runtime {
            backend: self.backend,
            frontend,
            placement: self.placement,
            plugin: self.plugin,
        }
    }

    /// Answers the same combination under a different placement policy.
    #[inline]
    pub fn with_placement<T>(self, placement: T) -> Runtime<F, G, B, T> {
        Runtime {
            backend: self.backend,
            frontend: self.frontend,
            placement,
            plugin: self.plugin,
        }
    }

    /// Answers the same combination under a different check-and-rewrite
    /// stage.
    ///
    /// A chain of stages is one value, because
    /// [`::polytime_core::plugin::ChainPlugin`] is itself a plugin and `()`
    /// is its identity. So this method installs a whole chain as readily as
    /// one stage, and this crate needs no separate way to add one.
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
    F: Frontend,
    G: Plugin<F::Output>,
    B: Backend<F::Output>,
    L: Placement<F::Output>,
{
    /// Answers exactly what [`Runtime::reach`] would ask of a machine.
    ///
    /// Forwarded rather than derived, because only the backend knows how many
    /// records and directives survive its own decisions and only the machine
    /// knows what a directive costs it. A caller sizes the buffers it lends a
    /// machine from this, so an answer this crate invented would be an
    /// invented allocation.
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
    /// The IR is taken translated and rewritten, because a
    /// caller that reaches record by record (which is what a lazy backend is)
    /// must not retranslate the program on every entry. [`Runtime::run`] is the
    /// whole path for a caller that enters once.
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
        self.backend.reach_ir(Directing {
            machine,
            plugin: &self.plugin,
            program,
            reach,
        })
    }

    /// Runs one source unit through the whole combination.
    ///
    /// This is the method the crate exists for, and it is three delegations:
    /// the frontend answers the IR, the plugin checks and rewrites it, the
    /// backend reaches it on the machine. Nothing is decided here.
    ///
    /// The capabilities handed to the plugin are the machine's own answer and
    /// not an argument. A plugin's one window onto the target is
    /// [`Capabilities`], so letting a caller state them separately would let
    /// a rewrite be checked against a target that is not the one the backend
    /// then emits for.
    #[inline]
    #[cfg_attr(
        feature = "tracing",
        ::tracing::instrument(name = "runtime_run", level = "debug", skip_all)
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
    /// Separate from [`Runtime::run`] because a `.poly` translated once is
    /// entered many times, and because a caller that only wants to inspect
    /// the IR should not have to name a machine to get it.
    #[inline]
    pub fn translate(&self, source: &[u8]) -> Result<F::Output> {
        self.frontend.translate(source)
    }

    /// Checks and rewrites one program in place, before any of it is lowered.
    ///
    /// Held mutably and answering nothing, exactly as
    /// [`Plugin::transform`] is, so a stage that has nothing to rewrite costs
    /// no copy. An `Err` refuses the whole compilation; a refusal at one site
    /// inside a body is [`::polytime_core::plugin::Refusal`] and reaches the
    /// caller from the walk instead.
    #[inline]
    pub fn transform(
        &self,
        program: &mut F::Output,
        capabilities: &Capabilities,
    ) -> Result<()> {
        self.plugin.transform(Transforming {
            capabilities,
            ir: program,
        })
    }
}

#[cfg(feature = "runtime-jit")]
impl Runtime<(), (), ::polytime_backend_aot::AheadOfTime, ()> {
    /// Names the combination that compiles every record before any is
    /// entered.
    ///
    /// The frontend, the plugin and the placement are `()`, which is the
    /// baseline the benchmarks are taken under: no stage rewrites, and every
    /// record stays on the default machine. A caller that wants any of the
    /// three names it with [`Runtime::with_frontend`] and its siblings, so
    /// what a measurement had turned on is read off one type.
    ///
    /// This constructor is the whole of what the `runtime-jit` feature does
    /// here. Without it the crate never names `polytime-backend-aot`, and
    /// `Runtime::default()` is still a runnable combination.
    #[inline]
    pub fn ahead_of_time() -> Self {
        Self::new((), (), ::polytime_backend_aot::AheadOfTime::default(), ())
    }
}

#[cfg(feature = "runtime-interpreter")]
impl Runtime<(), (), ::polytime_backend_interpret::InterpretBackend, ()> {
    /// Names the combination that steps a record where it stands.
    ///
    /// The final fallback of the design, and the one combination whose
    /// machine is `()`: an interpreter needs an
    /// [`::polytime_core::environment::Environment`] and emits nothing, which
    /// is why it is reached with the no-op machine rather than with a
    /// lowering that would never be asked to spell an instruction.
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

/// One `.poly`, decoded and linked, as [`Runtime::image`] answers it.
///
/// Held as one value, because a linked image and a decoded program are only
/// correct together: the record table indexes bodies
/// the linker laid out, so a caller holding one without the other can index
/// into the wrong layout and never learn that it did.
///
/// Nothing is copied out of it. Every accessor borrows, because the data
/// image is the guest's whole address space and the record table is one entry
/// per instruction of the program: a `.poly` of four thousand records would
/// pay for the copy on every read.
#[derive(Clone, Debug)]
pub struct RuntimeImage {
    /// The container header, which is where the guest's page count is said.
    ///
    /// Kept whole rather than copied field by field: the header is the
    /// artifact's own statement about itself, and a reader that needs a
    /// second field of it should not have to change this struct to get one.
    header: Header,

    /// The relocated image: data, entry, imports, bodies at their counters.
    linked: LinkedImage,

    /// The record table a walk indexes, decoded from the linked bodies.
    program: decode::Program,
}

impl RuntimeImage {
    /// Answers the guest data image, at the offsets the guest addresses it by.
    ///
    /// This is what a caller copies into the reservation an ahead-of-time
    /// guest runs in: the image addresses its memory by absolute constant, so
    /// the bytes go where the linker put them and nowhere else.
    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.linked.data
    }

    /// Answers the record the image names as its entry, if it names one.
    ///
    /// `Option`, because a library image names no entry and record zero is a
    /// real record.
    #[inline]
    pub fn entry(&self) -> Option<u32> {
        self.linked.entry
    }

    /// Answers every host operation this image reaches for.
    ///
    /// Read by a caller that has to decide whether the environment it is
    /// about to run the guest in can serve it, which is a question that has
    /// to be answered before the guest is entered, and long before the first
    /// call that fails.
    #[inline]
    pub fn imports(&self) -> &[Id] {
        &self.linked.imports
    }

    /// Answers the work lifecycle table, where the image publishes one.
    ///
    /// An image compiled as a plain program publishes none, so this is
    /// `Option`, because "this artifact declares no works"
    /// and "this artifact declares zero works" are different facts, and a
    /// caller looking for a work to serve has to tell them apart.
    #[inline]
    pub fn lifecycle(&self) -> Option<&Table> {
        self.linked.lifecycle.as_ref()
    }

    /// Answers how many bytes of linear memory the guest asks for.
    ///
    /// Read from the container header rather than from the data image,
    /// because a guest that reserves memory it has not initialised asks for
    /// more than its data occupies and an allocation sized from the data
    /// would be short by exactly that.
    #[inline]
    pub fn memory_bytes(&self) -> u64 {
        self.header.memory_bytes
    }

    /// Answers the width every guest address of this image is spelled at.
    ///
    /// The guest heap grows from the placed data up to the stack window this
    /// width selects, so a caller bounding the heap reads both from here.
    #[inline]
    pub fn pointer_width(&self) -> ::polyasm_format::syscall::PointerWidth {
        self.linked.pointer_width
    }

    /// Answers every byte range of the image a store may not write.
    ///
    /// Borrowed from the linker's answer, which is the only place that knows:
    /// read-only-ness is a property of the section a datum belongs to
    /// and is lost once the image is one flat vector.
    #[inline]
    pub fn read_only(&self) -> &[::core::ops::Range<usize>] {
        &self.linked.read_only
    }

    /// Answers the record table a walk indexes.
    ///
    /// Borrowed and not owned, so that one image serves every walk over it, an
    /// ahead-of-time compilation opens every record from the same table a later
    /// inspection reads.
    #[inline]
    pub fn program(&self) -> &decode::Program {
        &self.program
    }

    /// Answers the name the compiler gave one record of this image.
    ///
    /// The linker keeps a body's name beside its bytes, so this is the one
    /// place a compiler-visible symbol survives into a loaded image. A caller
    /// asks for it to name what a work is entered under: a work's numeric
    /// identity is a hash of its namespace and its name and cannot be read
    /// back, and its manifest is whatever the guest declared there rather than
    /// a name. The records a lifecycle points at are named after the work, so
    /// the name is read off one of them.
    ///
    /// Answers nothing for a record the image does not define, and an empty
    /// name for one the compiler left unnamed.
    #[inline]
    pub fn record_name(&self, record: u32) -> Option<&str> {
        self.linked
            .functions
            .iter()
            .find(|function| function.record == record)
            .map(|function| function.name.as_str())
    }

    /// Answers every function start a relocation resolved to: the complete
    /// set of program counters an indirect call can name.
    #[inline]
    pub fn addressed(&self) -> &[u32] {
        &self.linked.addressed
    }
}

/// The refusal this crate raises where a container does not hold together.
///
/// It carries no record and no program counter because no body is
/// entered yet: a container that does not decode fails before any body has a
/// counter to name, and inventing one would put a location in a report that
/// no instruction ever occupied.
///
/// What it does carry is the coordinate of whoever asked. A kind alone names
/// the category and never the question: every reader of a refusal raised here
/// saw one and the same conversion site, and a single call site could not be
/// told from any of the others. [`::core::panic::Location::caller`] under
/// `#[track_caller]` answers that with the line that asked and costs the
/// caller nothing when it does not fail.
#[inline]
#[track_caller]
fn refusal(kind: ErrorKind) -> Error {
    Error::in_module(kind).from_origin(::core::panic::Location::caller())
}

/// A `.poly` that publishes works, bound to the host they will reach.
///
/// The module is the pairing and nothing else: an image on its own cannot be
/// run, because the host operations it imports have to be served by something,
/// and a host on its own serves nothing. Binding them is what
/// [`RuntimeWorkModule::with_host`] does, and it is the point at which an
/// unserved import is refused, before a work is instantiated and long before
/// the first call that reaches for it.
///
/// The image is shared by [`::alloc::sync::Arc`] because every template and
/// every work made from this module reads the same relocated bytes and the
/// same record table. Copying them per work would repeat the decode for every
/// instance of one guest.
/// What a caller decides about a stepped run of this module is carried here
/// rather than defaulted where a body is entered: a backend assembled at the
/// instance would answer whatever this crate was compiled to prefer, and no
/// caller could ask a run to shape a body differently.
#[cfg(feature = "runtime-portable")]
#[derive(Clone)]
pub struct RuntimeWorkModule<
    H = ::polytime_machine_host::UnsupportedPortableHost,
> {
    /// The backend every record of every work of this module is entered
    /// through.
    ///
    /// Held from the decode onward, because which policy shaped a body is a
    /// property of the module a caller asked for: two modules read from the
    /// same bytes under two policies are two different runs, and a backend
    /// built where the memory is allocated could not tell them apart.
    #[cfg(feature = "runtime-interpreter")]
    backend: ::polytime_backend_interpret::InterpretBackend,

    /// The host every work of this module reaches for an imported operation.
    host: H,

    /// The decoded, linked `.poly` every template and work of this module
    /// reads.
    image: ::alloc::sync::Arc<RuntimeImage>,

}

/// Answers how many guest pages a declared linear memory of `bytes` occupies.
///
/// The wire format declares a memory in bytes and the host allocates in guest
/// pages, so the byte count is rounded up to the page that holds its last
/// byte. A declaration too large to be counted in pages answers nothing rather
/// than a wrapped count.
#[cfg(feature = "runtime-portable")]
#[inline]
fn guest_pages(bytes: u64) -> Option<u32> {
    use ::wasm_direct_core::primitive::{BigPrimitive, Primitive};

    let page_bytes =
        u64::from_usize(::polytime_machine_host::fixed::guest_page_bytes());
    bytes.div_ceil(page_bytes).try_to_u32()
}

#[cfg(feature = "runtime-portable")]
impl RuntimeWorkModule<::polytime_machine_host::UnsupportedPortableHost> {
    /// Reads one `.poly` that must publish a work lifecycle table.
    ///
    /// An artifact with no table is refused here, and never answered as a
    /// module with no works: "this is not a module" and "this module
    /// publishes nothing" are different facts, and a caller looking for a
    /// work to serve has to tell them apart.
    ///
    /// The host it starts bound to serves nothing, so a module read this way
    /// can be inspected but not run until [`RuntimeWorkModule::with_host`]
    /// gives it one. That is the no-op standing where a real implementation
    /// has not been named, which is what keeps the absence of a host out of
    /// the type.
    ///
    /// What the shape passes decide is this crate's own preference, which is
    /// the answer a caller that has not stated one asks for.
    /// [`RuntimeWorkModule::decode_shaped`] is the door for a caller that has.
    pub fn decode(bytes: &[u8]) -> PortableResult<Self> {
        Ok(Self {
            #[cfg(feature = "runtime-interpreter")]
            backend: ::polytime_backend_interpret::InterpretBackend::default(),
            host: ::polytime_machine_host::UnsupportedPortableHost,
            image: Self::opened(bytes, true)?,
        })
    }

    /// Reads one `.poly` whose bodies are shaped the way `shape` asks.
    ///
    /// The same container and the same checks as [`RuntimeWorkModule::decode`],
    /// and one difference: the policy the shape passes run under is the
    /// caller's rather than this crate's. A caller measuring what one pass
    /// decides needs exactly that difference and nothing else, so the two
    /// doors share the reading and part only over the backend they carry.
    #[cfg(feature = "runtime-interpreter")]
    pub fn decode_shaped(
        bytes: &[u8],
        shape: ::polytime_backend_interpret::analysis::ShapeOptions,
    ) -> PortableResult<Self> {
        use ::polytime_backend_interpret::{
            InterpretBackend, InterpretOptions,
        };

        Ok(Self {
            backend: InterpretBackend::new(InterpretOptions {
                shape,
                ..InterpretOptions::default()
            }),
            host: ::polytime_machine_host::UnsupportedPortableHost,
            image: Self::opened(bytes, true)?,
        })
    }

    /// Decodes, links and checks one container, and answers the image.
    ///
    /// Shared by both doors so that what makes a container a module is
    /// answered in one place: a second reading would be a second opinion on
    /// whether an artifact publishes works.
    fn opened(
        bytes: &[u8], require_lifecycle: bool,
    ) -> PortableResult<::alloc::sync::Arc<RuntimeImage>> {
        let envelope = container::decode(bytes)?;
        let width = envelope.sections.iter()
            .find(|section| section.standardized_kind() == SectionKind::PolytimeExecutable)
            .and_then(|section| ::polyasm_format::executable::decode(section).ok())
            .and_then(|image| image.pointer_width())
            .ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
        let heap_end = ::polytime_machine_host::portable::memory::stack_base_for(width)
            .map(|edge| edge.min(u64::from(u32::MAX)));
        let runtime = Runtime::<(), (), (), ()>::default();
        let image = runtime.image(bytes, heap_end)?;
        if require_lifecycle && image.lifecycle().is_none() {
            return Err(refusal(ErrorKind::InvalidModule));
        }
        let Some(pages) = guest_pages(image.memory_bytes()) else {
            return Err(refusal(ErrorKind::InvalidModule));
        };
        if !::polytime_machine_host::portable::memory::private_stack_pages_for(pages, width) {
            return Err(refusal(ErrorKind::InvalidModule));
        }
        Ok(::alloc::sync::Arc::new(image))
    }

    /// Bind a host directly to an offline record capture. The capture object
    /// alone receives an image containing accelerator requests; normal work
    /// instantiation retains its accelerator admission rule.
    #[cfg(feature = "runtime-interpreter")]
    pub fn record_capture_with_host<T>(self, host: T)
        -> PortableResult<RuntimeRecordCapture<T>>
    where
        T: Clone + ::polytime_machine_host::Host
            + ::polytime_machine_host::PortableHost,
    {
        RuntimeWorkModule {
            backend: self.backend,
            host,
            image: self.image,
        }.record_capture()
    }

    /// Open an offline constructor snapshot directly from a PolyASM image.
    /// Constructor-only images need no published work lifecycle. This entry
    /// creates only a guarded record capture and never a normal work module.
    #[cfg(feature = "runtime-interpreter")]
    pub fn decode_for_record_capture(
        bytes: &[u8],
    ) -> PortableResult<RuntimeRecordCapture<::polytime_machine_host::UnsupportedPortableHost>> {
        let image = Self::opened_capture(bytes)?;
        let width = image.linked.pointer_width;
        let ceiling = ::polytime_machine_host::portable::memory::stack_base_for(width)
            .ok_or_else(|| refusal(ErrorKind::MemoryUnavailable))?
            .min(u64::from(u32::MAX) + 1);
        let floor = (ceiling / 4).max(image.memory_bytes());
        let instance = RuntimeInstance::new_from_parts(
            image,
            ::polytime_machine_host::UnsupportedPortableHost,
            ::polytime_backend_interpret::InterpretBackend::default(),
        )?;
        Ok(RuntimeRecordCapture {
            instance,
            heap_alloc: None,
            capture_top: ceiling,
            capture_floor: floor,
        })
    }

    /// Keep the full PolyASM64 guest aperture for checkpoint shards larger
    /// than four gigabytes. All returned capture addresses use u64.
    #[cfg(feature = "runtime-interpreter")]
    pub fn decode_for_wide_record_capture(
        bytes: &[u8],
    ) -> PortableResult<RuntimeRecordCapture<::polytime_machine_host::UnsupportedPortableHost>> {
        let image = Self::opened_capture(bytes)?;
        let ceiling = ::polytime_machine_host::portable::memory::stack_base_for(
            image.linked.pointer_width)
            .ok_or_else(|| refusal(ErrorKind::MemoryUnavailable))?;
        let floor = (ceiling / 4).max(image.memory_bytes());
        let instance = RuntimeInstance::new_from_parts(
            image,
            ::polytime_machine_host::UnsupportedPortableHost,
            ::polytime_backend_interpret::InterpretBackend::default(),
        )?;
        Ok(RuntimeRecordCapture {
            instance, heap_alloc: None,
            capture_top: ceiling, capture_floor: floor,
        })
    }

    #[cfg(feature = "runtime-interpreter")]
    fn opened_capture(bytes: &[u8])
        -> PortableResult<::alloc::sync::Arc<RuntimeImage>> {
        let envelope = container::decode(bytes)?;
        let low_ceiling = ::polytime_machine_host::portable::memory::stack_base_for(
            ::polyasm_format::syscall::PointerWidth::Bits32)
            .ok_or_else(|| refusal(ErrorKind::MemoryUnavailable))?;
        // The guest allocator owns the low quarter. Offline capture reserves
        // checkpoint spans downward from the high three quarters.
        let heap_end = low_ceiling / 4;
        let runtime = Runtime::<(), (), (), ()>::default();
        let image = runtime.image(bytes, Some(heap_end))?;
        if image.memory_bytes() > heap_end || envelope.header.memory_bytes > heap_end {
            return Err(refusal(ErrorKind::InvalidModule));
        }
        let width = image.linked.pointer_width;
        let pages = guest_pages(image.memory_bytes())
            .ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
        if !::polytime_machine_host::portable::memory::private_stack_pages_for(pages, width) {
            return Err(refusal(ErrorKind::InvalidModule));
        }
        Ok(::alloc::sync::Arc::new(image))
    }
}

#[cfg(feature = "runtime-portable")]
impl<H> RuntimeWorkModule<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// Answers every host operation this module's code reaches for.
    ///
    /// What an installer inspects before [`RuntimeWorkModule::with_host`]
    /// refuses a provider, so the refusal can be anticipated rather than
    /// only reported.
    #[inline]
    pub fn imports(&self) -> &[Id] {
        self.image.imports()
    }

    /// Answers every execution-authoritative numeric work identity.
    ///
    /// PolyASM deleted `export` and `import`, so a work carries neither a
    /// namespace nor a name: the table is addressed by number alone.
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
    /// The check is here and not at the call, because a guest that reaches an
    /// unserved operation runs part of itself first: refusing at binding
    /// time is what makes "this host serves this module" a fact the type
    /// carries, with no hope left for each call to test.
    pub fn with_host<T>(self, host: T) -> PortableResult<RuntimeWorkModule<T>>
    where
        T: ::polytime_machine_host::Host
            + ::polytime_machine_host::PortableHost,
    {
        if self.image.imports().iter().any(|id| !host.supports(*id)) {
            return Err(refusal(ErrorKind::UnsupportedSyscall));
        }
        if self.image.program().records().any(|record| {
            self.image.program().request(record).architecture()
                == Some(::polyasm_format::ir::Architecture::Npu)
        }) {
            return Err(refusal(ErrorKind::LaneUnavailable));
        }
        Ok(RuntimeWorkModule {
            #[cfg(feature = "runtime-interpreter")]
            backend: self.backend,
            host,
            image: self.image,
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
    /// A template and not an instance, because a module publishes one work
    /// per offloadable graph unit and a caller looking for one of them has to
    /// read every manifest. Allocating a fixed memory for each candidate only
    /// to discard it is a cost the reader does not owe.
    pub fn get(&self, id: u32) -> PortableResult<RuntimeWorkTemplate<H>> {
        let table = self
            .image
            .lifecycle()
            .ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
        let work = table
            .get(id)
            .cloned()
            .ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
        Ok(RuntimeWorkTemplate {
            #[cfg(feature = "runtime-interpreter")]
            backend: self.backend.clone(),
            heap_alloc: table.heap_alloc,
            heap_dealloc: table.heap_dealloc,
            host: self.host.clone(),
            image: self.image.clone(),
            work,
        })
    }
}

/// One published work, ready to be instantiated as many times as asked.
///
/// It holds no guest memory, which is the whole reason it exists apart from
/// [`RuntimeWork`]: a manifest is a property of the work and not of a running
/// instance of it, so reading one must not cost an allocation.
#[cfg(feature = "runtime-portable")]
#[derive(Clone)]
pub struct RuntimeWorkTemplate<H> {
    /// The backend every record of every work cut from this template is
    /// entered through.
    ///
    /// Carried from the module rather than assembled here, so every work of
    /// one module is entered under the one policy that module was read
    /// under.
    #[cfg(feature = "runtime-interpreter")]
    backend: ::polytime_backend_interpret::InterpretBackend,

    /// The record the guest's own allocator answers an allocation from.
    heap_alloc: u32,

    /// The record the guest's own allocator returns an allocation to.
    heap_dealloc: u32,

    /// The host this work will reach for an imported operation.
    host: H,

    /// The image this work's records are read from.
    image: ::alloc::sync::Arc<RuntimeImage>,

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
    /// A `CStr` because the manifest is published as the guest wrote it, with
    /// its terminator, and reinterpreting those bytes is the caller's to do:
    /// this crate has no opinion on whether a manifest is JSON.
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
    /// The five records a work names are named after the work, so this is what
    /// a caller reads to learn the symbol a work is entered under. It asks for
    /// a role rather than answering one name, because which record carries the
    /// spelling is the caller's to decide and every one of the five carries it.
    #[inline]
    pub fn record_name(
        &self,
        role: ::polyasm_format::work::Role,
    ) -> Option<&str> {
        self.image.record_name(self.work.function(role))
    }

    /// Creates one work over a newly allocated, permanently fixed memory.
    ///
    /// The allocation is made here and never grown, because the guest
    /// addresses it by offset from a fixed base: a memory that moved would
    /// invalidate every pointer the guest holds.
    pub fn instantiate(&self) -> PortableResult<RuntimeWork<H>> {
        let instance = RuntimeInstance::new(self)?;
        let width = self.image.linked.pointer_width;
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
/// Guest memory belongs to this object and retains all allocations after
/// each call so a compiler can inspect the resulting object graph.
#[cfg(feature = "runtime-interpreter")]
pub struct RuntimeRecordCapture<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    instance: RuntimeInstance<H>,
    heap_alloc: Option<u32>,
    capture_top: u64,
    capture_floor: u64,
}

#[cfg(feature = "runtime-interpreter")]
struct CaptureAdmission {
    denied: ::alloc::collections::BTreeSet<u32>,
}

#[cfg(feature = "runtime-interpreter")]
impl ::polytime_core::plugin::Guard for CaptureAdmission {
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Noop
    }

    fn admits_record(&self, record: u32) -> bool {
        !self.denied.contains(&record)
    }
}

#[cfg(feature = "runtime-interpreter")]
impl<H> RuntimeWorkModule<H>
where
    H: Clone + ::polytime_machine_host::Host
        + ::polytime_machine_host::PortableHost,
{
    /// Allocate an offline guest snapshot using the image's own allocator.
    /// Record entry remains separately guarded by its reachable call closure.
    pub fn record_capture(&self) -> PortableResult<RuntimeRecordCapture<H>> {
        let id = self.ids().next().ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
        let template = self.get(id)?;
        Ok(RuntimeRecordCapture {
            instance: RuntimeInstance::new(&template)?,
            heap_alloc: Some(template.heap_alloc),
            capture_top: 0,
            capture_floor: 0,
        })
    }
}

#[cfg(feature = "runtime-interpreter")]
impl<H> RuntimeRecordCapture<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// Allocate an object whose pointer can be passed to a PolyASM record.
    pub fn allocate(&mut self, bytes: usize, alignment: usize) -> PortableResult<u32> {
        let address = self.allocate_wide(bytes, alignment)?;
        u32::try_from(address).map_err(|_| refusal(ErrorKind::NumericOverflow))
    }

    /// Reserve a guest object using the image pointer width. This permits
    /// source checkpoint captures whose one file exceeds four gigabytes.
    pub fn allocate_wide(&mut self, bytes: usize, alignment: usize)
        -> PortableResult<u64> {
        let layout = ::core::alloc::Layout::from_size_align(bytes, alignment)
            .map_err(|_| refusal(ErrorKind::InvalidArgument))?;
        if let Some(heap_alloc) = self.heap_alloc {
            return allocate(&mut self.instance, heap_alloc, layout)
                .map(|(address, _)| u64::from(address));
        }
        let length = u64::try_from(layout.size())
            .map_err(|_| refusal(ErrorKind::NumericOverflow))?;
        let mask = u64::try_from(layout.align() - 1)
            .map_err(|_| refusal(ErrorKind::NumericOverflow))?;
        let start = self.capture_top.checked_sub(length)
            .map(|value| value & !mask)
            .filter(|value| *value >= self.capture_floor)
            .ok_or_else(|| refusal(ErrorKind::MemoryUnavailable))?;
        self.capture_top = start;
        Ok(start)
    }

    /// Write exact guest bytes into the snapshot before constructor entry.
    pub fn write_guest(&mut self, address: u32, value: &[u8]) -> PortableResult<()> {
        self.write_guest_wide(u64::from(address), value)
    }

    pub fn write_guest_wide(&mut self, address: u64, value: &[u8])
        -> PortableResult<()> {
        let target = ::polytime_machine_host::PortableGuestMemory::write(
            self.instance.memory_mut(), address, value.len(), None,
        )?;
        target.copy_from_slice(value);
        Ok(())
    }

    /// Read the constructor's return object or one of its referenced fields.
    pub fn read_guest(&mut self, address: u32, bytes: usize)
        -> PortableResult<::alloc::vec::Vec<u8>> {
        self.read_guest_wide(u64::from(address), bytes)
    }

    pub fn read_guest_wide(&mut self, address: u64, bytes: usize)
        -> PortableResult<::alloc::vec::Vec<u8>> {
        let source = ::polytime_machine_host::PortableGuestMemory::read(
            self.instance.memory_mut(), address, bytes, None,
        )?;
        Ok(source.to_vec())
    }

    /// Enter a record only when its complete direct-call closure carries no
    /// accelerator request. The marked model invocation therefore stays on
    /// its NPU path while ordinary setup code runs during compilation.
    pub fn invoke(&mut self, record: u32, args: &[u64]) -> PortableResult<u64> {
        let program = self.instance.image.program();
        let mut pending = ::alloc::vec![record];
        let mut seen = ::alloc::collections::BTreeSet::new();
        while let Some(next) = pending.pop() {
            if !seen.insert(next) { continue; }
            let function = program.function_by_record(next)
                .ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
            if function.requested().architecture().is_some() {
                return Err(refusal(ErrorKind::LaneUnavailable));
            }
            for index in 0..function.count {
                let step = function.first.checked_add(index)
                    .and_then(|at| program.at(at))
                    .ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
                if step.requested.architecture().is_some() {
                    return Err(refusal(ErrorKind::LaneUnavailable));
                }
                if matches!(step.opcode,
                    ::polyasm_format::executable::Opcode::Call
                    | ::polyasm_format::executable::Opcode::Call1
                    | ::polyasm_format::executable::Opcode::Call2
                    | ::polyasm_format::executable::Opcode::Call3
                    | ::polyasm_format::executable::Opcode::Call4
                    | ::polyasm_format::operator_rows!())
                {
                    let callee = program.callee(::polyasm_format::ir::Site {
                        record: next, index,
                    }).ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
                    pending.push(callee);
                }
            }
        }
        self.instance.invoke_record_capture(record, args)
    }
}

/// One `.poly` running over one fixed allocation and one host.
///
/// This is where the two halves of the design meet, and the only place in
/// this crate that names both: the machine answers the guest's state through
/// [`::polytime_machine_host::portable::stepped::Stepped`], and the backend
/// answers what entering a record means. Neither names the other, which is
/// why the composition has to live in the facade rather than in either of
/// them.
#[cfg(all(feature = "runtime-portable", target_os = "linux"))]
type RuntimeLinear = ::polytime_machine_host::fixed::SparseGuestMemory;
#[cfg(all(feature = "runtime-portable", not(target_os = "linux")))]
type RuntimeLinear = ::alloc::boxed::Box<[u8]>;

/// Makes the observer one stepped instance of an image reports to.
#[cfg(all(feature = "runtime-interpreter", feature = "std"))]
pub type ObserverFactory = ::alloc::boxed::Box<
    dyn Fn(&RuntimeImage) -> ::alloc::boxed::Box<dyn ::polytime_core::observe::Observer + Send>
        + Send
        + Sync,
>;

#[cfg(all(feature = "runtime-interpreter", feature = "std"))]
static OBSERVE: ::std::sync::OnceLock<ObserverFactory> = ::std::sync::OnceLock::new();

/// Has every stepped instance this process opens report to an observer
/// `make` answers for its image, and answers whether this call installed it:
/// a process observes through one factory, the first one named.
#[cfg(all(feature = "runtime-interpreter", feature = "std"))]
pub fn observe(make: ObserverFactory) -> bool {
    OBSERVE.set(make).is_ok()
}

#[cfg(feature = "runtime-portable")]
struct RuntimeInstance<H> {
    /// Immutable instructions prepared on the first record invocation.
    #[cfg(feature = "runtime-interpreter")]
    execution: Option<::polytime_backend_interpret::Prepared>,

    /// The backend every record of this instance is entered through.
    ///
    /// Held rather than named at the call, because which backend ran a guest
    /// is a property of the instance: a work whose start role steps and
    /// whose poll role compiles reports two lanes under one name.
    #[cfg(feature = "runtime-interpreter")]
    backend: ::polytime_backend_interpret::InterpretBackend,

    /// The geometry every stepped invocation of this instance runs under.
    ///
    /// Carried under the same feature as the backend that reads it, because
    /// only [`Self::invoke_record`] asks for it and only a build with the
    /// switch loop has that method. A field standing where nothing reads it
    /// looks alive and is the shape a later pass turns into a lie.
    #[cfg(feature = "runtime-interpreter")]
    capabilities: Capabilities,

    /// The host every imported operation reaches.
    host: H,

    /// The image this instance's records are read from.
    image: ::alloc::sync::Arc<RuntimeImage>,

    /// The guest's linear memory and private stack.
    memory: ::polytime_machine_host::portable::memory::Memory<
        RuntimeLinear,
    >,

    /// What every stepped invocation of this instance reports to, where a
    /// process asked for one through [`observe`].
    #[cfg(all(feature = "runtime-interpreter", feature = "std"))]
    observer: Option<::alloc::boxed::Box<dyn ::polytime_core::observe::Observer + Send>>,
}

#[cfg(feature = "runtime-portable")]
impl<H> RuntimeInstance<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// Opens one instance over a freshly allocated guest memory.
    ///
    /// The template and not its parts, because everything an instance is
    /// entered with is the template's answer: the image, the host, and the
    /// backend the module was read under. Handing the parts over one at a
    /// time is what let a backend be defaulted here, and a backend assembled
    /// where the memory is allocated answers this crate's preference rather
    /// than the caller's.
    ///
    /// The window is every page below the boundary and not the pages the
    /// header declares. The header counts the bytes the image *writes down* —
    /// its data and its bss — while [`RuntimeWorkModule::decode`] links the
    /// image against
    /// [`::polytime_machine_host::portable::memory::stack_base`] and hands the
    /// guest that address as the ceiling of its heap. A guest allocator
    /// therefore forms addresses between the two, and a window cut at the
    /// declared bytes refuses the very first allocation the guest makes. The
    /// compiled lane already lends the whole span, so cutting it short here
    /// would be one lane disagreeing with the other about where a guest's
    /// heap ends.
    ///
    /// A declaration that reaches past the boundary is refused rather than
    /// clamped: the two windows would overlap, and a guest whose linear
    /// extent covered its own stack has no stack.
    ///
    /// The allocation is not cleared, because the span is wider than the
    /// resident memory this host has and a fill would fault every page of it
    /// in. A fresh zeroed allocation is already what a cleared one would be,
    /// and the image is written over its head either way.
    fn new(template: &RuntimeWorkTemplate<H>) -> PortableResult<Self>
    where
        H: Clone,
    {
        Self::new_from_parts(
            template.image.clone(), template.host.clone(),
            #[cfg(feature = "runtime-interpreter")]
            template.backend.clone(),
        )
    }

    fn new_from_parts(
        image: ::alloc::sync::Arc<RuntimeImage>, host: H,
        #[cfg(feature = "runtime-interpreter")]
        backend: ::polytime_backend_interpret::InterpretBackend,
    ) -> PortableResult<Self> {
        let width = image.linked.pointer_width;
        let declared = guest_pages(image.memory_bytes())
            .ok_or_else(|| refusal(ErrorKind::NumericOverflow))?;
        let Some(maximum) =
            ::polytime_machine_host::portable::memory::max_memory_pages_for(width)
                .filter(|below| *below >= declared)
        else {
            return Err(refusal(ErrorKind::InvalidModule));
        };
        let pages = maximum;
        let bytes =
            ::wasm_direct_core::primitive::ShortPrimitive::to_usize(pages)
                .checked_mul(::polytime_machine_host::fixed::guest_page_bytes())
                .ok_or_else(|| refusal(ErrorKind::NumericOverflow))?;
        #[cfg(target_os = "linux")]
        let linear = ::polytime_machine_host::fixed::SparseGuestMemory::map(pages, width)
            .map_err(|_| refusal(ErrorKind::MemoryUnavailable))?;
        #[cfg(not(target_os = "linux"))]
        let linear: ::alloc::boxed::Box<[u8]> =
            ::alloc::vec![0_u8; bytes].into_boxed_slice();
        let memory =
            ::polytime_machine_host::portable::memory::Memory::preserving_with_width(
                linear,
                pages,
                image.data(),
                image.read_only(),
                ::polytime_machine_host::portable::memory::PrivateStack::Present,
                width,
            )?;
        #[cfg(feature = "runtime-interpreter")]
        let capabilities = {
            let mut capabilities = Capabilities::NATIVE;
            capabilities.windows.linear_bytes =
                ::wasm_direct_core::primitive::BigPrimitive::from_usize(bytes);
            capabilities
        };
        Ok(Self {
            #[cfg(feature = "runtime-interpreter")]
            backend,
            #[cfg(feature = "runtime-interpreter")]
            execution: None,
            #[cfg(feature = "runtime-interpreter")]
            capabilities,
            host,
            #[cfg(all(feature = "runtime-interpreter", feature = "std"))]
            observer: OBSERVE.get().map(|make| make(&image)),
            image,
            memory,
        })
    }

    /// Answers the guest memory, so a caller can resolve one guest offset.
    #[inline]
    fn memory_mut(
        &mut self,
    ) -> &mut ::polytime_machine_host::portable::memory::Memory<
        RuntimeLinear,
    > {
        &mut self.memory
    }

    /// Enters one record and answers what it returned.
    ///
    /// The record ordinal is the one the lifecycle table names, and the
    /// stepping loop indexes bodies by exactly that, so nothing here
    /// translates an ordinal into a program counter and back.
    ///
    /// The arguments are landed and the result is read back through the
    /// entered body's own declared signature, which is
    /// [`::polytime_core::portable::abi`]'s statement and not one restated
    /// here. Placing them by position instead would land a float argument in
    /// an integer register, leave a narrow argument's upper bits on it, accept
    /// an argument count the body never declared, and read every result out of
    /// integer register zero whatever bank the body left it in.
    ///
    /// The private stack is cleared before the body is entered, and only as
    /// far down as the last entry reached: the memory lowers its own mark on
    /// every stack write it serves, so what is zeroed here is exactly what a
    /// previous call left behind and never the whole window. An entry that
    /// skipped it would hand one work's stack bytes to the next.
    ///
    /// Every refusal leaves here carrying the line that entered, because a
    /// record ordinal names which body and never which of this crate's seven
    /// entries asked for it: an allocation, a deallocation, a start and a poll
    /// all name the same table and fail as the same ordinal.
    #[cfg(feature = "runtime-interpreter")]
    #[track_caller]
    fn invoke_record(
        &mut self,
        record: u32,
        args: &[u64],
    ) -> PortableResult<u64> {
        self.invoke_record_kind(record, args, false)
    }

    #[cfg(feature = "runtime-interpreter")]
    fn invoke_record_capture(
        &mut self,
        record: u32,
        args: &[u64],
    ) -> PortableResult<u64> {
        self.invoke_record_kind(record, args, true)
    }

    #[cfg(feature = "runtime-interpreter")]
    fn invoke_record_kind(
        &mut self,
        record: u32,
        args: &[u64],
        capture_sret: bool,
    ) -> PortableResult<u64> {
        let entered = ::core::panic::Location::caller();
        let program = self.image.program();
        let Some(function) = program.function_by_record(record) else {
            return Err(refusal(ErrorKind::InvalidModule));
        };
        self.memory.reset_stack(None).map_err(|refused| {
            Error::in_function(InFunction {
                function: record,
                kind: refused.kind(),
            })
            .from_origin(entered)
        })?;
        let mut environment =
            ::polytime_machine_host::portable::stepped::Stepped::opened_over(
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
        if self.execution.is_none() {
            self.execution =
                Some(self.backend.prepare(program).map_err(|_| trapped())?);
        }
        let execution = self.execution.as_ref().ok_or_else(trapped)?;
        #[cfg(feature = "std")]
        let observer = self.observer.as_deref_mut();
        #[cfg(not(feature = "std"))]
        let observer: Option<&mut (dyn ::polytime_core::observe::Observer + Send)> = None;
        let run = if capture_sret {
            let mut denied = ::alloc::collections::BTreeSet::new();
            for candidate in program.records() {
                let function = program.function_by_record(candidate)
                    .ok_or_else(trapped)?;
                let requested = function.requested().architecture().is_some()
                    || (0..function.count).any(|index| function.first.checked_add(index)
                        .and_then(|at| program.at(at))
                        .is_some_and(|step| step.requested.architecture().is_some()));
                if requested { denied.insert(candidate); }
            }
            execution.perform_under(
                ::polytime_core::backend::Reach::Entered(record),
                &mut environment, &CaptureAdmission { denied },
            )
        } else if let Some(observer) = observer {
            execution.perform(
                ::polytime_core::backend::Reach::Entered(record),
                &mut ::polytime_core::observe::Observed {
                    inner: &mut environment,
                    observer,
                },
            )
        } else {
            execution.perform(
                ::polytime_core::backend::Reach::Entered(record),
                &mut environment,
            )
        };
        if run.is_err()
        {
            return Err(trapped());
        }
        environment.result(result).map_err(|_| trapped())
    }

    /// Refuses, because this build compiled no lane that enters a record.
    ///
    /// The refusal is the whole of what the absent feature costs: a module
    /// still decodes, a manifest still reads, and only entering a body says
    /// that the lane it needs is absent.
    ///
    /// `runtime-jit` does not fill this in, and the reason is what that lane
    /// answers rather than a gap in it. An ahead-of-time compilation answers
    /// `Vec<u8>`, the bytes of every record laid down together, and the
    /// machine that wrote them wrote into a buffer: neither hands back
    /// anything this call could enter. A guest reached that way is entered
    /// after those bytes are an object and that object is loaded, which is a
    /// door outside this crate and not a second arm behind this one.
    ///
    /// Nor does the feature turn the stepping lane on to fill it. The two
    /// lanes are what a measurement is *of*, so a build that names the
    /// compiled one and steps a body instead reports stepped time under the
    /// compiled lane's name. Refusing is the honest answer, and the whole of
    /// what is owed on top of it is saying who asked.
    #[cfg(not(feature = "runtime-interpreter"))]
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

/// How far one work has got, which is what decides what the next poll does.
///
/// An enumeration and not a pair of flags: "started", "finished" and
/// "trapped, and its `Drop` still owes a cancellation" are three states of
/// one thing, and spelling them as booleans would make "finished and not
/// started" representable.
#[cfg(feature = "runtime-portable")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Lifecycle {
    /// Started and not yet finished, so a poll enters the poll role.
    Pending,

    /// Finished, so every further poll answers the same value.
    Ready,

    /// Trapped. `live` says whether the guest still holds a future that its
    /// drop role has to be given a chance to cancel.
    Trapped {
        /// Whether a cancellation is still owed to the guest.
        live: bool,
    },

    /// Allocated and not entered, so a poll before a start is a refusal.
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
/// The poll protocol is the whole of what this type adds over
/// [`RuntimeInstance`]: a guest future is entered once through its start role
/// and then driven through its poll role until it answers ready, and the
/// state that says which of those is next is [`Lifecycle`].
#[cfg(feature = "runtime-portable")]
pub struct RuntimeWork<H>
where
    H: ::polytime_machine_host::Host + ::polytime_machine_host::PortableHost,
{
    /// Whether the guest's deallocate role is run.
    ///
    /// A guest that deallocated twice would return one allocation to its own
    /// allocator twice, so this is remembered rather than re-derived.
    deallocated: bool,

    /// The record the guest's own allocator answers an allocation from.
    heap_alloc: u32,

    /// Whether the host holds word that the work is over.
    ///
    /// A finalised provider gives up its authority over the
    /// guest's memory, and telling it twice is a second revocation of
    /// something outside its hold.
    host_finalized: bool,

    /// The guest running this work.
    instance: RuntimeInstance<H>,

    /// The future, parameter and return layouts the guest published.
    layout: ::wasm_direct_core::dylib::abi::GuestFutureLayout,

    /// How far this work has got.
    lifecycle: Lifecycle,

    /// The manifest bytes this work publishes, copied once.
    ///
    /// Copied because the caller reads it through a raw pointer that has to
    /// stay valid for as long as the work does, and the table it came from is
    /// shared by every work of the module.
    manifest: ::alloc::vec::Vec<u8>,

    /// The host address of the guest's own state block.
    state_phy: *mut ::core::ffi::c_void,

    /// The guest address of the guest's own state block.
    state_virt: u32,

    /// The exact failure that produced the current trapped lifecycle.
    ///
    /// The generic guest bridge reports only a category, so this is where the
    /// record and the program counter a guest actually failed at survive.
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
    /// Three guest calls and no shortcut: the guest's allocator answers a
    /// block for the layout descriptor, the work's allocate role fills it and
    /// answers its own state, and the descriptor block is returned. Reading
    /// the layout from anywhere but the guest would make this crate assert a
    /// shape the guest is free to change.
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
        .map_err(|_| refusal(ErrorKind::InvalidModule))?;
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
            .map_err(|_| refusal(ErrorKind::NumericOverflow))?;
        let prepared = (|| {
            let published = published?;
            released?;
            let layout = decode_layout(&published, width)?;
            let allocation = layout
                .validate()
                .map_err(|_| refusal(ErrorKind::InvalidModule))?;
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
    /// The size and the alignment are `V`'s, so a caller that names a type
    /// cannot ask the guest for a block that does not hold it. The answer is
    /// the guest address and the host pointer together, because the guest
    /// stores the first and the host writes through the second, and reading
    /// one back from the other would repeat the resolution this one makes.
    pub fn alloc_uninit<V>(&mut self) -> PortableResult<(u32, *mut V)> {
        let size = u32::try_from(::core::mem::size_of::<V>())
            .map_err(|_| refusal(ErrorKind::NumericOverflow))?;
        let align = u32::try_from(::core::mem::align_of::<V>())
            .map_err(|_| refusal(ErrorKind::NumericOverflow))?;
        let (virt, phy) = self.alloc_raw(size, align)?;
        Ok((virt, phy.cast()))
    }

    /// Allocates one block of the named size and alignment through the
    /// guest's own heap.
    ///
    /// Named beside [`RuntimeWork::alloc_uninit`] because a caller that carries
    /// a layout it computed elsewhere (a slice whose length is only known at
    /// run time) has no type to name.
    pub fn alloc_raw(
        &mut self,
        size: u32,
        align: u32,
    ) -> PortableResult<(u32, *mut ::core::ffi::c_void)> {
        let layout = ::core::alloc::Layout::from_size_align(
            ::wasm_direct_core::primitive::ShortPrimitive::to_usize(size),
            ::wasm_direct_core::primitive::ShortPrimitive::to_usize(align),
        )
        .map_err(|_| refusal(ErrorKind::InvalidModule))?;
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

    /// Answers the manifest bytes, or null where there are none.
    ///
    /// Null and not an empty pointer into the vector, because the caller
    /// reads the length beside it and a pointer to a zero-length allocation
    /// is not a pointer it may dereference.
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
        // SAFETY: `open` validated the layout against the whole state block
        // and refused the work where the block did not hold it, so the offset
        // this applies lies inside an allocation that is still alive.
        unsafe { self.layout.params_unchecked(self.state_phy) }
    }

    /// Drives one started future one step further.
    ///
    /// A poll before a start traps rather than starting for the caller: a
    /// future polled without being started is a caller's error, and
    /// starting it here hides which of the two runs.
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
        // SAFETY: as in `params`, the layout holds against the whole
        // state block, checked before this work reaches a caller.
        unsafe { self.layout.ret_unchecked(self.state_phy) }
    }

    /// Enters the future for the first time.
    ///
    /// A start on a work that reaches its end starts it again, because a
    /// ready future that is started once more is a new invocation of the same
    /// work; a start on one that is still pending answers pending without
    /// re-entering, because entering twice would run the body twice.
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

    /// Answers the exact failure that trapped this work, with its location.
    ///
    /// The generic guest bridge can only report a category, so a caller that
    /// knows it is driving PolyASM reads the failing record here.
    #[inline]
    pub const fn trap(&self) -> Option<Error> {
        self.trap
    }

    /// Runs one lifecycle role over the guest's own state block.
    ///
    /// The lifecycle is set to trapped-and-live *before* the call and moved
    /// on afterwards, so a role that never returns leaves the work owing a
    /// cancellation rather than looking as though it had not run.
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
            Ok(answer) if answer == 0 => {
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
    /// A provider that answers `TerminationPending` still holds authority, so
    /// that one result is reported without being recorded and the caller may
    /// ask again.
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
    /// The order is the whole of it. A guest that still holds a live future has
    /// to be given its drop role before its state is freed, and a host that
    /// still holds authority over the guest's memory must not have that memory
    /// freed under it, which is why a provider that never finalises costs the
    /// deallocation rather than the other way round.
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
/// The guest allocates its own memory because only the guest knows where its
/// allocator places things; a host that carved the block out
/// itself would hand back an address the guest believes is free.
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
        .map_err(|_| refusal(ErrorKind::NumericOverflow))?;
    let align = u32::try_from(layout.align())
        .map_err(|_| refusal(ErrorKind::NumericOverflow))?;
    let virt =
        instance.invoke_record(record, &[u64::from(size), u64::from(align)])?;
    let virt =
        u32::try_from(virt).map_err(|_| refusal(ErrorKind::NumericOverflow))?;
    let phy = pointer(instance, virt, layout)?.cast();
    Ok((virt, phy))
}

/// Reads the six words the guest wrote into its layout descriptor block.
///
/// Little-endian and field by field, because the block is an ABI the guest
/// writes and this side reads: transmuting it would make the two agree by
/// accident of the host's alignment rules rather than by the encoding.
#[cfg(feature = "runtime-portable")]
fn decode_layout(
    bytes: &[u8],
    width: ::polyasm_format::syscall::PointerWidth,
) -> PortableResult<::wasm_direct_core::dylib::abi::GuestFutureLayout> {
    let stride = ::polytime_core::consts::guest_layout_field_bytes(width);
    let field = |index: usize| -> PortableResult<usize> {
        let start = index
            .checked_mul(stride)
            .ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
        let end = start
            .checked_add(stride)
            .ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
        let word = bytes
            .get(start..end)
            .ok_or_else(|| refusal(ErrorKind::InvalidModule))?;
        let mut held = [0_u8; ::core::mem::size_of::<u64>()];
        held.get_mut(..word.len())
            .ok_or_else(|| refusal(ErrorKind::InvalidModule))?
            .copy_from_slice(word);
        usize::try_from(u64::from_le_bytes(held))
            .map_err(|_| refusal(ErrorKind::NumericOverflow))
    };
    let sized = |size: usize, align: usize| {
        ::core::alloc::Layout::from_size_align(size, align)
            .map_err(|_| refusal(ErrorKind::InvalidModule))
    };
    let future = sized(field(0)?, field(1)?)?;
    let params = sized(field(2)?, field(3)?)?;
    let ret = sized(field(4)?, field(5)?)?;
    let layout = ::wasm_direct_core::dylib::abi::GuestFutureLayout::new(
        future, params, ret,
    );
    layout
        .validate()
        .map_err(|_| refusal(ErrorKind::InvalidModule))?;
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
        .map_err(|_| refusal(ErrorKind::NumericOverflow))?;
    let align = u32::try_from(layout.align())
        .map_err(|_| refusal(ErrorKind::NumericOverflow))?;
    instance.invoke_record(
        record,
        &[u64::from(virt), u64::from(size), u64::from(align)],
    )?;
    Ok(())
}

/// Refuses where the guest's state block overlaps the descriptor block.
///
/// The guest answers both addresses itself, so an allocator that handed back
/// the same block twice would have this side write the layout descriptor over
/// the state it just described.
#[cfg(feature = "runtime-portable")]
fn ensure_disjoint(
    first_virt: u32,
    first: ::core::alloc::Layout,
    second_virt: u32,
    second: ::core::alloc::Layout,
) -> PortableResult<()> {
    let length = |layout: ::core::alloc::Layout| {
        u64::try_from(layout.size())
            .map_err(|_| refusal(ErrorKind::NumericOverflow))
    };
    let first_start = u64::from(first_virt);
    let second_start = u64::from(second_virt);
    let first_end = first_start
        .checked_add(length(first)?)
        .ok_or_else(|| refusal(ErrorKind::NumericOverflow))?;
    let second_end = second_start
        .checked_add(length(second)?)
        .ok_or_else(|| refusal(ErrorKind::NumericOverflow))?;
    if first_start < second_end && second_start < first_end {
        return Err(refusal(ErrorKind::InvalidModule));
    }
    Ok(())
}

/// Resolves one guest address to a host pointer, alignment checked.
///
/// The alignment is checked against the guest address and not against the
/// host one, because the guest's allocator promised that alignment in its own
/// address space and the mapping to the host preserves it.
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
        return Err(refusal(ErrorKind::InvalidModule));
    }
    let bytes = ::polytime_machine_host::PortableGuestMemory::write(
        instance.memory_mut(),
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
        instance.memory_mut(),
        u64::from(virt),
        ::polytime_core::consts::guest_layout_bytes(width),
        None,
    )?;
    Ok(bytes.to_vec())
}

/// The generic guest bridge, answered by the work this crate runs.
///
/// Implemented here rather than left to each consumer, because every one of
/// them would write the same seven delegations and the seventh would be the
/// one that drifted. A caller that wants more than a category out of a trap
/// still reads [`RuntimeWork::trap`], which the bridge has no room for.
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

    /// Answers the manifest bytes, or null where there are none.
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

/// What a refusal raised in this file has to carry, asserted as values.
///
/// A kind names the category and never the question. Before this, every
/// refusal this facade raised reached a reader as the one conversion site
/// inside `polytime-core`, so thousands of refusals from every entry of this
/// file read as one and the same coordinate and none of them said which
/// entry asked. These assert the two halves of the answer: that the
/// coordinate is a line of this file, and that a reader is shown it.
#[cfg(test)]
mod origin {
    use ::polytime_core::portable::error::ErrorKind;

    /// A refusal names the line that raised it, not the line that built it.
    #[test]
    fn a_refusal_names_the_line_that_raised_it() {
        let asked = ::core::panic::Location::caller();
        let refused = super::refusal(ErrorKind::InvalidModule);
        let origin = refused
            .origin()
            .expect("a refusal raised here carries the line that asked");
        assert_eq!(
            origin.file(),
            asked.file(),
            "a coordinate that named another file would name the conversion \
             site every refusal shares instead of the one that asked",
        );
        assert!(
            origin.line() > asked.line(),
            "the coordinate is the call below, not this line",
        );
    }

    /// A reader is shown the coordinate, and not only handed it.
    #[test]
    fn a_refusal_shows_the_coordinate_it_carries() {
        let shown =
            ::alloc::format!("{}", super::refusal(ErrorKind::InvalidModule));
        assert!(
            shown.contains("refused at"),
            "a refusal a reader cannot see the coordinate of tells them \
             nothing: {shown}",
        );
    }
}
