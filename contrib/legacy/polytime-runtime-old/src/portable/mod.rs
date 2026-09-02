//! Fixed-memory execution of linked PolyASM portable executables.

extern crate alloc;

mod work;

use alloc::vec::Vec;
use core::ops::Range;

pub(crate) use ::polytime_core::portable::{decode, link};

pub(crate) mod hostcall;
pub(crate) mod lane;
pub(crate) mod memory;

pub(crate) use self::hostcall::{call_host, supports_host};
#[cfg(all(feature = "runtime-interpreter", not(feature = "runtime-jit")))]
pub(crate) mod stepped;

use crate::limits::Limits;
use polyasm_format::{Header, syscall::Id};

#[cfg(feature = "compiler-graph")]
pub use self::work::{
    WorkDemand, WorkExecutionEvidence, WorkExecutionSummary,
    WorkInvocationEvidence, WorkLaneReceipt, WorkOutputIdentity,
    WorkOutputKind, WorkOutputReceipt, WorkPollDemand,
    WorkSelectedExecutionEngine, WorkSelectedExecutionReceipt,
    WorkSelectedOutputReceipt,
};
use self::{
    decode::Program,
    link::LinkedImage,
    memory::{Memory, private_stack_pages},
};
pub use self::{
    hostcall::{HostAdapter, PortableHost, UnsupportedPortableHost},
    lane::PortableLane,
    memory::{
        PORTABLE_MAX_MEMORY_PAGES, PORTABLE_STACK_BASE, PORTABLE_STACK_BYTES,
        PortableGuestMemory,
    },
    work::{PolytimeWork, PolytimeWorkModule, PolytimeWorkTemplate, WorkHost},
};
use crate::{
    error::{Error, ErrorKind, Result},
    fixed::FixedMemory,
};

#[cfg(test)]
use ::polyasm::{Module, Opcode, SectionKind};
#[cfg(test)]
use ::polyasm_format::executable;

/// A verified, numerically linked PolyASM execution image.
#[derive(Clone, Debug)]
pub struct PortableArtifact {
    data: Vec<u8>,
    /// The lane every linked function of this artifact retires on.
    lane: PortableLane,
    entry: Option<u32>,
    imports: Vec<Id>,
    lifecycle: Option<::polyasm_format::work::Table>,
    pointers: ::alloc::vec::Vec<(u32, u32)>,
    pages: u32,
    program: Program,
    read_only: Vec<Range<usize>>,
    /// Every function start a relocation resolved to, anywhere in the image.
    ///
    /// An indirect call names its callee by a linked program counter, and a
    /// counter reaches a register only through one of these. Compiling the
    /// records they name is what lets such a call be answered at all -- and
    /// the ones in read-only data are the only trace a `dyn` dispatch table
    /// leaves, since no instruction of the image mentions its entries.
    addressed: Vec<u32>,
    /// Whether placement withholds a lane that has shown no region telemetry.
    ///
    /// A decoded artifact carries the withholding on. Off is the comparison
    /// mode an engine measured against one that compiles unconditionally is
    /// given, and it lets a zero-cost lane be placed on before it has
    /// reported anything, so it is named by the caller that wants it and is
    /// never what a plain `.poly` receives.
    region_telemetry: bool,
    /// The compiled bodies of every declared entry point, once prepared.
    ///
    /// Shared by every clone of this artifact and by every instance made
    /// from it: nothing a preparation emits belongs to one instance, so
    /// compiling per instance would repeat work whose result is identical.
    #[cfg(feature = "runtime-jit")]
    prepared:
        Option<::alloc::sync::Arc<::polytime_jit::portable::native::Prepared>>,
}

impl PortableArtifact {
    /// Decodes, verifies, links, and predecodes one complete `.poly` artifact.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "decode_artifact",
        level = tracing::Level::INFO,
        skip(bytes),
        err(Display),
    ))]
    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let ::polytime_core::portable::container::ExecutableContainer {
            header,
            sections,
        } = ::polytime_core::portable::container::decode(bytes)?;
        Self::from_sections(header, &sections)
    }

    #[cfg(feature = "runtime-jit")]
    pub fn work_labels(&self) -> ::alloc::vec::Vec<::alloc::string::String> {
        self.lifecycle
            .as_ref()
            .map_or(&[][..], ::polyasm_format::work::Table::works)
            .iter()
            .map(|work| {
                let manifest = work.manifest();
                let manifest = manifest
                    .split(|byte| *byte == 0)
                    .next()
                    .unwrap_or_default();
                ::alloc::format!(
                    "id={} manifest={:?}",
                    work.id(),
                    ::core::str::from_utf8(manifest),
                )
            })
            .collect()
    }

    #[cfg(feature = "runtime-jit")]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "artifact_compile_object",
        level = tracing::Level::INFO,
        skip(self, exported, options),
        err(Display),
    ))]
    pub fn compile_object(
        &self,
        exported: &[::alloc::string::String],
        options: ::polytime_jit::portable::native::LoweringOptions,
    ) -> Result<::polytime_jit::portable::aot::AotObject> {
        let roles = self
            .lifecycle
            .as_ref()
            .map_or(&[][..], ::polyasm_format::work::Table::works);
        let mut starts: ::alloc::vec::Vec<u32> = ::alloc::vec::Vec::new();
        let mut names: ::alloc::vec::Vec<::alloc::string::String> =
            ::alloc::vec::Vec::new();
        let mut labelled = true;
        for work in roles {
            let manifest = work.manifest();
            let manifest =
                manifest.split(|byte| *byte == 0).next().unwrap_or_default();
            let label = ::core::str::from_utf8(manifest).unwrap_or_default();
            let split = label.split_once("::").filter(|(namespace, name)| {
                !namespace.is_empty() && !name.is_empty()
            });
            for role in ::polyasm_format::work::Work::roles() {
                let record = work.function(role);
                if let Some(function) = self.program.function_by_record(record)
                {
                    starts.push(function.start);
                    match split {
                        Some((namespace, name)) => {
                            let kind = ::polyasm_format::work::Work::kind(role);
                            names.push(::alloc::format!(
                                "wasm-direct::guest::{namespace}::{name}::{kind}"
                            ));
                        }
                        None => labelled = false,
                    }
                }
            }
        }
        let exported: &[::alloc::string::String] =
            if labelled && names.len() == starts.len() {
                &names
            } else {
                exported
            };
        ::polytime_jit::portable::aot::compile_object(
            &self.program,
            &self.read_only,
            &self.addressed,
            &starts,
            exported,
            &self.pointers,
            roles.first().map_or(u32::MAX, |_| {
                self.lifecycle
                    .as_ref()
                    .map_or(u32::MAX, ::polyasm_format::work::Table::heap_alloc)
            }),
            options,
            &crate::plugin::selected(),
        )
    }

    #[cfg(test)]
    pub(crate) fn for_domain(module: &Module) -> Result<Option<Self>> {
        let has_fallback = module.functions().iter().any(|function| {
            function.code().iter().any(|instruction| {
                instruction.opcode == Opcode::PortableFallback
            })
        });
        let has_work = module.sections().iter().any(|section| {
            section.standardized_kind() == Some(SectionKind::WorkLifecycle)
        });
        if !has_fallback && !has_work && !has_initialized_data(module)? {
            return Ok(None);
        }
        let function_count =
            u32::try_from(module.functions().len()).map_err(|_| invalid())?;
        let source_count =
            u32::try_from(module.sources().len()).map_err(|_| invalid())?;
        let header = Header::new(
            module.memory_pages(),
            module.entry(),
            function_count,
            source_count,
        );
        Self::from_sections(header, module.sections()).map(Some)
    }

    fn from_sections(
        header: Header,
        sections: &[::polyasm_format::Section],
    ) -> Result<Self> {
        let pages = header.memory_pages();
        if !private_stack_pages(pages) {
            return Err(invalid());
        }
        let LinkedImage {
            addressed,
            data,
            entry,
            functions,
            imports,
            lifecycle,
            pointers,
            read_only,
        } = link::link(sections, header)?;
        let program = decode::decode(&functions)?;
        validate_host_calls(&program, &imports)?;
        Ok(Self {
            addressed,
            data,
            entry,
            imports,
            lane: PortableLane::default(),
            lifecycle,
            pointers,
            pages,
            region_telemetry: true,
            program,
            read_only,
            #[cfg(feature = "runtime-jit")]
            prepared: None,
        })
    }

    pub(crate) fn attach_preserving<M>(&self, memory: M) -> Result<Memory<M>>
    where
        M: FixedMemory,
    {
        Memory::preserving(
            memory,
            self.pages,
            &self.data,
            &self.read_only,
            true,
        )
    }

    /// Returns the closed numeric host-operation inventory.
    #[inline]
    pub fn imports(&self) -> &[Id] {
        &self.imports
    }

    /// Instantiates the artifact over an exact fixed allocation.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "instantiate_artifact",
        level = tracing::Level::INFO,
        skip(self, memory, host),
        err(Display),
    ))]
    pub fn instantiate<M, H>(
        &self,
        memory: M,
        host: H,
    ) -> Result<PortableInstance<M, H>>
    where
        M: FixedMemory,
        H: PortableHost,
    {
        self.validate_host(&host)?;
        Ok(PortableInstance {
            addressed: self.addressed.clone(),
            entry: self.entry,
            host,
            memory: Memory::new(
                memory,
                self.pages,
                &self.data,
                &self.read_only,
            )?,
            program: self.program.clone(),
            #[cfg(feature = "runtime-jit")]
            prepared: None,
            // An instance starts under no ceiling at all, so a guard build
            // behaves exactly as an unguarded one until a caller installs a
            // budget with `set_limits`. Choosing a ceiling here would decide
            // for every caller whether their guest is metered.
            limits: Limits::unmetered(),
        })
    }

    #[inline(always)]
    pub(crate) fn invoke_domain_record<M, H>(
        &self,
        memory: &mut Memory<M>,
        host: &mut H,
        record: u32,
        args: &[u64],
        limits: Limits,
        validated: &mut bool,
    ) -> Result<(u64, Option<u64>)>
    where
        M: FixedMemory,
        H: crate::Host,
    {
        let function = self
            .program
            .function_by_record(record)
            .ok_or_else(invalid)?;
        let entry = function.start;
        let mut host = HostAdapter::new(host);
        if !*validated {
            self.validate_host(&host)?;
            *validated = true;
        }
        #[cfg(feature = "runtime-jit")]
        {
            let prepared = self
                .prepared
                .as_deref()
                .ok_or_else(|| unprepared(record, entry))?;
            if !prepared.serves::<M, HostAdapter<&mut H>>() {
                return Err(unprepared(record, entry));
            }
            let compiled = prepared
                .entry(entry)
                .ok_or_else(|| unprepared(record, entry))?
                .as_ref()
                .map_err(|error| *error)?;
            return ::polytime_jit::portable::native::enter::<
                _,
                _,
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
            >(
                compiled, function, memory, &mut host, entry, args, limits,
            );
        }
        #[cfg(not(feature = "runtime-jit"))]
        retire(
            &self.program,
            memory,
            &mut host,
            &self.addressed,
            entry,
            args,
            limits,
        )
    }

    /// Returns whether placement withholds a lane with no region telemetry.
    #[inline]
    pub const fn requires_region_telemetry(&self) -> bool {
        self.region_telemetry
    }

    /// Returns this artifact with the placement telemetry requirement named.
    #[inline]
    pub fn with_region_telemetry(mut self, region_telemetry: bool) -> Self {
        self.region_telemetry = region_telemetry;
        self
    }

    /// Returns this artifact bound to one named execution lane.
    ///
    /// An engine that offers the choice sets it here, and a lane this build
    /// did not compile is refused now rather than substituted later.
    #[inline]
    pub fn with_lane(mut self, lane: PortableLane) -> Result<Self> {
        self.set_lane(lane)?;
        Ok(self)
    }

    /// Binds this artifact to one named execution lane in place.
    ///
    /// A domain module carries its own PolyASM image, so an engine that runs
    /// one derives a second artifact from it rather than using the one the
    /// caller configured. That derived artifact takes the default lane, which
    /// in a build carrying both lanes is the switch loop -- so a caller that
    /// asked for the compiled lane would have had its guest interpreted and
    /// its time reported under the compiled lane's name. This is how the
    /// named lane reaches the derived artifact.
    pub fn set_lane(&mut self, lane: PortableLane) -> Result<()> {
        self.lane = lane.compiled()?;
        // Bodies emitted for one lane say nothing about another.
        #[cfg(feature = "runtime-jit")]
        {
            self.prepared = None;
        }
        Ok(())
    }

    /// Compiles every declared entry point this artifact will be called at.
    ///
    /// The requirement this lane is measured under is that a guest starts
    /// already compiled, loaded and instantiated: a body compiled on first
    /// call puts its compilation inside the first measured iteration. This is
    /// the one place where the lane, the budget flag, the provider type and
    /// the entry points are all fixed, so it is the one place that can do it.
    ///
    /// The provider type matters as much as the other three. A domain call
    /// reaches the guest through [`HostAdapter`], so that -- and not the
    /// caller's own host -- is the type the emitted shims are monomorphized
    /// for, and the type this preparation must be keyed by.
    #[cfg(feature = "runtime-jit")]
    pub(crate) fn prepare_domain_lane<M, H>(
        &mut self,
        entries: &[u32],
    ) -> Result<()>
    where
        M: FixedMemory,
        H: crate::Host,
    {
        // The caller names its lifecycle roles by record, which is what
        // `invoke_record` takes; a preparation is keyed by the linked program
        // counter that record starts at, which is what `invoke_domain_record`
        // looks one up by. The two numbering schemes are both `u32` and a
        // record number is a plausible counter, so handing the roles over
        // unconverted compiles nothing and is answered by the uncached path
        // -- which recompiles the whole reachable closure on every call and
        // says nothing about it. A role naming no function is left
        // unprepared rather than refusing the guest: it is a role the caller
        // may never invoke.
        let starts: ::alloc::vec::Vec<u32> = entries
            .iter()
            .filter_map(|record| self.program.function_by_record(*record))
            .map(|function| function.start)
            .collect();
        self.prepared = Some(::alloc::sync::Arc::new(
            ::polytime_jit::portable::native::prepare_entries::<
                M,
                HostAdapter<&mut H>,
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
                crate::plugin::SelectedPlugin,
            >(
                &self.program,
                &self.read_only,
                &self.addressed,
                &starts,
                ::polytime_jit::portable::native::LoweringOptions::default(),
                &crate::plugin::selected(),
            ),
        ));
        Ok(())
    }

    #[cfg(feature = "runtime-jit")]
    pub(crate) fn fast_domain_entry<M, H>(
        &self,
        record: u32,
    ) -> Option<(::polytime_jit::portable::native::Entry, bool)>
    where
        M: FixedMemory,
        H: crate::Host,
    {
        let function = self.program.function_by_record(record)?;
        let prepared = self.prepared.as_deref()?;
        if !prepared.serves::<M, HostAdapter<&mut H>>() {
            return None;
        }
        let compiled = prepared.entry(function.start)?.as_ref().ok()?;
        let entry =
            ::polytime_jit::portable::native::Entry::of(compiled, function)
                .ok()?;
        Some((entry, compiled.enforced()))
    }

    /// Returns the lane every linked function of this artifact retires on.
    #[inline]
    pub const fn lane(&self) -> PortableLane {
        self.lane
    }

    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    #[inline]
    fn lifecycle(&self) -> Option<&::polyasm_format::work::Table> {
        self.lifecycle.as_ref()
    }

    /// Returns the fixed linear-memory page count.
    #[inline]
    pub const fn memory_pages(&self) -> u32 {
        self.pages
    }

    fn validate_host(&self, host: &impl PortableHost) -> Result<()> {
        if self.imports.iter().any(|id| !host.supports(*id)) {
            return Err(Error::new(
                ErrorKind::UnsupportedSyscall,
                u32::MAX,
                u32::MAX,
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
fn has_initialized_data(module: &Module) -> Result<bool> {
    let mut initialized = false;
    for section in module.sections() {
        if section.standardized_kind() != Some(SectionKind::PolytimeExecutable)
        {
            continue;
        }
        let image = executable::decode(section).map_err(|_| invalid())?;
        initialized |= image.data().iter().any(|data| !data.bytes().is_empty());
    }
    Ok(initialized)
}

/// One fixed-memory PolyASM-machine execution instance.
pub struct PortableInstance<M, H> {
    /// The addressed records inherited from the artifact, so that an
    /// indirect call reaches the same set here as it does through a
    /// preparation.
    addressed: Vec<u32>,
    entry: Option<u32>,
    host: H,
    memory: Memory<M>,
    program: Program,
    #[cfg(feature = "runtime-jit")]
    prepared:
        Option<::alloc::sync::Arc<::polytime_jit::portable::native::Prepared>>,
    /// The budget this instance executes under, across every call.
    ///
    /// It is state rather than an argument because fuel is spent: a budget
    /// handed in fresh on every call would leave a guest that exhausts it
    /// over many small invocations never tripping, so the guard could not
    /// fire at all. Each call is given what is left and reports back what it
    /// did not spend.
    limits: Limits,
}

impl<M, H> PortableInstance<M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    /// Returns the numeric host provider.
    #[inline]
    pub const fn host(&self) -> &H {
        &self.host
    }

    /// Returns the numeric host provider mutably.
    #[inline]
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    /// Invokes the linked entry function.
    #[inline]
    pub fn invoke_entry(&mut self, args: &[u64]) -> Result<u64> {
        let entry = self.entry.ok_or_else(invalid)?;
        self.run(entry, args).map(|(value, _)| value)
    }

    fn invoke_record(&mut self, record: u32, args: &[u64]) -> Result<u64> {
        let entry = self
            .program
            .function_by_record(record)
            .map(|function| function.start)
            .ok_or_else(invalid)?;
        self.run(entry, args).map(|(value, _)| value)
    }

    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        name = "run_entry",
        level = tracing::Level::INFO,
        skip(self, args),
        err(Display),
    ))]
    fn run(
        &mut self,
        entry: u32,
        args: &[u64],
    ) -> Result<(u64, Option<u64>)> {
        #[cfg(feature = "runtime-jit")]
        {
            let compiled = *self
                .prepared
                .as_deref()
                .filter(|prepared| prepared.serves::<M, H>())
                .and_then(|prepared| prepared.entry(entry))
                .ok_or_else(|| unprepared(u32::MAX, entry))?
                .as_ref()
                .map_err(|error| *error)?;
            let function = self
                .program
                .function_by_record(compiled.record())
                .ok_or_else(invalid)?;
            let outcome = ::polytime_jit::portable::native::enter::<
                _,
                _,
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
            >(
                &compiled,
                function,
                &mut self.memory,
                &mut self.host,
                entry,
                args,
                self.limits,
            );
            // The remainder is kept, not discarded: this is what makes the
            // budget span every call of the instance rather than restarting
            // at each one.
            #[cfg(feature = "guard-fuel")]
            if let Ok((_, remaining)) = &outcome {
                self.limits.fuel = *remaining;
            }
            return outcome;
        }
        #[cfg(not(feature = "runtime-jit"))]
        {
            let outcome = retire(
                &self.program,
                &mut self.memory,
                &mut self.host,
                &self.addressed,
                entry,
                args,
                self.limits,
            );
            // The switch loop spends from the same instance budget the
            // compiled lane does, so it reports back into it too.
            if let Ok((_, remaining)) = &outcome {
                self.limits.fuel = *remaining;
            }
            outcome
        }
    }

    /// Compiles every entry point this instance will ever be called at.
    ///
    /// Called once, before the first call, and never again: nothing on the
    /// measured path compiles, and an entry point this did not reach is
    /// refused there rather than compiled there.
    #[cfg(feature = "runtime-jit")]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "prepare_records",
        level = tracing::Level::INFO,
        skip(self, records),
        err(Display),
    ))]
    pub(crate) fn prepare(&mut self, records: &[u32]) -> Result<()> {
        let mut starts: Vec<u32> = records
            .iter()
            .filter_map(|record| self.program.function_by_record(*record))
            .map(|function| function.start)
            .collect();
        if let Some(entry) = self.entry {
            starts.push(entry);
        }
        self.prepared = Some(::alloc::sync::Arc::new(
            ::polytime_jit::portable::native::prepare_entries::<
                M,
                H,
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
                { ::polytime_core::portable::abi::REGISTER_SET_WIDTH },
                crate::plugin::SelectedPlugin,
            >(
                &self.program,
                self.memory.read_only_ranges(),
                &self.addressed,
                &starts,
                ::polytime_jit::portable::native::LoweringOptions::default(),
                &crate::plugin::selected(),
            ),
        ));
        Ok(())
    }

    #[cfg(feature = "runtime-jit")]
    pub(crate) fn fast_entry(
        &mut self,
        record: u32,
        frame: &mut ::polytime_jit::portable::native::Frame,
    ) -> Option<::polytime_jit::portable::native::Entry> {
        let (entry, enforced) = {
            let function = self.program.function_by_record(record)?;
            let start = function.start;
            let compiled = self
                .prepared
                .as_deref()
                .filter(|prepared| prepared.serves::<M, H>())
                .and_then(|prepared| prepared.entry(start))?
                .as_ref()
                .ok()?;
            let entry =
                ::polytime_jit::portable::native::Entry::of(compiled, function)
                    .ok()?;
            (entry, compiled.enforced())
        };
        frame.bind(&mut self.memory, enforced).ok()?;
        Some(entry)
    }

    /// Returns the budget this instance executes under.
    #[inline]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Sets the budget this instance executes under.
    ///
    /// An instance is built under no ceiling, so a guard build is compiled
    /// and silent until a caller installs one here. Setting it replaces the
    /// remainder rather than adding to it: the budget is what is left, and a
    /// caller that wants a fresh one says so.
    #[inline]
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    #[cfg(feature = "runtime-jit")]
    #[inline(always)]
    pub(crate) fn invoke_fast(
        &mut self,
        entry: ::polytime_jit::portable::native::Entry,
        frame: &mut ::polytime_jit::portable::native::Frame,
        args: &[u64; ::polytime_jit::portable::native::MAX_ENTRY_ARGUMENTS],
    ) -> Result<u64> {
        let outcome = unsafe {
            ::polytime_jit::portable::native::call(
                frame,
                entry,
                &mut self.memory,
                &mut self.host,
                args,
                #[cfg(feature = "guard-fuel")]
                self.limits.fuel,
            )
        };
        // The fast path spends from the same budget the general one does, so
        // it has to report back into it: discarding the remainder here would
        // refill the ceiling on every call and the guard would never trip.
        #[cfg(feature = "guard-fuel")]
        if let Ok((_, remaining)) = &outcome {
            self.limits.fuel = *remaining;
        }
        outcome.map(|(bits, _)| bits)
    }

    /// Returns the fixed, permission-checked guest-memory view.
    #[inline]
    pub fn memory(&self) -> &dyn PortableGuestMemory {
        &self.memory
    }

    /// Returns the fixed, permission-checked guest-memory view mutably.
    #[inline]
    pub fn memory_mut(&mut self) -> &mut dyn PortableGuestMemory {
        &mut self.memory
    }
}

#[cfg(not(any(feature = "runtime-interpreter", feature = "runtime-jit")))]
fn retire<M, H>(
    _program: &Program,
    _memory: &mut Memory<M>,
    _host: &mut H,
    _addressed: &[u32],
    entry: u32,
    _args: &[u64],
    _limits: Limits,
) -> Result<(u64, Option<u64>)>
where
    M: FixedMemory,
    H: PortableHost,
{
    Err(Error::new(ErrorKind::LaneUnavailable, u32::MAX, entry))
}

#[cfg(all(feature = "runtime-interpreter", not(feature = "runtime-jit")))]
fn retire<M, H>(
    program: &Program,
    memory: &mut Memory<M>,
    host: &mut H,
    _addressed: &[u32],
    entry: u32,
    args: &[u64],
    limits: Limits,
) -> Result<(u64, Option<u64>)>
where
    M: FixedMemory,
    H: PortableHost,
{
    use ::polytime_backend_interpret::{
        options::InterpretOptions, shape_ir,
    };

    use self::stepped::Stepped;

    let Some(record) = program.record_at(entry) else {
        return Err(Error::new(ErrorKind::InvalidModule, u32::MAX, entry));
    };
    let mut metrics = ::polytime_backend_interpret::Metrics::default();
    let options = InterpretOptions::default();
    let Ok(bodies) = shape_ir(program, &options.shape, &mut metrics) else {
        return Err(Error::new(ErrorKind::InvalidModule, u32::MAX, entry));
    };
    let mut environment =
        Stepped::new(memory, host, crate::plugin::capabilities());
    for (index, value) in args.iter().enumerate() {
        if environment.place(index, *value).is_err() {
            return Err(Error::new(ErrorKind::InvalidArgument, record, entry));
        }
    }
    let Ok(_) = environment.step(&bodies, record, &options) else {
        return Err(Error::new(ErrorKind::Trap, record, entry));
    };
    let answer = environment.register(0).unwrap_or_default();
    let remaining = limits.fuel;
    Ok((answer, Some(remaining)))
}

fn validate_host_calls(program: &Program, imports: &[Id]) -> Result<()> {
    for id in program.host_calls() {
        if !imports.contains(&id) {
            return Err(invalid());
        }
    }
    Ok(())
}

#[inline]
fn invalid() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}

#[cfg(feature = "runtime-jit")]
#[inline]
fn unprepared(record: u32, entry: u32) -> Error {
    Error::new(ErrorKind::LaneUnavailable, record, entry)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use polyasm::{
        ALWAYS_CAPABILITY_MASK, ByteOrder, Function, Instruction, Opcode,
        ValueType,
    };
    use polyasm_format::executable::{
        self, AbiParam, AtomicOperation, CallingConvention, Data,
        Function as ExecutableFunction, Image, InstructionRecord,
        InstructionStream, Linkage, Opcode as ExecutableOpcode, Relocation,
        RelocationKind, RelocationTarget, ScalarType,
    };

    use super::*;
    use crate::memory::LinearMemory;

    fn explicit_function(
        name: &str,
        params: Vec<ValueType>,
        result: Option<ValueType>,
        registers: Vec<ValueType>,
        code: Vec<Instruction>,
    ) -> Function {
        let mut function = Function::new(name, params, result, registers, code);
        let root_capabilities = if matches!(
            function.code(),
            [instruction] if instruction.opcode == Opcode::PortableFallback
        ) {
            0
        } else {
            ALWAYS_CAPABILITY_MASK
        };
        assert!(function.push_always_partition(root_capabilities));
        function
    }

    #[test]
    fn domain_without_a_linked_image_serves_its_linear_memory() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "entry",
            Vec::new(),
            Some(ValueType::U32),
            vec![ValueType::U32],
            vec![
                Instruction::constant(ValueType::U32, 0, 7),
                Instruction::return_(ValueType::U32, 0),
            ],
        ));
        // No `PortableFallback` opcode and no initialized data, so the module
        // carries no linked image, and the domain the interpreter and the
        // hybrid executor then build owns no private stack.
        assert!(PortableArtifact::for_domain(&module).unwrap().is_none());
        let mut memory = Memory::preserving(
            LinearMemory::new(1).unwrap(),
            module.memory_pages(),
            &[],
            &[],
            false,
        )
        .unwrap();

        memory
            .write(8, 4, 1, 2)
            .unwrap()
            .copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(memory.read(8, 4, 1, 3).unwrap(), &[1, 2, 3, 4]);
        assert_eq!(
            memory
                .atomic_update_little(16, 4, AtomicOperation::Add, 0, 5, 1, 4)
                .unwrap(),
            0
        );
        assert_eq!(memory.atomic_load_little(16, 4, 1, 5).unwrap(), 5);
        // The private stack is the one region such a domain does not have.
        assert_eq!(
            memory
                .read(PORTABLE_STACK_BASE, 4, 1, 6)
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryOutOfBounds
        );
    }

    #[test]
    fn preserves_relocated_initialized_data_without_a_portable_fallback() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "entry",
            Vec::new(),
            Some(ValueType::U32),
            vec![ValueType::U32, ValueType::U32, ValueType::U32],
            vec![
                Instruction::constant(ValueType::U32, 0, 8),
                Instruction::load(ByteOrder::Little, ValueType::U32, 1, 0, 0),
                Instruction::load(ByteOrder::Little, ValueType::U32, 2, 1, 0),
                Instruction::return_(ValueType::U32, 2),
            ],
        ));
        assert!(module.functions().iter().all(|function| {
            function.code().iter().all(|instruction| {
                instruction.opcode != Opcode::PortableFallback
            })
        }));

        let mut image = Image::new(Some(0));
        image.push_function(ExecutableFunction::defined(
            "entry",
            Linkage::Export,
            CallingConvention::Fast,
            Vec::new(),
            vec![AbiParam::normal(ScalarType::I32)],
            1,
            InstructionStream::new(&[
                InstructionRecord::new(ExecutableOpcode::Xone, 2, 1, vec![0])
                    .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ])
            .unwrap(),
            Vec::new(),
        ));
        image.push_data(Data::new(
            "a_pad",
            Linkage::Local,
            1,
            false,
            false,
            vec![0xaa],
            Vec::new(),
        ));
        image.push_data(Data::new(
            "b_value",
            Linkage::Local,
            4,
            false,
            false,
            42_u32.to_le_bytes().to_vec(),
            Vec::new(),
        ));
        image.push_data(Data::new(
            "c_pointer",
            Linkage::Local,
            4,
            false,
            false,
            vec![0; 4],
            vec![Relocation::new(
                0,
                0,
                RelocationKind::Absolute32,
                RelocationTarget::Data,
                "b_value",
                0,
                1,
                0,
            )],
        ));
        module.push_section(executable::encode(&image).unwrap());

        let artifact = PortableArtifact::for_domain(&module).unwrap().unwrap();
        assert_eq!(&artifact.data[4..8], &42_u32.to_le_bytes());
        assert_eq!(&artifact.data[8..12], &4_u32.to_le_bytes());

    }

    /// The image every preparation test below is keyed against.
    ///
    /// Two records, the first long enough that the second one's start counter
    /// is nowhere near its record number. That gap is the whole point: both
    /// numbers are `u32`, a small record number is a plausible counter, and
    /// a preparation keyed by the wrong one is answered by silence rather
    /// than by a refusal.
    #[cfg(feature = "runtime-jit")]
    fn two_record_module() -> Module {
        let mut module = Module::new(1);
        for index in 0..2 {
            module.push_function(explicit_function(
                if index == 0 { "first" } else { "second" },
                Vec::new(),
                Some(ValueType::U64),
                Vec::new(),
                vec![Instruction::portable_fallback(index)],
            ));
        }
        let mut image = Image::new(Some(0));
        let mut body = Vec::new();
        for _ in 0..8 {
            body.push(
                InstructionRecord::new(ExecutableOpcode::Nop, 1, 1, vec![])
                    .unwrap(),
            );
        }
        body.push(
            InstructionRecord::new(ExecutableOpcode::Xone, 2, 1, vec![0])
                .unwrap(),
        );
        body.push(
            InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                .unwrap(),
        );
        for name in ["first", "second"] {
            image.push_function(ExecutableFunction::defined(
                name,
                Linkage::Export,
                CallingConvention::Fast,
                Vec::new(),
                vec![AbiParam::normal(ScalarType::I64)],
                1,
                InstructionStream::new(&body).unwrap(),
                Vec::new(),
            ));
        }
        module.push_section(executable::encode(&image).unwrap());
        module
    }

    #[cfg(feature = "runtime-jit")]
    #[test]
    fn a_prepared_role_is_keyed_by_its_start_counter_not_its_record() {
        // The caller names its lifecycle roles by record, and
        // `invoke_domain_record` looks a preparation up by the counter that
        // record starts at. Handing the records over unconverted compiles
        // nothing at all and leaves every call on the uncached path, which
        // recompiles the whole reachable closure each time and reports no
        // error while doing it.
        let module = two_record_module();
        let mut artifact =
            PortableArtifact::for_domain(&module).unwrap().unwrap();
        artifact.set_lane(PortableLane::Native).unwrap();
        artifact
            .prepare_domain_lane::<LinearMemory, UnsupportedHost>(
                &[1],
                Limits::default(),
            )
            .unwrap();
        let start = artifact.program.function_by_record(1).unwrap().start;
        assert_ne!(start, 1, "the two numbering schemes have to differ");
        let prepared = artifact.prepared.as_deref().unwrap();
        assert!(prepared.entry(start).is_some(), "keyed by the counter");
        assert!(prepared.entry(1).is_none(), "and not by the record");
    }

    #[cfg(feature = "runtime-interpreter")]
    #[test]
    fn domain_fallback_executes_a_mixed_float_integer_signature() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "entry",
            vec![
                ValueType::F32,
                ValueType::U32,
                ValueType::F64,
                ValueType::I64,
            ],
            Some(ValueType::F64),
            vec![
                ValueType::F32,
                ValueType::U32,
                ValueType::F64,
                ValueType::I64,
            ],
            vec![Instruction::portable_fallback(0)],
        ));
        let mut image = Image::new(Some(0));
        image.push_function(ExecutableFunction::defined(
            "entry",
            Linkage::Export,
            CallingConvention::Fast,
            vec![
                AbiParam::normal(ScalarType::F32),
                AbiParam::normal(ScalarType::I32),
                AbiParam::normal(ScalarType::F64),
                AbiParam::normal(ScalarType::I64),
            ],
            vec![AbiParam::normal(ScalarType::F64)],
            1,
            InstructionStream::new(&[
                InstructionRecord::new(
                    ExecutableOpcode::Fmov,
                    5,
                    3,
                    vec![0, 1],
                )
                .unwrap(),
                InstructionRecord::new(ExecutableOpcode::Ret, 1, 1, vec![])
                    .unwrap(),
            ])
            .unwrap(),
            Vec::new(),
        ));
        module.push_section(executable::encode(&image).unwrap());
        let mut instance = PortableArtifact::for_domain(&module)
            .unwrap()
            .unwrap()
            .instantiate(LinearMemory::new(1).unwrap(), UnsupportedPortableHost)
            .unwrap();

        assert_eq!(
            instance
                .invoke_entry(&[
                    u64::from(1.25_f32.to_bits()),
                    0xfeed_beef,
                    (-9.5_f64).to_bits(),
                    u64::from_ne_bytes((-17_i64).to_ne_bytes()),
                ])
                .unwrap(),
            (-9.5_f64).to_bits(),
        );
    }
}
