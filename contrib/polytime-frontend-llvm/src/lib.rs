//! LLVM frontend for the PolyASM lowering.
//!
//! It is reached through [`::polytime_core::frontend::Frontend`] and never by
//! name, so nothing above it carries a dependency on LLVM. It exists beside the
//! Cranelift frontend so that the boundary is written against two
//! implementations rather than one: everything LLVM needs that the trait does
//! not offer (a context, a target machine, a pass pipeline, a data layout) is
//! built and dropped inside one [`Frontend::translate`] call, and the answer is
//! bytes in the caller's buffer.
//!
//! What it accepts is one LLVM module, in text or bitcode, whose bodies are
//! scalar integer and pointer work: arithmetic and comparison, loads and
//! stores, address arithmetic, widening and narrowing, selection, branches and
//! switches, phis, and calls. A callee is either a body the same module defines
//! (which becomes a record, reached directly), or a declaration naming a
//! registered host operation, which becomes one import however many call sites
//! name it. Anything else is refused, because a
//! frontend that guesses is worse than one that says no.
//!
//! Errors are `wasm_direct_core`'s, and every tuning choice is a flag on
//! [`LlvmFrontendOptions`], with no literal in the lowering. Nothing
//! here prints; anything said would be said through `tracing`, behind the
//! `tracing` and `tracing-debug` features.

#![feature(const_trait_impl, f16, f128)]

pub mod analysis;
mod consts;
mod global;
pub mod ir;
mod lower;
pub mod options;
pub mod work;

use std::collections::{BTreeMap, HashMap, HashSet};

use ::inkwell::{
    OptimizationLevel,
    context::Context,
    memory_buffer::MemoryBuffer,
    module::Module,
    passes::PassBuilderOptions,
    targets::{
        CodeModel, InitializationConfig, RelocMode, Target, TargetMachine,
        TargetTriple,
    },
    types::BasicTypeEnum,
    values::FunctionValue,
};
use ::polyasm_format::{
    Header, encode_container,
    executable::{
        AbiParam, CallingConvention, Data, Image, Linkage, Relocation,
        RelocationKind, RelocationTarget, ScalarType,
        encode as encode_executable,
    },
    operands::{self, OpCode},
    syscall,
};
use ::polytime_core::portable::abi::INTEGER_ARGUMENT_REGISTERS;
pub use ::polytime_core::{Result, frontend::Frontend};
use ::polytime_machine_polyasm::{Body, Emitted, Emitter};
use ::wasm_direct_core::{error::bail, primitive::Primitive};

use self::{
    lower::{Callee, Environment, Lowering, LoweringInput, Placed},
    options::LlvmFrontendOptions,
};
use crate::consts::{ANONYMOUS_FUNCTION_PREFIX, ANONYMOUS_GLOBAL_PREFIX};
use crate::lower::BasicOperand;

/// The LLVM implementation of the source-to-PolyASM boundary.
#[derive(Clone, Debug, Default)]
pub struct LlvmFrontend {
    options: LlvmFrontendOptions,
}

/// One unresolved address field carried by a data object.
struct DataFixup {
    /// The number added to an absolute target before it is written.
    addend: i64,
    /// How the linker writes the resolved target into the field.
    kind: RelocationKind,
    /// Where the field begins in its data object.
    offset: u32,
    /// The one symbol the relocation resolves against.
    symbol: String,
}

impl LlvmFrontend {
    /// Opens a frontend that lowers under the given tuning.
    #[inline]
    pub const fn new(options: LlvmFrontendOptions) -> Self {
        Self { options }
    }

    /// Answers the tuning this frontend lowers under.
    #[inline]
    pub const fn options(&self) -> &LlvmFrontendOptions {
        &self.options
    }

    /// Answers the PolyASM image one LLVM module becomes.
    ///
    /// [`Frontend::translate`] is this, copied into a caller's buffer; a
    /// caller that wants to size its own buffer asks here first.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "llvm_image",
        level = tracing::Level::INFO,
        skip(self, source),
        err(Display),
    ))]
    pub fn image(&self, source: &[u8]) -> Result<Vec<u8>> {
        let context = Context::create();
        let buffer = MemoryBuffer::create_from_memory_range_copy(
            source,
            env!("CARGO_PKG_NAME"),
        );
        let module = match context.create_module_from_ir(buffer) {
            Err(error) => {
                bail!(InvalidData, "LLVM refused the module: {error}")
            }
            Ok(module) => module,
        };
        let declared = module.get_triple();
        let triple = if declared.as_str().to_bytes().is_empty() {
            TargetTriple::create(self.options.triple.as_str())
        } else {
            declared
        };
        let machine = self.machine(&triple)?;
        module.set_triple(&triple);
        if module.get_data_layout().as_str().to_bytes().is_empty() {
            module
                .set_data_layout(&machine.get_target_data().get_data_layout());
        }
        lower::packet::validate(&module, &machine.get_target_data())?;
        keep_heap_release(&module, &self.options);
        self.optimize(&module, &machine)?;
        self.assemble(&module)
    }

    /// Builds the machine one module is optimized against.
    ///
    /// The triple is the module's own whenever it names one. A module that
    /// says what it is compiled for is not retargeted here: doing so would
    /// change how wide a pointer is and would let a cost model that knows
    /// about vector units rewrite scalar work into shapes this frontend has
    /// no spelling for.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "llvm_machine",
        level = tracing::Level::INFO,
        skip(self, triple),
        err(Display),
    ))]
    fn machine(&self, triple: &TargetTriple) -> Result<TargetMachine> {
        Target::initialize_x86(&InitializationConfig::default());
        Target::initialize_webassembly(&InitializationConfig::default());
        let target = match Target::from_triple(triple) {
            Err(error) => bail!(Unsupported, "no LLVM target: {error}"),
            Ok(target) => target,
        };
        let level = match self.options.opt_level {
            0 => OptimizationLevel::None,
            1 => OptimizationLevel::Less,
            2 => OptimizationLevel::Default,
            _ => OptimizationLevel::Aggressive,
        };
        match target.create_target_machine(
            triple,
            self.options.cpu.as_str(),
            self.options.features.as_str(),
            level,
            RelocMode::PIC,
            CodeModel::Small,
        ) {
            None => bail!(Unsupported, "LLVM built no machine for the triple"),
            Some(machine) => Ok(machine),
        }
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "llvm_optimize",
        level = tracing::Level::INFO,
        skip(self, module, machine),
        err(Display),
    ))]
    /// Runs the LLVM pipeline this frontend is tuned for.
    ///
    /// The pipeline is named by the options rather than fixed, because which
    /// optimizations ran is the whole subject of this lane and has to be
    /// movable without editing the lowering.
    fn optimize(
        &self,
        module: &Module<'_>,
        machine: &TargetMachine,
    ) -> Result<()> {
        let passes = PassBuilderOptions::create();
        passes.set_loop_unrolling(self.options.loop_unrolling);
        passes.set_loop_vectorization(self.options.loop_vectorization);
        passes.set_loop_slp_vectorization(self.options.slp_vectorization);
        passes.set_loop_interleaving(self.options.loop_interleaving);
        passes.set_merge_functions(self.options.merge_functions);
        passes.set_licm_mssa_opt_cap(self.options.licm_opt_cap);
        passes.set_licm_mssa_no_acc_for_promotion_cap(
            self.options.licm_promotion_cap,
        );
        passes.set_verify_each(self.options.verify_each);
        passes.set_call_graph_profile(false);
        let pipeline = self.options.pipeline();
        if let Err(error) = module.run_passes(&pipeline, machine, passes) {
            bail!(InvalidData, "LLVM refused {pipeline}: {error}");
        }
        Ok(())
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "llvm_assemble",
        level = tracing::Level::INFO,
        skip(self, module),
        err(Display),
    ))]
    /// Turns one optimized module into a finished PolyASM container.
    ///
    /// Everything that must agree across the whole image is decided here (which
    /// names become records, which declarations are host operations, where data
    /// sits and what the lifecycle table points at), because a record cannot be
    /// selected until its neighbours' indices are settled.
    ///
    /// An alias carries no body of its own, so it is entered as another name
    /// for the one it stands for. The record loop below then lowers that body
    /// once under each name, which is what makes both answerable.
    ///
    /// The record is kept so every call to it still resolves, and its body is
    /// a refusal so that entering it stops, and never answers wrongly. The
    /// name is said here and the count below, because a trap nobody counted is
    /// the one thing that makes this worse than not building.
    fn assemble(&self, module: &Module<'_>) -> Result<Vec<u8>> {
        let layout = ::inkwell::targets::TargetData::create(
            module.get_data_layout().as_str().to_string_lossy().as_ref(),
        );
        let pointer_width = pointer_width(&layout)?;
        let aliased = resolve_aliases(module);
        name_anonymous(module);
        let reachable = reachable_symbols(module, &self.options, &aliased)?;
        let mut globals = HashMap::new();
        let mut names = Vec::new();
        for global in module.get_globals() {
            let name = global.get_name().to_string_lossy().into_owned();
            if reachable.as_ref().is_some_and(|held| !held.contains(&name)) {
                continue;
            }
            if global.get_initializer().is_none()
                && !is_heap_boundary(name.as_str())
            {
                continue;
            }
            if is_reserved(name.as_str()) {
                continue;
            }
            names.push(name);
        }
        names.sort();
        names.dedup();
        for (index, name) in names.iter().enumerate() {
            let Some(index) = u32::try_from_usize(index) else {
                bail!(
                    InvalidData,
                    "the image carries more data than it can name"
                );
            };
            globals.insert(name.clone(), Placed { index });
        }

        let mut defined = Vec::new();
        let mut bodies = HashMap::new();
        let mut imported = Vec::new();
        for function in module.get_functions() {
            let llvm = function.get_name().to_string_lossy().into_owned();
            if reachable.as_ref().is_some_and(|held| !held.contains(&llvm)) {
                continue;
            }
            let record = llvm.clone();
            if function.count_basic_blocks() != 0 {
                bodies.insert(record.clone(), llvm);
                defined.push(record);
                continue;
            }
            if is_transparent(llvm.as_str())
                || is_open_coded(llvm.as_str())
                || names_memory_copy(llvm.as_str())
                || names_memory_move(llvm.as_str())
                || names_memory_set(llvm.as_str())
                || names_memory_compare(llvm.as_str())
                || ::polyasm_format::library::instruction(llvm.as_str()).is_some()
                || llvm.starts_with("llvm.")
                || (reachable.is_none() && !is_named(module, &llvm))
            {
                continue;
            }
            bodies.insert(record.clone(), llvm);
            imported.push(record);
        }
        for (alias, aliasee) in &aliased {
            let record = alias.clone();
            if reachable.as_ref().is_some_and(|held| !held.contains(&record)) {
                continue;
            }
            if bodies.contains_key(&record) {
                continue;
            }
            let Some(function) = module.get_function(aliasee.as_str()) else {
                continue;
            };
            if function.count_basic_blocks() == 0 {
                continue;
            }
            bodies.insert(record.clone(), aliasee.clone());
            defined.push(record);
        }
        defined.sort();
        defined.dedup();
        imported.retain(|name| !defined.contains(name));
        imported.sort();
        imported.dedup();
        let mut dedicated = HashMap::new();
        imported.retain(|name| {
            let host = imported_name(module, &bodies, name, &self.options);
            let Some(callee) = dedicated_callee(host.as_str()) else {
                return true;
            };
            dedicated.insert(name.clone(), (callee, host));
            false
        });
        let mut records: Vec<String> =
            defined.iter().chain(&imported).cloned().collect();
        records.sort();
        records.dedup();
        let mut index_of = HashMap::new();
        for (index, name) in records.iter().enumerate() {
            let Some(index) = u32::try_from_usize(index) else {
                bail!(
                    InvalidData,
                    "the image carries more records than it can name"
                );
            };
            index_of.insert(name.clone(), index);
        }

        let mut callees = HashMap::new();
        for name in &defined {
            let Some(index) = index_of.get(name).copied() else {
                continue;
            };
            callees.insert(name.clone(), (Callee::Record(index), name.clone()));
        }
        callees.extend(dedicated);
        let mut hosts = HashMap::new();
        for name in &imported {
            let host = imported_name(module, &bodies, name, &self.options);
            let Some(descriptor) = syscall::DESCRIPTORS
                .iter()
                .find(|descriptor| descriptor.name() == host)
            else {
                bail!(
                    Unsupported,
                    "{name} imports {host}, which is no registered host operation"
                );
            };
            callees.insert(
                name.clone(),
                (Callee::Host(descriptor.id().to_byte()), host.clone()),
            );
            hosts.insert(name.clone(), host);
        }

        let runs = forwarded_runs(module);
        let environment = Environment {
            callees: &callees,
            globals: &globals,
            layout: &layout,
            options: &self.options,
            runs: &runs,
        };

        let mut image = Image::empty(self.entry(&index_of, &defined)?);
        let mut stubbed: Vec<&str> = Vec::new();
        for name in &records {
            let llvm =
                bodies.get(name).cloned().unwrap_or_else(|| name.clone());
            match module.get_function(llvm.as_str()) {
                None => bail!(InvalidData, "{name} left the module mid-flight"),
                Some(function) if function.count_basic_blocks() == 0 => {
                    let host = hosts
                        .get(name)
                        .cloned()
                        .unwrap_or_else(|| name.clone());

                    let Some(descriptor) = syscall::DESCRIPTORS
                        .iter()
                        .find(|descriptor| descriptor.name() == host)
                    else {
                        bail!(Unsupported, "{host} is no registered host call");
                    };
                    image.push_function(
                        ::polyasm_format::executable::Function::syscall(
                            ::polyasm_format::executable::SyscallFunction {
                                call_conv: CallingConvention::SystemV,
                                name: name.clone(),
                                params: descriptor
                                    .params()
                                    .iter()
                                    .map(|slot| slot.at(pointer_width))
                                    .collect(),
                                returns: descriptor
                                    .returns()
                                    .iter()
                                    .map(|slot| slot.at(pointer_width))
                                    .collect(),
                                syscall_id: descriptor.id().to_byte(),
                            },
                        ),
                    );
                }
                Some(function) => {
                    let selected = select(function, &environment);
                    let emitted = match selected {
                        Ok(emitted) => emitted,
                        Err(_error) if self.options.stub_unlowerable => {
                            #[cfg(feature = "tracing")]
                            ::tracing::warn!(
                                "stubbed {name}, which this cannot spell: \
                                 {_error}"
                            );
                            stubbed.push(name.as_str());
                            let mut stub =
                                Body::new(self.options.operand_offset);
                            Emitter::emit(
                                &mut stub,
                                &OpCode::Trap(operands::Trap { site: 0 }),
                            )?;
                            stub.finish()?
                        }
                        Err(error) => return Err(error),
                    };
                    let (params, returns) =
                        match work::contract(name.as_str(), &self.options) {
                            Some(contract) => {
                                contract.signature_at(pointer_width)
                            }
                            None => signature(function, &layout)
                                .unwrap_or_else(|_| (Vec::new(), Vec::new())),
                        };
                    let mut defined =
                        ::polyasm_format::executable::Function::defined(
                            ::polyasm_format::executable::DefinedFunction {
                                alignment: self
                                    .options
                                    .record_align
                                    .max(1)
                                    .next_power_of_two(),
                                call_conv: CallingConvention::Fast,
                                linkage: Linkage::Export,
                                name: name.clone(),
                                params,
                                returns,
                                relocations: emitted.relocations,
                                stream: emitted.stream,
                            },
                        );
                    for (pc, requested) in emitted.call_requests {
                        defined.request_call_site(pc, requested);
                    }
                    image.push_function(defined);
                }
            }
        }
        #[cfg(feature = "tracing")]
        ::tracing::info!(
            "stubbed {} of {} records: {stubbed:?}",
            stubbed.len(),
            records.len()
        );
        for name in &names {
            let Some(global) = module.get_global(name) else {
                continue;
            };
            if is_heap_boundary(name.as_str()) {
                image.push_data(Data {
                    alignment: None,
                    bytes: Vec::new(),
                    linkage: Linkage::Local,
                    name: name.clone(),
                    relocations: Vec::new(),
                    tls: false,
                    writable: false,
                });
                continue;
            }
            let mut fixups = Vec::new();
            let bytes = constant_bytes(
                global.get_initializer(),
                &layout,
                name,
                &mut fixups,
            )?;
            let mut relocations = Vec::new();
            for fixup in fixups {
                let DataFixup {
                    addend,
                    kind,
                    offset,
                    symbol,
                } = fixup;
                let (target, index) = match (
                    globals.get(&symbol),
                    index_of.get(&symbol),
                ) {
                    (Some(placed), _) => (RelocationTarget::Data, placed.index),
                    (None, Some(record)) => {
                        (RelocationTarget::Function, *record)
                    }
                    (None, None) => bail!(
                        Unsupported,
                        "{name} names {symbol}, which the image defines nowhere"
                    ),
                };
                relocations.push(Relocation {
                    addend,
                    kind,
                    name: symbol,
                    offset,
                    place_offset: offset,
                    target,
                    target_index: index,
                    target_offset: 0,
                });
            }
            let mut alignment =
                self.options.frame_align.max(global.get_alignment()).max(1);
            let page = self.options.readonly_page_align;
            if global.is_constant()
                && page != 0
                && global.get_initializer().is_some_and(|initializer| {
                    layout.get_abi_size(&initializer.get_type())
                        >= u64::from(page)
                })
            {
                alignment = alignment.max(page);
            }
            let Some(alignment) = alignment.checked_next_power_of_two() else {
                bail!(
                    InvalidInput,
                    "a data alignment exceeds the format's range"
                );
            };
            image.push_data(Data {
                alignment: Some(alignment),
                bytes,
                linkage: Linkage::Local,
                name: name.clone(),
                relocations,
                tls: global.is_thread_local(),
                writable: !global.is_constant(),
            });
        }

        ascending("record", image.functions().iter().map(|held| held.name()))?;
        ascending(
            "data object",
            image.data().iter().map(|held| held.name.as_str()),
        )?;
        let section = match encode_executable(&image) {
            Err(error) => {
                bail!(InvalidData, "the emitted image does not verify: {error}")
            }
            Ok(section) => section,
        };
        let Some(functions) = u32::try_from_usize(image.functions().len())
        else {
            bail!(
                InvalidData,
                "the image carries more records than it can count"
            );
        };
        let provisional = Header {
            entry: image.entry(),
            function_count: functions,
            memory_bytes: self.options.memory_bytes,
            source_count: 0,
        };
        let mut sections = vec![section];
        if let Some(lifecycle) =
            work::section(&index_of, image.data(), &self.options)?
        {
            sections.push(lifecycle);
        }
        let header = Header {
            entry: image.entry(),
            function_count: functions,
            memory_bytes: self.declared_memory(&sections, provisional)?,
            source_count: 0,
        };
        let container = ::polyasm_format::container::Container {
            domain: &[],
            header,
            sections: &sections,
        };
        match encode_container(container) {
            Err(error) => {
                bail!(InvalidData, "the container does not encode: {error}")
            }
            Ok(bytes) => Ok(bytes),
        }
    }

    /// Answers the guest memory the emitted container declares.
    ///
    /// A container states one memory and a reader allocates exactly that, so
    /// the number has to hold the image the reader is about to write into it.
    /// A figure fixed here would be the wrong figure for every guest but one:
    /// this lane's demo places six hundred and twenty thousand bytes of data
    /// and the flag's default names sixty-five thousand, so the interpreter
    /// allocated sixteen pages, was handed an image thirty times that, and
    /// refused every name asked of it while the machine ran the same image
    /// happily, because the machine never allocates from the header.
    ///
    /// So the extent is asked for rather than assumed, from the one pass that
    /// settles it. The linker places this image's data and answers how many
    /// bytes that took, and this is the sum of that and the room the flag
    /// asks for, rounded up to a whole guest page. The flag keeps its meaning
    /// that way: it names the space above the image, which is the heap the
    /// guest allocates in, rather than a total it cannot know.
    ///
    /// The placement is measured against the boundary this host lends,
    /// because a heap boundary record is fixed against it, and reading how
    /// far the data reached does not depend on where the heap ends.
    fn declared_memory(
        &self,
        sections: &[::polyasm_format::Section],
        header: Header,
    ) -> Result<u64> {
        let linkable = ::polytime_core::portable::link::Linkable {
            sections,
            header,
            heap_end: ::polytime_core::geometry::stack_base(),
        };
        let linked = match ::polytime_core::portable::link::link(linkable) {
            Err(error) => {
                bail!(InvalidData, "the emitted image does not link: {error}")
            }
            Ok(linked) => linked,
        };
        let Some(placed) = u64::try_from_usize(linked.data.len()) else {
            bail!(InvalidData, "the placed image outruns a guest address")
        };
        let Some(wanted) = placed.checked_add(self.options.memory_bytes) else {
            bail!(
                InvalidData,
                "the image and the memory it asks for outrun an address"
            )
        };
        let Some(page) =
            u64::try_from_usize(::polytime_core::geometry::guest_page_bytes())
        else {
            bail!(InvalidData, "a guest page outruns a guest address")
        };
        let Some(declared) = wanted.checked_next_multiple_of(page) else {
            bail!(
                InvalidData,
                "the memory this image needs outruns a whole page count"
            )
        };
        Ok(declared)
    }

    /// Answers the record index the image is entered through.
    ///
    /// An image whose entry names nothing is emitted without one, which is what
    /// a library of records is, so the answer is absent, with no
    /// reserved ordinal a reader could index the table by.
    ///
    /// # Why the first record is not the answer
    ///
    /// The records are ordered by name and the ordering mixes the bodies this
    /// image defines with the operations it imports, so the record standing
    /// first is whichever name sorts first and is as likely to be an import as
    /// a body. An entry naming an import is an entry naming nothing to enter:
    /// `polyasm-format`'s own reader refuses such an image with `InvalidEntry`
    /// before it verifies a single record, which is what this lane's container
    /// answered for every name asked of it through the interpreter while the
    /// machine ran the same image happily, because the machine never reads the
    /// container back.
    ///
    /// So the fallback is the first record this image *defines*. It is a
    /// choice and not a meaning — nothing in this lane enters an image by its
    /// entry, every name is reached by its own record — and what it has to be
    /// is a record that exists, is defined, and is the same one on every run,
    /// which the smallest defined index is.
    fn entry(
        &self,
        index_of: &HashMap<String, u32>,
        defined: &[String],
    ) -> Result<Option<u32>> {
        if let Some(named) = index_of.get(&self.options.entry).copied() {
            return Ok(Some(named));
        }
        if !self.options.entry.is_empty() {
            let mut matching = defined
                .iter()
                .filter(|name| name.ends_with(&self.options.entry))
                .filter_map(|name| index_of.get(name).copied());
            let selected = matching.next();
            if matching.next().is_some() {
                bail!(
                    InvalidInput,
                    "entry selector {} names more than one defined record",
                    self.options.entry
                );
            }
            if selected.is_some() {
                return Ok(selected);
            }
        }
        Ok(defined
            .iter()
            .filter_map(|name| index_of.get(name).copied())
            .min())
    }
}

impl Frontend for LlvmFrontend {
    /// The container this frontend produces, read as a program.
    ///
    /// Selection ends with bytes because it lays out the frame and the
    /// register set itself, so the cheapest shape to answer in is the one it
    /// builds.
    type Output = ir::Image;

    #[inline]
    /// Names the language this frontend accepts.
    fn language(&self) -> Option<&str> {
        Some("llvm-ir")
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "llvm_translate",
        level = tracing::Level::INFO,
        skip(self, source),
        err(Display),
    ))]
    /// Translates one module into the caller's buffer.
    ///
    /// The buffer is the caller's so that a frontend can run where nothing
    /// allocates; a buffer too small is refused rather than truncated, because
    /// a truncated image would decode as a shorter one.
    #[inline]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        ir::Image::try_linked(ir::LinkedBytes {
            bytes: self.image(source)?,
            heap_end: Some(self.options.memory_bytes),
        })
    }
}

/// Selects one body, narrowing the register plan until the file holds it.
///
/// The plan decides what lives in a register before the first instruction is
/// emitted, and it cannot see how many working registers one selection will
/// want at once. Where it promised too many the file runs out somewhere no
/// eviction can help, because everything still holding a register is a phi
/// an edge writes and taking one back would leave the edges and the reads
/// disagreeing about where the value is.
///
/// So the body is selected again with fewer registers promised and more left
/// free, and the last attempt promises none at all, which is the frame doing
/// all of the holding. The first attempt is the fast one and is what nearly
/// every body answers on; a body that needs the last one is slow rather than
/// refused, which is the trade this exists to make.
/// Refuses a table of names the reader of this container would refuse.
///
/// `polyasm-format` reads a name table as a strictly ascending run: a name is
/// non-empty, carries no interior NUL, and stands above the name before it,
/// because that is what lets a loader find one by bisection rather than by a
/// walk. A table that breaks the run is refused whole, with the one category
/// `InvalidSection` and no coordinate at all, and the linker above it narrows
/// that to `InvalidModule` and drops even the category. So an image whose
/// names are out of order says nothing about which two names are the pair,
/// and the whole container reads as unloadable however right every record in
/// it is — which is exactly what this lane's container answered, for every
/// name, for as long as the interpreter has been asked one.
///
/// Asked here, at the one place the table is finished and before anything is
/// encoded, the refusal names the two names that are out of order and which
/// table they are in, which is the difference between a container to fix and
/// a container to guess about.
fn ascending<'a>(
    table: &str,
    names: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let mut previous = None;
    for name in names {
        if name.is_empty() {
            bail!(InvalidData, "one {table} of the image carries no name");
        }
        if name.as_bytes().contains(&0) {
            bail!(
                InvalidData,
                "the {table} named {name} carries a NUL inside its own name"
            );
        }
        if let Some(held) = previous
            && held >= name
        {
            bail!(
                InvalidData,
                "the {table} table of the image is not ascending: {held} \
                 stands before {name}"
            );
        }
        previous = Some(name);
    }
    Ok(())
}

fn select<'ctx>(
    function: FunctionValue<'ctx>,
    environment: &Environment<'_>,
) -> Result<Emitted> {
    let step = usize::from(environment.options.scratch_registers);
    let mut refused = None;
    for attempt in 0..consts::PLAN_ATTEMPTS {
        let narrowing = attempt.saturating_mul(step);
        let selected = Lowering::new(LoweringInput {
            function,
            environment,
        })
        .narrowing(narrowing)
        .build();
        match selected {
            Ok((body, shape)) if shape.arena_used < shape.arena_reserved => {
                let tight = Lowering::new(LoweringInput {
                    function,
                    environment,
                })
                .narrowing(narrowing)
                .arena(shape.arena_used)
                .build();
                return match tight {
                    Ok((tight, _)) => tight.finish(),
                    Err(_) => body.finish(),
                };
            }
            Ok((body, _)) => return body.finish(),
            Err(error) => refused = Some(error),
        }
    }
    match refused {
        None => bail!(InvalidInput, "no plan is ever tried for a body"),
        Some(error) => Err(error),
    }
}

/// Selects the closed executable graph rooted in its entry and published works.
///
/// Libraries retain their complete symbol set. An entry-bearing image also
/// retains function addresses carried through globals, aliases, and constants,
/// so indirect calls keep the same tables as their source program, and the
/// `compiler_builtins` bodies its operators are answered by (see
/// [`lower::operator_record`]).
fn reachable_symbols(
    module: &Module<'_>,
    options: &LlvmFrontendOptions,
    aliased: &HashMap<String, String>,
) -> Result<Option<HashSet<String>>> {
    use ::inkwell::values::AsValueRef;
    use ::llvm_sys::LLVMValueKind;
    use ::llvm_sys::core::{
        LLVMAliasGetAliasee, LLVMGetFirstBasicBlock, LLVMGetFirstGlobalAlias,
        LLVMGetFirstInstruction, LLVMGetInitializer, LLVMGetNamedGlobalAlias,
        LLVMGetNextBasicBlock, LLVMGetNextGlobalAlias, LLVMGetNextInstruction,
        LLVMGetNumOperands, LLVMGetOperand, LLVMGetValueKind,
    };

    if options.entry.is_empty() {
        return Ok(None);
    }
    let mut entries = Vec::new();
    for function in module.get_functions() {
        if function.count_basic_blocks() == 0 {
            continue;
        }
        entries.push(function.get_name().to_string_lossy().into_owned());
    }
    entries.extend(aliased.keys().cloned());
    let selected = if entries.contains(&options.entry) {
        Some(options.entry.clone())
    } else {
        let matching: Vec<_> = entries
            .into_iter()
            .filter(|name| name.ends_with(&options.entry))
            .collect();
        if matching.len() > 1 {
            bail!(
                InvalidInput,
                "entry selector {} names multiple defined records",
                options.entry
            );
        }
        matching.into_iter().next()
    };
    let published = module.get_functions().any(|function| {
        let name = function.get_name().to_string_lossy();
        function.count_basic_blocks() != 0
            && name.starts_with(&options.guest_prefix)
            && work::contract(&name, options).is_some()
    }) || aliased.keys().any(|name| {
        name.starts_with(&options.guest_prefix)
            && work::contract(name, options).is_some()
    });
    if selected.is_none() && !published {
        return Ok(None);
    }
    let mut pending = Vec::new();
    for function in module.get_functions() {
        let name = function.get_name().to_string_lossy();
        if selected.as_deref() == Some(name.as_ref())
            || work::contract(&name, options).is_some()
        {
            pending.push(function.as_value_ref());
        }
    }
    for global in module.get_globals() {
        let name = global.get_name().to_string_lossy();
        if (name.starts_with(&options.guest_prefix)
            && name.ends_with(consts::MANIFEST_KIND))
            || name == "llvm.used"
            || name == "llvm.compiler.used"
        {
            pending.push(global.as_value_ref());
        }
    }
    let mut symbols = HashSet::new();
    let mut visited = HashSet::new();
    // SAFETY: the module owns every graph node and operand for this traversal.
    unsafe {
        let mut alias = LLVMGetFirstGlobalAlias(module.as_mut_ptr());
        while !alias.is_null() {
            let name = printed_name(alias);
            if selected.as_deref() == Some(name.as_str())
                || work::contract(&name, options).is_some()
            {
                pending.push(alias);
            }
            alias = LLVMGetNextGlobalAlias(alias);
        }
        while let Some(value) = pending.pop() {
            if value.is_null() || !visited.insert(value as usize) {
                continue;
            }
            match LLVMGetValueKind(value) {
                LLVMValueKind::LLVMFunctionValueKind => {
                    symbols.insert(printed_name(value));
                    let mut block = LLVMGetFirstBasicBlock(value);
                    while !block.is_null() {
                        let mut instruction = LLVMGetFirstInstruction(block);
                        while !instruction.is_null() {
                            pending.push(instruction);
                            instruction = LLVMGetNextInstruction(instruction);
                        }
                        block = LLVMGetNextBasicBlock(block);
                    }
                }
                LLVMValueKind::LLVMGlobalVariableValueKind => {
                    symbols.insert(printed_name(value));
                    pending.push(LLVMGetInitializer(value));
                }
                LLVMValueKind::LLVMGlobalAliasValueKind => {
                    symbols.insert(printed_name(value));
                    pending.push(LLVMAliasGetAliasee(value));
                }
                LLVMValueKind::LLVMInstructionValueKind => {
                    let instruction =
                        ::inkwell::values::InstructionValue::new(value);
                    if let Some(record) = lower::operator_record(instruction) {
                        // `compiler_builtins` carries some of these bodies
                        // under a weak alias (`fmod` is one), so a name that
                        // belongs to an alias is reached through the alias.
                        match module.get_function(record) {
                            Some(body) => pending.push(body.as_value_ref()),
                            None => pending.push(LLVMGetNamedGlobalAlias(
                                module.as_mut_ptr(),
                                record.as_ptr().cast(),
                                record.len(),
                            )),
                        }
                    }
                    for operand in 0..LLVMGetNumOperands(value) {
                        pending.push(LLVMGetOperand(value, operand as u32));
                    }
                }
                LLVMValueKind::LLVMConstantExprValueKind
                | LLVMValueKind::LLVMConstantArrayValueKind
                | LLVMValueKind::LLVMConstantStructValueKind
                | LLVMValueKind::LLVMConstantVectorValueKind
                | LLVMValueKind::LLVMBlockAddressValueKind => {
                    for operand in 0..LLVMGetNumOperands(value) {
                        pending.push(LLVMGetOperand(value, operand as u32));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(Some(symbols))
}

/// Whether any body in the module still names one declaration.
///
/// LLVM keeps a declaration alive after the last call to it is gone; a
/// declaration nothing reaches is not an import and never becomes a record.
fn is_named(module: &Module<'_>, name: &str) -> bool {
    for function in module.get_functions() {
        if function.count_basic_blocks() == 0 {
            continue;
        }
        for block in function.get_basic_blocks() {
            for instruction in block.get_instructions() {
                let arity = instruction.get_num_operands().saturating_sub(1);
                let Some(::inkwell::values::BasicValueEnum::PointerValue(
                    pointer,
                )) = instruction.basic_operand(arity).and_then(|op| op.value())
                else {
                    continue;
                };
                if pointer.get_name().to_string_lossy() == name {
                    return true;
                }
            }
        }
    }
    false
}

/// Whether one declaration names something the selection can simply drop.
///
/// LLVM leaves markers behind (lifetimes, assumptions, no-ops) that say
/// something about the module and nothing about the machine. They are not
/// records and they are not host operations; they are gone by the time the
/// image exists.
pub fn is_transparent(name: &str) -> bool {
    name.starts_with("llvm.lifetime.")
        || name.starts_with("llvm.assume")
        || name.starts_with("llvm.donothing")
        || name.starts_with("llvm.experimental.noalias")
        || name.starts_with("llvm.dbg.")
}

/// Whether one callee names the run copy that promises no overlap.
///
/// The intrinsic spelling carries the pointer and count widths in its suffix
/// and the inline form carries a further word, so the prefix is what is read.
/// The library spelling stands beside it because a module that reaches the
/// same work through the C name reaches the same row, and a module compiled
/// against a library that defines it must not enter a body for a step the
/// machine already spells.
pub fn names_memory_copy(name: &str) -> bool {
    name.starts_with("llvm.memcpy.") || name == "memcpy"
}

/// Whether one callee names the run copy that promises nothing about overlap.
///
/// Read exactly as [`names_memory_copy`] reads its own two spellings.
pub fn names_memory_move(name: &str) -> bool {
    name.starts_with("llvm.memmove.") || name == "memmove"
}

/// Whether one callee names the run fill.
///
/// Read exactly as [`names_memory_copy`] reads its own two spellings.
pub fn names_memory_set(name: &str) -> bool {
    name.starts_with("llvm.memset.") || name == "memset"
}

/// Whether one callee names the run comparison.
///
/// LLVM states no intrinsic for this one, so both spellings are library ones:
/// the ordering answer and the equality-only answer, which the machine's row
/// answers alike because an ordering answer states equality too.
pub fn names_memory_compare(name: &str) -> bool {
    name == "memcmp" || name == "bcmp"
}

/// Which counted run a callee is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Run {
    /// The copy that promises no overlap.
    Copy,
    /// The copy that promises nothing about overlap.
    Move,
    /// The fill.
    Set,
    /// The comparison.
    Compare,
}

/// Answers the run one callee spells by its intrinsic or C library name.
pub(crate) fn named_run(name: &str) -> Option<Run> {
    if names_memory_copy(name) {
        Some(Run::Copy)
    } else if names_memory_move(name) {
        Some(Run::Move)
    } else if names_memory_set(name) {
        Some(Run::Set)
    } else if names_memory_compare(name) {
        Some(Run::Compare)
    } else {
        None
    }
}

/// Answers every body of the module that is one counted run over its own
/// parameters, by what the body does.
///
/// A body whose one call is a run that reads exactly the body's parameters,
/// in their order and each at most widened or narrowed, beside constants
/// only, and which answers what that run answers, *is* that run: a call of it
/// is the row, with the call's own operands in the run's places. This reads
/// the body and not its name, so any producer's wrapper of a run is
/// recognised and no symbol of any crate is named.
pub(crate) fn forwarded_runs(module: &Module<'_>) -> BTreeMap<String, Run> {
    use ::inkwell::values::{AsValueRef, BasicValueEnum, InstructionOpcode};

    let mut runs = BTreeMap::new();
    'functions: for function in module.get_functions() {
        if function.count_basic_blocks() != 1 {
            continue;
        }
        let parameters: Vec<_> = function
            .get_param_iter()
            .map(|parameter| parameter.as_value_ref())
            .collect();
        let mut stands_for: BTreeMap<_, _> = parameters
            .iter()
            .enumerate()
            .map(|(index, value)| (*value, index))
            .collect();
        let mut found: Option<(Run, ::llvm_sys::prelude::LLVMValueRef)> = None;
        let Some(block) = function.get_first_basic_block() else {
            continue;
        };
        for instruction in block.get_instructions() {
            match instruction.get_opcode() {
                InstructionOpcode::ZExt
                | InstructionOpcode::SExt
                | InstructionOpcode::Trunc
                | InstructionOpcode::BitCast => {
                    let Some(source) = instruction
                        .basic_operand(0)
                        .and_then(|operand| operand.value())
                    else {
                        continue 'functions;
                    };
                    let Some(&index) = stands_for.get(&source.as_value_ref())
                    else {
                        continue 'functions;
                    };
                    stands_for.insert(instruction.as_value_ref(), index);
                }
                InstructionOpcode::Call => {
                    let arity = instruction.get_num_operands().saturating_sub(1);
                    let Some(BasicValueEnum::PointerValue(callee)) = instruction
                        .basic_operand(arity)
                        .and_then(|operand| operand.value())
                    else {
                        continue 'functions;
                    };
                    let name = callee.get_name().to_string_lossy();
                    if is_transparent(&name) {
                        continue;
                    }
                    let Some(run) = named_run(&name) else {
                        continue 'functions;
                    };
                    if found.is_some() {
                        continue 'functions;
                    }
                    for place in 0..arity {
                        let Some(value) = instruction
                            .basic_operand(place)
                            .and_then(|operand| operand.value())
                        else {
                            continue 'functions;
                        };
                        let held = value.as_value_ref();
                        let index = usize::try_from(place).unwrap_or(usize::MAX);
                        match stands_for.get(&held) {
                            Some(&parameter) if parameter == index => {}
                            Some(_) => continue 'functions,
                            // SAFETY: the operand is a live value of this
                            // module, asked only whether it is a constant.
                            None if index >= parameters.len()
                                && !unsafe { ::llvm_sys::core::LLVMIsAConstant(held) }
                                    .is_null() => {}
                            None => continue 'functions,
                        }
                    }
                    if parameters.len() > usize::try_from(arity).unwrap_or(0) {
                        continue 'functions;
                    }
                    found = Some((run, instruction.as_value_ref()));
                }
                InstructionOpcode::Return => {
                    let Some((_, call)) = found else {
                        continue 'functions;
                    };
                    let answered = instruction
                        .basic_operand(0)
                        .and_then(|operand| operand.value())
                        .map(|value| value.as_value_ref());
                    if answered.is_some_and(|value| value != call) {
                        continue 'functions;
                    }
                }
                _ => continue 'functions,
            }
        }
        if let Some((run, _)) = found {
            runs.insert(function.get_name().to_string_lossy().into_owned(), run);
        }
    }
    runs
}

/// Answers every alias as the name of the body it stands for.
///
/// LLVM answers two things that lowered alike with one definition and an alias
/// to it, and a vtable, a call or an exported symbol then carries the alias
/// rather than the definition. An alias is neither a function nor a global
/// variable, so nothing collected below sees one on its own.
///
/// A function's alias is answered by making it a record of its own that carries
/// the same body, because the alias is a name the image is expected to answer
/// to, a guest's lifecycle table is read by name, and a merged `alloc` reached
/// only through its alias would leave the work naming fewer records than it
/// has. Anything else's alias is pointed at what it names instead, the way a
/// linker does, since there is no second name to keep.
///
/// The chase is bounded because an alias may name another alias, and a cycle
/// LLVM should never build must not become a hang.
fn resolve_aliases(module: &Module<'_>) -> HashMap<String, String> {
    use ::llvm_sys::LLVMValueKind;
    use ::llvm_sys::core::{
        LLVMAliasGetAliasee, LLVMGetFirstGlobalAlias, LLVMGetNextGlobalAlias,
        LLVMGetValueKind, LLVMIsAFunction, LLVMReplaceAllUsesWith,
    };

    let mut named = HashMap::new();
    // SAFETY: every value walked here comes from this module's own alias list
    // and lives as long as the module this holds a reference to.
    unsafe {
        let mut alias = LLVMGetFirstGlobalAlias(module.as_mut_ptr());
        while !alias.is_null() {
            let next = LLVMGetNextGlobalAlias(alias);
            let mut held = LLVMAliasGetAliasee(alias);
            for _ in 0..crate::consts::LINK_DEPTH {
                if held.is_null()
                    || LLVMGetValueKind(held)
                        != LLVMValueKind::LLVMGlobalAliasValueKind
                {
                    break;
                }
                held = LLVMAliasGetAliasee(held);
            }
            if held.is_null() || held == alias {
                alias = next;
                continue;
            }
            if LLVMIsAFunction(held).is_null() {
                LLVMReplaceAllUsesWith(alias, held);
            } else {
                named.insert(printed_name(alias), printed_name(held));
            }
            alias = next;
        }
    }
    named
}

/// Answers one value's own symbol.
fn printed_name(value: ::llvm_sys::prelude::LLVMValueRef) -> String {
    use ::llvm_sys::core::LLVMGetValueName2;

    let mut len = 0;
    // SAFETY: LLVM answers a pointer into the value's own name, which lives as
    // long as the module the value belongs to, and the length beside it.
    let held = unsafe { LLVMGetValueName2(value, &raw mut len) };
    if held.is_null() {
        return String::new();
    }
    // SAFETY: the pointer and length came together from LLVM.
    let bytes = unsafe { ::core::slice::from_raw_parts(held.cast(), len) };
    String::from_utf8_lossy(bytes).into_owned()
}

/// Gives every unnamed global and function a name so the image can name it.
///
/// LLVM numbers a private global rather than naming it, and link-time
/// optimization leaves many. A relocation names its target by symbol, so an
/// unnamed global is one no data object can point at and no address can be
/// folded to. A function is the same case one step further: a record is
/// reached by its name, so an unnamed function is one the record loop below
/// looks up and does not find. Naming both here, once, before anything is
/// collected, is what lets the rest of this treat every symbol alike.
fn name_anonymous(module: &Module<'_>) {
    let mut ordinal = 0_usize;
    for global in module.get_globals() {
        if !global.get_name().is_empty() {
            continue;
        }
        global.set_name(&format!("{ANONYMOUS_GLOBAL_PREFIX}{ordinal}"));
        ordinal += 1;
    }
    let mut ordinal = 0_usize;
    for function in module.get_functions() {
        if !function.get_name().to_bytes().is_empty() {
            continue;
        }
        function
            .as_global_value()
            .set_name(&format!("{ANONYMOUS_FUNCTION_PREFIX}{ordinal}"));
        ordinal += 1;
    }
}

/// Answers the host operation one declaration imports.
///
/// A guest names a host operation by a mangled Rust symbol and carries the
/// operation's real name in the import attributes the wasm ABI
/// defines, which is the same pair the Cranelift lane reads. A declaration
/// carrying neither is answered by its own symbol, so an image that names a
/// host operation directly still resolves.
fn imported_name(
    module: &Module<'_>,
    bodies: &HashMap<String, String>,
    record: &str,
    options: &LlvmFrontendOptions,
) -> String {
    use ::inkwell::attributes::AttributeLoc;

    let llvm = bodies.get(record).map(String::as_str).unwrap_or(record);
    let Some(function) = module.get_function(llvm) else {
        return record.into();
    };
    let Some(import) = function
        .get_string_attribute(AttributeLoc::Function, "wasm-import-name")
    else {
        return record.into();
    };
    let import = import.get_string_value().to_string_lossy().into_owned();
    let module_name = function
        .get_string_attribute(AttributeLoc::Function, "wasm-import-module")
        .map(|held| held.get_string_value().to_string_lossy().into_owned())
        .unwrap_or_default();
    if module_name.is_empty() || module_name == options.host_module {
        return import;
    }
    format!("{module_name}::{import}")
}

/// Symbol suffixes of rustc's global allocator entry points: `__rust_alloc(bytes,
/// align)`, `__rust_alloc_zeroed(bytes, align)`, `__rust_realloc(pointer, bytes,
/// align, new_bytes)` and `__rust_dealloc(pointer, bytes, align)`, which Box,
/// Vec and String take and release their heap bytes through.
const RUST_HEAP_ENTRIES: [&str; 4] = ["__rust_alloc", "__rust_alloc_zeroed", "__rust_realloc", "__rust_dealloc"];

/// Keeps every heap entry a call of its own record: the image's lifecycle
/// release and rustc's global allocator entry points. A runtime that holds
/// guest bytes elsewhere (an accelerator copy) learns at each release that
/// the released range is dead, which an inlined release body would hide, and
/// the lift reads each allocation as a fresh buffer of its call, which an
/// inlined allocator body would hide behind the allocator's static state.
fn keep_heap_release(module: &Module<'_>, options: &LlvmFrontendOptions) {
    use ::inkwell::attributes::{Attribute, AttributeLoc};

    let inline = Attribute::get_named_enum_kind_id("alwaysinline");
    let kept = module
        .get_context()
        .create_enum_attribute(Attribute::get_named_enum_kind_id("noinline"), 0);
    for function in module.get_functions() {
        let name = function.get_name().to_string_lossy();
        if function.count_basic_blocks() != 0
            && (name == options.heap_dealloc.as_str() || RUST_HEAP_ENTRIES.iter().any(|entry| name.ends_with(entry)))
        {
            function.remove_enum_attribute(AttributeLoc::Function, inline);
            function.add_attribute(AttributeLoc::Function, kept);
        }
    }
}

/// Answers the dedicated instruction one imported operation names.
///
/// These operations have no syscall descriptor and produce no imported
/// record. Their names are compile-time identities only: the executable
/// carries the typed opcode and its named registers, so retaining a raw
/// syscall byte beside it would be a second spelling of the same work.
///
/// Every name here is an official eDMA builtin of the sanctuary crates, and
/// `run-host-raw` is the official eDMA builtin
/// `wasm-direct::interface::e-pipe::run-host-raw`, which `wasm-direct-core`
/// declares in `src/builtins/epipe.rs`, serves through
/// `EPipeModule::__run_host_raw`, and starts with `EDMABuilder::boot`. The
/// sanctuary crates `wasm-direct-core` and `wasm-direct-http` stay exactly as
/// written and are the sole authority for every host operation: a dedicated
/// instruction lives exactly as long as its operation stands there, and an
/// operation the sanctuary lacks was removed on purpose together with every
/// instruction, lowering and symbol built on it.
#[inline]
fn dedicated_callee(name: &str) -> Option<Callee> {
    match name {
        "wasm-direct::interface::e-pipe::run-host-raw" => {
            Some(Callee::EpipeRunHost)
        }
        "wasm-direct::runtime::current::id" => Some(Callee::RuntimeWorkRead),
        "wasm-direct::runtime::abort" => Some(Callee::RuntimeWorkAbort),
        "wasm-direct::runtime::wake" => Some(Callee::RuntimeWorkWake),
        "wasm-direct::runtime::current::wake" => {
            Some(Callee::RuntimeWorkWakeCurrent)
        }
        _ => None,
    }
}

/// Whether the selection spells one intrinsic inline rather than calling it.
///
/// An LLVM intrinsic is never a host operation, so none of them is an import;
/// this names the ones the selection also has a spelling for, which is what
/// keeps a body that uses one from being refused.
///
/// An intrinsic the lowering open-codes is never a record and never a host
/// operation, so the declaration LLVM keeps for it is not an import. This is
/// the same list `Lowering::intrinsic` selects from; anything absent here
/// falls through to ordinary callee resolution and is refused by name.
pub fn is_open_coded(name: &str) -> bool {
    if lower::packet::recognizes(name) {
        return true;
    }
    let Some(head) = name.strip_prefix("llvm.") else {
        return false;
    };
    if head.starts_with("usub.sat") || head.starts_with("uadd.sat") {
        return true;
    }
    if head.starts_with("load.relative.") {
        return true;
    }
    let stem = head.split('.').next().unwrap_or(head);
    if head.starts_with("uadd.with.overflow")
        || head.starts_with("usub.with.overflow")
        || head.starts_with("umul.with.overflow")
        || head.starts_with("sadd.with.overflow")
        || head.starts_with("ssub.with.overflow")
        || head.starts_with("smul.with.overflow")
    {
        return true;
    }
    matches!(
        stem,
        "abs"
            | "bitreverse"
            | "bswap"
            | "ctlz"
            | "ctpop"
            | "cttz"
            | "debugtrap"
            | "fabs"
            | "fshl"
            | "fshr"
            | "scmp"
            | "smax"
            | "smin"
            | "trap"
            | "ucmp"
            | "umax"
            | "umin"
    )
}

/// Whether one global is LLVM's own bookkeeping rather than guest data.
pub fn is_reserved(name: &str) -> bool {
    name.starts_with("llvm.")
}

/// Whether one global is a boundary of the heap the linker fixes.
///
/// The two names are declarations and never definitions: an allocator reads
/// them to learn the one extent it is given, and only a linker knows that
/// extent. So they arrive here with no initializer, which is what every other
/// undefined global is dropped for, and they are carried through as records
/// holding no bytes for the linker to place instead.
///
/// A guest that cannot reach them is a guest whose allocator answers that it
/// has no heap, which is what makes `malloc` a trap in every image this lane
/// emits.
///
/// The record carries local linkage and no bytes. Import linkage is what a
/// name reached outside the image takes, and the wire format refuses it on a
/// data record for the reason it should: a boundary is not brought in from
/// anywhere, it is placed, and the linker recognizes it by this name.
pub fn is_heap_boundary(name: &str) -> bool {
    name == ::polyasm_format::options::HEAP_BASE_SYMBOL
        || name == ::polyasm_format::options::HEAP_END_SYMBOL
}

/// Answers the ABI one body declares.
///
/// A signature wider than the argument window declares what the convention
/// actually passes rather than the untruncated list, because an image that
/// says one thing and does another cannot be linked against.
fn signature(
    function: FunctionValue<'_>,
    layout: &::inkwell::targets::TargetData,
) -> Result<(Vec<AbiParam>, Vec<AbiParam>)> {
    let ty = function.get_type();
    let mut params = Vec::new();
    for param in ty.get_param_types() {
        let Ok(param) = BasicTypeEnum::try_from(param) else {
            bail!(Unsupported, "no PolyASM value carries {param:?}");
        };
        flatten(param, layout, &mut params)?;
    }
    let window = INTEGER_ARGUMENT_REGISTERS;
    let lower::Divided { carried, spilled } =
        lower::split(params.len(), window);
    if spilled != 0 {
        params.truncate(carried);
        params.push(AbiParam::normal(scalar(None, layout)?));
    }
    let mut returns = Vec::new();
    if let Some(returned) = ty.get_return_type() {
        flatten(returned, layout, &mut returns)?;
    }
    Ok((params, returns))
}

/// Spreads one type across as many ABI values as it has scalar fields.
///
/// A signature wider than the argument window declares what the convention
/// actually passes: the registers it fills and, in the last of them, the
/// address of the rest. Declaring the untruncated list would be an image
/// that says one thing and does another.
///
/// A Rust function that answers a pair answers it in registers, so the ABI a
/// record declares has to name each half. Naming the struct instead would be
/// a value no PolyASM register is wide enough to carry.
///
/// A wide integer is not a scalar and is not a struct either: the ABI carries
/// it in two sixty-four bit halves, little end first, which is the shape the
/// register file holds it in and the shape the Cranelift lane's
/// convention assumes. Naming it as one value would name a register
/// nothing is wide enough to be.
fn flatten(
    ty: BasicTypeEnum<'_>,
    layout: &::inkwell::targets::TargetData,
    out: &mut Vec<AbiParam>,
) -> Result<()> {
    let halves = match ty {
        BasicTypeEnum::IntType(integer)
            if integer.get_bit_width() > crate::consts::WIDE_HALF_BITS =>
        {
            let halves = integer
                .get_bit_width()
                .div_ceil(crate::consts::WIDE_HALF_BITS);
            if halves != crate::consts::WIDE_HALVES {
                let width = integer.get_bit_width();
                bail!(Unsupported, "no PolyASM signature carries {width} bits");
            }
            Some(halves)
        }
        BasicTypeEnum::FloatType(float) if is_wide_float(&float) => {
            Some(crate::consts::WIDE_HALVES)
        }
        _ => None,
    };
    if let Some(halves) = halves {
        for _ in 0..halves {
            out.push(AbiParam::normal(ScalarType::I64));
        }
        return Ok(());
    }
    let BasicTypeEnum::StructType(structure) = ty else {
        out.push(AbiParam::normal(scalar(Some(ty), layout)?));
        return Ok(());
    };
    for index in 0..structure.count_fields() {
        let Some(field) = structure.get_field_type_at_index(index) else {
            bail!(Unsupported, "a struct carries no field {index}");
        };
        flatten(field, layout, out)?;
    }
    Ok(())
}

/// Answers one element of a constant aggregate.
///
/// LLVM keeps a constant array in more than one shape (a data array, a general
/// array, a zeroed one), and this is the one getter that reads all of them, so
/// nothing here has to ask which shape it is handed.
fn aggregate_element<'ctx>(
    array: ::inkwell::values::ArrayValue<'ctx>,
    index: u32,
) -> Option<::inkwell::values::BasicValueEnum<'ctx>> {
    use ::inkwell::values::AsValueRef;
    use ::llvm_sys::core::LLVMGetAggregateElement;

    // SAFETY: the aggregate is this module's own and the getter answers null
    // for an index it does not hold rather than reading past the end.
    let held = unsafe { LLVMGetAggregateElement(array.as_value_ref(), index) };
    if held.is_null() {
        return None;
    }
    // SAFETY: the value came from the aggregate this borrows and lives as
    // long as it does.
    Some(unsafe { ::inkwell::values::BasicValueEnum::new(held) })
}

/// Whether one float is narrower than any PolyASM floating register.
///
/// PolyASM publishes single and double precision and nothing below them, so a
/// half or a brain float has no register of its own to live in. It is still a
/// value with a width, and the sixteen bits it is stay sixteen bits: the
/// softfloat bodies `compiler_builtins` supplies for such a width take their
/// argument apart into bits before doing anything with it, so carrying it in
/// the integer bank hands them exactly what they read. What this does not claim
/// is arithmetic, no PolyASM instruction adds two of these, and one that tried
/// would be refused where the instruction is selected, not here.
pub(crate) fn is_narrow_float(float: &::inkwell::types::FloatType<'_>) -> bool {
    use ::llvm_sys::LLVMTypeKind;

    matches!(
        float_kind(float),
        LLVMTypeKind::LLVMHalfTypeKind | LLVMTypeKind::LLVMBFloatTypeKind
    )
}

/// Answers which format one float is, as LLVM names it.
///
/// Every question this crate asks about a float's format is this one reading,
/// and the reading is unsafe, so it is taken once here and every predicate
/// and every record table asks it rather than each repeating the borrow.
pub(crate) fn float_kind(
    float: &::inkwell::types::FloatType<'_>,
) -> ::llvm_sys::LLVMTypeKind {
    use ::inkwell::types::AsTypeRef;
    use ::llvm_sys::core::LLVMGetTypeKind;

    // SAFETY: the type reference comes from a type this borrows, and reading
    // its kind neither keeps nor changes anything.
    unsafe { LLVMGetTypeKind(float.as_type_ref()) }
}

/// Whether one narrow float is the one of the two this tree states a format
/// for.
///
/// [`is_narrow_float`] answers two formats: a half and a brain float share a
/// width and share nothing else, because the bits between an exponent and a
/// mantissa fall in different places in them. Every bound a comparison or a
/// classification reads is one of those places, and this tree has a type that
/// states the half's and no type at all that states the other's. So the two
/// are told apart here rather than being carried together into a path that
/// would have to write one of the two formats down.
pub(crate) fn is_half_float(float: &::inkwell::types::FloatType<'_>) -> bool {
    use ::llvm_sys::LLVMTypeKind;

    matches!(float_kind(float), LLVMTypeKind::LLVMHalfTypeKind)
}

/// Whether one float is wider than any PolyASM floating register.
///
/// The other end of [`is_narrow_float`]: quadruple precision has no register
/// either, and it is a hundred and twenty-eight bits, which is exactly the
/// two-half shape the integer bank carries. The softfloat bodies for
/// it take the value apart into bits before doing anything, so the halves are
/// what they read. As with a half, this claims storage and not arithmetic.
pub(crate) fn is_wide_float(float: &::inkwell::types::FloatType<'_>) -> bool {
    use ::llvm_sys::LLVMTypeKind;

    matches!(
        float_kind(float),
        LLVMTypeKind::LLVMFP128TypeKind | LLVMTypeKind::LLVMPPC_FP128TypeKind
    )
}

/// Answers the PolyASM scalar one LLVM type is carried in.
///
/// Pointer width follows the module's own layout, with no guess: the
/// same assumption written three times as sixty-four bits is wrong on a
/// thirty-two bit target each time.
fn scalar(
    ty: Option<BasicTypeEnum<'_>>,
    layout: &::inkwell::targets::TargetData,
) -> Result<ScalarType> {
    match ty {
        Some(BasicTypeEnum::IntType(integer)) => {
            match integer.get_bit_width() {
                0..=8 => Ok(ScalarType::I8),
                9..=16 => Ok(ScalarType::I16),
                17..=32 => Ok(ScalarType::I32),
                33..=64 => Ok(ScalarType::I64),
                width => {
                    bail!(Unsupported, "no PolyASM scalar is {width} bits wide")
                }
            }
        }
        Some(BasicTypeEnum::PointerType(_)) => {
            match layout.get_pointer_byte_size(None) {
                0..=4 => Ok(ScalarType::I32),
                _ => Ok(ScalarType::I64),
            }
        }
        Some(BasicTypeEnum::FloatType(float)) => {
            use ::llvm_sys::LLVMTypeKind;
            match float_kind(&float) {
                LLVMTypeKind::LLVMHalfTypeKind | LLVMTypeKind::LLVMBFloatTypeKind => {
                    Ok(ScalarType::I16)
                }
                LLVMTypeKind::LLVMFloatTypeKind => Ok(ScalarType::F32),
                LLVMTypeKind::LLVMDoubleTypeKind => Ok(ScalarType::F64),
                kind => bail!(Unsupported, "no PolyASM scalar for floating type {kind:?}"),
            }
        }
        Some(other) => bail!(Unsupported, "no PolyASM scalar for {other:?}"),
        None => Ok(ScalarType::I64),
    }
}

/// Answers the address width the module's own data layout declares.
///
/// A registered syscall leaves address slots widthless until the image writer
/// supplies its target's answer. Reading that answer from the same layout used
/// for every LLVM pointer keeps an imported call's ABI equal to the defined
/// callers around it, including the sixty-four-bit PolyASM target.
fn pointer_width(
    layout: &::inkwell::targets::TargetData,
) -> Result<::polyasm_format::syscall::PointerWidth> {
    match layout.get_pointer_byte_size(None) {
        4 => Ok(::polyasm_format::syscall::PointerWidth::Bits32),
        8 => Ok(::polyasm_format::syscall::PointerWidth::Bits64),
        bytes => bail!(
            Unsupported,
            "no PolyASM syscall address is {bytes} bytes wide"
        ),
    }
}

/// Answers the bytes one global initializer is.
///
/// A struct's fields are written where the layout puts them, so the padding
/// between them is the target's and not zero by luck. What this cannot spell
/// (an address, a vector, an array of anything wider than a byte) is refused
/// rather than filled in with zeros, because a data object that is quietly the
/// wrong bytes is worse than an image that does not build.
///
/// A four-byte float initializer is narrowed with `as` because Rust spells a
/// double-to-single conversion no other way: it is a rounding, not a cast
/// between integer widths, so none of the three conversion spellings this
/// tree otherwise converts through applies. LLVM holds the value at
/// single precision; this only asks for it back.
fn constant_bytes(
    value: Option<::inkwell::values::BasicValueEnum<'_>>,
    layout: &::inkwell::targets::TargetData,
    carrier: &str,
    fixups: &mut Vec<DataFixup>,
) -> Result<Vec<u8>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mut bytes = Vec::new();
    write_constant(value, layout, carrier, &mut bytes, fixups)?;
    Ok(bytes)
}

/// Writes one constant into a data object at the layout's offsets.
///
/// Padding is the target's rather than zero by luck, and anything this
/// cannot spell is refused rather than filled in, because a data object that
/// is quietly the wrong bytes is worse than an image that does not build.
///
/// A byte array has a shorter spelling and is taken whole. Any other array is
/// its elements one after another at the stride the layout gives them, and each
/// element goes through this same function, which is what lets a table of
/// addresses carry its relocations rather than be refused for not being text.
///
/// What kind of constant an array is gets asked before it is read as text,
/// and the asking cannot be done with either of the two obvious questions.
/// `as_const_string` answers an `Option`, but the `None` it can answer is a
/// null pointer and nothing else, and `is_const_string` answers a bare
/// boolean; both reach entry points that unwrap their argument to a
/// `ConstantDataSequential` without asking whether it is one. Against a
/// released LLVM that cast is unchecked, so an array constant of any other
/// kind is reinterpreted: the predicate answers a number that is not a
/// boolean and the accessor answers a pointer and a length that belong to
/// neither. The copy that follows then reads memory the array never owned,
/// which is a segmentation fault in the middle of writing a data object, with
/// no refusal and nothing said.
///
/// `LLVMIsAConstantDataArray` is the one question that is safe to ask from
/// outside: it answers null for anything else rather than reading the value
/// as something it is not.
///
/// A named pointer is the symbol itself. An unnamed one is a constant
/// expression LLVM folded (a field's address, or one past a table), and what it
/// folded to is a symbol and a displacement, which is the pair a relocation
/// carries. Reading only the name would refuse every initializer that
/// points into something at a displacement.
///
/// A fold that reached no symbol is a literal address and is written as one,
/// which is the same rule the selection keeps for a fold in instruction
/// position. A null pointer arrives here and is the commonest of them.
fn write_constant(
    value: ::inkwell::values::BasicValueEnum<'_>,
    layout: &::inkwell::targets::TargetData,
    carrier: &str,
    out: &mut Vec<u8>,
    fixups: &mut Vec<DataFixup>,
) -> Result<()> {
    use ::inkwell::values::BasicValueEnum;

    let start = out.len();
    let size = span(value.get_type(), layout)?;
    if is_blank(value) {
        out.resize(start + size, 0);
        return Ok(());
    }
    match value {
        BasicValueEnum::IntValue(integer) => {
            match integer.get_zero_extended_constant() {
                Some(bits) => {
                    let held = bits.to_le_bytes();
                    let Some(slice) = held.get(..size.min(held.len())) else {
                        bail!(
                            InvalidData,
                            "an integer initializer does not fit itself"
                        );
                    };
                    out.extend_from_slice(slice);
                    out.resize(start + size, 0);
                }
                None => {
                    let held =
                        ::inkwell::values::AsValueRef::as_value_ref(&integer);
                    let folded = lower::folded_data(held, carrier)?;
                    write_address_constant(folded, start, size, out, fixups)?;
                }
            }
        }
        BasicValueEnum::FloatValue(float) => {
            let Some((held, _)) = float.get_constant() else {
                bail!(Unsupported, "a floating initializer is not constant");
            };
            match size {
                4 => out.extend_from_slice(
                    &crate::lower::narrowed_to_single(held).to_le_bytes(),
                ),
                8 => out.extend_from_slice(&held.to_le_bytes()),
                other => bail!(
                    Unsupported,
                    "no PolyASM data holds a {other}-byte float"
                ),
            }
        }
        BasicValueEnum::ArrayValue(array) => {
            let held = {
                use ::inkwell::values::AsValueRef;

                // SAFETY: this entry point answers null rather than
                // misreading a value of another kind, which is the one
                // question that can be asked before the two below become
                // safe to call.
                let sequential = unsafe {
                    ::llvm_sys::core::LLVMIsAConstantDataArray(
                        array.as_value_ref(),
                    )
                };
                (!sequential.is_null() && array.is_const_string())
                    .then(|| array.as_const_string())
                    .flatten()
            };
            if let Some(text) = held {
                out.extend_from_slice(text);
                out.resize(start + size, 0);
            } else {
                let ty = array.get_type();
                let stride = span(ty.get_element_type(), layout)?;
                for index in 0..ty.len() {
                    let Some(held) = aggregate_element(array, index) else {
                        bail!(
                            Unsupported,
                            "an array carries no element {index}"
                        );
                    };
                    let Some(place) = index
                        .try_to_usize()
                        .and_then(|held| held.checked_mul(stride))
                        .and_then(|held| held.checked_add(start))
                    else {
                        bail!(
                            OutOfMemory,
                            "an array reaches past the end of an image"
                        );
                    };
                    if out.len() > place {
                        bail!(InvalidData, "an array's own elements overlap");
                    }
                    out.resize(place, 0);
                    write_constant(held, layout, carrier, out, fixups)?;
                }
                out.resize(start + size, 0);
            }
        }
        BasicValueEnum::StructValue(structure) => {
            let ty = structure.get_type();
            for index in 0..structure.count_fields() {
                let Some(offset) = layout.offset_of_element(&ty, index) else {
                    bail!(Unsupported, "a struct carries no field {index}");
                };
                let Ok(offset) = usize::try_from(offset) else {
                    bail!(OutOfMemory, "a field sits past the end of an image");
                };
                if out.len() > start + offset {
                    bail!(InvalidData, "a struct's own fields overlap");
                }
                out.resize(start + offset, 0);
                let Some(field) = structure.get_field_at_index(index) else {
                    bail!(Unsupported, "a struct carries no field {index}");
                };
                write_constant(field, layout, carrier, out, fixups)?;
            }
            out.resize(start + size, 0);
        }
        BasicValueEnum::PointerValue(pointer) => {
            let named = pointer.get_name().to_string_lossy().into_owned();
            let folded = if named.is_empty() {
                let held =
                    ::inkwell::values::AsValueRef::as_value_ref(&pointer);
                lower::folded_data(held, carrier)?
            } else {
                lower::FoldedData::Absolute(Some(named), 0)
            };
            write_address_constant(folded, start, size, out, fixups)?;
        }
        other => bail!(Unsupported, "no PolyASM data spells {other:?}"),
    }
    Ok(())
}

/// Writes one folded address as literal bytes or one relocation.
///
/// LLVM may type the same address expression as a pointer or as the integer a
/// `ptrtoint` names. The fold is identical on both sides, so this boundary
/// writes it once and preserves a narrow integer relocation instead of asking
/// the constant-integer accessor to read a constant expression.
fn write_address_constant(
    folded: lower::FoldedData,
    start: usize,
    size: usize,
    out: &mut Vec<u8>,
    fixups: &mut Vec<DataFixup>,
) -> Result<()> {
    let (symbol, addend) = match folded {
        lower::FoldedData::Absolute(symbol, addend) => (symbol, addend),
        lower::FoldedData::Relative(symbol, addend) => {
            if size != 4 {
                bail!(
                    Unsupported,
                    "no {size}-byte PolyASM data field holds a relative address"
                );
            }
            let Some(encoded) = i64::try_from(start)
                .ok()
                .and_then(|start| addend.checked_add(start))
                .and_then(|held| i32::try_from(held).ok())
            else {
                bail!(
                    Unsupported,
                    "a data-relative address reaches outside its 32-bit field"
                );
            };
            let Ok(offset) = u32::try_from(start) else {
                bail!(OutOfMemory, "a data object is larger than an image");
            };
            out.resize(start, 0);
            out.extend_from_slice(&encoded.to_le_bytes());
            fixups.push(DataFixup {
                addend: 0,
                kind: RelocationKind::PcRelative32,
                offset,
                symbol,
            });
            out.resize(start + size, 0);
            return Ok(());
        }
    };
    let Some(symbol) = symbol else {
        let bytes = addend.cast_unsigned().to_le_bytes();
        let Some(taken) = bytes.get(..size) else {
            bail!(
                Unsupported,
                "a literal address is wider than the {size} bytes that hold it"
            );
        };
        out.resize(start, 0);
        out.extend_from_slice(taken);
        out.resize(start + size, 0);
        return Ok(());
    };
    if !matches!(size, 4 | 8) {
        bail!(Unsupported, "no PolyASM relocation is {size} bytes wide");
    }
    let Ok(offset) = u32::try_from(start) else {
        bail!(OutOfMemory, "a data object is larger than an image");
    };
    fixups.push(DataFixup {
        addend,
        kind: if size == 8 {
            RelocationKind::Absolute64
        } else {
            RelocationKind::Absolute32
        },
        offset,
        symbol,
    });
    out.resize(start + size, 0);
    Ok(())
}

/// Whether one initializer says nothing but zeros.
fn is_blank(value: ::inkwell::values::BasicValueEnum<'_>) -> bool {
    use ::inkwell::values::{AnyValue, BasicValueEnum};

    if value.is_poison() {
        return true;
    }
    match value {
        BasicValueEnum::ArrayValue(held) => held.is_null() || held.is_undef(),
        BasicValueEnum::FloatValue(held) => held.is_null() || held.is_undef(),
        BasicValueEnum::IntValue(held) => held.is_undef(),
        BasicValueEnum::PointerValue(held) => held.is_null() || held.is_undef(),
        BasicValueEnum::ScalableVectorValue(held) => {
            held.is_null() || held.is_undef()
        }
        BasicValueEnum::StructValue(held) => held.is_null() || held.is_undef(),
        BasicValueEnum::VectorValue(held) => held.is_null() || held.is_undef(),
    }
}

/// Answers how many bytes one type occupies in a data object.
fn span(
    ty: BasicTypeEnum<'_>,
    layout: &::inkwell::targets::TargetData,
) -> Result<usize> {
    match usize::try_from(layout.get_store_size(&ty)) {
        Err(_) => bail!(OutOfMemory, "a global is larger than an image"),
        Ok(size) => Ok(size),
    }
}
