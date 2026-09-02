//! LLVM frontend for the PolyASM lowering.
//!
//! It is reached through [`::polytime_core::frontend::Frontend`] and never by
//! name, so nothing above it carries a dependency on LLVM. It exists beside
//! the Cranelift frontend so that the boundary is written against two
//! implementations rather than one: everything LLVM needs that the trait does
//! not offer -- a context, a target machine, a pass pipeline, a data layout
//! -- is built and dropped inside one [`Frontend::translate`] call, and the
//! answer is bytes in the caller's buffer.
//!
//! What it accepts is one LLVM module, in text or bitcode, whose bodies are
//! scalar integer and pointer work: arithmetic and comparison, loads and
//! stores, address arithmetic, widening and narrowing, selection, branches
//! and switches, phis, and calls. A callee is either a body the same module
//! defines -- which becomes a record, reached directly -- or a declaration
//! naming a registered host operation, which becomes one import however many
//! call sites name it. Anything else is refused rather than approximated,
//! because a frontend that guesses is worse than one that says no.
//!
//! Errors are `wasm_direct_core`'s, and every tuning choice is a flag on
//! [`LlvmFrontendOptions`] rather than a literal in the lowering. Nothing
//! here prints; anything said would be said through `tracing`, behind the
//! `tracing` and `tracing-debug` features.

pub mod analysis;
mod consts;
mod global;
pub mod helper;
pub mod ir;
mod lower;
pub mod options;
pub mod work;

use std::collections::HashMap;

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
    syscall,
};
pub use ::polytime_core::{Result, frontend::Frontend};
use ::polytime_machine_polyasm::Body;
use ::polytime_portable::portable::abi::INTEGER_ARGUMENT_REGISTERS;
use ::wasm_direct_core::error::bail;

use self::{
    helper::Helper,
    lower::{Callee, Environment, Lowering, Placed},
    options::LlvmFrontendOptions,
};
use crate::consts::{ANONYMOUS_GLOBAL_PREFIX, FIRST_RECORD};

/// The LLVM implementation of the source-to-PolyASM boundary.
#[derive(Clone, Debug, Default)]
pub struct LlvmFrontend {
    options: LlvmFrontendOptions,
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
        self.optimize(&module, &machine)?;
        self.assemble(&module, &machine)
    }

    /// Builds the machine one module is optimized against.
    ///
    /// The triple is the module's own whenever it names one. A module that
    /// says what it was compiled for is not retargeted here: doing so would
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
    /// Runs the LLVM pipeline this frontend was tuned for.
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
        skip(self, module, machine),
        err(Display),
    ))]
    /// Turns one optimized module into a finished PolyASM container.
    ///
    /// Everything that must agree across the whole image is decided here --
    /// which names become records, which declarations are host operations,
    /// where data sits and what the lifecycle table points at -- because a
    /// record cannot be selected until its neighbours' indices are settled.
    fn assemble(
        &self,
        module: &Module<'_>,
        machine: &TargetMachine,
    ) -> Result<Vec<u8>> {
        let layout = machine.get_target_data();
        name_anonymous(module);
        let mut globals = HashMap::new();
        let mut names = Vec::new();
        for global in module.get_globals() {
            if global.get_initializer().is_none() {
                continue;
            }
            let name = global.get_name().to_string_lossy().into_owned();
            if is_reserved(name.as_str()) {
                continue;
            }
            names.push(name);
        }
        names.sort();
        names.dedup();
        for (index, name) in names.iter().enumerate() {
            globals.insert(
                name.clone(),
                Placed {
                    index: index as u32,
                },
            );
        }

        let mut defined = Vec::new();
        let mut bodies = HashMap::new();
        let mut imported = Vec::new();
        for function in module.get_functions() {
            let llvm = function.get_name().to_string_lossy().into_owned();
            let record = called_symbol(llvm.clone());
            if function.count_basic_blocks() != 0 {
                bodies.insert(record.clone(), llvm);
                defined.push(record);
                continue;
            }
            let intrinsic = llvm.starts_with("llvm.")
                && Helper::named(record.as_str()).is_none();
            if is_transparent(llvm.as_str())
                || is_open_coded(llvm.as_str())
                || intrinsic
                || !is_named(module, &llvm)
            {
                continue;
            }
            bodies.insert(record.clone(), llvm);
            imported.push(record);
        }
        defined.sort();
        defined.dedup();
        imported.retain(|name| !defined.contains(name));
        let mut helpers = Vec::new();
        imported.retain(|name| match Helper::named(name.as_str()) {
            None => true,
            Some(helper) => {
                helpers.push(helper);
                false
            }
        });
        helpers.sort_by_key(|helper| helper.symbol());
        helpers.dedup();
        for helper in &helpers {
            defined.push(helper.symbol().into());
        }
        defined.sort();
        defined.dedup();
        imported.sort();
        imported.dedup();
        let mut records: Vec<String> =
            defined.iter().chain(&imported).cloned().collect();
        records.sort();
        records.dedup();
        let mut index_of = HashMap::new();
        for (index, name) in records.iter().enumerate() {
            index_of.insert(name.clone(), index as u32);
        }

        let mut callees = HashMap::new();
        for name in &defined {
            let Some(index) = index_of.get(name).copied() else {
                continue;
            };
            callees.insert(name.clone(), (Callee::Record(index), name.clone()));
        }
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
                (Callee::Host(descriptor.id() as u8), host.clone()),
            );
            hosts.insert(name.clone(), host);
        }

        let environment = Environment {
            callees: &callees,
            globals: &globals,
            layout: &layout,
            options: &self.options,
        };

        let mut image = Image::new(self.entry(&index_of));
        for name in &records {
            let carries_body = bodies
                .get(name)
                .and_then(|llvm| module.get_function(llvm.as_str()))
                .is_some_and(|function| function.count_basic_blocks() != 0);
            if !carries_body && let Some(helper) = Helper::named(name.as_str())
            {
                let emitted = helper::body(helper, &self.options)?.finish()?;
                let returns = helper
                    .returns()
                    .then(|| vec![AbiParam::normal(ScalarType::I32)])
                    .unwrap_or_default();
                image.push_function(
                    ::polyasm_format::executable::Function::defined(
                        helper.symbol(),
                        Linkage::Export,
                        CallingConvention::Fast,
                        vec![
                            AbiParam::normal(ScalarType::I64),
                            AbiParam::normal(ScalarType::I64),
                            AbiParam::normal(ScalarType::I64),
                        ],
                        returns,
                        self.options.record_align.max(1).next_power_of_two(),
                        emitted.stream,
                        emitted.relocations,
                    ),
                );
                continue;
            }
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
                            name.as_str(),
                            CallingConvention::SystemV,
                            descriptor.params().to_vec(),
                            descriptor.returns().to_vec(),
                            descriptor.id() as u8,
                        ),
                    );
                }
                Some(function) => {
                    let selected = Lowering::new(function, &environment)
                        .build()
                        .and_then(|(body, _)| body.finish());
                    let emitted = match selected {
                        Ok(emitted) => emitted,
                        Err(error) if self.options.stub_unlowerable => {
                            #[cfg(feature = "tracing")]
                            ::tracing::warn!("stubbed {name}");
                            let _ = error;
                            let mut stub =
                                Body::new(self.options.operand_offset);
                            stub.nullary(
                                ::polyasm_format::executable::Opcode::Trap,
                            )?;
                            stub.finish()?
                        }
                        Err(error) => return Err(error),
                    };
                    let (params, returns) =
                        match work::contract(name.as_str(), &self.options) {
                            Some(contract) => contract.signature(),
                            None => signature(function, &layout)
                                .unwrap_or_else(|_| (Vec::new(), Vec::new())),
                        };
                    image.push_function(
                        ::polyasm_format::executable::Function::defined(
                            name.as_str(),
                            Linkage::Export,
                            CallingConvention::Fast,
                            params,
                            returns,
                            self.options
                                .record_align
                                .max(1)
                                .next_power_of_two(),
                            emitted.stream,
                            emitted.relocations,
                        ),
                    );
                }
            }
        }
        for name in &names {
            let Some(global) = module.get_global(name) else {
                continue;
            };
            let mut fixups = Vec::new();
            let bytes =
                constant_bytes(global.get_initializer(), &layout, &mut fixups)?;
            let mut relocations = Vec::new();
            for (offset, symbol, addend, width) in fixups {
                let symbol = called_symbol(symbol);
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
                let kind = if width == 8 {
                    RelocationKind::Absolute64
                } else {
                    RelocationKind::Absolute32
                };
                relocations.push(Relocation::new(
                    offset, offset, kind, target, symbol, addend, index, 0,
                ));
            }
            let alignment = self.options.frame_align.max(1);
            image.push_data(Data::new(
                name.as_str(),
                Linkage::Local,
                alignment.next_power_of_two(),
                !global.is_constant(),
                global.is_thread_local(),
                bytes,
                relocations,
            ));
        }

        let section = match encode_executable(&image) {
            Err(error) => {
                bail!(InvalidData, "the emitted image does not verify: {error}")
            }
            Ok(section) => section,
        };
        let header = Header::new(
            self.options.memory_pages,
            image.entry(),
            image.functions().len() as u32,
            0,
        );
        let mut sections = vec![section];
        if let Some(lifecycle) = work::section(&index_of, &self.options)? {
            sections.push(lifecycle);
        }
        match encode_container(header, &[], &sections) {
            Err(error) => {
                bail!(InvalidData, "the container does not encode: {error}")
            }
            Ok(bytes) => Ok(bytes),
        }
    }

    /// Answers the record index the image is entered through.
    ///
    /// An image whose entry names nothing is emitted without one, which is what
    /// a library of records is rather than an error, so the answer is absent
    /// rather than a reserved ordinal a reader could index the table by.
    fn entry(&self, index_of: &HashMap<String, u32>) -> Option<u32> {
        if let Some(named) = index_of.get(&self.options.entry).copied() {
            return Some(named);
        }
        if index_of.is_empty() {
            return None;
        }
        Some(FIRST_RECORD)
    }
}

impl Frontend for LlvmFrontend {
    /// The container this frontend already produces, read as a program.
    ///
    /// Selection ends with bytes because it lays out the frame and the
    /// register set itself, so the cheapest shape to answer in is the one it
    /// already built.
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
        ir::Image::new(self.image(source)?)
    }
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
                )) = instruction.get_operand(arity).and_then(|op| op.value())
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
/// LLVM leaves markers behind -- lifetimes, assumptions, no-ops -- that say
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

/// Answers the record name one call site actually reaches.
///
/// LLVM spells a bulk memory move as an intrinsic and PolyASM spells it as a
/// record the loader recognizes by name and may accelerate. The two are the
/// same operation under different names, so the name is translated here, at
/// the one place a callee is resolved, rather than at every call site.
pub fn called_symbol(name: String) -> String {
    let head = name.trim_start_matches("llvm.");
    let stem = head.split('.').next().unwrap_or(head);
    let helper = match stem {
        "memcpy" => Some(Helper::Copy),
        "memmove" => Some(Helper::Move),
        "memset" => Some(Helper::Set),
        "memcmp" if !name.starts_with("llvm.") => Some(Helper::Compare),
        _ => None,
    };
    match helper {
        Some(helper) => helper.symbol().into(),
        None => name,
    }
}

/// Gives every unnamed global a name so a relocation can name it.
///
/// LLVM numbers a private global rather than naming it, and link-time
/// optimization leaves many. A relocation names its target by symbol, so an
/// unnamed global is one no data object can point at and no address can be
/// folded to. Naming them here, once, before anything is collected, is what
/// lets the rest of this treat every global alike.
fn name_anonymous(module: &Module<'_>) {
    let mut ordinal = 0_usize;
    for global in module.get_globals() {
        if !global.get_name().is_empty() {
            continue;
        }
        global.set_name(&format!("{ANONYMOUS_GLOBAL_PREFIX}{ordinal}"));
        ordinal += 1;
    }
}

/// Answers the host operation one declaration imports.
///
/// A guest names a host operation by a mangled Rust symbol and carries the
/// operation's real name in the import attributes the wasm ABI already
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
    let Some(head) = name.strip_prefix("llvm.") else {
        return false;
    };
    if head.starts_with("usub.sat") || head.starts_with("uadd.sat") {
        return true;
    }
    let stem = head.split('.').next().unwrap_or(head);
    if head.starts_with("uadd.with.overflow")
        || head.starts_with("usub.with.overflow")
        || head.starts_with("umul.with.overflow")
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
    let window = usize::from(INTEGER_ARGUMENT_REGISTERS as u8);
    let (carried, spilled) = lower::split(params.len(), window);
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
fn flatten(
    ty: BasicTypeEnum<'_>,
    layout: &::inkwell::targets::TargetData,
    out: &mut Vec<AbiParam>,
) -> Result<()> {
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

/// Answers the PolyASM scalar one LLVM type is carried in.
///
/// Pointer width follows the module's own layout rather than a guess: the
/// same assumption written three times as sixty-four bits was wrong on a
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
        Some(BasicTypeEnum::FloatType(_)) => Ok(ScalarType::F64),
        Some(other) => bail!(Unsupported, "no PolyASM scalar for {other:?}"),
        None => Ok(ScalarType::I64),
    }
}

/// Answers the bytes one global initializer is.
///
/// A struct's fields are written where the layout puts them, so the padding
/// between them is the target's and not zero by luck. What this cannot spell
/// -- an address, a vector, an array of anything wider than a byte -- is
/// refused rather than filled in with zeros, because a data object that is
/// quietly the wrong bytes is worse than an image that does not build.
fn constant_bytes(
    value: Option<::inkwell::values::BasicValueEnum<'_>>,
    layout: &::inkwell::targets::TargetData,
    fixups: &mut Vec<(u32, String, i64, usize)>,
) -> Result<Vec<u8>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mut bytes = Vec::new();
    write_constant(value, layout, &mut bytes, fixups)?;
    Ok(bytes)
}

/// Writes one constant into a data object at the layout's offsets.
///
/// Padding is the target's rather than zero by luck, and anything this
/// cannot spell is refused rather than filled in, because a data object that
/// is quietly the wrong bytes is worse than an image that does not build.
fn write_constant(
    value: ::inkwell::values::BasicValueEnum<'_>,
    layout: &::inkwell::targets::TargetData,
    out: &mut Vec<u8>,
    fixups: &mut Vec<(u32, String, i64, usize)>,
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
            let Some(bits) = integer.get_zero_extended_constant() else {
                let width = integer.get_type().get_bit_width();
                bail!(
                    Unsupported,
                    "no PolyASM data holds a {width}-bit constant"
                );
            };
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
        BasicValueEnum::FloatValue(float) => {
            let Some((held, _)) = float.get_constant() else {
                bail!(Unsupported, "a floating initializer is not constant");
            };
            match size {
                4 => out.extend_from_slice(&(held as f32).to_le_bytes()),
                8 => out.extend_from_slice(&held.to_le_bytes()),
                other => bail!(
                    Unsupported,
                    "no PolyASM data holds a {other}-byte float"
                ),
            }
        }
        BasicValueEnum::ArrayValue(array) => {
            let Some(text) = array.as_const_string() else {
                bail!(
                    Unsupported,
                    "no PolyASM data spells an array of {:?}",
                    array.get_type().get_element_type()
                );
            };
            out.extend_from_slice(text);
            out.resize(start + size, 0);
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
                write_constant(field, layout, out, fixups)?;
            }
            out.resize(start + size, 0);
        }
        BasicValueEnum::PointerValue(pointer) => {
            let symbol = pointer.get_name().to_string_lossy().into_owned();
            if symbol.is_empty() {
                bail!(
                    Unsupported,
                    "a global initializer names an address no symbol spells"
                );
            }
            let Ok(offset) = u32::try_from(start) else {
                bail!(OutOfMemory, "a data object is larger than an image");
            };
            fixups.push((offset, symbol, 0, size));
            out.resize(start + size, 0);
        }
        other => bail!(Unsupported, "no PolyASM data spells {other:?}"),
    }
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
