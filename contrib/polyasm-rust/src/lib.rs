//! The PolyASM extension of the Rust compiler.
//!
//! [`PolyasmRust`] configures each compilation of the compiler that links it.
//! Every compilation admits generic auto traits, which the `polyasm` crate
//! declares as `Always` and `NotAlways` under its lang items. The tuples
//! `polyasm-unknown-unknown`, `polyasm32-unknown-unknown` and
//! `polyasm64-unknown-unknown` name the PolyASM targets, the CISC form of
//! WebAssembly over the WebAssembly layouts of 32, 32 and 64 bits, where LLVM
//! writes bitcode in place of objects. A PolyASM compilation leaves the
//! vectorization and the partial and runtime unrolling of loops to the
//! machines, which spell each loop for their processor at emit, and unrolls
//! each loop of a constant trip count fully within a cost of 600.
//!
//! A PolyASM compilation of the crate types `bin` and `cdylib` alone joins its
//! crate graph, `compiler_builtins` and the `no_builtins` crates among it,
//! into one module through the LTO of the compiler, and the composition of
//! the LLVM frontend, the bounds, cost, fuel and loops plugins, the
//! ahead-of-time backend and the PolyASM machine writes that module as the
//! image. Each marker of the `polyasm` crate names a body and a property: the
//! compiler keeps the body as an exported record, runs the composition over
//! each module that holds it, and stops the build where the attributes the
//! plugins establish of that record depart from the property, or from the
//! attributes an offload hint asks of the record its call enters. A PolyASM
//! target answers `target_arch = "polyasm"` in place of the WebAssembly
//! architecture its layout comes from.
//!
//! Every compilation gives each `extern "polyasm" fn`, an extension function
//! of PolyASM, a weak symbol, so its body stands as the fallback beside the
//! engine a machine spells for it. Such a function takes the symbol its crate
//! gives it and its namespace and name from `core::polyasm::extension`, and
//! the build stops at every other one.

#![feature(rustc_private)]

extern crate rustc_abi;
extern crate rustc_attr_ir;
extern crate rustc_codegen_llvm;
extern crate rustc_codegen_ssa;
extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_metadata;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_span;
extern crate rustc_structures;
extern crate rustc_target;

mod consts;

use ::std::{
    any::Any,
    collections::BTreeMap,
    fs,
    mem::take,
    sync::{Mutex, MutexGuard, PoisonError},
};

use ::polyasm_format::decode;
use ::polytime::{
    Runtime,
    backend_aot::AotBackend,
    core::{
        ir::{Attributes, Instruction},
        plugin::Guard,
    },
    frontend_llvm::LlvmFrontend,
    machine_polyasm::PolyasmMachine,
    plugin_bounds::BoundsPlugin,
    plugin_cost::CostPlugin,
    plugin_fuel::FuelPlugin,
    plugin_loops::LoopsPlugin,
};
use ::rustc_abi::{ExternAbi, HomogeneousAggregate};
use ::rustc_attr_ir::{Linkage, find_attr};
use ::rustc_codegen_llvm::LlvmCodegenBackend;
use ::rustc_codegen_ssa::{
    CompiledModules, CrateInfo, TargetConfig, traits::CodegenBackend,
};
use ::rustc_driver::Callbacks;
use ::rustc_hir::def::DefKind;
use ::rustc_interface::{interface::Config, passes::DEFAULT_QUERY_PROVIDERS};
use ::rustc_metadata::EncodedMetadata;
use ::rustc_middle::{
    dep_graph::WorkProductMap,
    middle::{
        codegen_fn_attrs::CodegenFnAttrFlags,
        exported_symbols::{
            ExportedSymbol, SymbolExportInfo, SymbolExportKind,
            SymbolExportLevel,
        },
    },
    mir::{TerminatorKind, UnevaluatedConst},
    mono::{MonoItem, Visibility},
    ty::{
        self, EarlyBinder, Instance, SymbolName, Ty, TyCtxt, TypingEnv,
        layout::LayoutCx,
    },
    util::Providers,
};
use ::rustc_session::{
    CodegenBackendInit, EarlySession, IncrCompSession, Session,
    config::{Cfg, Lto, LtoCli, OutFileName, OutputFilenames},
    output::out_filename,
};
use ::rustc_span::{Span, Symbol, def_id::DefId, sym};
use ::rustc_target::callconv::{CastTarget, FnAbi, Uniform};
use ::rustc_target::spec::{CfgAbi, MergeFunctions, Target, TargetTuple};

use self::consts::{
    ABI, IMAGES, KEPT, LANE, LANES, LANG_ITEMS, MARKERS, SUFFIX, TARGETS,
    UNROLLING,
};

/// The markers of one compilation: the symbol of each body, the bits of the
/// attributes its property names and whether they hold, with the span of the
/// first marker that asks it.
type Markers = BTreeMap<(String, u8, bool), Span>;

/// The PolyASM extension of the Rust compiler.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PolyasmRust;

/// Admits generic auto traits and settles the extension functions in every
/// compilation, and configures each compilation for a PolyASM target.
impl Callbacks for PolyasmRust {
    fn config(&mut self, config: &mut Config) {
        config.early_session = Some(Box::new(|sess| {
            sess.extensions.lang_items = &LANG_ITEMS;
            sess.extensions.allow_auto_trait_generics = |_, _| true;
            sess.extensions.configure_cfg = self::architecture;
            sess.extensions.insert(Mutex::new(Markers::new()));
        }));
        config.override_queries = Some(self::extensions);
        let TargetTuple::TargetTuple(tuple) = &config.opts.target_triple else {
            return;
        };
        let Some(&(_, base)) = TARGETS.iter().find(|each| each.0 == tuple)
        else {
            return;
        };
        let mut target = Target::expect_builtin(&TargetTuple::from_tuple(base));
        target.cfg_abi = CfgAbi::Other(ABI.into());
        target.obj_is_bitcode = true;
        target.merge_functions = MergeFunctions::Disabled;
        (target.exe_suffix, target.dll_suffix) = (SUFFIX.into(), SUFFIX.into());
        let types = &config.opts.crate_types;
        target.no_builtins = types.iter().all(|each| IMAGES.contains(each));
        if target.no_builtins {
            config.opts.cg.lto = LtoCli::Fat;
        }
        config.opts.cg.no_vectorize_loops = true;
        config.opts.cg.no_vectorize_slp = true;
        config.opts.cg.llvm_args.extend(UNROLLING.map(String::from));
        config.target_override = Some(target);
        config.override_queries = Some(self::queries);
        config.make_codegen_backend =
            Some(Box::new(|_| Box::new(Image(LlvmCodegenBackend::new()))));
    }
}

/// The LLVM backend of a PolyASM target, which settles the markers of each
/// module and writes the image of the crate at link.
struct Image(Box<dyn CodegenBackend>);

impl CodegenBackend for Image {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn init(&mut self, sess: &EarlySession) -> CodegenBackendInit {
        self.0.init(sess)
    }

    fn target_config(&self, sess: &EarlySession) -> TargetConfig {
        self.0.target_config(sess)
    }

    fn target_cpu(&self, sess: &Session) -> String {
        self.0.target_cpu(sess)
    }

    fn codegen_crate<'tcx>(&self, tcx: TyCtxt<'tcx>) -> Box<dyn Any> {
        self.0.codegen_crate(tcx)
    }

    fn join_codegen(
        &self,
        ongoing: Box<dyn Any>,
        sess: &Session,
        session: Option<&IncrCompSession>,
        outputs: &OutputFilenames,
        info: &CrateInfo,
    ) -> (CompiledModules, WorkProductMap) {
        self.0.join_codegen(ongoing, sess, session, outputs, info)
    }

    /// Runs the composition over each module while a marker or an image
    /// stands open, stops the build at a hint whose record departs from its
    /// attributes, writes the image of the fat-LTO module of an image crate,
    /// and links the other crate types through LLVM.
    fn link(
        &self,
        sess: &Session,
        modules: CompiledModules,
        mut info: CrateInfo,
        metadata: EncodedMetadata,
        outputs: &OutputFilenames,
    ) {
        let mut markers = take(&mut *self::markers(sess));
        let images: Vec<_> = info
            .crate_types
            .extract_if(.., |each| IMAGES.contains(each))
            .filter(|_| sess.lto() == Lto::Fat)
            .collect();
        for module in &modules.modules {
            let Some(path) = &module.object else {
                continue;
            };
            if markers.is_empty() && images.is_empty() {
                break;
            }
            let (cost, fuel) = (CostPlugin::default(), FuelPlugin::default());
            let runtime = Runtime {
                frontend: LlvmFrontend,
                plugin: (BoundsPlugin, (cost, (fuel, LoopsPlugin::default()))),
                backend: AotBackend,
                placement: (),
            };
            let mut machine = PolyasmMachine::default();
            let image = fs::read(path).map_err(|each| each.to_string());
            let image = image.and_then(|source| {
                let laid = runtime.run(&source, &mut [&mut machine]);
                let image = laid.map(|_| Vec::from(&machine));
                let program = image.and_then(|each| Ok((decode(&each)?, each)));
                program.map_err(|each| each.to_string())
            });
            let (program, image) = image.unwrap_or_else(|error| {
                sess.dcx().fatal(format!("{}: {error}", path.display()))
            });
            for (record, each) in (0..).zip(&program.records) {
                let established = runtime.plugin.establish(record);
                let named =
                    |key: &(String, u8, bool), _: &mut _| key.0 == each.name;
                for ((name, bits, holds), span) in markers.extract_if(.., named)
                {
                    let asked = Attributes::from_bits_retain(bits);
                    if established.contains(asked) != holds {
                        let marker =
                            ["NotAlways", "Always"][usize::from(holds)];
                        let message = format!(
                            "the plugins establish {established:?} of \
                             `{name}`, and this marker asks `{marker}` of \
                             {asked:?}"
                        );
                        sess.dcx().span_err(span, message);
                    }
                }
            }
            for hint in &program.hints {
                let index = |n: u32| usize::try_from(n).unwrap_or(usize::MAX);
                let caller = program.records.get(index(hint.record));
                let body = caller.into_iter().flat_map(|each| &each.body);
                let mut calls = body.filter_map(|each| match *each {
                    Instruction::Call { record, .. } => Some(record),
                    _ => None,
                });
                let entered = calls.nth(index(hint.call)).unwrap_or(u32::MAX);
                let established = runtime.plugin.establish(entered);
                if !established.contains(hint.attributes) {
                    let asked = hint.attributes;
                    let message = format!(
                        "the plugins establish {established:?} of record \
                         {entered}, and the offload hint of its call asks \
                         {asked:?}"
                    );
                    sess.dcx().err(message);
                }
            }
            for &kind in &images {
                let name =
                    out_filename(sess, kind, outputs, info.local_crate_name);
                if let OutFileName::Real(name) = name
                    && let Err(error) = fs::write(&name, &image)
                {
                    sess.dcx().fatal(format!("{}: {error}", name.display()));
                }
            }
        }
        for span in markers.into_values() {
            let message = "the body this marker names lies outside the \
                           modules of this crate";
            sess.dcx().span_err(span, message);
        }
        if !info.crate_types.is_empty() {
            self.0.link(sess, modules, info, metadata, outputs);
        }
    }
}

/// Gives each `extern "polyasm" fn` a weak symbol, and stops the build at
/// one that names its own symbol or misses the namespace and the name of
/// `core::polyasm::extension`.
fn extensions(_: &Session, providers: &mut Providers) {
    providers.queries.codegen_fn_attrs = |tcx, local| {
        let codegen = DEFAULT_QUERY_PROVIDERS.queries.codegen_fn_attrs;
        let mut attrs = codegen(tcx, local);
        let kind = tcx.def_kind(local);
        let function = matches!(kind, DefKind::Fn | DefKind::AssocFn);
        let abi = function.then(|| tcx.fn_sig(local).skip_binder().abi());
        if abi != Some(ExternAbi::Polyasm) {
            return attrs;
        }
        let span = tcx.def_span(local);
        let named = attrs.flags.contains(CodegenFnAttrFlags::NO_MANGLE);
        if named || attrs.symbol_name.is_some() {
            let message = "an `extern \"polyasm\" fn` takes the weak symbol \
                           its crate gives it, and `#[no_mangle]` and \
                           `#[export_name]` stop the build";
            tcx.dcx().span_err(span, message);
        }
        if !find_attr!(tcx, local, RustcPolyasmExtension { .. }) {
            let message = "an `extern \"polyasm\" fn` carries its namespace \
                           and its name through `core::polyasm::extension`";
            tcx.dcx().span_err(span, message);
        }
        attrs.linkage = Some(Linkage::WeakAny);
        attrs
    };
}

/// Keeps every marker and the body it names through the compiler: the MIR
/// inliner keeps the call of a marker, the collector compiles each body a
/// marker names, the partition keeps each marked body an external record, and
/// the LTO of an image keeps it under its symbol; every compilation of a
/// PolyASM target takes the queries of [`extensions`] too.
fn queries(sess: &Session, providers: &mut Providers) {
    self::extensions(sess, providers);
    providers.hooks.adjust_external_abi = |_, cx, abi, convention| {
        if convention != ExternAbi::Polyasm {
            return false;
        }
        abi.adjust_for_rust_abi(cx);
        self::lanes(cx, abi);
        true
    };
    providers.hooks.external_inline_policy = |tcx, _, callee, _| {
        self::marker(tcx, callee).map_or(Ok(()), |_| Err(KEPT))
    };
    providers.hooks.external_instance_uses = self::callables;
    providers.hooks.external_mono_linkage = |tcx, item| {
        let MonoItem::Fn(instance) = item else {
            return None;
        };
        let name = tcx.symbol_name(instance).name;
        let kept = self::markers(tcx.sess).keys().any(|each| each.0 == name);
        kept.then_some((Linkage::External, Visibility::Hidden))
    };
    providers.queries.check_mono_item = self::statements;
    providers.queries.exported_non_generic_symbols = |tcx, local| {
        let queries = &DEFAULT_QUERY_PROVIDERS.queries;
        let symbols = (queries.exported_non_generic_symbols)(tcx, local);
        let symbols = symbols.iter().copied();
        tcx.ensure_done().collect_and_partition_mono_items(());
        let info = SymbolExportInfo {
            level: SymbolExportLevel::Rust,
            kind: SymbolExportKind::Text,
            used: true,
            rustc_std_internal_symbol: false,
        };
        let markers = self::markers(tcx.sess);
        let marked = markers.keys().map(|each| {
            (ExportedSymbol::NoDefId(SymbolName::new(tcx, &each.0)), info)
        });
        tcx.arena.alloc_from_iter(symbols.chain(marked))
    };
}

/// Passes and answers every array of [`LANE`] lanes of [`LANES`] bytes as its
/// lanes, the form the vector set of PolyASM takes and answers its vectors
/// in, over the Rust ABI of each other value of an `extern "polyasm"`
/// function, a structure of as many words among them.
fn lanes<'tcx>(cx: &LayoutCx<'tcx>, abi: &mut FnAbi<'tcx, Ty<'tcx>>) {
    let each = abi.args.iter_mut().chain(::std::iter::once(&mut abi.ret));
    for arg in each {
        let (layout, bytes) = (arg.layout, arg.layout.size.bytes());
        let array = matches!(layout.ty.kind(), ty::Array(..));
        if arg.is_ignore() || !array || !LANES.contains(&bytes) {
            continue;
        }
        let Ok(HomogeneousAggregate::Homogeneous(unit)) =
            layout.homogeneous_aggregate(cx)
        else {
            continue;
        };
        if LANE.contains(&unit.size.bytes()) {
            let mut lanes = CastTarget::pair(unit, unit);
            lanes.rest = Uniform::new(unit, layout.size - unit.size);
            arg.cast_to(lanes);
        }
    }
}

/// Answers `target_arch = "polyasm"` on a PolyASM target.
fn architecture(sess: &Session, cfg: &mut Cfg) {
    if sess.target.cfg_abi.desc() == ABI {
        cfg.retain(|&(name, _)| name != sym::target_arch);
        cfg.insert((sym::target_arch, Some(Symbol::intern(ABI))));
    }
}

/// Answers the body a marker of `Always` or of `NotAlways` names, which the
/// collector compiles beside the marker, and marks that body.
fn callables<'tcx>(
    tcx: TyCtxt<'tcx>,
    instance: Instance<'tcx>,
    span: Span,
) -> Vec<Instance<'tcx>> {
    let Some(holds @ 0..2) = self::marker(tcx, instance.def_id()) else {
        return Vec::new();
    };
    let (property, body) = (instance.args.type_at(0), instance.args.type_at(1));
    let (def_id, args) = match *body.kind() {
        ty::FnDef(def_id, args) => (def_id, args.skip_binder()),
        ty::Closure(def_id, args) => (def_id, args),
        _ => return Vec::new(),
    };
    let typing_env = TypingEnv::fully_monomorphized();
    let body = Instance::expect_resolve(tcx, typing_env, def_id, args, span);
    self::mark(tcx, body, instance.def_id(), property, holds == 1, span);
    vec![body]
}

/// Runs the checks of each instance, and marks the instance with the property
/// each marker of the steps of a value inside it asks.
fn statements<'tcx>(tcx: TyCtxt<'tcx>, instance: Instance<'tcx>) {
    (DEFAULT_QUERY_PROVIDERS.queries.check_mono_item)(tcx, instance);
    let typing_env = TypingEnv::fully_monomorphized();
    for block in tcx.instance_mir(instance.def).basic_blocks.iter() {
        let terminator = &block.terminator().kind;
        let TerminatorKind::Call { func, fn_span, .. } = terminator else {
            continue;
        };
        let Some((marker, args)) = func.const_fn_def() else {
            continue;
        };
        if self::marker(tcx, marker) == Some(2) {
            let args = instance.instantiate_mir_and_normalize_erasing_regions(
                tcx,
                typing_env,
                EarlyBinder::bind(tcx, args),
            );
            self::mark(tcx, instance, marker, args.type_at(0), true, *fn_span);
        }
    }
}

/// Marks `body` with the attributes of `property`, the one item of the
/// `Property` bound of `marker`, and whether they hold.
fn mark<'tcx>(
    tcx: TyCtxt<'tcx>,
    body: Instance<'tcx>,
    marker: DefId,
    property: Ty<'tcx>,
    holds: bool,
    span: Span,
) -> Option<()> {
    let clauses = tcx.clauses_of(marker).clauses.iter();
    let traits = clauses.filter_map(|each| each.0.as_trait_clause());
    let mut items = traits.flat_map(|each| {
        tcx.associated_item_def_ids(each.def_id()).iter().copied()
    });
    let args = tcx.mk_args(&[property.into()]);
    let constant = UnevaluatedConst::new(items.next()?, args);
    let typing_env = TypingEnv::fully_monomorphized();
    let value = tcx.const_eval_resolve(typing_env, constant, span).ok()?;
    let bits = value.try_to_scalar_int()?.to_u8();
    let name = tcx.symbol_name(body).name.to_owned();
    self::markers(tcx.sess)
        .entry((name, bits, holds))
        .or_insert(span);
    Some(())
}

/// Answers the index of the marker `def_id` names in [`MARKERS`].
fn marker(tcx: TyCtxt<'_>, def_id: DefId) -> Option<usize> {
    let name = tcx.get_diagnostic_name(def_id)?;
    MARKERS.iter().position(|each| *each == name.as_str())
}

/// Locks the markers of the compilation `sess` runs.
fn markers(sess: &Session) -> MutexGuard<'_, Markers> {
    let markers = sess.extensions.get::<Mutex<Markers>>();
    let markers = markers.expect("the early session holds the markers");
    markers.lock().unwrap_or_else(PoisonError::into_inner)
}
