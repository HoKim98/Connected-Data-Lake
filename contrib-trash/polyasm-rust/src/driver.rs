use std::path::PathBuf;

use rustc_ast::attr;
use rustc_driver::{Callbacks, Compilation};
use rustc_hir::def::DefKind;
use rustc_interface::interface::{Compiler, Config};
use rustc_middle::ty::TyCtxt;
use rustc_session::config::{Input, OutFileName};
use rustc_session::{EarlyDiagCtxt, Session};
use rustc_target::spec::TargetTuple;

use crate::prelude::*;
use crate::{markers, providers, session, sym, target};

pub struct Driver {
    args: Vec<String>,
    gist: bool,
    companion: Option<session::CompanionGuard>,
}

impl Driver {
    pub fn new(args: &mut Vec<String>) -> Self {
        let mut gist = false;
        let mut at = 1;
        while at < args.len() {
            let (value, count) = if args[at] == "-Z" {
                (args.get(at + 1).map(String::as_str), 2)
            } else {
                (args[at].strip_prefix("-Z"), 1)
            };
            match value {
                Some("polyasm-gist" | "polyasm-gist=yes" | "polyasm-gist=true") => gist = true,
                Some("polyasm-gist=no" | "polyasm-gist=false") => gist = false,
                _ => {
                    at += 1;
                    continue;
                }
            }
            args.drain(at..at + count);
        }
        Self { args: args[1..].to_vec(), gist, companion: None }
    }
}

impl Callbacks for Driver {
    fn config(&mut self, config: &mut Config) {
        let early = EarlyDiagCtxt::new(config.opts.error_format);
        let sysroot = target::assets().join("toolchain");
        if sysroot.is_dir() {
            config.opts.sysroot.default = sysroot;
        }
        config.file_loader = Some(Box::new(crate::sysroot::Sources::new(config.opts.sysroot.path())
            .unwrap_or_else(|error| early.early_fatal(format!("loading PolyASM library sources: {error}")))));
        let target_name = match &config.opts.target_triple {
            TargetTuple::TargetTuple(name) if target::POLYASM_TARGET_TUPLES.contains(&name.as_str()) => {
                Some(name.clone())
            }
            _ => None,
        };
        let polyasm = target_name.is_some();
        let gist = self.gist;
        config.crate_check_cfg.extend([
            "cfg(target_arch, values(\"polyasm\"))".into(),
            "cfg(target_abi, values(\"polyasm\"))".into(),
            "cfg(getrandom_backend, values(\"custom\"))".into(),
        ]);
        if polyasm && config.opts.unstable_opts.codegen_backend.is_none() {
            let backend = std::env::var("POLYASM_CODEGEN_BACKEND").ok()
                .or_else(|| std::fs::read_to_string(target::assets().join("backend")).ok())
                .unwrap_or_else(|| "llvm".into());
            config.opts.unstable_opts.codegen_backend = Some(backend.trim().to_owned());
        }
        if gist && !polyasm {
            early.early_fatal("GIST requires a built-in PolyASM target");
        }
        if let Some(name) = &target_name {
            config.target_override = Some(target::load(&target::assets(), name, &early));
            config.opts.unstable_opts.always_encode_mir = true;
            config.opts.cg.no_vectorize_loops = true;
            config.opts.cg.no_vectorize_slp = true;
        }
        let cranelift = config.opts.unstable_opts.codegen_backend.as_deref() == Some("cranelift");
        if cranelift && let Some(target) = &mut config.target_override { target.obj_is_bitcode = false; }
        if cranelift {
            config.opts.unstable_opts.verify_llvm_ir |= crate::clif::build_options().ir_checks;
            if polyasm && config.opts.cg.target_cpu.as_deref() == Some(rustc_session::config::NATIVE_CPU) {
                early.early_fatal("`-Ctarget-cpu=native` is not supported for PolyASM targets");
            }
            if !polyasm {
                use rustc_session::config::OutputType;
                if let Some(output) = config.opts.output_types.keys().copied().find(|output| matches!(output,
                    OutputType::Assembly | OutputType::Bitcode | OutputType::LlvmAssembly | OutputType::ThinLinkBitcode)) {
                    early.early_fatal(format!("`--emit={}` is not supported by rustc_codegen_cranelift", output.shorthand()));
                }
            }
        }
        if polyasm || cranelift {
            config.make_codegen_backend = Some(Box::new(move |sess| {
                let backend: Box<dyn rustc_codegen_ssa::traits::CodegenBackend> = if cranelift {
                    let mut options = rustc_codegen_cranelift::BackendConfig::from_opts(&sess.opts.cg.llvm_args)
                        .unwrap_or_else(|error| sess.dcx().fatal(error));
                    options.jit_args = crate::clif::build_options().jit_args.clone();
                    Box::new(rustc_codegen_cranelift::CraneliftCodegenBackend { config: Some(options) })
                } else {
                    let early = EarlyDiagCtxt::new(sess.opts.error_format);
                    rustc_interface::util::get_codegen_backend(&early, &sess.opts.sysroot, sess.opts.unstable_opts.codegen_backend.as_deref(), &sess.target)
                };
                if polyasm {
                    if !matches!(backend.name(), "llvm" | "cranelift") {
                        sess.dcx().fatal("PolyASM requires the LLVM or Cranelift backend");
                    }
                    Box::new(crate::backend::Backend(backend))
                } else { backend }
            }));
        }
        config.extra_symbols.extend_from_slice(sym::NAMES);
        config.override_queries = Some(providers::configure);
        config.early_session = Some(Box::new(move |sess| {
            sess.extensions.insert(rustc_driver::PrintInfoCallback(target::print_info));
            sess.extensions.insert(session::Settings {
                target: polyasm,
                gist,
                ..Default::default()
            });
            crate::llvm::configure(sess);
            crate::clif::configure(sess);
            sess.extensions.insert(rustc_attr_parsing::ExtensionTargets(|path, target| {
                use rustc_attr_ir::target::Target;
                path == [sym::rustc_diagnostic_item]
                    && matches!(target, Target::Union | Target::ForeignFn | Target::ForeignStatic)
            }));
            if polyasm {
                sess.extensions.insert(rustc_codegen_ssa::extensions::Providers {
                    module_config: |_, tcx, config| {
                        if crate::backend::final_image(tcx) {
                            config.opt_level = None;
                        }
                    },
                    lto: |tcx| {
                        if crate::backend::final_image(tcx) {
                            rustc_session::config::Lto::No
                        } else {
                            tcx.sess.lto()
                        }
                    },
                });
            }
            sess.extensions.lang_items = markers::NAMES;
            sess.extensions.allow_auto_trait_generics = |sess, attributes| {
                sess.is_polyasm_target()
                    && attr::first_attr_value_str_by_name(attributes, sym::lang)
                        == Some(sym::polyasm_always)
            };
            sess.extensions.configure_cfg = |sess, cfg| {
                if sess.is_polyasm_target() {
                    cfg.retain(|(name, _)| *name != sym::target_endian);
                    cfg.insert((sym::getrandom_backend, Some(sym::custom)));
                }
            };
            sess.extensions.configure_user_cfg = |sess, cfg| {
                if sess.is_polyasm_target() {
                    for &(name, value) in cfg {
                        if name == sym::target_endian {
                            sess.dcx().fatal("PolyASM has no native endianness; `--cfg target_endian` is not permitted");
                        }
                        if name == sym::getrandom_backend && value != Some(sym::custom) {
                            sess.dcx().fatal("PolyASM fixes `getrandom_backend` to `custom`; an incompatible `--cfg` value is not permitted");
                        }
                    }
                }
            };
        }));
        config.track_state = Some(Box::new(configure_session));
        let out_dir = config.output_dir.clone().unwrap_or_else(|| match &config.output_file {
            Some(OutFileName::Real(path)) => path.parent().map(|p| p.to_path_buf()).unwrap_or_default(),
            _ => PathBuf::new(),
        });
        let mut args = self.args.clone();
        if gist {
            args.push("-Zpolyasm-gist".into());
        }
        self.companion = session::start(
            &early,
            &args,
            &config.opts,
            matches!(config.input, Input::File(_)),
            &out_dir,
        );
    }

    fn after_crate_root_parsing(&mut self, compiler: &Compiler, _: &mut rustc_ast::Crate) -> Compilation {
        session::join(&compiler.sess);
        Compilation::Continue
    }

    fn after_expansion<'tcx>(&mut self, _: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
        if tcx.sess.is_polyasm_target() {
            for local in tcx.hir_crate_items(()).definitions() {
                if matches!(tcx.def_kind(local), DefKind::Fn | DefKind::AssocFn)
                    && tcx.fn_sig(local).instantiate_identity().skip_binder().c_variadic()
                {
                    tcx.dcx().span_err(tcx.def_span(local), "PolyASM functions require a fixed parameter list");
                }
            }
        }
        for &name in markers::NAMES {
            let Some(def_id) = tcx.get_diagnostic_item(rustc_span::Symbol::intern(name)) else { continue };
            if def_id.is_local()
                && (tcx.def_kind(def_id) != rustc_hir::def::DefKind::Trait
                    || tcx.generics_of(def_id).own_params.len() != 3)
            {
                tcx.dcx().span_err(tcx.def_span(def_id), format!("PolyASM marker `{name}` requires a trait with two parameters"));
            }
        }
        Compilation::Continue
    }
}

fn configure_session(sess: &Session) {
    if !sess.is_polyasm_target()
        && sess.target.cfg_abi == rustc_target::spec::CfgAbi::Other("polyasm".into())
    {
        sess.dcx().fatal("`abi = \"polyasm\"` is reserved for the extension's PolyASM targets");
    }
    if sess.polyasm_gist() {
        if sess.opts.unstable_opts.codegen_backend.as_deref() != Some("llvm") {
            sess.dcx().fatal("GIST requires the LLVM PolyASM image pipeline");
        }
        if !sess.opts.output_types.should_link()
            || sess.opts.unstable_opts.no_codegen
            || sess.opts.unstable_opts.no_link
            || sess.opts.unstable_opts.link_only
        {
            sess.dcx().fatal("GIST requires source compilation through final image publication");
        }
    }
    if sess.is_polyasm_target() && sess.opts.cg.prefer_dynamic {
        sess.dcx().fatal("`-Cprefer-dynamic` is not supported for PolyASM; final images link only static target archives");
    }
}

#[unsafe(no_mangle)]
pub fn __rustc_extension(args: &mut Vec<String>) -> Box<dyn Callbacks + Send> {
    Box::new(Driver::new(args))
}
