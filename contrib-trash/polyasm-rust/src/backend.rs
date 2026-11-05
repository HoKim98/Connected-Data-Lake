use std::any::Any;

use rustc_codegen_ssa::traits::CodegenBackend;
use rustc_codegen_ssa::{CompiledModules, CrateInfo, TargetConfig};
use rustc_metadata::EncodedMetadata;
use rustc_middle::dep_graph::WorkProductMap;
use rustc_middle::ty::TyCtxt;
use rustc_session::config::{OutputFilenames, PrintRequest};
use rustc_session::{CodegenBackendInit, EarlySession, IncrCompSession, Session};
use rustc_structures::CrateType;

pub struct Backend(pub Box<dyn CodegenBackend>);

impl CodegenBackend for Backend {
    fn name(&self) -> &'static str { self.0.name() }
    fn init(&mut self, sess: &EarlySession) -> CodegenBackendInit { self.0.init(sess) }
    fn print(&self, req: &PrintRequest, out: &mut String, sess: &Session) { self.0.print(req, out, sess); }
    fn target_config(&self, sess: &EarlySession) -> TargetConfig {
        let mut config = self.0.target_config(sess);
        if self.0.name() == "cranelift" {
            config.has_reliable_f16 = false;
            config.has_reliable_f16_math = false;
            config.has_reliable_f16b = false;
            config.has_reliable_f128 = false;
            config.has_reliable_f128_math = false;
        }
        config
    }
    fn supported_crate_types(&self, sess: &Session) -> Vec<CrateType> { self.0.supported_crate_types(sess) }
    fn print_passes(&self) { self.0.print_passes(); }
    fn print_version(&self) { self.0.print_version(); }
    fn has_zstd(&self) -> bool { self.0.has_zstd() }
    fn has_mnemonic(&self, sess: &Session, mnemonic: &str) -> bool { self.0.name() != "cranelift" && self.0.has_mnemonic(sess, mnemonic) }
    fn target_cpu(&self, sess: &Session) -> String { self.0.target_cpu(sess) }
    fn metadata_loader(&self) -> Box<rustc_metadata::creader::MetadataLoaderDyn> { self.0.metadata_loader() }
    fn provide(&self, providers: &mut rustc_middle::util::Providers) { self.0.provide(providers); }

    fn codegen_crate<'tcx>(&self, tcx: TyCtxt<'tcx>) -> Box<dyn Any> {
        crate::codegen::reject_hand_published_symbols(tcx);
        crate::session::settings(tcx.sess).image.set(crate::image::collect(tcx)).ok().unwrap();
        if self.0.name() == "cranelift" { crate::clif::driver::run(tcx) } else { self.0.codegen_crate(tcx) }
    }

    fn join_codegen(&self, codegen: Box<dyn Any>, sess: &Session, incremental: Option<&IncrCompSession>, outputs: &OutputFilenames, info: &CrateInfo) -> (CompiledModules, WorkProductMap) {
        if self.0.name() == "cranelift" {
            codegen.downcast::<crate::clif::driver::OngoingCodegen>().unwrap().join(sess, outputs)
        } else { self.0.join_codegen(codegen, sess, incremental, outputs, info) }
    }

    fn link(&self, sess: &Session, modules: CompiledModules, info: CrateInfo, metadata: EncodedMetadata, outputs: &OutputFilenames) {
        if self.0.name() == "cranelift" {
            crate::clif::driver::publish(sess, modules, info, metadata, outputs);
        } else { crate::llvm::publish::publish(sess, modules, info, metadata, outputs); }
    }
}

pub fn final_image(tcx: TyCtxt<'_>) -> bool {
    tcx.crate_types().iter().any(|kind| matches!(kind, CrateType::Cdylib | CrateType::Executable))
}
