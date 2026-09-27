//! One PolyASM input, one independently generated FXB target.

use std::path::Path;

use polytime::RuntimeImage;
use polytime_machine_npu::model_binary::FxbManifest;

use crate::{
    bundle::{CompiledStage, FxbBundle},
    checkpoint::CheckpointCatalog,
    decode_image,
    manifest::ManifestIdentity,
    source::SourcePlan,
};

/// Inputs to independent device lowering. The source image owns executable
/// semantics; the checkpoint catalog owns byte ranges and tensor types.
pub struct SourceCompilation<'a> {
    pub image: &'a RuntimeImage,
    pub source: &'a SourcePlan,
    pub checkpoint: &'a CheckpointCatalog,
    pub model_directory: &'a Path,
    pub polyasm_bytes: &'a [u8],
    pub scratch_directory: &'a Path,
    pub loader_identity: Option<&'a ManifestIdentity>,
}

pub struct LoweredModel {
    pub manifest: FxbManifest,
    pub stages: Vec<CompiledStage>,
}

/// An implementation compiles each source region into device instructions and
/// EDF task records. The bundle layer binds those products to source callsites.
pub trait DeviceLowering {
    fn lower(&self, input: SourceCompilation<'_>) -> Result<LoweredModel, String>;
}

pub struct CompilationResult {
    pub source_roots: Vec<u32>,
    pub checkpoint_tensors: usize,
    pub fx_buckets: usize,
}

pub fn compile_to_fxb(
    polyasm_bytes: &[u8], model_directory: &Path, output: &Path,
    loader_identity: &ManifestIdentity,
    lowerer: &impl DeviceLowering,
) -> Result<CompilationResult, String> {
    if output.extension().is_none_or(|extension| extension != "fxb") {
        return Err(String::from("FXB target requires a .fxb output path"));
    }
    let image = decode_image(polyasm_bytes)?;
    let checkpoint = CheckpointCatalog::discover(model_directory)?;
    let source = SourcePlan::discover(&image)?;
    let lowered = lowerer.lower(SourceCompilation {
        image:&image, source:&source, checkpoint:&checkpoint,
        model_directory, polyasm_bytes,
        scratch_directory:output.parent().unwrap_or_else(|| Path::new(".")),
        loader_identity:Some(loader_identity),
    })?;
    let bundle = FxbBundle::assemble(lowered.manifest, lowered.stages)?;
    let fx_buckets = bundle.manifest().kernels.values().map(Vec::len).sum();
    bundle.write_file(output)?;
    Ok(CompilationResult {
        source_roots:source.roots().iter().map(|root| root.root_record).collect(),
        checkpoint_tensors:checkpoint.len(), fx_buckets,
    })
}
