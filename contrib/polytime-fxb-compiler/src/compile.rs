//! One PolyASM input, one independently generated FXB target.

use std::{collections::{BTreeMap, BTreeSet}, path::{Path, PathBuf}, sync::Arc};

use polytime::RuntimeImage;
use polytime_machine_npu::model_binary::{FxbManifest, JsonValue};

use crate::{
    bundle::{CompiledStage, FxbBundle},
    checkpoint::CheckpointCatalog,
    decode_image,
    manifest::ManifestIdentity,
    source::{ClosureIssue, MarkedCallsite, SourcePlan},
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
    pub bundle: FxbBundle,
    /// Directory holding the bundle's EDF member files.
    pub scratch_directory: std::path::PathBuf,
}

/// One source callable bound to an actual lowerer-produced EDF bucket.
#[derive(Clone, Debug)]
pub struct PreparedStage {
    pub ordinal: usize,
    pub root_record: u32,
    pub entry: String,
    pub role: String,
    pub bucket: JsonValue,
    pub edf_path: String,
    pub arguments: JsonValue,
    pub inputs: JsonValue,
    pub outputs: JsonValue,
    /// Source-bound output words with one unambiguous public output pointer.
    /// The gateway applies guest-memory access tracking to these candidates.
    pub guarded_outputs: Vec<bool>,
    /// Scalar/shape relations and input index ranges from the ordinary library
    /// contract. The invocation adapter applies them to actual guest operands.
    pub source_conditions: JsonValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OffloadReason {
    Closure(ClosureIssue),
    UnboundSourceRoot,
    Lowering(String),
    StageBinding(String),
    /// The caller's argument stores disagree with the role's word contract.
    CallContract(String),
    /// The compiled EDF and the CPU body disagreed on one differential case.
    Differential(String),
}

/// Ready carries exact stage ordinals. Deferred carries the reason to retain
/// the ordinary source execution path for this particular marked call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OffloadPlacement {
    Ready { stage_ordinals: Vec<usize> },
    Deferred { reasons: Vec<OffloadReason> },
}

#[derive(Clone, Debug)]
pub struct PreparedRoot {
    pub root_record: u32,
    pub entry: String,
    pub placement: OffloadPlacement,
    pub guarded_exits: Vec<ClosureIssue>,
}

#[derive(Clone, Debug)]
pub struct PreparedCallsite {
    pub call: MarkedCallsite,
    pub placement: OffloadPlacement,
}

/// Constructor-owned compilation and dispatch table. A gateway retains this
/// value across requests and selects only Ready entries by exact callsite.
pub struct PreparedOffloads {
    pub image: Arc<RuntimeImage>,
    pub source: SourcePlan,
    pub output: PathBuf,
    pub compilation: Option<CompilationResult>,
    pub stages: Vec<PreparedStage>,
    pub roots: Vec<PreparedRoot>,
    pub calls: Vec<PreparedCallsite>,
}

impl PreparedOffloads {
    pub fn callsite(&self, caller_record: u32, call_pc: u32,
        callee_record: u32) -> Option<&PreparedCallsite>
    {
        self.calls.iter().find(|value| value.call.caller_record == caller_record
            && value.call.call_pc == call_pc && value.call.callee_record == callee_record)
    }

    pub fn stages_for_call(&self, caller_record: u32, call_pc: u32,
        callee_record: u32) -> Option<Vec<&PreparedStage>>
    {
        match &self.callsite(caller_record, call_pc, callee_record)?.placement {
            OffloadPlacement::Ready { stage_ordinals } => Some(stage_ordinals.iter()
                .map(|&ordinal| &self.stages[ordinal]).collect()),
            OffloadPlacement::Deferred { .. } => None,
        }
    }
}

pub fn compile_to_fxb(
    polyasm_bytes: &[u8], model_directory: &Path, output: &Path,
    loader_identity: &ManifestIdentity,
    lowerer: &impl DeviceLowering,
) -> Result<CompilationResult, String> {
    let image = decode_image(polyasm_bytes)?;
    let source = SourcePlan::discover(&image)?;
    compile_image(polyasm_bytes, model_directory, output, loader_identity,
        lowerer, &image, &source).map(|(result, _)| result)
}

fn compile_image(polyasm_bytes: &[u8], model_directory: &Path, output: &Path,
    loader_identity: &ManifestIdentity, lowerer: &impl DeviceLowering,
    image: &RuntimeImage, source: &SourcePlan,
) -> Result<(CompilationResult, Vec<(String, JsonValue, String)>), String> {
    if output.extension().is_none_or(|extension| extension != "fxb") {
        return Err(String::from("FXB target requires a .fxb output path"));
    }
    let checkpoint = CheckpointCatalog::discover(model_directory)?;
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| format!("EDF output clock: {error}"))?.as_nanos();
    let scratch_directory = output.with_extension(format!("edfs.{}.{nonce}",
        std::process::id()));
    std::fs::create_dir_all(&scratch_directory)
        .map_err(|error| format!("{}: {error}", scratch_directory.display()))?;
    let lowered = lowerer.lower(SourceCompilation {
        image, source, checkpoint:&checkpoint,
        model_directory, polyasm_bytes,
        scratch_directory:&scratch_directory,
        loader_identity:Some(loader_identity),
    })?;
    let stages = lowered.stages.iter().map(|stage|
        (stage.role.clone(), stage.bucket.clone(), stage.edf_path.clone())).collect();
    let bundle = FxbBundle::assemble(lowered.manifest, lowered.stages)?;
    let fx_buckets = bundle.manifest().kernels.values().map(Vec::len).sum();
    bundle.write_file(output)?;
    Ok((CompilationResult {
        source_roots:source.roots().iter().map(|root| root.root_record).collect(),
        checkpoint_tensors:checkpoint.len(), fx_buckets, bundle, scratch_directory,
    }, stages))
}

/// Prepare the dispatch table of every hinted call from the deployment the
/// image derives: its hinted callees, the model directory its constants
/// name, and that directory's configuration and checkpoint. The derived
/// kernelwise layout is recorded beside `output` and lowered in process.
pub fn prepare_hinted_offloads(polyasm_bytes: &[u8], output: &Path)
    -> Result<(PreparedOffloads, crate::hinted::HintedDeployment), String>
{
    let image = decode_image(polyasm_bytes)?;
    let source = SourcePlan::discover(&image)?;
    let deployment = crate::hinted::HintedDeployment::derive(&image, &source)?;
    drop(image);
    let layout = output.with_extension("layout.json");
    let bytes = serde_json::to_vec_pretty(&deployment.layout).map_err(|error| error.to_string())?;
    std::fs::write(&layout, bytes).map_err(|error| format!("{}: {error}", layout.display()))?;
    let lowerer = crate::descriptor::DescriptorLowering::read(&layout)?;
    let mut prepared = prepare_offloads(polyasm_bytes, &deployment.model_directory, output,
        &deployment.identity, &lowerer)?;
    // The FXB holds every EDF member; the per-member files end here.
    if let Some(compilation) = &prepared.compilation {
        std::fs::remove_dir_all(&compilation.scratch_directory).map_err(|error|
            format!("{}: {error}", compilation.scratch_directory.display()))?;
    }
    for (call, reason) in &deployment.refused {
        for site in prepared.calls.iter_mut().filter(|site| site.call == *call) {
            site.placement = OffloadPlacement::Deferred {
                reasons: vec![OffloadReason::CallContract(reason.clone())] };
        }
    }
    Ok((prepared, deployment))
}

/// Prepare the complete marked-call dispatch table once during module setup.
/// Source admission precedes lowering; dispatch readiness also requires the
/// resulting EDF's source entry, word arguments and tensor port bindings.
pub fn prepare_offloads(polyasm_bytes: &[u8], model_directory: &Path,
    output: &Path, loader_identity: &ManifestIdentity, lowerer: &impl DeviceLowering,
) -> Result<PreparedOffloads, String> {
    let image = Arc::new(decode_image(polyasm_bytes)?);
    let source = SourcePlan::discover(&image)?;
    let admissions = source.admissions(&image)?;
    let admitted = admissions.iter().filter(|value| value.issues.is_empty())
        .map(|value| value.root_record).collect::<BTreeSet<_>>();
    let selected = source.retaining_roots(&admitted);
    let mut compilation = None;
    let mut stages = Vec::new();
    let mut lowering_reason = None;
    if !admitted.is_empty() {
        match compile_image(polyasm_bytes, model_directory, output, loader_identity,
            lowerer, &image, &selected)
        {
            Ok((result, descriptions)) => {
                match bind_stages(result.bundle.manifest(), &descriptions, &selected) {
                    Ok(bindings) => stages = bindings,
                    Err(error) => lowering_reason = Some(OffloadReason::StageBinding(error)),
                }
                compilation = Some(result);
            }
            Err(error) => lowering_reason = Some(OffloadReason::Lowering(error)),
        }
    }
    let (roots, calls) = placements(&image, &source, admissions, &stages, lowering_reason.as_ref());
    Ok(PreparedOffloads { image, source, output: output.to_path_buf(),
        compilation, stages, roots, calls })
}

/// Root and call-site placement from source admission and bound stages.
fn placements(image: &RuntimeImage, source: &SourcePlan, admissions: Vec<crate::source::RootAdmission>,
    stages: &[PreparedStage], lowering_reason: Option<&OffloadReason>)
    -> (Vec<PreparedRoot>, Vec<PreparedCallsite>)
{
    let roots = admissions.into_iter().map(|value| {
        let placement = if !value.issues.is_empty() {
            OffloadPlacement::Deferred { reasons: value.issues.into_iter()
                .map(OffloadReason::Closure).collect() }
        } else if let Some(reason) = lowering_reason {
            OffloadPlacement::Deferred { reasons: vec![reason.clone()] }
        } else {
            let stage_ordinals = stages.iter().filter(|stage|
                stage.root_record == value.root_record).map(|stage| stage.ordinal)
                .collect::<Vec<_>>();
            if stage_ordinals.is_empty() {
                OffloadPlacement::Deferred { reasons: vec![OffloadReason::UnboundSourceRoot] }
            } else { OffloadPlacement::Ready { stage_ordinals } }
        };
        PreparedRoot { root_record: value.root_record,
            entry: image.record_name(value.root_record).unwrap_or("").to_owned(), placement,
            guarded_exits: value.guarded_exits }
    }).collect::<Vec<_>>();
    let calls = source.hint_calls().map(|call| {
        let placement = roots.iter().find(|root| root.root_record == call.callee_record)
            .map(|root| root.placement.clone()).unwrap_or_else(||
                OffloadPlacement::Deferred { reasons: vec![OffloadReason::UnboundSourceRoot] });
        PreparedCallsite { call: *call, placement }
    }).collect();
    (roots, calls)
}

/// Rebuild the dispatch table of an FXB compiled earlier at `output` from its
/// stage bindings. Source admission and placement run as in
/// [`prepare_offloads`]; lowering is skipped and `compilation` stays empty.
pub fn restore_offloads(polyasm_bytes: &[u8], output: &Path, stages: Vec<PreparedStage>)
    -> Result<PreparedOffloads, String>
{
    let image = Arc::new(decode_image(polyasm_bytes)?);
    let source = SourcePlan::discover(&image)?;
    let admissions = source.admissions(&image)?;
    if let Some(stage) = stages.iter().enumerate().find(|(ordinal, stage)| stage.ordinal != *ordinal
        || !source.roots().iter().any(|root| root.root_record == stage.root_record)) {
        return Err(format!("restored stage {} names no admitted source root", stage.0));
    }
    let (roots, calls) = placements(&image, &source, admissions, &stages, None);
    Ok(PreparedOffloads { image, source, output: output.to_path_buf(),
        compilation: None, stages, roots, calls })
}

/// [`restore_offloads`] for the hinted deployment of [`prepare_hinted_offloads`],
/// including its refused call contracts.
pub fn restore_hinted_offloads(polyasm_bytes: &[u8], output: &Path, stages: Vec<PreparedStage>)
    -> Result<(PreparedOffloads, crate::hinted::HintedDeployment), String>
{
    let image = decode_image(polyasm_bytes)?;
    let source = SourcePlan::discover(&image)?;
    let deployment = crate::hinted::HintedDeployment::derive(&image, &source)?;
    drop(image);
    let mut prepared = restore_offloads(polyasm_bytes, output, stages)?;
    for (call, reason) in &deployment.refused {
        for site in prepared.calls.iter_mut().filter(|site| site.call == *call) {
            site.placement = OffloadPlacement::Deferred {
                reasons: vec![OffloadReason::CallContract(reason.clone())] };
        }
    }
    Ok((prepared, deployment))
}

fn object(value: &JsonValue) -> Result<&BTreeMap<String, JsonValue>, String> {
    match value { JsonValue::Object(value) => Ok(value),
        _ => Err(String::from("lowered source binding requires an object")) }
}

fn binding_text<'a>(value: &'a BTreeMap<String, JsonValue>, key: &str)
    -> Result<&'a str, String>
{
    match value.get(key) { Some(JsonValue::String(value)) => Ok(value),
        _ => Err(format!("lowered source binding requires {key}")) }
}

fn bindings<'a>(manifest: &'a FxbManifest, key: &str) -> Result<Vec<&'a JsonValue>, String> {
    match manifest.extras.get(key) {
        Some(JsonValue::Array(values)) => Ok(values.iter().collect()),
        None => Ok(Vec::new()),
        _ => Err(format!("lowered source bindings {key} require an array")),
    }
}

fn bind_stages(manifest: &FxbManifest,
    descriptions: &[(String, JsonValue, String)], source: &SourcePlan,
) -> Result<Vec<PreparedStage>, String> {
    let mut objects = bindings(manifest, "polytime_pe_object_link")?.into_iter();
    let mut native = BTreeMap::new();
    for value in bindings(manifest, "polytime_native_lowering")? {
        let fields = object(value)?;
        let path = binding_text(fields, "edf")?;
        if native.insert(path, fields).is_some() {
            return Err(format!("lowerer repeats EDF source binding {path}"));
        }
    }
    let mut stages = Vec::with_capacity(descriptions.len());
    for (ordinal, (role, bucket, edf_path)) in descriptions.iter().enumerate() {
        let value = match native.remove(edf_path.as_str()) {
            Some(value) => value,
            None => object(objects.next().ok_or_else(||
                format!("EDF {edf_path} requires a source binding"))?)?,
        };
        let record = match value.get("record") {
            Some(JsonValue::Unsigned(value)) => u32::try_from(*value).ok(),
            Some(JsonValue::Integer(value)) => u32::try_from(*value).ok(),
            _ => None,
        }.ok_or("lowered source binding requires a record")?;
        if !source.roots().iter().any(|root| root.root_record == record) {
            return Err(format!("EDF {edf_path} requires admitted source record {record}"));
        }
        let arrays = |key: &str| match value.get(key) {
            Some(value @ JsonValue::Array(_)) => Ok(value.clone()),
            _ => Err(format!("EDF {edf_path} requires source {key}")),
        };
        let arguments = arrays("arguments")?;
        let inputs = arrays("inputs")?;
        let outputs = arrays("outputs")?;
        let argument_words = match &arguments {
            JsonValue::Array(words) => words,
            _ => unreachable!(),
        };
        let output_count = match &outputs {
            JsonValue::Array(ports) => ports.len(),
            _ => unreachable!(),
        };
        let guarded_outputs = (0..output_count).map(|port| {
            argument_words.iter().filter(|word| {
                let JsonValue::Object(fields) = word else { return false; };
                let selected = match fields.get("output") {
                    Some(JsonValue::Unsigned(value)) => *value == port as u64,
                    Some(JsonValue::Integer(value)) => *value == port as i64,
                    _ => false,
                };
                selected && !fields.contains_key("input") && !fields.contains_key("scratch")
            }).count() == 1
        }).collect();
        stages.push(PreparedStage { ordinal, root_record: record,
            entry: binding_text(value, "entry")?.to_owned(), role: role.clone(),
            bucket: bucket.clone(), edf_path: edf_path.clone(),
            arguments, inputs, outputs, guarded_outputs,
            source_conditions: value.get("source_conditions").cloned()
                .unwrap_or_else(|| JsonValue::Array(Vec::new())) });
    }
    if objects.next().is_some() || !native.is_empty() {
        return Err(String::from("lowerer source bindings require matching EDF stages"));
    }
    Ok(stages)
}
