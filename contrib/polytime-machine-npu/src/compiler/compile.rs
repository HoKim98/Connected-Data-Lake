//! One PolyASM input, one set of device stages bound to its marked calls.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::stage::StageSet;
use polytime::RuntimeImage;
use serde_json::Value;

use crate::compiler::{
    constants::Constants,
    decode_image,
    source::{ClosureIssue, MarkedCallsite, SourcePlan},
    stage::CompiledStage,
    store::Store,
};

/// Where the stages of one compilation run: the PEs each stage spans and the
/// tag that keeps exchange areas of separate compilations apart.
#[derive(Clone, Debug)]
pub struct StagePlacement {
    pub pes: u32,
    pub tag: String,
}

/// Inputs to independent device lowering. The source image owns executable
/// semantics; the constants own byte origins and tensor types; every file
/// lives in the store's wasm-direct-fs root.
pub struct SourceCompilation<'a> {
    pub image: &'a RuntimeImage,
    pub source: &'a SourcePlan,
    pub checkpoint: &'a Constants,
    pub store: &'a dyn Store,
    /// The fs directory of the model's config and checkpoint.
    pub model_directory: &'a str,
    pub polyasm_bytes: &'a [u8],
    /// The fs directory the stage program and constant files stand in.
    pub stage_directory: &'a str,
    pub placement: Option<&'a StagePlacement>,
}

/// The stages of one lowering and one source binding per stage (entry,
/// record, argument words, ports; `stage` names the stage it binds).
pub struct LoweredModel {
    pub bindings: Vec<Value>,
    pub stages: Vec<CompiledStage>,
}

/// An implementation compiles each source region into device stages. The
/// compile layer binds those stages to source callsites.
pub trait DeviceLowering {
    /// The callee records the stages of this lowering enter: the roots of
    /// the source plan.
    fn roots(&self) -> Result<BTreeSet<u32>, String>;
    fn lower(
        &self,
        input: SourceCompilation<'_>,
    ) -> Result<LoweredModel, String>;
}

pub(crate) struct CompilationResult {
    pub source_roots: Vec<u32>,
    pub checkpoint_tensors: usize,
    pub stage_count: usize,
    /// The host path of the stage set file a loader opens.
    pub output: PathBuf,
    /// The fs directory holding the stages' program and constant files.
    pub stage_directory: String,
}

/// One source callable bound to one compiled stage.
#[derive(Clone, Debug)]
pub struct PreparedStage {
    pub ordinal: usize,
    pub root_record: u32,
    pub entry: String,
    pub role: String,
    pub bucket: Value,
    /// The stage's name in the stage set.
    pub name: String,
    pub arguments: Value,
    pub inputs: Value,
    pub outputs: Value,
    /// Source-bound output words with one unambiguous public output pointer.
    /// The gateway applies guest-memory access tracking to these candidates.
    pub guarded_outputs: Vec<bool>,
    /// Scalar/shape relations and input index ranges of the source binding.
    /// The invocation adapter applies them to actual guest operands.
    pub source_conditions: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OffloadReason {
    Closure(ClosureIssue),
    UnboundSourceRoot,
    Lowering(String),
    StageBinding(String),
    /// The caller's argument stores disagree with the role's word layout.
    CallWords(String),
    /// The compiled stage and the CPU body disagreed on one differential case.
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
pub(crate) struct PreparedRoot {
    pub root_record: u32,
    pub entry: String,
    pub placement: OffloadPlacement,
    pub guarded_exits: Vec<ClosureIssue>,
}

#[derive(Clone, Debug)]
pub(crate) struct PreparedCallsite {
    pub call: MarkedCallsite,
    pub placement: OffloadPlacement,
}

/// Constructor-owned compilation and dispatch table. A gateway retains this
/// value across requests and selects only Ready entries by exact callsite.
pub struct PreparedOffloads {
    pub image: Arc<RuntimeImage>,
    pub source: SourcePlan,
    /// The host path of the stage set file a loader opens.
    pub output: PathBuf,
    pub compilation: Option<CompilationResult>,
    pub stages: Vec<PreparedStage>,
    pub roots: Vec<PreparedRoot>,
    pub calls: Vec<PreparedCallsite>,
}

impl PreparedOffloads {
    pub(crate) fn callsite(
        &self,
        caller_record: u32,
        call_pc: u32,
        callee_record: u32,
    ) -> Option<&PreparedCallsite> {
        self.calls.iter().find(|value| {
            value.call.caller_record == caller_record
                && value.call.call_pc == call_pc
                && value.call.callee_record == callee_record
        })
    }

    pub(crate) fn stages_for_call(
        &self,
        caller_record: u32,
        call_pc: u32,
        callee_record: u32,
    ) -> Option<Vec<&PreparedStage>> {
        match &self
            .callsite(caller_record, call_pc, callee_record)?
            .placement
        {
            OffloadPlacement::Ready { stage_ordinals } => Some(
                stage_ordinals
                    .iter()
                    .map(|&ordinal| &self.stages[ordinal])
                    .collect(),
            ),
            OffloadPlacement::Deferred { .. } => None,
        }
    }
}

/// The fs directory holding `name`.
fn parent(name: &str) -> &str {
    name.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn compile_image(
    store: &Arc<dyn Store>,
    polyasm_bytes: &[u8],
    model_directory: Option<&str>,
    output: &str,
    placement: &StagePlacement,
    lowerer: &impl DeviceLowering,
    image: &RuntimeImage,
    source: &SourcePlan,
) -> Result<(CompilationResult, Vec<Value>, Vec<(String, Value, String)>), String>
{
    // Stages that name no checkpoint tensor lower without a model directory;
    // the output directory then stands where the lowering looks for one.
    let checkpoint = match model_directory {
        Some(directory) => Constants::discover(store.clone(), directory)?,
        None => Constants::empty(store.clone()),
    };
    let model_directory = model_directory.unwrap_or_else(|| parent(output));
    let stage_directory = format!("{}/stages", parent(output));
    let lowered = lowerer.lower(SourceCompilation {
        image,
        source,
        checkpoint: &checkpoint,
        store: store.as_ref(),
        model_directory,
        polyasm_bytes,
        stage_directory: &stage_directory,
        placement: Some(placement),
    })?;
    let descriptions = lowered
        .stages
        .iter()
        .map(|stage| {
            (stage.role.clone(), stage.bucket.clone(), stage.name.clone())
        })
        .collect();
    let mut set = StageSet::new();
    for stage in lowered.stages {
        set.insert(stage.name, stage.stage)?;
    }
    let stage_count = set.names.len();
    let key = store.write(output, set.to_bytes()?)?;
    let output = store.object_path(&key)?;
    Ok((
        CompilationResult {
            source_roots: source
                .roots()
                .iter()
                .map(|root| root.root_record)
                .collect(),
            checkpoint_tensors: checkpoint.len(),
            stage_count,
            output,
            stage_directory,
        },
        lowered.bindings,
        descriptions,
    ))
}

/// Prepare the dispatch table of the candidate calls whose stages a warm-up
/// derived ([`crate::compiler::trace::StagePlan`]): the stages are recorded as
/// the layout `layout.json` of the fs directory `directory` and lowered in
/// process, with no model directory, into the device stage set `device.json`
/// beside it.
pub fn prepare_stage_offloads(
    store: Arc<dyn Store>,
    polyasm_bytes: &[u8],
    directory: &str,
    stages: &[Value],
    placement: &StagePlacement,
) -> Result<PreparedOffloads, String> {
    let layout = format!("{directory}/layout.json");
    // Every stage carries its telemetry counter pair (layout `profile`
    // "stages"); a layout with `profile` true also times bodies, bulk copies,
    // matrix phases and replayed rows.
    // `POLYTIME_STAGE_PROFILE=true` takes the full profile.
    let profile = match std::env::var("POLYTIME_STAGE_PROFILE").as_deref() {
        Ok("true") => serde_json::json!(true),
        _ => serde_json::json!("stages"),
    };
    let deployment = serde_json::json!({"stages": stages, "profile": profile});
    let bytes = serde_json::to_vec_pretty(&deployment)
        .map_err(|error| error.to_string())?;
    store.write(&layout, bytes)?;
    let lowerer = crate::compiler::descriptor::DescriptorLowering::read(
        store.as_ref(),
        &layout,
    )?;
    prepare_offloads_from(
        &store,
        polyasm_bytes,
        None,
        &format!("{directory}/device.json"),
        placement,
        &lowerer,
    )
}

fn prepare_offloads_from(
    store: &Arc<dyn Store>,
    polyasm_bytes: &[u8],
    model_directory: Option<&str>,
    output: &str,
    placement: &StagePlacement,
    lowerer: &impl DeviceLowering,
) -> Result<PreparedOffloads, String> {
    let image = Arc::new(decode_image(polyasm_bytes)?);
    let source = SourcePlan::of_roots(&image, &lowerer.roots()?)?;
    let admissions = source.admissions(&image)?;
    let admitted = admissions
        .iter()
        .filter(|value| value.issues.is_empty())
        .map(|value| value.root_record)
        .collect::<BTreeSet<_>>();
    let selected = source.retaining_roots(&admitted);
    let mut compilation = None;
    let mut stages = Vec::new();
    let mut lowering_reason = None;
    if !admitted.is_empty() {
        match compile_image(
            store,
            polyasm_bytes,
            model_directory,
            output,
            placement,
            lowerer,
            &image,
            &selected,
        ) {
            Ok((result, bindings, descriptions)) => {
                match bind_stages(&bindings, &descriptions, &selected) {
                    Ok(bound) => stages = bound,
                    Err(error) => {
                        lowering_reason =
                            Some(OffloadReason::StageBinding(error))
                    }
                }
                compilation = Some(result);
            }
            Err(error) => {
                lowering_reason = Some(OffloadReason::Lowering(error))
            }
        }
    }
    let (roots, calls) = placements(
        &image,
        &source,
        admissions,
        &stages,
        lowering_reason.as_ref(),
    );
    let output = compilation
        .as_ref()
        .map(|compilation| compilation.output.clone())
        .unwrap_or_default();
    Ok(PreparedOffloads {
        image,
        source,
        output,
        compilation,
        stages,
        roots,
        calls,
    })
}

/// Root and call-site placement from source admission and bound stages.
fn placements(
    image: &RuntimeImage,
    source: &SourcePlan,
    admissions: Vec<crate::compiler::source::RootAdmission>,
    stages: &[PreparedStage],
    lowering_reason: Option<&OffloadReason>,
) -> (Vec<PreparedRoot>, Vec<PreparedCallsite>) {
    let roots = admissions
        .into_iter()
        .map(|value| {
            let placement = if !value.issues.is_empty() {
                OffloadPlacement::Deferred {
                    reasons: value
                        .issues
                        .into_iter()
                        .map(OffloadReason::Closure)
                        .collect(),
                }
            } else if let Some(reason) = lowering_reason {
                OffloadPlacement::Deferred {
                    reasons: vec![reason.clone()],
                }
            } else {
                let stage_ordinals = stages
                    .iter()
                    .filter(|stage| stage.root_record == value.root_record)
                    .map(|stage| stage.ordinal)
                    .collect::<Vec<_>>();
                if stage_ordinals.is_empty() {
                    OffloadPlacement::Deferred {
                        reasons: vec![OffloadReason::UnboundSourceRoot],
                    }
                } else {
                    OffloadPlacement::Ready { stage_ordinals }
                }
            };
            PreparedRoot {
                root_record: value.root_record,
                entry: image
                    .record_name(value.root_record)
                    .unwrap_or("")
                    .to_owned(),
                placement,
                guarded_exits: value.guarded_exits,
            }
        })
        .collect::<Vec<_>>();
    let calls = source
        .marked_calls()
        .iter()
        .map(|call| {
            let placement = roots
                .iter()
                .find(|root| root.root_record == call.callee_record)
                .map(|root| root.placement.clone())
                .unwrap_or_else(|| OffloadPlacement::Deferred {
                    reasons: vec![OffloadReason::UnboundSourceRoot],
                });
            PreparedCallsite {
                call: *call,
                placement,
            }
        })
        .collect();
    (roots, calls)
}

/// Rebuild the dispatch table of a stage set compiled earlier, whose file
/// stands at the host path `output`, from its stage bindings. Source
/// admission and placement run as in [`prepare_stage_offloads`]; lowering is
/// skipped and `compilation` stays empty.
pub fn restore_offloads(
    polyasm_bytes: &[u8],
    output: &Path,
    stages: Vec<PreparedStage>,
) -> Result<PreparedOffloads, String> {
    let image = Arc::new(decode_image(polyasm_bytes)?);
    let roots = stages
        .iter()
        .map(|stage| stage.root_record)
        .collect::<BTreeSet<_>>();
    let source = SourcePlan::of_roots(&image, &roots)?;
    let admissions = source.admissions(&image)?;
    if let Some(stage) = stages.iter().enumerate().find(|(ordinal, stage)| {
        stage.ordinal != *ordinal
            || !source
                .roots()
                .iter()
                .any(|root| root.root_record == stage.root_record)
    }) {
        return Err(format!(
            "restored stage {} names no admitted source root",
            stage.0
        ));
    }
    let (roots, calls) = placements(&image, &source, admissions, &stages, None);
    Ok(PreparedOffloads {
        image,
        source,
        output: output.to_path_buf(),
        compilation: None,
        stages,
        roots,
        calls,
    })
}

fn bind_stages(
    bindings: &[Value],
    descriptions: &[(String, Value, String)],
    source: &SourcePlan,
) -> Result<Vec<PreparedStage>, String> {
    let mut by_stage = BTreeMap::new();
    for value in bindings {
        let name = value
            .get("stage")
            .and_then(Value::as_str)
            .ok_or("lowered source binding requires its stage name")?;
        if by_stage.insert(name, value).is_some() {
            return Err(format!(
                "lowerer repeats the source binding of stage {name}"
            ));
        }
    }
    let mut stages = Vec::with_capacity(descriptions.len());
    for (ordinal, (role, bucket, name)) in descriptions.iter().enumerate() {
        let value = by_stage
            .remove(name.as_str())
            .ok_or_else(|| format!("stage {name} requires a source binding"))?;
        let record = value
            .get("record")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or("lowered source binding requires a record")?;
        if !source.roots().iter().any(|root| root.root_record == record) {
            return Err(format!(
                "stage {name} requires admitted source record {record}"
            ));
        }
        let arrays = |key: &str| match value.get(key) {
            Some(value @ Value::Array(_)) => Ok(value.clone()),
            _ => Err(format!("stage {name} requires source {key}")),
        };
        let arguments = arrays("arguments")?;
        let inputs = arrays("inputs")?;
        let outputs = arrays("outputs")?;
        let words = arguments.as_array().map(Vec::as_slice).unwrap_or_default();
        let output_count = outputs.as_array().map(Vec::len).unwrap_or(0);
        let guarded_outputs = (0..output_count)
            .map(|port| {
                words
                    .iter()
                    .filter(|word| {
                        word.get("output").and_then(Value::as_u64)
                            == Some(port as u64)
                            && word.get("input").is_none()
                            && word.get("scratch").is_none()
                    })
                    .count()
                    == 1
            })
            .collect();
        stages.push(PreparedStage {
            ordinal,
            root_record: record,
            entry: value
                .get("entry")
                .and_then(Value::as_str)
                .ok_or("lowered source binding requires entry")?
                .to_owned(),
            role: role.clone(),
            bucket: bucket.clone(),
            name: name.clone(),
            arguments,
            inputs,
            outputs,
            guarded_outputs,
            source_conditions: value
                .get("source_conditions")
                .cloned()
                .unwrap_or_else(|| Value::Array(Vec::new())),
        });
    }
    if !by_stage.is_empty() {
        return Err(String::from(
            "lowerer source bindings require matching stages",
        ));
    }
    Ok(stages)
}
