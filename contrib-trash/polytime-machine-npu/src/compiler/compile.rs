//! One PolyASM input, one set of device stages bound to its marked calls.

#[cfg(all(feature = "linux", target_os = "linux"))]
use std::path::Path;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
};

use crate::stage::StageSet;
use polytime_core::ir::Image;
use polytime_core::json::Value;

use crate::compiler::{
    constants::Constants,
    decode_image,
    source::{ClosureIssue, SourcePlan},
    stage::CompiledStage,
    store::Store,
};

/// Where the stages of one compilation run: the PEs each stage spans and the
/// tag that keeps exchange areas of separate compilations apart.
#[derive(Clone, Debug)]
pub struct StagePlacement {
    pub(crate) pes: u32,
    pub(crate) tag: String,
}

/// Inputs to independent device lowering. The source image owns executable
/// semantics; the constants own byte origins and tensor types; every file
/// lives in the store's wasm-direct-fs root.
pub(crate) struct SourceCompilation<'a> {
    pub(crate) image: &'a Image,
    pub(crate) source: &'a SourcePlan,
    pub(crate) checkpoint: &'a Constants,
    pub(crate) store: &'a dyn Store,
    pub(crate) polyasm_bytes: &'a [u8],
    /// The fs directory the stage program and constant files stand in.
    pub(crate) stage_directory: &'a str,
    pub(crate) placement: Option<&'a StagePlacement>,
}

/// The stages of one lowering and one source binding per stage (entry,
/// record, argument words, ports; `stage` names the stage it binds).
pub(crate) struct LoweredModel {
    pub(crate) bindings: Vec<Value>,
    pub(crate) stages: Vec<CompiledStage>,
}

/// An implementation compiles each source region into device stages. The
/// compile layer binds those stages to source callsites.
pub(crate) trait DeviceLowering {
    /// The callee records the stages of this lowering enter: the roots of
    /// the source plan.
    fn roots(&self) -> Result<BTreeSet<u32>, String>;
    fn lower(
        &self,
        input: SourceCompilation<'_>,
    ) -> Result<LoweredModel, String>;
}

pub(crate) struct CompilationResult {
    /// The host path of the stage set file a loader opens.
    pub(crate) output: PathBuf,
}

/// One source callable bound to one compiled stage.
#[derive(Clone, Debug)]
pub(crate) struct PreparedStage {
    pub(crate) ordinal: usize,
    pub(crate) root_record: u32,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) entry: String,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) role: String,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) bucket: Value,
    /// The stage's name in the stage set.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) name: String,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) arguments: Value,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) inputs: Value,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) outputs: Value,
    /// Source-bound output words with one unambiguous public output pointer.
    /// The gateway applies guest-memory access tracking to these candidates.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) guarded_outputs: Vec<bool>,
    /// Scalar/shape relations and input index ranges of the source binding.
    /// The invocation adapter applies them to actual guest operands.
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) source_conditions: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OffloadReason {
    Closure(ClosureIssue),
    UnboundSourceRoot,
    Lowering(String),
    StageBinding(String),
}

/// Ready carries exact stage ordinals. Deferred carries the reason to retain
/// the ordinary source execution path for this particular marked call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OffloadPlacement {
    Ready { stage_ordinals: Vec<usize> },
    Deferred { reasons: Vec<OffloadReason> },
}

#[derive(Clone, Debug)]
pub(crate) struct PreparedRoot {
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) root_record: u32,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) placement: OffloadPlacement,
}

/// Constructor-owned compilation and dispatch table. A gateway retains this
/// value across requests and selects only Ready entries by exact callsite.
pub(crate) struct PreparedOffloads {
    /// The host path of the stage set file a loader opens.
    pub(crate) output: PathBuf,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) stages: Vec<PreparedStage>,
    #[cfg_attr(
        not(all(feature = "linux", target_os = "linux")),
        expect(
            dead_code,
            reason = "the resident runtime reads it, and a build without it leaves it unread"
        )
    )]
    pub(crate) roots: Vec<PreparedRoot>,
}

impl PreparedOffloads {}

/// The fs directory holding `name`.
fn parent(name: &str) -> &str {
    name.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// One stage's role, bucket and name in the stage set.
type StageDescription = (String, Value, String);

/// A compiled image: the result, the source bindings and one description
/// per stage.
type CompiledImage = (CompilationResult, Vec<Value>, Vec<StageDescription>);

/// What one compilation reads and where it writes.
struct Request<'a> {
    store: &'a Arc<dyn Store>,
    polyasm_bytes: &'a [u8],
    model_directory: Option<&'a str>,
    output: &'a str,
    placement: &'a StagePlacement,
}

fn compile_image(
    request: &Request<'_>,
    lowerer: &impl DeviceLowering,
    image: &Image,
    source: &SourcePlan,
) -> Result<CompiledImage, String> {
    let Request {
        store,
        polyasm_bytes,
        model_directory,
        output,
        placement,
    } = *request;
    // Stages that name no checkpoint tensor lower without a model directory;
    // the output directory then stands where the lowering looks for one.
    let checkpoint = match model_directory {
        Some(directory) => Constants::discover(store.clone(), directory)?,
        None => Constants::empty(store.clone()),
    };
    let stage_directory = format!("{}/stages", parent(output));
    let lowered = lowerer.lower(SourceCompilation {
        image,
        source,
        checkpoint: &checkpoint,
        store: store.as_ref(),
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
    let key = store.write(output, set.to_bytes()?)?;
    let output = store.object_path(&key)?;
    Ok((CompilationResult { output }, lowered.bindings, descriptions))
}

/// Prepare the dispatch table of the candidate calls whose stages a warm-up
/// derived ([`crate::compiler::trace::StagePlan`]): the stages are recorded as
/// the layout `layout.json` of the fs directory `directory` and lowered in
/// process, with no model directory, into the device stage set `device.json`
/// beside it.
pub(crate) fn prepare_stage_offloads(
    store: Arc<dyn Store>,
    polyasm_bytes: &[u8],
    directory: &str,
    stages: &[Value],
    placement: &StagePlacement,
) -> Result<PreparedOffloads, String> {
    let layout = format!("{directory}/layout.json");
    // Every stage carries its telemetry counter pair (layout `profile`
    // "stages"); a layout whose `profile` is true also times bodies, bulk
    // copies, matrix phases and replayed rows.
    // Every stage spans the PE clusters its placement's PEs fill. A
    // deployment asked for it also times each program's steps (layout
    // `profile` "kinds"): a mark drains cluster 0's queue after every step.
    let clusters = u64::from(placement.pes)
        .div_ceil(crate::consts::compiler::descriptor::CLUSTER_PES)
        .max(1);
    let profile = cfg_select! {
        all(feature = "linux", target_os = "linux") => {
            if crate::offload::settings().profile_kinds {
                "kinds"
            } else {
                "stages"
            }
        }
        _ => "stages",
    };
    let deployment = polytime_core::json::json!({
        "stages": stages,
        "profile": profile,
        "clusters_per_chip": clusters,
    });
    let bytes = polytime_core::json::encode(&deployment)
        .map_err(|error| error.to_string())?;
    store.write(&layout, bytes)?;
    let lowerer = crate::compiler::descriptor::DescriptorLowering::read(
        store.as_ref(),
        &layout,
    )?;
    prepare_offloads_from(
        &Request {
            store: &store,
            polyasm_bytes,
            model_directory: None,
            output: &format!("{directory}/device.json"),
            placement,
        },
        &lowerer,
    )
}

fn prepare_offloads_from(
    request: &Request<'_>,
    lowerer: &impl DeviceLowering,
) -> Result<PreparedOffloads, String> {
    let image = Arc::new(decode_image(request.polyasm_bytes)?);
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
        match compile_image(request, lowerer, &image, &selected) {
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
    let roots = placements(admissions, &stages, lowering_reason.as_ref());
    let output = compilation
        .as_ref()
        .map(|compilation| compilation.output.clone())
        .unwrap_or_default();
    Ok(PreparedOffloads {
        output,
        stages,
        roots,
    })
}

/// Root and call-site placement from source admission and bound stages.
fn placements(
    admissions: Vec<crate::compiler::source::RootAdmission>,
    stages: &[PreparedStage],
    lowering_reason: Option<&OffloadReason>,
) -> Vec<PreparedRoot> {
    admissions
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
                placement,
            }
        })
        .collect()
}

/// Rebuild the dispatch table of a stage set compiled earlier, whose file
/// stands at the host path `output`, from its stage bindings. Source
/// admission and placement run as in [`prepare_stage_offloads`]; lowering is
/// skipped and `compilation` stays empty.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn restore_offloads(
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
    let roots = placements(admissions, &stages, None);
    Ok(PreparedOffloads {
        output: output.to_path_buf(),
        stages,
        roots,
    })
}

fn bind_stages(
    bindings: &[Value],
    descriptions: &[StageDescription],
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
