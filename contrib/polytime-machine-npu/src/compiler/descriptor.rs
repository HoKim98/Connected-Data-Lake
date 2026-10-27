//! Compile marked source functions into device stages from a deployment
//! description.

use std::collections::{BTreeMap, BTreeSet};

use polytime_machine_host::raw::{self, Aarch64Replacement};

use crate::layout::{
    AxisTag, CopyFragment, CopySlice, DistributedShape, StridedAxis,
    StridedShape, TaggedAxis, TaskTensorBinding,
};
use polytime_core::json::{Value, json};

use crate::compiler::{
    compile::{DeviceLowering, LoweredModel, SourceCompilation},
    constants::Constants,
    device::{NativeDeviceTask, NativeGroupedBf16Gemv, TensorSlot},
    isa::RngdAssembler,
    matrix_idiom::{find_matrix_vectors, subdivided_widths},
    native_argmax, native_binary,
    native_codegen::{
        NativeCallable, find_argmax_functions, find_array_comparison_functions,
        find_array_functions, find_binary_functions, find_pairwise_functions,
        find_reduction_functions, find_scalar_array_functions,
        find_scalar_comparison_functions, find_scalar_expression_functions,
        find_silu_functions, find_unary_functions,
    },
    native_compare, native_matmul, native_matrix, native_pairwise,
    native_reduce, native_scalar,
    native_task::{InvocationValue, NativeTaskLayout, emit_callable},
    native_vector,
    stage::{
        Block, ClusterTask, Constants as StageConstants, HostTransfer,
        InputPort, Stack, StageBuild, TensorPort,
    },
    store::Store,
};
use crate::consts::compiler::descriptor::{
    CLUSTER_PES, LEAF_PHASE_SLOT, PARTED_LINEAR, PARTED_SHARE, PROFILE_BASE,
    PROFILE_END, PROFILE_PHASES, PROFILE_STRIDE,
};
pub(crate) use crate::consts::compiler::descriptor::{
    PLACEMENT_BYTES, PLACEMENT_CHIP, PLACEMENT_SHARED,
};

/// Model-independent deployment ABI. Marker call sites select entries and
/// argument placement enters through this description, while executable
/// semantics come from PolyASM.
pub(crate) struct DescriptorLowering {
    deployment: Value,
    leaf_lowerings: Vec<Box<dyn LeafLowering>>,
}

/// The name, role and bucket of one stage of a deployment.
struct StageVariant {
    role: String,
    bucket: Value,
    name: String,
}

/// Inputs of one leaf lowering for one native stage. Offsets address the
/// stage's linear memory (stage constant block, X0 slot 0).
pub(crate) struct LeafContext<'a> {
    pub(crate) image: &'a polytime_core::ir::Image,
    /// Every record the marked callee reaches through direct calls.
    pub(crate) closure: &'a [u32],
    /// Expanded stage: role, bucket, ports, argument words, scratch bytes.
    pub(crate) stage: &'a Value,
    /// First linear-memory byte this lowering owns, 256-byte aligned.
    pub(crate) workspace_offset: u64,
}

/// One stage spread over several chips. Every chip runs the same text;
/// each chip's linear memory carries its own placement words. Chip index `c`
/// runs on the card at ring position `c` of the polylogy lease the runtime
/// opens its sessions over, so the graph's ring order is the chip order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChipPlacement {
    /// Chips the stage spans.
    pub(crate) chips: u32,
    /// Guest offset of the placement words: +0 the chip index, +8 the PE
    /// address of the shared exchange block (written at task entry), +16 the
    /// exchange sequence, +64 a 64-byte outbox.
    pub(crate) words: u64,
    /// Byte offset of this stage's exchange area in the shared block.
    pub(crate) area: u64,
    /// Nonzero tag of this stage's exchange tokens.
    pub(crate) tag: u32,
}

/// Device body that replaces one source record of the closure.
pub(crate) struct LeafBody {
    pub(crate) record: u32,
    pub(crate) task: NativeDeviceTask,
    /// Native stack of the body and all of its callees.
    pub(crate) native_stack_bytes: usize,
}

pub(crate) struct LeafLowered {
    pub(crate) bodies: Vec<LeafBody>,
    /// Linear-memory bytes used from `workspace_offset`.
    pub(crate) workspace_bytes: u64,
}

/// Device lowering for source records of a marked closure. Each lowering
/// selects the records it implements from the typed PolyASM bodies.
pub(crate) trait LeafLowering: Send + Sync {
    fn name(&self) -> &str;
    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String>;
    /// Stage key that enables this lowering; `None` runs it on every stage.
    fn stage_key(&self) -> Option<&str> {
        None
    }
    /// Body the stage's second cluster runs beside the first cluster's
    /// stage, with X20 the linear memory base (`record` names the lowered
    /// record the two bodies share). `None` keeps the second cluster idle.
    fn worker(
        &self,
        _context: &LeafContext<'_>,
    ) -> Result<Option<LeafBody>, String> {
        Ok(None)
    }
    /// Bytes of the shared exchange area a stage spread over `chips` chips
    /// takes for this lowering's bodies.
    fn exchange_bytes(
        &self,
        _stage: &Value,
        _chips: u32,
    ) -> Result<u64, String> {
        Ok(0)
    }
}

/// Integration point for device bodies supplied outside the idiom matchers.
/// Attention bodies from `device/source_attention.rs` join this list; each
/// entry runs for every native stage after the built-in leaf idioms. Every
/// entry selects its records by operation kind, shape and dtype; a stage's
/// role keys select none.
fn source_leaf_lowerings() -> Vec<Box<dyn LeafLowering>> {
    vec![crate::compiler::device::NativeSplitBf16OnlineAttention::source_leaf_lowering(),
        Box::new(crate::compiler::native_core::NormLeaves), Box::new(crate::compiler::native_softmax::SoftmaxLeaves),
        Box::new(crate::compiler::native_softmax::TransposeLeaves), Box::new(crate::compiler::native_rows::RowLeaves), Box::new(crate::compiler::native_core::PairRowLeaves)]
}

impl DescriptorLowering {
    /// Stage descriptions: the stages of the schedule's plan or the explicit
    /// `stages` list.
    pub(crate) fn stages(&self) -> Result<Vec<Value>, String> {
        if let Some(plan) = self.deployment.get("plan") {
            return plan_stages(plan);
        }
        Ok(array(&self.deployment, "stages")?.to_vec())
    }
}

/// How a stage's callee enters from its invocation words: one image per
/// argument structure from `offset` on (16-byte aligned), every field path
/// written into its parent (a structure image or a port), and the argument
/// registers of a register-protocol stage. Answers the entry and the end of
/// the images.
fn arguments_entry(
    stage: &Value,
    arguments: &[Value],
    offset: u64,
) -> Result<(crate::compiler::native_task::ArgumentsEntry, u64), String> {
    let paths = stage
        .get("paths")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let structs = stage
        .get("structs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .map(|word| word as usize)
        .collect::<std::collections::BTreeSet<_>>();
    let mut extents = BTreeMap::<usize, u64>::new();
    let mut fields = Vec::new();
    let mut registers = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        if let Some(register) = path.get("register").and_then(Value::as_u64) {
            registers.push((
                u8::try_from(register).map_err(|_| "argument register")?,
                index,
            ));
            continue;
        }
        let (Some(parent), Some(at), Some(bytes)) = (
            path.get("parent").and_then(Value::as_u64),
            path.get("offset").and_then(Value::as_i64),
            path.get("bytes").and_then(Value::as_u64),
        ) else {
            continue;
        };
        let at = u64::try_from(at).map_err(|_| {
            format!("argument field {index} lies before its parent")
        })?;
        let parent = parent as usize;
        let port = arguments.get(parent).is_some_and(|value| {
            value.get("input").is_some() || value.get("output").is_some()
        });
        if !structs.contains(&parent) && !port {
            continue;
        }
        fields.push((
            index,
            parent,
            at,
            u8::try_from(bytes).map_err(|_| "argument field bytes")?,
        ));
        if structs.contains(&parent) {
            let extent = extents.entry(parent).or_default();
            *extent = (*extent).max(at + bytes);
        }
    }
    let mut images = Vec::new();
    let mut end = offset.next_multiple_of(16);
    for (word, bytes) in extents {
        images.push((word, end));
        end = (end + bytes).next_multiple_of(16);
    }
    let registers = (stage.get("protocol").and_then(Value::as_str)
        == Some("registers"))
    .then_some(registers);
    Ok((
        crate::compiler::native_task::ArgumentsEntry {
            structs: images,
            fields,
            registers,
        },
        end.next_multiple_of(256),
    ))
}

/// The stage descriptions of a schedule plan: one stage per stage code of
/// the plan, entered at its record for each of its instances, with every
/// lowered operation by program index, unit and shape.
pub(crate) fn plan_stages(plan: &Value) -> Result<Vec<Value>, String> {
    let stages = plan["stages"].as_array().ok_or("a plan names no stages")?;
    let tiles = plan["tiles"].as_array().cloned().unwrap_or_default();
    stages.iter().map(|stage| {
        let record = stage["record"].as_u64().ok_or("a plan stage of no record")?;
        let operations: Vec<Value> = tiles.iter().filter(|tile| tile["record"].as_u64() == Some(record))
            .map(|tile| json!({"at": tile["at"], "unit": tile["unit"], "matrix": tile["matrix"]})).collect();
        Ok(json!({"entry": record, "instances": stage["instances"], "operations": operations,
            "lowered": stage["lowered"], "ops": stage["ops"]}))
    }).collect()
}

impl DescriptorLowering {
    /// Reads the deployment description in the fs file `name`; the files it
    /// names stand beside it.
    pub(crate) fn read(store: &dyn Store, name: &str) -> Result<Self, String> {
        let bytes = store.read(name)?;
        let deployment: Value = polytime_core::json::parse(&bytes)
            .map_err(|e| format!("{name}: {e}"))?;
        Ok(Self {
            deployment,
            leaf_lowerings: source_leaf_lowerings(),
        })
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("deployment field {key} requires a string"))
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value], String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("deployment field {key} requires an array"))
}

fn integer(value: &Value) -> Result<u64, String> {
    value
        .as_u64()
        .ok_or_else(|| format!("deployment integer: {value}"))
}

/// Arena key of a constant argument: the checkpoint name of a
/// `constant_tensor`, or the resolved `constant_layers` table.
fn constant_key(value: &Value) -> Option<String> {
    if let Some(name) = value.get("constant_tensor").and_then(Value::as_str) {
        return Some(name.to_owned());
    }
    value.get("constant_layers").map(Value::to_string)
}

/// The rows of one per-layer checkpoint tensor for layers `from..to`
/// (`{layer}` in the pattern names the layer), concatenated in layer order.
/// `tensors` lists several patterns whose tensors join into each layer's
/// row in list order. With `bytes`, each row keeps its leading `bytes`
/// bytes: a key that identifies its layer by the tensor's leading bytes,
/// distinct per layer.
fn layer_table(
    checkpoint: &Constants,
    table: &Value,
) -> Result<Vec<u8>, String> {
    let patterns = match table.get("tensors").and_then(Value::as_array) {
        Some(list) => list
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or("constant_layers tensors names a non-string")
            })
            .collect::<Result<Vec<_>, _>>()?,
        None => vec![text(table, "tensor")?.to_owned()],
    };
    let pattern = patterns.join("+");
    let (from, to) = (integer(&table["from"])?, integer(&table["to"])?);
    let bytes = table.get("bytes").map(integer).transpose()?;
    let mut rows: Vec<Vec<u8>> = Vec::new();
    for layer in from..to {
        let mut row = Vec::new();
        for part in &patterns {
            let name = part.replace("{layer}", &layer.to_string());
            let tensor = checkpoint
                .get(&name)
                .ok_or_else(|| format!("constant_layers tensor {name}"))?;
            let elements = match bytes {
                Some(bytes) => bytes
                    .div_ceil(tensor.element_bytes()?)
                    .min(tensor.element_count()?),
                None => tensor.element_count()?,
            };
            tensor.copy_elements(checkpoint.store(), 0, elements, &mut row)?;
        }
        if let Some(bytes) = bytes {
            row.resize(bytes as usize, 0);
            if rows.contains(&row) {
                return Err(format!(
                    "constant_layers {pattern}: layer {layer} repeats a \
                    {bytes}-byte key; a wider key separates the layers"
                ));
            }
        }
        rows.push(row);
    }
    Ok(rows.concat())
}

fn shape(axes: &[TaggedAxis]) -> DistributedShape {
    let mut stride = 1;
    let mut physical = Vec::with_capacity(axes.len());
    for axis in axes.iter().rev() {
        physical.push(StridedAxis {
            tag: axis.tag.clone(),
            size: axis.size,
            stride,
        });
        stride *= axis.size;
    }
    physical.reverse();
    DistributedShape {
        inter_chip_axes: vec![TaggedAxis {
            tag: AxisTag::Broadcast,
            size: 1,
        }],
        intra_chip_axes: StridedShape {
            axes: physical,
            offset: 0,
        },
    }
}

/// Placement of one public tensor over a stage's chips.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Distribution {
    /// Every chip holds the whole tensor.
    Whole { chips: u64 },
    /// Chip `c` holds indices `c·stride ..` of `axis`; the last chips hold
    /// fewer indices or none, and every chip allocates `stride` of them.
    Split {
        chips: u64,
        axis: usize,
        stride: u64,
    },
}

fn port(
    value: &Value,
    index: u64,
    distribution: Distribution,
) -> Result<(TensorPort, Block), String> {
    let element_type = text(value, "dtype")?.to_owned();
    let element_bytes = match element_type.as_str() {
        "Bfloat16" | "Float16" | "RawInt16" | "RawUint16" => 2,
        "Float32" | "RawInt32" | "RawUint32" => 4,
        "Float64" | "RawInt64" | "RawUint64" => 8,
        "Bool" | "RawInt8" | "RawUint8" => 1,
        other => return Err(format!("deployment tensor dtype {other}")),
    };
    let axes = array(value, "shape")?
        .iter()
        .enumerate()
        .map(|(i, extent)| {
            Ok(TaggedAxis {
                tag: AxisTag::LabelStride {
                    label: i.to_string(),
                    stride: 1,
                },
                size: integer(extent)?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let total =
        axes.iter().map(|axis| axis.size).product::<u64>() * element_bytes;
    let (layout, size, fragments_by_chip) = match distribution {
        Distribution::Whole { chips } => {
            let mut layout = shape(&axes);
            layout.inter_chip_axes = vec![TaggedAxis {
                tag: AxisTag::Broadcast,
                size: chips,
            }];
            // The serving loader derives each public tensor's PCIe
            // projection from its host/DRAM Copy edge. CopySlice
            // coordinates describe byte ranges.
            let endpoint = CopySlice {
                axes: vec![StridedAxis {
                    tag: AxisTag::None,
                    size: total,
                    stride: 1,
                }],
                base: 0,
            };
            let whole = CopyFragment {
                source: endpoint.clone(),
                destination: endpoint,
            };
            (layout, total, vec![vec![whole]; chips as usize])
        }
        Distribution::Split {
            chips,
            axis,
            stride,
        } => {
            let extent =
                axes.get(axis).map(|axis| axis.size).ok_or_else(|| {
                    format!(
                        "chip split axis {axis} of a rank-{} tensor",
                        axes.len()
                    )
                })?;
            let outer =
                axes[..axis].iter().map(|axis| axis.size).product::<u64>();
            let inner = axes[axis + 1..]
                .iter()
                .map(|axis| axis.size)
                .product::<u64>()
                * element_bytes;
            let mut local = axes.clone();
            local[axis].size = stride;
            let mut layout = shape(&local);
            layout.inter_chip_axes = vec![TaggedAxis {
                tag: AxisTag::LabelStride {
                    label: axis.to_string(),
                    stride,
                },
                size: chips,
            }];
            let fragments = (0..chips)
                .map(|chip| {
                    let first = chip * stride;
                    let count = extent.saturating_sub(first).min(stride);
                    if count == 0 {
                        return Vec::new();
                    }
                    let slice = |pitch: u64, base: u64| {
                        let mut slice_axes = Vec::new();
                        if outer > 1 {
                            slice_axes.push(StridedAxis {
                                tag: AxisTag::None,
                                size: outer,
                                stride: pitch,
                            });
                        }
                        slice_axes.push(StridedAxis {
                            tag: AxisTag::None,
                            size: count * inner,
                            stride: 1,
                        });
                        CopySlice {
                            axes: slice_axes,
                            base,
                        }
                    };
                    vec![CopyFragment {
                        source: slice(extent * inner, first * inner),
                        destination: slice(stride * inner, 0),
                    }]
                })
                .collect();
            (layout, outer * stride * inner, fragments)
        }
    };
    let _ = layout;
    let host_transfer = Some(HostTransfer {
        tensor_index: index + 1,
        fragments_by_chip,
    });
    Ok((
        TensorPort {
            binding: TaskTensorBinding {
                tensor_index: index,
                block_index: index / 2,
                offset: 0,
                size_in_bytes: size,
            },
            name: text(value, "name")?.into(),
            element_type,
            dimensions: axes.iter().map(|axis| axis.size).collect(),
            host_transfer,
        },
        Block::dram(size, vec![]),
    ))
}

/// The nonzero exchange tag of stage `ordinal`: the placement tag's leading
/// hexadecimal digits mixed with the ordinal, distinct per compile.
fn exchange_tag(tag: &str, ordinal: usize) -> u32 {
    let digits = tag
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(8)
        .collect::<String>();
    let prefix = u32::from_str_radix(&digits, 16).unwrap_or(0);
    (prefix ^ (ordinal as u32 + 1).rotate_left(16)).max(1)
}

impl DeviceLowering for DescriptorLowering {
    fn roots(&self) -> Result<BTreeSet<u32>, String> {
        self.stages()?
            .iter()
            .map(|stage| {
                stage
                    .get("entry")
                    .and_then(|entry| entry.get("record"))
                    .and_then(Value::as_u64)
                    .and_then(|record| u32::try_from(record).ok())
                    .ok_or_else(|| {
                        String::from("deployment stage entry requires a record")
                    })
            })
            .collect()
    }

    fn lower(
        &self,
        input: SourceCompilation<'_>,
    ) -> Result<LoweredModel, String> {
        let stages = self.stages()?;
        let stage_placement = input
            .placement
            .ok_or("deployment requires a stage placement")?;
        let variants = stages
            .iter()
            .enumerate()
            .map(|(ordinal, stage)| {
                Ok(StageVariant {
                    role: text(stage, "role")?.into(),
                    bucket: stage
                        .get("bucket")
                        .cloned()
                        .ok_or("deployment stage bucket")?,
                    name: format!("stage-{ordinal:05}"),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        // Each native stage enters the callee record its entry names.
        let entries = stages
            .iter()
            .map(|stage| {
                input
                    .source
                    .entry(
                        stage
                            .get("entry")
                            .ok_or("deployment stage requires entry")?,
                    )
                    .map(Some)
            })
            .collect::<Result<Vec<_>, String>>()?;
        // Operator rows answer through the routine of their kind; the
        // baseline holds a trap in place of every record they carry, so no
        // portable body sizes the stage.
        let operator_entries = crate::compiler::lower::rngd::rows::entries(
            input.image,
            input.image.program().records(),
        );
        let trap = crate::compiler::lower::rngd::rows::trap();
        let operator_traps = operator_entries
            .iter()
            .map(|entry| Aarch64Replacement {
                record: entry.record,
                text: &trap,
                alignment: 4,
                native_stack_bytes: Some(0),
            })
            .collect::<Vec<_>>();
        let callables = entries
            .iter()
            .flatten()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|record| {
                // Every record outside the root's source closure holds a trap
                // as well (the allocator entries among them): the stage's
                // control reaches none of them, so none of their bodies links
                // into the callable or asks for a target service.
                let reachable = input
                    .source
                    .roots()
                    .iter()
                    .find(|root| root.root_record == record)
                    .map(|root| {
                        root.reachable_records
                            .iter()
                            .copied()
                            .collect::<BTreeSet<_>>()
                    })
                    .unwrap_or_default();
                let trapped = operator_traps
                    .iter()
                    .map(|replacement| replacement.record)
                    .collect::<BTreeSet<_>>();
                let mut traps = operator_traps.clone();
                traps.extend(
                    input
                        .image
                        .program()
                        .records()
                        .filter(|other| {
                            *other != record
                                && !reachable.contains(other)
                                && !trapped.contains(other)
                        })
                        .map(|other| Aarch64Replacement {
                            record: other,
                            text: &trap,
                            alignment: 4,
                            native_stack_bytes: Some(0),
                        }),
                );
                Ok(NativeCallable {
                    root_record: record,
                    image: raw::aarch64_with_replacements(
                        input.polyasm_bytes,
                        record,
                        &traps,
                        raw::Aarch64GuestStack::Caller,
                    )
                    .map_err(|error| {
                        format!("device callable {record} emission: {error:?}")
                    })?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        // Matrix-vector sums keep the source's sequential FP32 order on the
        // core's vector unit (a single-row RMS dot product, for one).
        let matrix_functions = find_matrix_vectors(input.image);
        let device_matrix = self
            .deployment
            .get("matrix_vectors")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let core_bodies = self
            .deployment
            .get("core_elementwise")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        // SiLU, the BF16 product and the FP32 + BF16 sum over HBM arrays stream
        // through the slice vector units of the PE group.
        let stream_bodies = self
            .deployment
            .get("stream_elementwise")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        // The long-K stationary shape gives wrong logits on hardware; wider K
        // runs as split-K wide FP32 parts (bit 3). Layout `stationary_forms`
        // bit 2 selects the long shape.
        let stationary_matmul = self
            .deployment
            .get("stationary_forms")
            .and_then(Value::as_u64)
            .unwrap_or(11) as u8;
        let stream_pes = self
            .deployment
            .get("stream_pes")
            .and_then(Value::as_u64)
            .unwrap_or(4) as usize;
        // Layout `one_row_k_groups: false` leaves the K-group text out of
        // one-row matrix bodies (`MatmulPlan::one_row_groups`).
        let one_row_groups = self
            .deployment
            .get("one_row_k_groups")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let matmul_functions = native_matmul::find_leaves(input.image);
        // Single-value functions stay on the core: one scalar result costs a
        // few core instructions against a device round trip of microseconds.
        let scalar_bodies = self
            .deployment
            .get("scalar_bodies")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let unary_functions = find_unary_functions(input.image)
            .into_iter()
            .filter(|_| scalar_bodies)
            .collect::<Vec<_>>();
        let array_functions = find_array_functions(input.image);
        let mut reduction_functions = find_reduction_functions(input.image);
        // Ordered BF16 square sums keep one live lane per packet, so the
        // vector unit adds nothing to the core's sequential FP32 loop; those
        // reductions and their expression composites stay on the core.
        let square_sums = self
            .deployment
            .get("square_sums")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if square_sums {
            reduction_functions.extend(
                crate::compiler::native_codegen::find_square_sum_functions(
                    input.image,
                ),
            );
        }
        let mut binary_functions = find_binary_functions(input.image);
        binary_functions.extend(find_silu_functions(input.image));
        let scalar_array_functions = find_scalar_array_functions(input.image);
        let scalar_expression_functions =
            find_scalar_expression_functions(input.image)
                .into_iter()
                .filter(|function| match &function.expression.prologue {
                    Some(prologue) => !prologue.square_bf16 || square_sums,
                    None => scalar_bodies,
                })
                .collect::<Vec<_>>();
        let pairwise_functions = find_pairwise_functions(input.image);
        let argmax_functions = find_argmax_functions(input.image);
        let scalar_comparison_functions =
            find_scalar_comparison_functions(input.image)
                .into_iter()
                .filter(|_| scalar_bodies)
                .collect::<Vec<_>>();
        let array_comparison_functions =
            find_array_comparison_functions(input.image);
        let native_stack_bytes = self
            .deployment
            .get("native_stack_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(1024 * 1024);
        // Layout `profile`: true times the stage, its bodies, bulk copies,
        // matrix phases and memory probes; "stages" times the stage alone;
        // "kinds" times the stage and, on cluster 0, each program's steps.
        let profile_kinds =
            self.deployment.get("profile").and_then(Value::as_str)
                == Some("kinds");
        let profile_stages = profile_kinds
            || self.deployment.get("profile").and_then(Value::as_str)
                == Some("stages");
        let profile = self
            .deployment
            .get("profile")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        crate::compiler::telemetry::enable(profile);
        let subdivided = self
            .deployment
            .get("subdivided_widths")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        // Every stage spans the PE clusters of its chip: the deployment's
        // count, else the clusters the installed target names.
        let deployment_clusters = self
            .deployment
            .get("clusters_per_chip")
            .and_then(Value::as_u64)
            .or_else(|| {
                crate::compiler::target::current()
                    .groups
                    .first()
                    .map(|group| u64::from(group.count.max(1)))
            })
            .unwrap_or(2);
        // PEs per chip cluster; the loader's tensor-parallel size counts the
        // PEs of every chip the deployment spans.
        let cluster_pes = self
            .deployment
            .get("cluster_pes")
            .and_then(Value::as_u64)
            .unwrap_or(CLUSTER_PES);
        let parallel_pes = u64::from(stage_placement.pes);
        // Exchange areas of the multi-chip stages, disjoint in the shared
        // block that every stage of a chip shares.
        let mut exchange_end = 0_u64;
        let mut result = Vec::with_capacity(stages.len());
        let mut bindings = Vec::new();
        // Profile pairs go to the stages of the most traced work first.
        let mut by_work = (0..stages.len()).collect::<Vec<_>>();
        by_work.sort_by_key(|&ordinal| {
            std::cmp::Reverse(
                stages[ordinal]
                    .get("steps")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            )
        });
        let profile_rank = by_work
            .iter()
            .enumerate()
            .map(|(rank, &ordinal)| (ordinal, rank as u64))
            .collect::<BTreeMap<_, _>>();
        for (ordinal, (stage, variant)) in
            stages.iter().zip(&variants).enumerate()
        {
            let record = entries[ordinal].ok_or("native stage entry")?;
            let rank = profile_rank
                .get(&ordinal)
                .copied()
                .unwrap_or(ordinal as u64);
            let stage_base = (profile || profile_stages)
                .then_some(PROFILE_BASE + PROFILE_STRIDE * rank)
                .filter(|base| base + PROFILE_STRIDE <= PROFILE_END);
            let profile_base = profile
                .then_some(PROFILE_BASE + PROFILE_STRIDE * rank)
                .filter(|base| base + PROFILE_STRIDE <= PROFILE_END);
            if let Some(base) = stage_base {
                ::wasm_direct_core::tracing::info!(
                    "{}: profile slot {:#x} stage",
                    variant.name,
                    base - PROFILE_BASE
                );
            }
            let baseline = callables
                .iter()
                .find(|callable| callable.root_record == record)
                .ok_or("native stage callable")?;
            let entry = Some(::polyasm_format::ir::Program::record_name(
                input.image,
                record,
            ))
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("record {record}"));
            let entry = entry.as_str();
            // Layout `schedule_clusters`: every stage of the deployment spans
            // that many PE clusters of its chip, and a command schedule deals
            // its steps over them (`lower::rngd::clusters`).
            let schedule_clusters = self
                .deployment
                .get("schedule_clusters")
                .and_then(Value::as_u64);
            let clusters = schedule_clusters
                .or_else(|| {
                    stage.get("clusters_per_chip").and_then(Value::as_u64)
                })
                .unwrap_or(deployment_clusters)
                as u32;
            // Chips: the tensor-parallel PEs over the PEs of one chip's
            // clusters; a group within one chip spans one chip.
            let chip_pes = u64::from(clusters) * cluster_pes;
            let chips = parallel_pes.div_ceil(chip_pes).max(1);
            if chips > 1 && parallel_pes % chip_pes != 0 {
                return Err(format!(
                    "{}: {parallel_pes} tensor-parallel PEs leave a partial chip of \
                    {clusters} clusters × {cluster_pes} PEs",
                    variant.name
                ));
            }
            ::wasm_direct_core::tracing::info!(
                "{}: {} {} entry {entry} (record {record}) chips {chips}",
                variant.name,
                variant.role,
                stage.get("bucket").unwrap_or(&Value::Null)
            );
            let input_values = array(stage, "inputs")?;
            let output_values = array(stage, "outputs")?;
            let argument_values = array(stage, "arguments")?;
            let invocation_offset =
                baseline.image.linear_memory_bytes.next_multiple_of(256);
            let scratch_offset = (invocation_offset
                + argument_values.len() as u64 * 8)
                .next_multiple_of(256);
            let scratch_bytes = stage
                .get("scratch_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let matrix_offset =
                (scratch_offset + scratch_bytes).next_multiple_of(256);
            let mut read_only = Vec::new();
            for (word, argument) in argument_values.iter().enumerate() {
                let Some(index) = argument.get("input").and_then(Value::as_u64)
                else {
                    continue;
                };
                let value = input_values
                    .get(index as usize)
                    .ok_or("argument input index")?;
                if value
                    .get("mutable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || value
                        .get("host_updated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    || value.get("dtype").and_then(Value::as_str)
                        != Some("Bfloat16")
                {
                    continue;
                }
                let elements = array(value, "shape")?
                    .iter()
                    .try_fold(1_u64, |size, extent| {
                        integer(extent).map(|extent| size * extent)
                    })?;
                let offset = argument
                    .get("offset")
                    .map(integer)
                    .transpose()?
                    .unwrap_or(0);
                // A word past the port's observed bytes names no read-only
                // span: the port holds the bytes the bucket's calls moved.
                let Some(bytes) = (elements * 2).checked_sub(offset) else {
                    continue;
                };
                read_only.push(native_matrix::ReadOnlyInput {
                    invocation_word: invocation_offset + word as u64 * 8,
                    bytes,
                });
            }
            // Role `port_widths: false` keeps the listed inner widths
            // alone; the port shapes' trailing extents join them otherwise.
            let port_widths = stage
                .get("port_widths")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let widths = input_values
                .iter()
                .chain(output_values)
                .filter(|_| port_widths)
                .filter_map(|value| {
                    value.get("shape").and_then(Value::as_array)
                })
                .filter(|shape| shape.len() >= 2)
                .filter_map(|shape| shape.last().and_then(Value::as_u64))
                .chain(
                    stage
                        .get("inner_widths")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_u64),
                )
                .filter(|&width| NativeGroupedBf16Gemv::new(width).is_ok())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            let closure = input
                .source
                .roots()
                .iter()
                .find(|root| root.root_record == baseline.root_record)
                .ok_or("source callable closure")?;
            // Layout `subdivided_widths: false` keeps the port and listed
            // inner widths without their power-of-two subdivisions.
            let widths = if subdivided {
                subdivided_widths(
                    input.image,
                    &widths,
                    &closure.reachable_records,
                )
            } else {
                widths
            }
            .into_iter()
            .filter(|&width| NativeGroupedBf16Gemv::new(width).is_ok())
            .collect::<Vec<_>>();
            ::wasm_direct_core::tracing::info!(
                "{}: inner widths {widths:?}",
                variant.name
            );
            let matrix_tasks = matrix_functions
                .iter()
                .filter(|function| {
                    closure.reachable_records.contains(&function.record)
                })
                .filter(|_| device_matrix || core_bodies)
                .map(|function| {
                    Ok((
                        function.record,
                        if device_matrix {
                            native_matrix::emit_callable_output(
                                function.arguments,
                                &widths,
                                matrix_offset,
                                &read_only,
                                function.output,
                            )?
                        } else {
                            crate::compiler::native_core::emit_matrix_vector(
                                function.arguments,
                                function.output,
                            )?
                        },
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let matrix_bytes = if matrix_tasks.is_empty() || !device_matrix {
                0
            } else {
                native_matrix::workspace_bytes(&widths)?
            };
            if !matrix_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} matrix-vector bodies",
                    variant.name,
                    matrix_tasks.len()
                );
            }
            let matmul_offset =
                (matrix_offset + matrix_bytes).next_multiple_of(256);
            let matmul_plan = native_matmul::MatmulPlan {
                phases: profile.then_some(PROFILE_PHASES),
                stationary: stationary_matmul,
                // A tokenwise stage's calls carry at most its T rows.
                max_rows: stage
                    .get("bucket")
                    .and_then(|bucket| bucket.get("tokenwise"))
                    .and_then(|tokenwise| tokenwise.get("input_size"))
                    .and_then(Value::as_u64),
                one_row_groups,
                ..native_matmul::MatmulPlan::default()
            };
            // Leaves with one argument layout share one body: each record's
            // text sets X9 to its output element and branches to the body.
            let reachable_matmuls = matmul_functions
                .iter()
                .filter(|function| {
                    closure.reachable_records.contains(&function.record)
                })
                .collect::<Vec<_>>();
            let mut matmul_shared: Vec<(Vec<u32>, NativeDeviceTask)> =
                Vec::new();
            let mut matmul_tasks = Vec::new();
            // Every matrix leaf enters one body through its own entry text,
            // which passes its argument slots and output element in registers.
            for function in &reachable_matmuls {
                let thunk = native_matmul::shared_entry(
                    function.arguments,
                    function.output,
                );
                match matmul_shared.first_mut() {
                    Some((records, _)) => records.push(function.record),
                    None => matmul_shared.push((
                        vec![function.record],
                        native_matmul::emit_callable_shared(
                            &widths,
                            matmul_plan,
                        )?,
                    )),
                }
                matmul_tasks.push((
                    function.record,
                    NativeDeviceTask {
                        bytes: thunk,
                        required_load_alignment: 4,
                    },
                ));
            }
            for (records, body) in &matmul_shared {
                ::wasm_direct_core::tracing::info!(
                    "{}: shared matrix body {} bytes for records {records:?}",
                    variant.name,
                    body.bytes.len()
                );
            }
            let matmul_bytes = if matmul_tasks.is_empty() {
                0
            } else {
                native_matmul::workspace_bytes(&widths)?
            };
            if !matmul_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/DPE batched matrix bodies",
                    variant.name,
                    matmul_tasks.len()
                );
            }
            let unary_offset =
                (matmul_offset + matmul_bytes).next_multiple_of(256);
            let unary_tasks = unary_functions
                .iter()
                .filter(|function| {
                    closure.reachable_records.contains(&function.record)
                })
                .map(|function| {
                    Ok((
                        function.record,
                        native_vector::emit_callable(
                            function.operation,
                            function.arguments,
                            unary_offset,
                        )?,
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let unary_bytes = if unary_tasks.is_empty() {
                0
            } else {
                native_vector::WORKSPACE_BYTES
            };
            if !unary_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/vector unary bodies",
                    variant.name,
                    unary_tasks.len()
                );
            }
            let array_offset =
                (unary_offset + unary_bytes).next_multiple_of(256);
            let array_tasks = array_functions
                .iter()
                .filter(|function| {
                    closure.reachable_records.contains(&function.record)
                })
                .map(|function| {
                    Ok((
                        function.record,
                        native_vector::emit_vector_callable(
                            function.operation,
                            function.arguments,
                            array_offset,
                        )?,
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let array_bytes = if array_tasks.is_empty() {
                0
            } else {
                native_vector::VECTOR_WORKSPACE_BYTES
            };
            if !array_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/vector array bodies",
                    variant.name,
                    array_tasks.len()
                );
            }
            let binary_offset =
                (array_offset + array_bytes).next_multiple_of(256);
            // Products and sums the core's vector unit rounds exactly as the
            // source does run there; the device keeps the remaining forms.
            let core_binary = |operation,
                               format,
                               same: bool|
             -> Option<
                crate::compiler::native_core::Elementwise,
            > {
                use crate::compiler::native_core::Elementwise;
                use native_binary::{BinaryFormat, BinaryOperation};
                if !core_bodies {
                    return None;
                }
                match (operation, format) {
                    (BinaryOperation::SigmoidMul, BinaryFormat::F32ToBf16)
                        if same =>
                    {
                        Some(Elementwise::SiluF32ToBf16)
                    }
                    (BinaryOperation::Mul, BinaryFormat::Bf16) => {
                        Some(Elementwise::MulBf16)
                    }
                    (BinaryOperation::Mul, BinaryFormat::F32ToBf16) => {
                        Some(Elementwise::MulF32ToBf16)
                    }
                    (BinaryOperation::Add, BinaryFormat::F32Bf16ToBf16) => {
                        Some(Elementwise::AddF32Bf16ToBf16)
                    }
                    (BinaryOperation::Add, BinaryFormat::Bf16) => {
                        Some(Elementwise::AddBf16)
                    }
                    (
                        BinaryOperation::SigmoidMul,
                        BinaryFormat::SiluRoundedF32ToBf16,
                    ) => Some(Elementwise::SiluProductRoundedF32),
                    (
                        BinaryOperation::SigmoidMul,
                        BinaryFormat::SiluBf16ToBf16,
                    ) => Some(Elementwise::SiluProductBf16),
                    _ => None,
                }
            };
            // Streamed leaves enter one shared engine through their entry
            // text; the engine holds each stream's Main images and core body.
            let mut streams: Vec<crate::compiler::native_stream::Stream> =
                Vec::new();
            let mut stream_records = Vec::new();
            let binary_tasks = binary_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    match core_binary(function.operation, function.format,
                        function.arguments.lhs == function.arguments.rhs) {
                        Some(operation) if stream_bodies
                            && crate::compiler::native_stream::Stream::for_elementwise(operation).is_some() => {
                            let stream = crate::compiler::native_stream::Stream::for_elementwise(operation)
                                .ok_or("stream operation")?;
                            let index = match streams.iter().position(|&known| known == stream) {
                                Some(index) => index,
                                None => { streams.push(stream); streams.len() - 1 }
                            };
                            stream_records.push(function.record);
                            NativeDeviceTask { bytes: crate::compiler::native_stream::shared_entry(index as u32,
                                stream, crate::compiler::native_stream::StreamArguments {
                                    inputs: [Some(function.arguments.lhs), Some(function.arguments.rhs)],
                                    output: function.arguments.output,
                                    length: function.arguments.length })?,
                                required_load_alignment: 4 }
                        }
                        Some(operation) => crate::compiler::native_core::emit_elementwise(operation,
                            crate::compiler::native_core::ElementwiseArguments {
                                left: function.arguments.lhs,
                                right: (operation != crate::compiler::native_core::Elementwise::SiluF32ToBf16)
                                    .then_some(function.arguments.rhs),
                                output: function.arguments.output,
                                length: function.arguments.length, scalar: 256,
                            })?,
                        None => native_binary::emit_callable_format(function.operation,
                            function.arguments, binary_offset, function.format)?,
                    })))
                .collect::<Result<Vec<_>, String>>()?;
            let binary_bytes = if binary_tasks.is_empty() {
                0
            } else {
                native_binary::WORKSPACE_BYTES
            };
            if !binary_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/vector binary bodies",
                    variant.name,
                    binary_tasks.len()
                );
            }
            let scalar_array_offset =
                (binary_offset + binary_bytes).next_multiple_of(256);
            let scalar_array_tasks = scalar_array_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    if let Some(operation) = (core_bodies
                        && function.operation == native_binary::BinaryOperation::Mul)
                        .then_some(function.format).and_then(|format| match format {
                            native_binary::BinaryFormat::F32 =>
                                Some(crate::compiler::native_core::Elementwise::ScaleF32),
                            native_binary::BinaryFormat::Bf16 =>
                                Some(crate::compiler::native_core::Elementwise::ScaleBf16),
                            _ => None,
                        }) {
                        crate::compiler::native_core::emit_elementwise(operation,
                            crate::compiler::native_core::ElementwiseArguments {
                                left: function.arguments.input, right: None,
                                output: function.arguments.output,
                                length: function.arguments.length,
                                scalar: function.arguments.scalar_float,
                            })?
                    } else {
                        native_binary::emit_scalar_callable_operation(function.operation,
                            function.arguments, scalar_array_offset, function.format)?
                    })))
                .collect::<Result<Vec<_>, String>>()?;
            let scalar_array_bytes = if scalar_array_tasks.is_empty() {
                0
            } else {
                native_binary::WORKSPACE_BYTES
            };
            if !scalar_array_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/vector scalar-array bodies",
                    variant.name,
                    scalar_array_tasks.len()
                );
            }
            let reduction_offset = (scalar_array_offset + scalar_array_bytes)
                .next_multiple_of(256);
            let reduction_tasks = reduction_functions
                .iter()
                .filter(|function| {
                    closure.reachable_records.contains(&function.record)
                })
                .map(|function| {
                    Ok((
                        function.record,
                        if function.square_bf16 {
                            native_reduce::emit_bf16_square_callable(
                                function.arguments,
                                reduction_offset,
                            )?
                        } else {
                            native_reduce::emit_callable(
                                function.operation,
                                function.arguments,
                                reduction_offset,
                            )?
                        },
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let reduction_bytes = if reduction_tasks.is_empty() {
                0
            } else {
                native_reduce::WORKSPACE_BYTES
            };
            if !reduction_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/vector reduction bodies",
                    variant.name,
                    reduction_tasks.len()
                );
            }
            let expression_offset =
                (reduction_offset + reduction_bytes).next_multiple_of(256);
            let expression_functions = scalar_expression_functions
                .iter()
                .filter(|function| {
                    closure.reachable_records.contains(&function.record)
                })
                .collect::<Vec<_>>();
            let expression_tasks = expression_functions
                .iter()
                .map(|function| {
                    Ok((
                        function.record,
                        native_scalar::emit_callable(
                            &function.expression,
                            expression_offset,
                        )?,
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let expression_bytes = expression_functions
                .iter()
                .map(|function| {
                    native_scalar::workspace_bytes(&function.expression)
                })
                .collect::<Result<Vec<_>, String>>()?
                .into_iter()
                .max()
                .unwrap_or(0);
            if !expression_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/vector scalar expressions",
                    variant.name,
                    expression_tasks.len()
                );
            }
            let pairwise_offset =
                (expression_offset + expression_bytes).next_multiple_of(256);
            let pairwise_tasks = pairwise_functions
                .iter()
                .filter(|function| {
                    closure.reachable_records.contains(&function.record)
                })
                .map(|function| {
                    Ok((
                        function.record,
                        if core_bodies {
                            crate::compiler::native_core::emit_pairwise(
                                crate::compiler::native_core::PairArguments {
                                    input: function.arguments.input,
                                    coefficients: function
                                        .arguments
                                        .coefficients,
                                    output: function.arguments.output,
                                    pairs: function.arguments.pairs,
                                    groups: function.arguments.groups,
                                },
                            )?
                        } else {
                            native_pairwise::emit_callable(
                                function.arguments,
                                pairwise_offset,
                            )?
                        },
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let pairwise_bytes = if pairwise_tasks.is_empty() {
                0
            } else {
                native_pairwise::WORKSPACE_BYTES
            };
            if !pairwise_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/vector pair transforms",
                    variant.name,
                    pairwise_tasks.len()
                );
            }
            let argmax_offset =
                (pairwise_offset + pairwise_bytes).next_multiple_of(256);
            let argmax_tasks = argmax_functions
                .iter()
                .filter(|function| {
                    closure.reachable_records.contains(&function.record)
                })
                .map(|function| {
                    Ok((
                        function.record,
                        native_argmax::emit_callable(
                            function.arguments,
                            argmax_offset,
                        )?,
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let argmax_bytes = if argmax_tasks.is_empty() {
                0
            } else {
                native_argmax::WORKSPACE_BYTES
            };
            if !argmax_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/vector argmax bodies",
                    variant.name,
                    argmax_tasks.len()
                );
            }
            let scalar_comparison_offset =
                (argmax_offset + argmax_bytes).next_multiple_of(256);
            let scalar_comparison_tasks = scalar_comparison_functions
                .iter()
                .filter(|function| {
                    closure.reachable_records.contains(&function.record)
                })
                .map(|function| {
                    Ok((
                        function.record,
                        native_compare::emit_scalar_callable(
                            function.arguments,
                            scalar_comparison_offset,
                        )?,
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let scalar_comparison_bytes = if scalar_comparison_tasks.is_empty()
            {
                0
            } else {
                native_compare::WORKSPACE_BYTES
            };
            if !scalar_comparison_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/vector scalar comparisons",
                    variant.name,
                    scalar_comparison_tasks.len()
                );
            }
            let array_comparison_offset = (scalar_comparison_offset
                + scalar_comparison_bytes)
                .next_multiple_of(256);
            let array_comparison_tasks = array_comparison_functions
                .iter()
                .filter(|function| {
                    closure.reachable_records.contains(&function.record)
                })
                .map(|function| {
                    Ok((
                        function.record,
                        native_compare::emit_array_callable(
                            function.arguments,
                            array_comparison_offset,
                        )?,
                    ))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let array_comparison_bytes = if array_comparison_tasks.is_empty() {
                0
            } else {
                native_compare::ARRAY_WORKSPACE_BYTES
            };
            if !array_comparison_tasks.is_empty() {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} Tensor/vector array comparisons",
                    variant.name,
                    array_comparison_tasks.len()
                );
            }
            let mut leaf_offset = (array_comparison_offset
                + array_comparison_bytes)
                .next_multiple_of(256);
            let enabled = |lowering: &dyn LeafLowering| {
                lowering
                    .stage_key()
                    .is_none_or(|key| stage.get(key).is_some())
            };
            // A stage over several chips keeps its placement words in linear
            // memory and its exchange area in the shared block.
            let placement = if chips > 1 {
                let words = leaf_offset;
                leaf_offset += PLACEMENT_BYTES;
                let mut area_bytes = 0;
                for lowering in self
                    .leaf_lowerings
                    .iter()
                    .filter(|lowering| enabled(lowering.as_ref()))
                {
                    area_bytes += lowering
                        .exchange_bytes(stage, chips as u32)
                        .map_err(|error| {
                            format!(
                                "{} {}: {error}",
                                variant.name,
                                lowering.name()
                            )
                        })?
                        .next_multiple_of(256);
                }
                let area = exchange_end;
                exchange_end += area_bytes;
                if area_bytes > 0 {
                    ::wasm_direct_core::tracing::info!(
                        "{}: exchange area {area:#x}..{exchange_end:#x}",
                        variant.name
                    );
                }
                Some((
                    ChipPlacement {
                        chips: chips as u32,
                        words,
                        area,
                        tag: exchange_tag(&stage_placement.tag, ordinal),
                    },
                    area_bytes,
                ))
            } else {
                None
            };
            let mut leaf_bodies = Vec::new();
            let mut worker = None;
            for lowering in self
                .leaf_lowerings
                .iter()
                .filter(|lowering| enabled(lowering.as_ref()))
            {
                let context = LeafContext {
                    image: input.image,
                    closure: &closure.reachable_records,
                    stage,
                    workspace_offset: leaf_offset,
                };
                let lowered = lowering.lower(&context).map_err(|error| {
                    format!("{} {}: {error}", variant.name, lowering.name())
                })?;
                if clusters > 1
                    && let Some(body) =
                        lowering.worker(&context).map_err(|error| {
                            format!(
                                "{} {}: {error}",
                                variant.name,
                                lowering.name()
                            )
                        })?
                {
                    if worker.is_some() {
                        return Err(format!(
                            "{}: two cluster worker bodies",
                            variant.name
                        ));
                    }
                    ::wasm_direct_core::tracing::info!(
                        "{}: cluster worker {} bytes, native stack {}",
                        variant.name,
                        body.task.bytes.len(),
                        body.native_stack_bytes
                    );
                    worker = Some(body);
                }
                if !lowered.bodies.is_empty() {
                    ::wasm_direct_core::tracing::info!(
                        "{}: {} {} bodies",
                        variant.name,
                        lowered.bodies.len(),
                        lowering.name()
                    );
                }
                leaf_offset = (leaf_offset + lowered.workspace_bytes)
                    .next_multiple_of(256);
                leaf_bodies.extend(lowered.bodies);
            }
            // Argument structures the callee reads fields of take one image
            // each in linear memory; the entry builds them from the field
            // words.
            // Operator rows of the closure: one routine per row kind over the
            // programs the traced descriptors take and the stage's widths.
            // A stage that replays its call's rows (layout `replay_rows`,
            // on by default) enters the routines of the row kinds its
            // planned events name, and a Fill routine where it clears
            // allocations; layout `replay_folds` (on by default) folds
            // conversions and constant products into their readers.
            let planned = match stage.get("replay").filter(|_| {
                self.deployment
                    .get("replay_rows")
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
            }) {
                Some(_) => Some(
                    crate::compiler::lower::rngd::replay::plan(
                        stage,
                        self.deployment
                            .get("replay_folds")
                            .and_then(Value::as_bool)
                            .unwrap_or(true),
                    )
                    .map_err(|error| {
                        format!("{} replay: {error}", variant.name)
                    })?,
                ),
                None => None,
            };
            // A replayed stage whose every row a unit program takes runs as
            // one static TUC command schedule (`rows::compile`, layout
            // `replay_schedule`, on by default): the PE core resolves the
            // run-time fields, submits the batches and waits.
            // The plans in `replay::plans` order (attention chains as
            // `Attend` rows first, then the traced matrix rows and the
            // matrix-body rewrites): the first plan whose every row compiles
            // and whose text lowers serves.
            let fused = u8::try_from(cluster_pes.clamp(1, 4)).unwrap_or(1);
            let mut schedule_plan = None;
            if planned.is_some()
                && self
                    .deployment
                    .get("replay_schedule")
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
            {
                let folds = self
                    .deployment
                    .get("replay_folds")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let candidates =
                    crate::compiler::lower::rngd::replay::plans(stage, folds)
                        .map_err(|error| {
                        format!("{} replay: {error}", variant.name)
                    })?;
                for (label, candidate) in candidates {
                    let mut probe = candidate.clone();
                    match probe.schedule(0).map_err(|error| (usize::MAX, error))
                        .and_then(|scheduled| crate::compiler::lower::rngd::rows::compile(&scheduled.steps, fused)
                            .and_then(|compiled| compiled.lower_synced(
                                &crate::compiler::lower::rngd::rows::Layout {
                                    words: argument_values.len(),
                                    offset: scheduled.end,
                                    profile: None,
                                    by_kind: false,
                                },
                                None,
                            ).map_err(|error| (usize::MAX, error)))
                            .map(|_| scheduled))
                    {
                        // A plan of stores alone is the guest's bookkeeping.
                        Ok(scheduled) if !scheduled.steps.iter()
                            .any(|step| matches!(step, crate::compiler::lower::rngd::rows::Step::Row(_))) => break,
                        Ok(_) => { schedule_plan = Some(candidate); break; }
                        Err((step, reason)) => {
                            ::wasm_direct_core::tracing::info!("{}: the {label} plan compiles up to step {step}: {reason}",
                                variant.name);
                        }
                    }
                }
            }
            let schedulable = schedule_plan.is_some();
            // A stage serves on the device as its command schedule alone
            // (layout `schedule_only`, on by default): every other stage
            // keeps its CPU body.
            if !schedulable
                && self
                    .deployment
                    .get("schedule_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
            {
                return Err(format!(
                    "{}: the stage has no command schedule: {}",
                    variant.name,
                    if planned.is_some() {
                        "a row no unit program takes"
                    } else {
                        stage
                            .get("replay_reason")
                            .and_then(Value::as_str)
                            .unwrap_or("its call replays no rows")
                    }
                ));
            }
            // Operator rows of a stage that runs its own code execute the
            // records they carry; a record that leaves the device answers
            // TRAPPED and the call runs on the CPU.
            let routines: Vec<raw::Aarch64Operator<'_>> = Vec::new();
            let operator_routines = routines.clone();
            let kept_records = BTreeSet::<u32>::new();
            let (arguments_entry, images_end) =
                arguments_entry(stage, argument_values, leaf_offset)
                    .map_err(|error| format!("{}: {error}", variant.name))?;
            ::wasm_direct_core::tracing::info!(
                "{}: argument entry: structures {:?}, fields {:?}, registers {:?}",
                variant.name,
                arguments_entry.structs,
                arguments_entry.fields,
                arguments_entry.registers
            );
            // The command schedule: the arena and the rewrites' constants
            // from the images' end, the scratch span and the programs'
            // constants past them.
            let schedule = if let Some(planned) = &schedule_plan {
                let mut planned = planned.clone();
                let scheduled =
                    planned.schedule(images_end).map_err(|error| {
                        format!("{} schedule: {error}", variant.name)
                    })?;
                // One schedule per cluster: the steps `clusters::split` deals,
                // each cluster's scratch, constants and area past the one
                // before, the meeting words ahead of them all.
                let lists = crate::compiler::lower::rngd::clusters::split(
                    &scheduled.steps,
                    clusters as usize,
                    fused,
                );
                let sync_at = scheduled.end.next_multiple_of(256);
                let mut offset = if clusters > 1 {
                    sync_at + 256
                } else {
                    scheduled.end
                };
                let mut texts = Vec::with_capacity(lists.len());
                for (cluster, steps) in lists.iter().enumerate() {
                    // The bytes the other clusters' steps read and write, by
                    // barrier epoch: they keep what they read written.
                    let others = crate::compiler::lower::rngd::rows::Others::of(
                        &lists, cluster,
                    );
                    let compiled =
                        crate::compiler::lower::rngd::rows::compile_kept(
                            steps, fused, &others,
                        )
                        .map_err(|(step, error)| {
                            format!(
                                "{} schedule step {step}: {error}",
                                variant.name
                            )
                        })?;
                    let pairs = (PROFILE_STRIDE / 16 - 2) as usize;
                    let profile = profile_base
                        .or(stage_base.filter(|_| profile_kinds))
                        .filter(|_| cluster == 0)
                        .map(|base| (base, pairs));
                    let sync = (clusters > 1).then_some(
                        crate::compiler::lower::rngd::rows::Sync {
                            at: sync_at,
                            cluster: cluster as u8,
                            clusters: clusters as u8,
                        },
                    );
                    let text = compiled
                        .lower_synced(
                            &crate::compiler::lower::rngd::rows::Layout {
                                words: argument_values.len(),
                                offset,
                                profile,
                                by_kind: profile_kinds,
                            },
                            sync,
                        )
                        .map_err(|error| {
                            format!("{} schedule: {error}", variant.name)
                        })?;
                    let kinds = compiled.kinds();
                    if let Some((base, pairs)) =
                        profile.filter(|_| profile_kinds)
                    {
                        for (pair, kind) in kinds.iter().enumerate() {
                            ::wasm_direct_core::tracing::info!(
                                "{}: profile slot {:#x} kind {kind}",
                                variant.name,
                                base + 16 * (1 + pair.min(pairs - 1) as u64)
                                    - PROFILE_BASE
                            );
                        }
                    }
                    for (step, (program, form, _)) in
                        compiled.steps.iter().enumerate()
                    {
                        let pair = profile.map(|(base, pairs)| {
                            let pair = if profile_kinds {
                                let kind = compiled.kind(step);
                                kinds
                                    .iter()
                                    .position(|held| *held == kind)
                                    .unwrap_or(0)
                                    .min(pairs - 1)
                            } else {
                                step * pairs / compiled.steps.len().max(1)
                            };
                            base + 16 * (1 + pair as u64) - PROFILE_BASE
                        });
                        ::wasm_direct_core::tracing::info!(
                            "{}: schedule cluster {cluster} step {step} {program}{} {form}",
                            variant.name,
                            pair.map_or_else(String::new, |pair| format!(
                                " (profile slot {pair:#x})"
                            ))
                        );
                    }
                    ::wasm_direct_core::tracing::info!(
                        "{}: command schedule of cluster {cluster} of {clusters}: {} steps ({} scatters at entry \
                        indices, {} reductions narrowed): {} batches, {} commands, {} cells, {} run-time fields, \
                        text {} bytes, linear {:#x}..{:#x}",
                        variant.name,
                        compiled.steps.len(),
                        scheduled.indexed,
                        scheduled.narrowed,
                        text.counts.0,
                        text.counts.1,
                        text.counts.2,
                        text.counts.3,
                        text.text.len(),
                        offset,
                        text.end
                    );
                    offset = text.end;
                    texts.push(text);
                }
                Some((scheduled, texts, sync_at))
            } else {
                None
            };
            // Allocator entry points of the closure hand out the stage's
            // fresh ports and a per-call arena.
            let allocations = if schedule.is_some() {
                None
            } else {
                crate::compiler::lower::rngd::fresh::lower(
                    input.image,
                    &closure.reachable_records,
                    stage,
                    invocation_offset,
                    images_end,
                )
                .map_err(|error| format!("{}: {error}", variant.name))?
            };
            if let Some(allocations) = &allocations {
                ::wasm_direct_core::tracing::info!(
                    "{}: {} allocator bodies, arena {:#x}..{:#x}",
                    variant.name,
                    allocations.bodies.len(),
                    allocations.arena,
                    allocations.end
                );
                leaf_bodies.extend(allocations.bodies.iter().map(|body| {
                    LeafBody {
                        record: body.record,
                        task: body.task.clone(),
                        native_stack_bytes: body.native_stack_bytes,
                    }
                }));
            }
            let mut memory_bytes = allocations
                .as_ref()
                .map_or(images_end, |allocations| allocations.end);
            let mut constant_offsets = BTreeMap::new();
            let mut constant_data = Vec::new();
            if let Some((scheduled, texts, sync_at)) = &schedule {
                memory_bytes =
                    texts.last().map_or(scheduled.end, |text| text.end);
                constant_data.push(scheduled.table.clone());
                if texts.len() > 1 {
                    constant_data.push((*sync_at, vec![0_u8; 256]));
                }
                for text in texts {
                    constant_data.push(text.table.clone());
                }
            }
            for value in argument_values {
                let Some(key) = constant_key(value) else {
                    continue;
                };
                if constant_offsets.contains_key(&key) {
                    continue;
                }
                let data = match value.get("constant_layers") {
                    Some(table) => layer_table(input.checkpoint, table)?,
                    None => {
                        let tensor =
                            input.checkpoint.get(&key).ok_or_else(|| {
                                format!("source constant tensor {key}")
                            })?;
                        let mut data = Vec::with_capacity(usize::try_from(tensor.byte_len)
                            .map_err(|_| format!("source constant tensor {key} exceeds host width"))?);
                        tensor.copy_elements(
                            input.checkpoint.store(),
                            0,
                            tensor.element_count()?,
                            &mut data,
                        )?;
                        data
                    }
                };
                constant_offsets.insert(key, memory_bytes);
                let offset = memory_bytes;
                memory_bytes = memory_bytes
                    .checked_add(data.len() as u64)
                    .ok_or("source constant arena overflows")?
                    .next_multiple_of(256);
                constant_data.push((offset, data));
            }
            let lowered;
            // The callable of one cluster's schedule text.
            let schedule_callable = |text: &crate::compiler::lower::rngd::rows::StageText| -> Result<NativeCallable, String> {
                Ok(NativeCallable { root_record: baseline.root_record,
                    image: raw::aarch64_with_services(input.polyasm_bytes, baseline.root_record,
                        &[Aarch64Replacement { record: baseline.root_record, text: &text.text, alignment: text.alignment,
                            native_stack_bytes: Some(text.native_stack_bytes) }],
                        raw::Aarch64GuestStack::Caller,
                        raw::Aarch64Services { shared: &[], bulk_copy: None, kept: &[], operators: &[], routed: &[] })
                        .map_err(|e| format!("schedule callable {entry}: {e:?}"))?,
                })
            };
            let cluster_callables = match &schedule {
                Some((_, texts, _)) => texts
                    .iter()
                    .skip(1)
                    .map(&schedule_callable)
                    .collect::<Result<Vec<_>, String>>()?,
                None => Vec::new(),
            };
            let callable = if let Some((_, texts, _)) = &schedule {
                lowered = schedule_callable(&texts[0])?;
                &lowered
            } else if matrix_tasks.is_empty()
                && matmul_tasks.is_empty()
                && unary_tasks.is_empty()
                && array_tasks.is_empty()
                && binary_tasks.is_empty()
                && scalar_array_tasks.is_empty()
                && reduction_tasks.is_empty()
                && expression_tasks.is_empty()
                && pairwise_tasks.is_empty()
                && argmax_tasks.is_empty()
                && scalar_comparison_tasks.is_empty()
                && array_comparison_tasks.is_empty()
                && leaf_bodies.is_empty()
                && routines.is_empty()
            {
                baseline
            } else {
                let replacements = matrix_tasks
                    .iter()
                    .map(|(record, task)| Aarch64Replacement {
                        record: *record,
                        text: &task.bytes,
                        alignment: task.required_load_alignment as usize,
                        native_stack_bytes: Some(
                            native_matrix::STACK_BYTES
                                .max(crate::compiler::native_core::STACK_BYTES),
                        ),
                    })
                    .chain(matmul_tasks.iter().map(|(record, task)| {
                        Aarch64Replacement {
                            record: *record,
                            text: &task.bytes,
                            alignment: task.required_load_alignment as usize,
                            native_stack_bytes: Some(
                                native_matmul::STACK_BYTES,
                            ),
                        }
                    }))
                    .chain(unary_tasks.iter().map(|(record, task)| {
                        Aarch64Replacement {
                            record: *record,
                            text: &task.bytes,
                            alignment: task.required_load_alignment as usize,
                            native_stack_bytes: Some(
                                native_vector::STACK_BYTES,
                            ),
                        }
                    }))
                    .chain(array_tasks.iter().map(|(record, task)| {
                        Aarch64Replacement {
                            record: *record,
                            text: &task.bytes,
                            alignment: task.required_load_alignment as usize,
                            native_stack_bytes: Some(
                                native_vector::VECTOR_STACK_BYTES,
                            ),
                        }
                    }))
                    .chain(binary_tasks.iter().map(|(record, task)| {
                        Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                    native_stack_bytes: Some(native_binary::STACK_BYTES
                        .max(crate::compiler::native_core::STACK_BYTES)
                        .max(crate::compiler::native_stream::STACK_BYTES)),
                }
                    }))
                    .chain(scalar_array_tasks.iter().map(|(record, task)| {
                        Aarch64Replacement {
                            record: *record,
                            text: &task.bytes,
                            alignment: task.required_load_alignment as usize,
                            native_stack_bytes: Some(
                                native_binary::STACK_BYTES.max(
                                    crate::compiler::native_core::STACK_BYTES,
                                ),
                            ),
                        }
                    }))
                    .chain(reduction_tasks.iter().map(|(record, task)| {
                        Aarch64Replacement {
                            record: *record,
                            text: &task.bytes,
                            alignment: task.required_load_alignment as usize,
                            native_stack_bytes: Some(
                                native_reduce::STACK_BYTES,
                            ),
                        }
                    }))
                    .chain(expression_tasks.iter().map(|(record, task)| {
                        Aarch64Replacement {
                            record: *record,
                            text: &task.bytes,
                            alignment: task.required_load_alignment as usize,
                            native_stack_bytes: Some(
                                native_scalar::STACK_BYTES,
                            ),
                        }
                    }))
                    .chain(pairwise_tasks.iter().map(|(record, task)| {
                        Aarch64Replacement {
                            record: *record,
                            text: &task.bytes,
                            alignment: task.required_load_alignment as usize,
                            native_stack_bytes: Some(
                                native_pairwise::STACK_BYTES,
                            ),
                        }
                    }))
                    .chain(argmax_tasks.iter().map(|(record, task)| {
                        Aarch64Replacement {
                            record: *record,
                            text: &task.bytes,
                            alignment: task.required_load_alignment as usize,
                            native_stack_bytes: Some(
                                native_argmax::STACK_BYTES,
                            ),
                        }
                    }))
                    .chain(scalar_comparison_tasks.iter().map(
                        |(record, task)| Aarch64Replacement {
                            record: *record,
                            text: &task.bytes,
                            alignment: task.required_load_alignment as usize,
                            native_stack_bytes: Some(
                                native_compare::STACK_BYTES,
                            ),
                        },
                    ))
                    .chain(array_comparison_tasks.iter().map(
                        |(record, task)| Aarch64Replacement {
                            record: *record,
                            text: &task.bytes,
                            alignment: task.required_load_alignment as usize,
                            native_stack_bytes: Some(
                                native_compare::ARRAY_STACK_BYTES,
                            ),
                        },
                    ))
                    .chain(leaf_bodies.iter().map(|body| Aarch64Replacement {
                        record: body.record,
                        text: &body.task.bytes,
                        alignment: body.task.required_load_alignment as usize,
                        native_stack_bytes: Some(body.native_stack_bytes),
                    }))
                    .chain(
                        operator_traps
                            .iter()
                            .filter(|stub| !kept_records.contains(&stub.record))
                            .copied(),
                    )
                    .collect::<Vec<_>>();
                let mut replaced = replacements
                    .iter()
                    .map(|replacement| {
                        let name = ::polyasm_format::ir::Program::record_name(
                            input.image,
                            replacement.record,
                        );
                        // A mangled path ends in `<length><identifier>`.
                        let leaf = (1..name.len())
                            .rev()
                            .find(|&length| {
                                name[..name.len() - length]
                                    .ends_with(&length.to_string())
                            })
                            .map(|length| &name[name.len() - length..])
                            .filter(|leaf| {
                                leaf.len() > 2 && !leaf.starts_with('_')
                            })
                            .unwrap_or(name);
                        format!("{leaf}#{}", replacement.record)
                    })
                    .collect::<Vec<_>>();
                ::wasm_direct_core::tracing::info!(
                    "{}: body bytes {}",
                    variant.name,
                    replaced
                        .iter()
                        .zip(&replacements)
                        .map(|(name, body)| format!(
                            "{name}={}",
                            body.text.len()
                        ))
                        .collect::<Vec<_>>()
                        .join(" ")
                );
                if let Some(base) = profile_base {
                    for (slot, name) in replaced.iter().enumerate() {
                        ::wasm_direct_core::tracing::info!(
                            "{}: profile slot {:#x} {name}",
                            variant.name,
                            base + 16 * (slot as u64 + 1) - PROFILE_BASE
                        );
                    }
                }
                if profile_base.is_some()
                    && replacements.len() as u64 >= LEAF_PHASE_SLOT
                {
                    return Err(format!(
                        "{}: profile holds {} bodies before the leaf phase pairs",
                        variant.name,
                        LEAF_PHASE_SLOT - 1
                    ));
                }
                let wrapped = profile_base
                    .map(|base| {
                        replacements
                            .iter()
                            .enumerate()
                            .map(|(slot, replacement)| {
                                crate::compiler::native_task::profiled_body(
                                    replacement.text,
                                    replacement.alignment,
                                    base + 16 * (slot as u64 + 1),
                                )
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let replacements = if profile_base.is_some() {
                    replacements
                        .iter()
                        .zip(&wrapped)
                        .map(|(replacement, text)| Aarch64Replacement {
                            record: replacement.record,
                            text,
                            alignment: replacement.alignment,
                            native_stack_bytes: replacement
                                .native_stack_bytes
                                .map(|bytes| bytes + 32),
                        })
                        .collect::<Vec<_>>()
                } else {
                    replacements
                };
                replaced.sort();
                ::wasm_direct_core::tracing::info!(
                    "{}: device bodies {}",
                    variant.name,
                    replaced.join(" ")
                );
                let stream_shared = if streams.is_empty() {
                    None
                } else {
                    let body = crate::compiler::native_stream::emit_shared(
                        &streams, stream_pes,
                    )?;
                    ::wasm_direct_core::tracing::info!(
                        "{}: shared stream body {} bytes for records {stream_records:?}",
                        variant.name,
                        body.bytes.len()
                    );
                    Some((stream_records.clone(), body))
                };
                let shared_bodies = matmul_shared
                    .iter()
                    .chain(stream_shared.iter())
                    .map(|(records, body)| raw::Aarch64SharedBody {
                        text: &body.bytes,
                        alignment: body.required_load_alignment as usize,
                        records,
                    })
                    .collect::<Vec<_>>();
                let bulk_copy = crate::compiler::native_copy::emit()?;
                // Profiled layouts time the bulk copies in the stage's last
                // pair.
                let bulk_copy = match profile_base {
                    Some(base) => {
                        ::wasm_direct_core::tracing::info!(
                            "{}: profile slot {:#x} bulk_copy",
                            variant.name,
                            base + PROFILE_STRIDE - 16 - PROFILE_BASE
                        );
                        crate::compiler::native_task::profiled_service(
                            &bulk_copy,
                            64,
                            base + PROFILE_STRIDE - 16,
                        )
                    }
                    None => bulk_copy,
                };
                lowered = NativeCallable {
                    root_record: baseline.root_record,
                    image: raw::aarch64_with_services(
                        input.polyasm_bytes,
                        baseline.root_record,
                        &replacements,
                        raw::Aarch64GuestStack::Caller,
                        raw::Aarch64Services {
                            shared: &shared_bodies,
                            bulk_copy: Some(raw::Aarch64BulkCopy {
                                text: &bulk_copy,
                                alignment: 64,
                                threshold:
                                    crate::compiler::native_copy::THRESHOLD,
                                native_stack_bytes:
                                    crate::compiler::native_copy::STACK_BYTES
                                        + 64,
                            }),
                            kept: &[],
                            operators: &operator_routines,
                            routed: &[],
                        },
                    )
                    .map_err(|e| {
                        format!("Tensor/DPE callable {entry}: {e:?}")
                    })?,
                };
                &lowered
            };
            ::wasm_direct_core::tracing::info!(
                "{}: native stack {:?} bytes, register file {} bytes, text {} bytes",
                variant.name,
                callable.image.native_stack_bytes,
                callable.image.register_file_bytes,
                callable.image.text.len()
            );
            // X0: weight, reserved, two stack blocks, then I/O allocations.
            // A stage over several chips takes the private native stack at
            // slot 2 and the shared exchange block at slot 3, the loader's
            // NpuDram and NpuDramShared stack ordinals.
            let registers = TensorSlot {
                table_slot: 2,
                offset: 0,
                block_bytes: callable.image.register_file_bytes as u64,
            };
            let native_stack = TensorSlot {
                table_slot: if chips > 1 { 2 } else { 3 },
                offset: 0,
                block_bytes: native_stack_bytes,
            };
            let shared_exchange = placement
                .filter(|&(_, bytes)| bytes > 0)
                .map(|(placement, bytes)| {
                    (
                        placement,
                        TensorSlot {
                            table_slot: 3,
                            offset: 0,
                            block_bytes: placement.area + bytes,
                        },
                    )
                });
            let linear_memory = TensorSlot {
                table_slot: 0,
                offset: 0,
                block_bytes: memory_bytes,
            };
            let splits = stage
                .get("chip_split")
                .and_then(Value::as_array)
                .map(|pairs| {
                    pairs
                        .iter()
                        .filter_map(|pair| {
                            Some((
                                pair.get(0)?.as_u64()? as usize,
                                (
                                    pair.get(1)?.as_u64()? as usize,
                                    pair.get(2)
                                        .and_then(Value::as_u64)
                                        .unwrap_or(1),
                                ),
                            ))
                        })
                        .collect::<BTreeMap<_, _>>()
                })
                .unwrap_or_default();
            let mut io_blocks = Vec::new();
            let mut inputs = Vec::new();
            let mut outputs = Vec::new();
            let mut slices = Vec::new();
            let mut dirty = Vec::new();
            let mut invalidate = Vec::new();
            for (i, value) in
                input_values.iter().chain(output_values).enumerate()
            {
                let is_output = i >= input_values.len();
                let distribution = match splits.get(&i).filter(|_| chips > 1) {
                    Some(&(axis, align)) => {
                        let extent = array(value, "shape")?
                            .get(axis)
                            .map(integer)
                            .transpose()?
                            .ok_or_else(|| {
                                format!("chip split axis {axis} of port {i}")
                            })?;
                        Distribution::Split {
                            chips,
                            axis,
                            stride: extent
                                .div_ceil(chips)
                                .next_multiple_of(align),
                        }
                    }
                    None => Distribution::Whole { chips },
                };
                let (tensor, mut allocation) =
                    port(value, i as u64 * 2, distribution)?;
                // Outputs of a stage over several chips sit in peer-visible
                // memory, as the loader's chip-to-chip copies read them.
                if is_output && chips > 1 {
                    allocation.kind = String::from("NpuDramShared");
                }
                let slice = TensorSlot {
                    table_slot: 4 + i as u32,
                    offset: 0,
                    block_bytes: allocation.size,
                };
                let mutable = value
                    .get("mutable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if is_output || mutable {
                    dirty.push(slice);
                }
                if value
                    .get("host_updated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    invalidate.push(slice);
                }
                slices.push(slice);
                io_blocks.push(allocation);
                if is_output {
                    outputs.push(tensor);
                } else {
                    inputs.push(InputPort { tensor, mutable });
                }
            }
            let arguments = argument_values.iter().enumerate().map(|(word, value)| {
                if let Some(v) = value.as_u64() { return Ok(InvocationValue::Immediate(v)); }
                if let Some(key) = constant_key(value) {
                    let offset = constant_offsets.get(&key)
                        .ok_or_else(|| format!("source constant {key}"))?;
                    // `offset` names a byte position inside the constant.
                    let within = value.get("offset").map(integer).transpose()?.unwrap_or(0);
                    return Ok(InvocationValue::Immediate(*offset + within));
                }
                // A word points up to a block's length before or past its
                // port (a reversed walk's start, an end pointer): the port holds
                // every byte the call reads through it, and the address
                // adds the offset with 64-bit wrap.
                let reaches = |offset: u64, bytes: u64| {
                    (offset as i64).unsigned_abs() <= bytes
                };
                if let Some(v) = value.get("input") {
                    let mut slice = slices.get(integer(v)? as usize).copied()
                        .ok_or("argument input index")?;
                    slice.offset = value.get("offset").map(integer).transpose()?.unwrap_or(0);
                    if !reaches(slice.offset, slice.block_bytes) {
                        return Err(format!("{}: argument word {word} offset {:#x} exceeds its input allocation of {} bytes",
                            variant.name, slice.offset, slice.block_bytes));
                    }
                    return Ok(InvocationValue::TensorAddress(slice));
                }
                if let Some(v) = value.get("output") {
                    let mut slice = slices.get(input_values.len() + integer(v)? as usize).copied()
                        .ok_or("argument output index")?;
                    slice.offset = value.get("offset").map(integer).transpose()?.unwrap_or(0);
                    if !reaches(slice.offset, slice.block_bytes) {
                        return Err(format!("{}: argument word {word} offset {:#x} exceeds its output allocation of {} bytes",
                            variant.name, slice.offset, slice.block_bytes));
                    }
                    return Ok(InvocationValue::TensorAddress(slice));
                }
                // A runtime value word: the task reads it from its input
                // port at entry.
                if let Some(v) = value.get("value") {
                    let mut source = slices.get(integer(v)? as usize).copied()
                        .ok_or("argument value index")?;
                    source.offset = value.get("offset").map(integer).transpose()?.unwrap_or(0);
                    if source.offset + 8 > source.block_bytes {
                        return Err("argument value exceeds its input allocation".into());
                    }
                    return Ok(InvocationValue::TensorValue { source, width: crate::compiler::isa::Width::Dword });
                }
                if let Some(v) = value.get("scratch") {
                    return Ok(InvocationValue::Immediate(scratch_offset + integer(v)?));
                }
                if let Some(v) = value.get("f32") {
                    return Ok(InvocationValue::Immediate((v.as_f64()
                        .ok_or("argument f32 value")? as f32).to_bits().into()));
                }
                Err(format!("deployment argument {value}"))
            }).collect::<Result<Vec<_>, String>>()?;
            let task_layout = NativeTaskLayout {
                linear_memory,
                native_stack,
                invocation_offset,
                arguments,
                profile: stage_base,
                probes: profile_base.is_some(),
                // The device matrix-vector body finds read-only weights, and
                // the allocator bodies their ports, by their invocation words
                // in linear memory.
                linear_words: (device_matrix && !matrix_tasks.is_empty())
                    || allocations.is_some(),
                port_records: stage_base
                    .filter(|_| profile_stages)
                    .map(|base| base + 16 * 16),
                // The exchange bodies find the shared block in their
                // placement words; the allocator bodies start every call
                // from an empty arena.
                entry_addresses: shared_exchange
                    .map(|(placement, slice)| {
                        vec![(slice, placement.words + PLACEMENT_SHARED)]
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .chain(allocations.iter().flat_map(|allocations| {
                        [0, 8, 16].map(|word| {
                            (
                                TensorSlot {
                                    offset: allocations.arena,
                                    ..linear_memory
                                },
                                allocations.header + word,
                            )
                        })
                    }))
                    .collect(),
                arguments_entry,
            };
            let task = emit_callable(callable, &task_layout)?;
            // A schedule over several clusters: cluster c runs its own text
            // behind the same entry.
            let cluster_tasks = cluster_callables
                .iter()
                .map(|callable| emit_callable(callable, &task_layout))
                .collect::<Result<Vec<_>, String>>()?;
            // Every chip runs the same text on cluster 0; cluster 1 runs a
            // lowering's worker body when one exists, and the other clusters
            // return at entry.
            let worker_task = worker
                .as_ref()
                .map(|body| {
                    crate::compiler::native_task::emit_worker(
                        &body.task,
                        linear_memory,
                        body.native_stack_bytes,
                    )
                })
                .transpose()?;
            let mut tasks = Vec::new();
            for chip in 0..chips as u32 {
                tasks.push(ClusterTask {
                    chip,
                    cluster: 0,
                    task: task.clone(),
                });
                for cluster in 1..clusters {
                    if let Some(own) = cluster_tasks.get(cluster as usize - 1) {
                        tasks.push(ClusterTask {
                            chip,
                            cluster,
                            task: own.clone(),
                        });
                        continue;
                    }
                    if let (1, Some(worker)) = (cluster, &worker_task) {
                        tasks.push(ClusterTask {
                            chip,
                            cluster,
                            task: worker.clone(),
                        });
                        continue;
                    }
                    let mut a = RngdAssembler::new();
                    a.exit_runtime_pointer(0)?;
                    tasks.push(ClusterTask {
                        chip,
                        cluster,
                        task: NativeDeviceTask {
                            bytes: a.finish()?,
                            required_load_alignment: 256,
                        },
                    });
                }
            }
            let memory_chip = TaggedAxis {
                tag: AxisTag::LabelStride {
                    label: "chip".into(),
                    stride: 1,
                },
                size: chips,
            };
            // A linear memory far past its initial bytes (a stage arena past
            // a wide guest memory) carries two parts of `part` bytes alone:
            // the data image from 0 and the tail of schedule tables and
            // constants that ends the memory; the device block keeps the
            // whole extent.
            let data_bytes = callable.image.data.len() as u64;
            let tail = constant_data
                .iter()
                .map(|(offset, _)| *offset)
                .min()
                .unwrap_or(memory_bytes);
            let part = data_bytes
                .max(memory_bytes.saturating_sub(tail))
                .next_multiple_of(256);
            let parted = placement.is_none()
                && memory_bytes >= PARTED_LINEAR
                && PARTED_SHARE * part <= memory_bytes
                && constant_data
                    .iter()
                    .all(|(offset, _)| *offset >= data_bytes);
            let image_bytes = if parted { 2 * part } else { memory_bytes };
            let memory_inner = StridedAxis {
                tag: AxisTag::LabelStride {
                    label: "inner".into(),
                    stride: 1,
                },
                size: if parted { part } else { memory_bytes },
                stride: 1,
            };
            let memory_part = |stride: u64| StridedAxis {
                tag: AxisTag::LabelStride {
                    label: "part".into(),
                    stride: 1,
                },
                size: 2,
                stride,
            };
            let memory_shape = DistributedShape {
                inter_chip_axes: vec![memory_chip.clone()],
                intra_chip_axes: StridedShape {
                    axes: if parted {
                        vec![
                            memory_part(memory_bytes - part),
                            memory_inner.clone(),
                        ]
                    } else {
                        vec![memory_inner.clone()]
                    },
                    offset: 0,
                },
            };
            let mut host_axes = vec![StridedAxis {
                tag: memory_chip.tag,
                size: memory_chip.size,
                stride: image_bytes,
            }];
            if parted {
                host_axes.push(memory_part(part));
            }
            host_axes.push(memory_inner);
            let memory_host_shape = StridedShape {
                axes: host_axes,
                offset: 0,
            };
            let mut initial_memory = callable.image.data.clone();
            initial_memory.resize(
                usize::try_from(image_bytes).map_err(
                    |_| "model linear-memory allocation exceeds host width",
                )?,
                0,
            );
            for (offset, data) in constant_data {
                // The tail part's bytes follow the data image's part.
                let start = if parted {
                    (offset - (memory_bytes - 2 * part)) as usize
                } else {
                    offset as usize
                };
                initial_memory[start..start + data.len()]
                    .copy_from_slice(&data);
            }
            // Each chip's linear memory: the same image and constants, its
            // own chip index in the placement words.
            let weight_bytes = match placement {
                Some((placement, _)) => {
                    let mut chips_memory = Vec::with_capacity(
                        initial_memory.len() * chips as usize,
                    );
                    for chip in 0..chips {
                        let start = chips_memory.len()
                            + (placement.words + PLACEMENT_CHIP) as usize;
                        chips_memory.extend_from_slice(&initial_memory);
                        chips_memory[start..start + 8]
                            .copy_from_slice(&chip.to_le_bytes());
                    }
                    chips_memory
                }
                None => initial_memory,
            };
            let stacks = if chips > 1 {
                let shared = shared_exchange
                    .map(|(_, slice)| slice.block_bytes)
                    .unwrap_or(0);
                vec![
                    Stack {
                        block: Block::dram(native_stack_bytes, vec![]),
                        tensor_offsets: BTreeMap::new(),
                    },
                    Stack {
                        block: Block {
                            size: shared,
                            kind: "NpuDramShared".into(),
                            bytes: vec![],
                        },
                        tensor_offsets: BTreeMap::new(),
                    },
                ]
            } else {
                vec![
                    Stack {
                        block: Block::dram(registers.block_bytes, vec![]),
                        tensor_offsets: BTreeMap::new(),
                    },
                    Stack {
                        block: Block::dram(native_stack_bytes, vec![]),
                        tensor_offsets: BTreeMap::new(),
                    },
                ]
            };
            let build = StageBuild {
                role: variant.role.clone(),
                bucket: variant.bucket.clone(),
                name: variant.name.clone(),
                chip_count: chips as u32,
                clusters_per_chip: clusters,
                tasks,
                inputs,
                outputs,
                io_blocks,
                constants: StageConstants {
                    block: Block::dram(memory_bytes * chips, weight_bytes),
                    host: memory_host_shape,
                    device: memory_shape,
                },
                stacks,
                sram_stack_size: 0,
                io_block_map: BTreeMap::new(),
                tensor_aliases: BTreeMap::new(),
            };
            result.push(build.into_stage(input.store, input.stage_directory)?);
            let source_function = input
                .image
                .program()
                .function_by_record(baseline.root_record)
                .ok_or("native source function")?;
            bindings.push(polytime_core::json::json!({"entry": entry,
                "record": baseline.root_record, "source_parameters": source_function.params.len(),
                "source_steps": source_function.count, "source_closure": closure.reachable_records,
                "arguments": argument_values, "inputs": input_values, "outputs": output_values,
                "argmax_records": argmax_tasks.iter().map(|(record, _)| *record).collect::<Vec<_>>(),
                "stage": variant.name}));
        }
        Ok(LoweredModel {
            bindings,
            stages: result,
        })
    }
}
