//! Compile marked source functions using a serving deployment's tensor ABI.

use std::{collections::{BTreeMap, BTreeSet}, fs, path::Path};

use polytime_machine_host::raw::{self, Aarch64Replacement};

use polytime_machine_npu::model_binary::{
    AxisTag, CopyFragment, CopySlice, DistributedShape, EdfBlock, EdfBytes,
    JsonValue, StackBlock, StridedAxis, StridedShape, TaggedAxis,
    TaskTensorBinding, TensorPlaceholder, TensorSignature, WeightBlock,
    tagged_tensor_shape,
};
use serde_json::Value;

use crate::{
    compile::{DeviceLowering, LoweredModel, SourceCompilation},
    device::{EdfTensorSlice, NativeDeviceTask, NativeGroupedBf16Gemv},
    edf::{ClusterTask, EdfStage, HostTransfer, InputPort, TensorPort},
    isa::RngdAssembler,
    manifest::{SchedulerVariant, plan_manifest},
    matrix_idiom::find_matrix_vectors,
    native_codegen::{NativeCallable, compile_marked},
    native_matrix,
    native_task::{InvocationValue, NativeTaskLayout, emit_callable},
};

/// Model-independent deployment ABI. Function names and argument placement
/// enter through this description, while executable semantics come from PolyASM.
pub struct DescriptorLowering {
    deployment: Value,
}

impl DescriptorLowering {
    pub fn read(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let deployment = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self { deployment })
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value.get(key).and_then(Value::as_str)
        .ok_or_else(|| format!("deployment field {key} requires a string"))
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value], String> {
    value.get(key).and_then(Value::as_array).map(Vec::as_slice)
        .ok_or_else(|| format!("deployment field {key} requires an array"))
}

fn integer(value: &Value) -> Result<u64, String> {
    value.as_u64().ok_or_else(|| format!("deployment integer: {value}"))
}

fn json(value: &Value) -> Result<JsonValue, String> {
    Ok(match value {
        Value::Null => JsonValue::Null,
        Value::Bool(v) => JsonValue::Bool(*v),
        Value::Number(v) => if let Some(v) = v.as_u64() { JsonValue::Unsigned(v) }
            else if let Some(v) = v.as_i64() { JsonValue::Integer(v) }
            else { JsonValue::Decimal(v.as_f64().ok_or("deployment number")?) },
        Value::String(v) => JsonValue::String(v.clone()),
        Value::Array(v) => JsonValue::Array(v.iter().map(json).collect::<Result<_, _>>()?),
        Value::Object(v) => JsonValue::Object(v.iter()
            .map(|(k,v)| Ok((k.clone(), json(v)?))).collect::<Result<_, String>>()?),
    })
}

fn block(size: u64, buffer: Vec<u8>) -> EdfBlock {
    EdfBlock { size, kind: "NpuDram".into(), buffer: EdfBytes::Inline(buffer) }
}

fn shape(axes: &[TaggedAxis]) -> DistributedShape {
    let mut stride = 1;
    let mut physical = Vec::with_capacity(axes.len());
    for axis in axes.iter().rev() {
        physical.push(StridedAxis { tag: axis.tag.clone(), size: axis.size, stride });
        stride *= axis.size;
    }
    physical.reverse();
    DistributedShape {
        inter_chip_axes: vec![TaggedAxis { tag: AxisTag::Broadcast, size: 1 }],
        intra_chip_axes: StridedShape { axes: physical, offset: 0 },
    }
}

fn port(value: &Value, index: u64)
    -> Result<(TensorPort, EdfBlock), String>
{
    let element_type = text(value, "dtype")?.to_owned();
    let element_bytes = match element_type.as_str() {
        "Bfloat16" | "Float16" | "RawInt16" | "RawUint16" => 2,
        "Float32" | "RawInt32" | "RawUint32" => 4,
        "Float64" | "RawInt64" | "RawUint64" => 8,
        "Bool" | "RawInt8" | "RawUint8" => 1,
        other => return Err(format!("deployment tensor dtype {other}")),
    };
    let axes = array(value, "shape")?.iter().enumerate().map(|(i, extent)| {
        Ok(TaggedAxis { tag: AxisTag::LabelStride { label: i.to_string(), stride: 1 },
            size: integer(extent)? })
    }).collect::<Result<Vec<_>, String>>()?;
    let size = axes.iter().map(|axis| axis.size).product::<u64>() * element_bytes;
    let layout = shape(&axes);
    let signature = TensorSignature::distributed(&layout, &axes, element_type.clone());
    let placeholder = TensorPlaceholder::dram(text(value, "name")?.into(),
        &layout, &axes, element_type.clone(), Some(&layout.inter_chip_axes[0]), None, vec![]);
    // The serving loader derives each public tensor's PCIe projection from
    // its host/DRAM Copy edge. CopySlice coordinates describe byte ranges.
    let endpoint = CopySlice {
        axes: vec![StridedAxis { tag: AxisTag::None, size, stride: 1 }], base: 0,
    };
    let host_transfer = Some(HostTransfer {
        tensor_index: index + 1,
        placeholder: TensorPlaceholder::host(tagged_tensor_shape(&axes), element_type),
        fragments_by_chip: vec![vec![CopyFragment {
            source: endpoint.clone(), destination: endpoint,
        }]],
    });
    Ok((TensorPort {
        binding: TaskTensorBinding { tensor_index: index, block_index: index / 2,
            offset: 0, size_in_bytes: size },
        signature, placeholder, host_transfer,
    }, block(size, vec![])))
}

impl DeviceLowering for DescriptorLowering {
    fn lower(&self, input: SourceCompilation<'_>) -> Result<LoweredModel, String> {
        let stages = array(&self.deployment, "stages")?;
        let identity = input.loader_identity.ok_or("deployment requires loader identity")?;
        let variants = stages.iter().map(|stage| Ok(SchedulerVariant {
            role: text(stage, "role")?.into(),
            bucket: json(stage.get("bucket").ok_or("deployment stage bucket")?)?,
        })).collect::<Result<Vec<_>, String>>()?;
        let manifest = plan_manifest(input.model_directory, &variants, identity)?;
        let callables = compile_marked(input.image, input.polyasm_bytes)?;
        let matrix_functions = find_matrix_vectors(input.image);
        let native_stack_bytes = self.deployment.get("native_stack_bytes")
            .and_then(Value::as_u64).unwrap_or(1024 * 1024);
        let clusters = self.deployment.get("clusters_per_chip")
            .and_then(Value::as_u64).unwrap_or(2) as u32;
        let mut result = Vec::with_capacity(stages.len());
        for (ordinal, (stage, variant)) in stages.iter().zip(&manifest.variants).enumerate() {
            let entry = text(stage, "entry")?;
            let baseline = callables.iter().find(|callable|
                input.image.record_name(callable.root_record) == Some(entry))
                .ok_or_else(|| format!("marked callable {entry}; available symbols: {}",
                    callables.iter().map(|c| input.image.record_name(c.root_record)
                        .unwrap_or("<unnamed>")).collect::<Vec<_>>().join(", ")))?;
            let input_values = array(stage, "inputs")?;
            let output_values = array(stage, "outputs")?;
            let argument_values = array(stage, "arguments")?;
            let invocation_offset = baseline.image.linear_memory_bytes.next_multiple_of(256);
            let scratch_offset = (invocation_offset + argument_values.len() as u64 * 8)
                .next_multiple_of(256);
            let scratch_bytes = stage.get("scratch_bytes").and_then(Value::as_u64).unwrap_or(0);
            let matrix_offset = (scratch_offset + scratch_bytes).next_multiple_of(256);
            let widths = input_values.iter().filter(|value|
                value.get("dtype").and_then(Value::as_str) == Some("Bfloat16"))
                .filter_map(|value| value.get("shape").and_then(Value::as_array))
                .filter(|shape| shape.len() == 2)
                .filter_map(|shape| shape[1].as_u64())
                .filter(|&width| NativeGroupedBf16Gemv::new(width).is_ok())
                .collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
            let closure = input.source.roots().iter()
                .find(|root| root.root_record == baseline.root_record)
                .ok_or("source callable closure")?;
            let matrix_tasks = matrix_functions.iter()
                .filter(|function| closure.reachable_records.contains(&function.record))
                .map(|function| Ok((function.record,
                    native_matrix::emit_callable(function.arguments, &widths, matrix_offset)?)))
                .collect::<Result<Vec<_>, String>>()?;
            let matrix_bytes = if matrix_tasks.is_empty() { 0 }
                else { native_matrix::workspace_bytes(&widths)? };
            if !matrix_tasks.is_empty() {
                eprintln!("{}: {} Tensor/DPE matrix bodies", variant.edf_path, matrix_tasks.len());
            }
            let memory_bytes = (matrix_offset + matrix_bytes).next_multiple_of(256);
            let lowered;
            let callable = if matrix_tasks.is_empty() { baseline } else {
                let replacements = matrix_tasks.iter().map(|(record, task)| Aarch64Replacement {
                    record: *record, text: &task.bytes,
                    alignment: task.required_load_alignment as usize,
                }).collect::<Vec<_>>();
                lowered = NativeCallable { root_record: baseline.root_record,
                    image: raw::aarch64_with_replacements(input.polyasm_bytes,
                        baseline.root_record, &replacements)
                        .map_err(|e| format!("Tensor/DPE callable {entry}: {e:?}"))?,
                };
                &lowered
            };
            // X0: weight, reserved, two stack blocks, then I/O allocations.
            let registers = EdfTensorSlice { table_slot: 2, offset: 0,
                block_bytes: callable.image.register_file_bytes as u64 };
            let native_stack = EdfTensorSlice { table_slot: 3, offset: 0,
                block_bytes: native_stack_bytes };
            let linear_memory = EdfTensorSlice { table_slot: 0, offset: 0,
                block_bytes: memory_bytes };
            let mut io_blocks = Vec::new();
            let mut inputs = Vec::new();
            let mut outputs = Vec::new();
            let mut slices = Vec::new();
            let mut dirty = Vec::new();
            let mut invalidate = Vec::new();
            for (i, value) in input_values.iter().chain(output_values).enumerate() {
                let is_output = i >= input_values.len();
                let (tensor, allocation) = port(value, i as u64 * 2)?;
                let slice = EdfTensorSlice { table_slot: 4 + i as u32,
                    offset: 0, block_bytes: allocation.size };
                let mutable = value.get("mutable").and_then(Value::as_bool).unwrap_or(false);
                if is_output || mutable { dirty.push(slice); }
                if value.get("host_updated").and_then(Value::as_bool).unwrap_or(false) {
                    invalidate.push(slice);
                }
                slices.push(slice);
                io_blocks.push(allocation);
                if is_output { outputs.push(tensor); }
                else { inputs.push(InputPort { tensor, mutable }); }
            }
            let arguments = argument_values.iter().map(|value| {
                if let Some(v) = value.as_u64() { return Ok(InvocationValue::Immediate(v)); }
                if let Some(v) = value.get("input") {
                    return slices.get(integer(v)? as usize).copied()
                        .map(InvocationValue::TensorAddress).ok_or("argument input index".into());
                }
                if let Some(v) = value.get("output") {
                    return slices.get(input_values.len() + integer(v)? as usize).copied()
                        .map(InvocationValue::TensorAddress).ok_or("argument output index".into());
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
            let task = emit_callable(callable, &NativeTaskLayout {
                registers, linear_memory, native_stack, invocation_offset, arguments, dirty, invalidate,
            })?;
            let mut tasks = vec![ClusterTask { chip: 0, cluster: 0, task }];
            for cluster in 1..clusters {
                let mut a = RngdAssembler::new();
                a.exit_runtime_pointer(0)?;
                tasks.push(ClusterTask { chip: 0, cluster, task: NativeDeviceTask {
                    bytes: a.finish()?, required_load_alignment: 256,
                }});
            }
            let memory_chip = TaggedAxis {
                tag: AxisTag::LabelStride { label: "chip".into(), stride: 1 }, size: 1,
            };
            let memory_inner = StridedAxis {
                tag: AxisTag::LabelStride { label: "inner".into(), stride: 1 },
                size: memory_bytes, stride: 1,
            };
            let memory_shape = DistributedShape {
                inter_chip_axes: vec![memory_chip.clone()],
                intra_chip_axes: StridedShape { axes: vec![memory_inner.clone()], offset: 0 },
            };
            let memory_host_shape = StridedShape {
                axes: vec![StridedAxis { tag: memory_chip.tag, size: memory_chip.size,
                    stride: memory_bytes }, memory_inner], offset: 0,
            };
            let mut initial_memory = callable.image.data.clone();
            initial_memory.resize(usize::try_from(memory_bytes)
                .map_err(|_| "model linear-memory allocation exceeds host width")?, 0);
            let edf = EdfStage {
                role: variant.scheduler.role.clone(), bucket: variant.scheduler.bucket.clone(),
                edf_path: variant.edf_path.clone(), chip_count: 1, clusters_per_chip: clusters,
                tasks, inputs, outputs, io_blocks,
                weight_block: WeightBlock {
                    block: block(memory_bytes, initial_memory),
                    host_shape: memory_host_shape.to_cbor(),
                    dram_shape: memory_shape.to_cbor(),
                },
                dram_stack_blocks: vec![
                    StackBlock { block: block(registers.block_bytes, vec![]), tensor_offsets: BTreeMap::new() },
                    StackBlock { block: block(native_stack_bytes, vec![]), tensor_offsets: BTreeMap::new() },
                ],
                sram_stack_size: 0, io_block_map: BTreeMap::new(), tensor_aliases: BTreeMap::new(),
            };
            let cbor = input.scratch_directory.join(format!("polytime-{ordinal:05}.edf.cbor"));
            result.push(edf.write_file(cbor)?);
        }
        Ok(LoweredModel { manifest: manifest.manifest, stages: result })
    }
}
