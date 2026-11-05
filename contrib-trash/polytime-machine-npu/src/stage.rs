//! polytime's device stages: the PE programs of one compiled region, the
//! memory blocks they address, their public tensors and the host copies that
//! feed them, handed from the compiler to the resident loader as they are and
//! kept as one file of the wasm-direct-fs root between runs.

#[cfg(all(feature = "linux", target_os = "linux"))]
use std::path::Path;
use std::{collections::BTreeMap, path::PathBuf};

use polytime_core::json::{Value, json};

#[cfg(all(feature = "linux", target_os = "linux"))]
use crate::layout::TaggedAxis;
use crate::layout::{
    AxisTag, BlockRange, CopyFragment, CopySlice, DistributedShape,
    StridedAxis, StridedShape, TaskTensorBinding,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FileSpan {
    pub(crate) path: PathBuf,
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

impl FileSpan {
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn slice(
        &self,
        offset: u64,
        length: u64,
    ) -> Result<Self, String> {
        if offset
            .checked_add(length)
            .is_none_or(|end| end > self.length)
        {
            return Err(String::from(
                "resident file span requires an in-range slice",
            ));
        }
        Ok(Self {
            path: self.path.clone(),
            offset: self
                .offset
                .checked_add(offset)
                .ok_or("resident file address overflow")?,
            length,
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct MemoryBlock {
    pub(crate) size: u64,
    pub(crate) kind: String,
    pub(crate) initial: Option<FileSpan>,
}

#[derive(Clone, Debug)]
pub(crate) struct StackArena {
    pub(crate) block: MemoryBlock,
    pub(crate) tensor_offsets: BTreeMap<u64, u64>,
}

/// The constant block: its host bytes, read along `host`, land on each chip
/// along `device`; host axes whose tag names a chip axis select that chip's
/// part.
#[derive(Clone, Debug)]
pub(crate) struct ConstantArena {
    pub(crate) block: MemoryBlock,
    pub(crate) host: StridedShape,
    pub(crate) device: DistributedShape,
}

impl ConstantArena {
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn chip_copy(
        &self,
        chip: usize,
        chips: usize,
    ) -> Result<(u64, CopyFragment), String> {
        let inter = &self.device.inter_chip_axes;
        let count = inter.iter().try_fold(1u64, |count, axis| {
            count
                .checked_mul(axis.size)
                .ok_or_else(|| String::from("constant chip extent"))
        })?;
        if count != chips as u64 || chip >= chips {
            return Err("constant chip geometry".into());
        }
        let mut coordinates = vec![0; inter.len()];
        let mut remaining = chip as u64;
        for (index, axis) in inter.iter().enumerate().rev() {
            coordinates[index] = remaining % axis.size;
            remaining /= axis.size;
        }
        let mut base = self.host.offset;
        let mut source = Vec::new();
        for axis in &self.host.axes {
            let mut size = axis.size;
            for (index, chip_axis) in inter.iter().enumerate() {
                if axis.tag == chip_axis.tag {
                    if size != chip_axis.size {
                        return Err("constant host chip axis extent".into());
                    }
                    base = coordinates[index]
                        .checked_mul(axis.stride)
                        .and_then(|at| base.checked_add(at))
                        .ok_or("constant host chip address")?;
                    size = 1;
                }
            }
            source.push(StridedAxis {
                tag: axis.tag.clone(),
                size,
                stride: axis.stride,
            });
        }
        let shape = &self.device.intra_chip_axes;
        let destination = shape.axes.clone();
        let size = if destination.iter().any(|axis| axis.size == 0) {
            0
        } else {
            destination.iter().try_fold(
                shape.offset.checked_add(1).ok_or("constant device base")?,
                |end, axis| {
                    (axis.size - 1)
                        .checked_mul(axis.stride)
                        .and_then(|length| end.checked_add(length))
                        .ok_or("constant device extent")
                },
            )?
        };
        Ok((
            size,
            CopyFragment {
                source: CopySlice { base, axes: source },
                destination: CopySlice {
                    base: shape.offset,
                    axes: destination,
                },
            },
        ))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TaskImage {
    pub(crate) chip: usize,
    pub(crate) cluster: usize,
    pub(crate) bytes: FileSpan,
    pub(crate) actual_bytes: u64,
    pub(crate) load_alignment: u64,
    pub(crate) entry_offset: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct HostCopy {
    pub(crate) input: u64,
    pub(crate) output: u64,
    pub(crate) is_htod: bool,
    pub(crate) fragments_by_chip: Vec<Vec<CopyFragment>>,
}

#[derive(Clone, Debug)]
pub(crate) struct PublicPort {
    pub(crate) public_tensor: u64,
    pub(crate) device_tensor: u64,
    pub(crate) name: String,
    pub(crate) element_type: String,
    pub(crate) dimensions: Vec<u64>,
    pub(crate) mutable: bool,
    pub(crate) copy: Option<usize>,
}

/// One compiled region: PE programs per chip and cluster plus the memory and
/// tensors they address.
#[derive(Clone, Debug)]
pub(crate) struct DeviceStage {
    pub(crate) chip_count: usize,
    pub(crate) clusters_per_chip: usize,
    pub(crate) tasks: Vec<TaskImage>,
    pub(crate) inputs: Vec<PublicPort>,
    pub(crate) outputs: Vec<PublicPort>,
    pub(crate) task_inputs: Vec<TaskTensorBinding>,
    pub(crate) task_outputs: Vec<TaskTensorBinding>,
    pub(crate) io_blocks: Vec<MemoryBlock>,
    pub(crate) io_block_map: BTreeMap<u64, BlockRange>,
    pub(crate) constants: Option<ConstantArena>,
    pub(crate) stacks: Vec<StackArena>,
    pub(crate) sram_stack_bytes: u64,
    pub(crate) copies: Vec<HostCopy>,
    pub(crate) mutable_aliases: BTreeMap<u64, u64>,
}

/// The stages of one compilation by name, in compile order; stored as one
/// JSON file whose spans name the files that hold program and constant bytes.
pub(crate) struct StageSet {
    pub(crate) names: Vec<String>,
    stages: BTreeMap<String, DeviceStage>,
}

impl Default for StageSet {
    fn default() -> Self {
        Self::new()
    }
}

impl StageSet {
    pub(crate) fn new() -> Self {
        Self {
            names: Vec::new(),
            stages: BTreeMap::new(),
        }
    }

    pub(crate) fn insert(
        &mut self,
        name: String,
        stage: DeviceStage,
    ) -> Result<(), String> {
        if self.stages.insert(name.clone(), stage).is_some() {
            return Err(format!("stage {name} repeats"));
        }
        self.names.push(name);
        Ok(())
    }

    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn stage(&self, name: &str) -> Result<DeviceStage, String> {
        self.stages
            .get(name)
            .cloned()
            .ok_or_else(|| format!("stage set requires stage {name}"))
    }

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let stages = self
            .names
            .iter()
            .map(|name| (name.clone(), stage_json(&self.stages[name])))
            .collect::<polytime_core::json::Map<_, _>>();
        polytime_core::json::encode(&json!({ "order": self.names, "stages": stages }))
            .map_err(|error| error.to_string())
    }

    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let value: Value =
            polytime_core::json::parse(bytes).map_err(|error| error.to_string())?;
        let mut set = Self::new();
        let stages = value
            .get("stages")
            .and_then(Value::as_object)
            .ok_or("stage set table")?;
        for name in value
            .get("order")
            .and_then(Value::as_array)
            .ok_or("stage set order")?
        {
            let name = name.as_str().ok_or("stage name")?.to_owned();
            let stage = stage_from(
                stages.get(&name).ok_or_else(|| format!("stage {name}"))?,
            )?;
            set.insert(name, stage)?;
        }
        Ok(set)
    }

    /// The stage set stored in the host file `path`.
    #[cfg(all(feature = "linux", target_os = "linux"))]
    pub(crate) fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        Self::from_bytes(
            &std::fs::read(path)
                .map_err(|error| format!("{}: {error}", path.display()))?,
        )
    }
}

fn span_json(span: &FileSpan) -> Value {
    json!([span.path.to_string_lossy(), span.offset, span.length])
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn span_from(value: &Value) -> Result<FileSpan, String> {
    let parts = value
        .as_array()
        .filter(|parts| parts.len() == 3)
        .ok_or("file span")?;
    Ok(FileSpan {
        path: PathBuf::from(parts[0].as_str().ok_or("file span path")?),
        offset: number(&parts[1])?,
        length: number(&parts[2])?,
    })
}

fn tag_json(tag: &AxisTag) -> Value {
    match tag {
        AxisTag::None => json!("none"),
        AxisTag::Broadcast => json!("broadcast"),
        AxisTag::LabelStride { label, stride } => json!([label, stride]),
    }
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn tag_from(value: &Value) -> Result<AxisTag, String> {
    Ok(match value {
        Value::String(text) if text == "none" => AxisTag::None,
        Value::String(text) if text == "broadcast" => AxisTag::Broadcast,
        Value::Array(parts) if parts.len() == 2 => AxisTag::LabelStride {
            label: parts[0].as_str().ok_or("axis label")?.to_owned(),
            stride: number(&parts[1])?,
        },
        _ => return Err("axis tag".into()),
    })
}

fn axes_json(axes: &[StridedAxis]) -> Value {
    Value::Array(
        axes.iter()
            .map(|axis| json!([tag_json(&axis.tag), axis.size, axis.stride]))
            .collect(),
    )
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn axes_from(value: &Value) -> Result<Vec<StridedAxis>, String> {
    value
        .as_array()
        .ok_or("axes")?
        .iter()
        .map(|axis| {
            let parts = axis
                .as_array()
                .filter(|parts| parts.len() == 3)
                .ok_or("axis")?;
            Ok(StridedAxis {
                tag: tag_from(&parts[0])?,
                size: number(&parts[1])?,
                stride: number(&parts[2])?,
            })
        })
        .collect()
}

fn slice_json(slice: &CopySlice) -> Value {
    json!({ "base": slice.base, "axes": axes_json(&slice.axes) })
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn slice_from(value: &Value) -> Result<CopySlice, String> {
    Ok(CopySlice {
        base: number(field(value, "base")?)?,
        axes: axes_from(field(value, "axes")?)?,
    })
}

fn block_json(block: &MemoryBlock) -> Value {
    json!({ "size": block.size, "kind": block.kind, "initial": block.initial.as_ref().map(span_json) })
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn block_from(value: &Value) -> Result<MemoryBlock, String> {
    Ok(MemoryBlock {
        size: number(field(value, "size")?)?,
        kind: text(field(value, "kind")?)?.to_owned(),
        initial: match field(value, "initial")? {
            Value::Null => None,
            span => Some(span_from(span)?),
        },
    })
}

fn binding_json(binding: &TaskTensorBinding) -> Value {
    json!([
        binding.tensor_index,
        binding.block_index,
        binding.offset,
        binding.size_in_bytes
    ])
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn binding_from(value: &Value) -> Result<TaskTensorBinding, String> {
    let parts = value
        .as_array()
        .filter(|parts| parts.len() == 4)
        .ok_or("tensor binding")?;
    Ok(TaskTensorBinding {
        tensor_index: number(&parts[0])?,
        block_index: number(&parts[1])?,
        offset: number(&parts[2])?,
        size_in_bytes: number(&parts[3])?,
    })
}

fn port_json(port: &PublicPort) -> Value {
    json!({ "public": port.public_tensor, "device": port.device_tensor, "name": port.name,
        "element": port.element_type, "dimensions": port.dimensions, "mutable": port.mutable, "copy": port.copy })
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn port_from(value: &Value) -> Result<PublicPort, String> {
    Ok(PublicPort {
        public_tensor: number(field(value, "public")?)?,
        device_tensor: number(field(value, "device")?)?,
        name: text(field(value, "name")?)?.to_owned(),
        element_type: text(field(value, "element")?)?.to_owned(),
        dimensions: field(value, "dimensions")?
            .as_array()
            .ok_or("port dimensions")?
            .iter()
            .map(number)
            .collect::<Result<_, _>>()?,
        mutable: field(value, "mutable")?.as_bool().ok_or("port mutable")?,
        copy: match field(value, "copy")? {
            Value::Null => None,
            index => Some(number(index)? as usize),
        },
    })
}

fn numeric_map_json(map: &BTreeMap<u64, u64>) -> Value {
    Value::Array(map.iter().map(|(key, value)| json!([key, value])).collect())
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn numeric_map_from(value: &Value) -> Result<BTreeMap<u64, u64>, String> {
    value
        .as_array()
        .ok_or("numeric map")?
        .iter()
        .map(|pair| {
            let parts = pair
                .as_array()
                .filter(|parts| parts.len() == 2)
                .ok_or("numeric pair")?;
            Ok((number(&parts[0])?, number(&parts[1])?))
        })
        .collect()
}

fn stage_json(stage: &DeviceStage) -> Value {
    json!({
        "chips": stage.chip_count,
        "clusters": stage.clusters_per_chip,
        "tasks": stage.tasks.iter().map(|task| json!({ "chip": task.chip, "cluster": task.cluster,
            "bytes": span_json(&task.bytes), "actual": task.actual_bytes, "alignment": task.load_alignment,
            "entry": task.entry_offset })).collect::<Vec<_>>(),
        "inputs": stage.inputs.iter().map(port_json).collect::<Vec<_>>(),
        "outputs": stage.outputs.iter().map(port_json).collect::<Vec<_>>(),
        "task_inputs": stage.task_inputs.iter().map(binding_json).collect::<Vec<_>>(),
        "task_outputs": stage.task_outputs.iter().map(binding_json).collect::<Vec<_>>(),
        "io_blocks": stage.io_blocks.iter().map(block_json).collect::<Vec<_>>(),
        "io_block_map": stage.io_block_map.iter().map(|(tensor, range)|
            json!([tensor, range.block_index, range.offset, range.size_in_bytes])).collect::<Vec<_>>(),
        "constants": stage.constants.as_ref().map(|arena| json!({
            "block": block_json(&arena.block),
            "host": { "offset": arena.host.offset, "axes": axes_json(&arena.host.axes) },
            "chips": arena.device.inter_chip_axes.iter().map(|axis| json!([tag_json(&axis.tag), axis.size]))
                .collect::<Vec<_>>(),
            "device": { "offset": arena.device.intra_chip_axes.offset,
                "axes": axes_json(&arena.device.intra_chip_axes.axes) },
        })),
        "stacks": stage.stacks.iter().map(|stack| json!({ "block": block_json(&stack.block),
            "offsets": numeric_map_json(&stack.tensor_offsets) })).collect::<Vec<_>>(),
        "sram_stack": stage.sram_stack_bytes,
        "copies": stage.copies.iter().map(|copy| json!({ "input": copy.input, "output": copy.output,
            "htod": copy.is_htod, "chips": copy.fragments_by_chip.iter().map(|fragments| fragments.iter()
                .map(|fragment| json!([slice_json(&fragment.source), slice_json(&fragment.destination)]))
                .collect::<Vec<_>>()).collect::<Vec<_>>() })).collect::<Vec<_>>(),
        "aliases": numeric_map_json(&stage.mutable_aliases),
    })
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn stage_from(value: &Value) -> Result<DeviceStage, String> {
    let list = |name: &str| {
        field(value, name)?
            .as_array()
            .ok_or_else(|| format!("stage {name}"))
    };
    let shape = |value: &Value| -> Result<StridedShape, String> {
        Ok(StridedShape {
            offset: number(field(value, "offset")?)?,
            axes: axes_from(field(value, "axes")?)?,
        })
    };
    Ok(DeviceStage {
        chip_count: number(field(value, "chips")?)? as usize,
        clusters_per_chip: number(field(value, "clusters")?)? as usize,
        tasks: list("tasks")?
            .iter()
            .map(|task| {
                Ok(TaskImage {
                    chip: number(field(task, "chip")?)? as usize,
                    cluster: number(field(task, "cluster")?)? as usize,
                    bytes: span_from(field(task, "bytes")?)?,
                    actual_bytes: number(field(task, "actual")?)?,
                    load_alignment: number(field(task, "alignment")?)?,
                    entry_offset: number(field(task, "entry")?)?,
                })
            })
            .collect::<Result<_, String>>()?,
        inputs: list("inputs")?
            .iter()
            .map(port_from)
            .collect::<Result<_, _>>()?,
        outputs: list("outputs")?
            .iter()
            .map(port_from)
            .collect::<Result<_, _>>()?,
        task_inputs: list("task_inputs")?
            .iter()
            .map(binding_from)
            .collect::<Result<_, _>>()?,
        task_outputs: list("task_outputs")?
            .iter()
            .map(binding_from)
            .collect::<Result<_, _>>()?,
        io_blocks: list("io_blocks")?
            .iter()
            .map(block_from)
            .collect::<Result<_, _>>()?,
        io_block_map: list("io_block_map")?
            .iter()
            .map(|entry| {
                let parts = entry
                    .as_array()
                    .filter(|parts| parts.len() == 4)
                    .ok_or("block map entry")?;
                Ok((
                    number(&parts[0])?,
                    BlockRange {
                        block_index: number(&parts[1])?,
                        offset: number(&parts[2])?,
                        size_in_bytes: number(&parts[3])?,
                    },
                ))
            })
            .collect::<Result<_, String>>()?,
        constants: match field(value, "constants")? {
            Value::Null => None,
            arena => Some(ConstantArena {
                block: block_from(field(arena, "block")?)?,
                host: shape(field(arena, "host")?)?,
                device: DistributedShape {
                    inter_chip_axes: field(arena, "chips")?
                        .as_array()
                        .ok_or("chip axes")?
                        .iter()
                        .map(|axis| {
                            let parts = axis
                                .as_array()
                                .filter(|parts| parts.len() == 2)
                                .ok_or("chip axis")?;
                            Ok(TaggedAxis {
                                tag: tag_from(&parts[0])?,
                                size: number(&parts[1])?,
                            })
                        })
                        .collect::<Result<_, String>>()?,
                    intra_chip_axes: shape(field(arena, "device")?)?,
                },
            }),
        },
        stacks: list("stacks")?
            .iter()
            .map(|stack| {
                Ok(StackArena {
                    block: block_from(field(stack, "block")?)?,
                    tensor_offsets: numeric_map_from(field(stack, "offsets")?)?,
                })
            })
            .collect::<Result<_, String>>()?,
        sram_stack_bytes: number(field(value, "sram_stack")?)?,
        copies: list("copies")?
            .iter()
            .map(|copy| {
                Ok(HostCopy {
                    input: number(field(copy, "input")?)?,
                    output: number(field(copy, "output")?)?,
                    is_htod: field(copy, "htod")?
                        .as_bool()
                        .ok_or("copy direction")?,
                    fragments_by_chip: field(copy, "chips")?
                        .as_array()
                        .ok_or("copy chips")?
                        .iter()
                        .map(|fragments| {
                            fragments
                                .as_array()
                                .ok_or("copy fragments")?
                                .iter()
                                .map(|pair| {
                                    let parts = pair
                                        .as_array()
                                        .filter(|parts| parts.len() == 2)
                                        .ok_or("copy fragment")?;
                                    Ok(CopyFragment {
                                        source: slice_from(&parts[0])?,
                                        destination: slice_from(&parts[1])?,
                                    })
                                })
                                .collect::<Result<Vec<_>, String>>()
                        })
                        .collect::<Result<_, String>>()?,
                })
            })
            .collect::<Result<_, String>>()?,
        mutable_aliases: numeric_map_from(field(value, "aliases")?)?,
    })
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value, String> {
    value.get(name).ok_or_else(|| format!("stage field {name}"))
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn number(value: &Value) -> Result<u64, String> {
    value.as_u64().ok_or_else(|| String::from("stage number"))
}

#[cfg(all(feature = "linux", target_os = "linux"))]
fn text(value: &Value) -> Result<&str, String> {
    value.as_str().ok_or_else(|| String::from("stage text"))
}
