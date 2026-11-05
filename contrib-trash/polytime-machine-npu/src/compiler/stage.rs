//! Device stages as the lowering builds them, turned into the resident
//! loader's [`DeviceStage`]: program and initial bytes stand as objects of the
//! wasm-direct-fs root, everything else is the stage value itself.
use std::collections::BTreeMap;

use crate::{
    layout::{
        BlockRange, CopyFragment, DistributedShape, StridedShape,
        TaskTensorBinding,
    },
    stage::{
        ConstantArena, DeviceStage, FileSpan, HostCopy, MemoryBlock,
        PublicPort, StackArena, TaskImage,
    },
};

use crate::compiler::{device::NativeDeviceTask, store::Store};

/// Device instructions assigned to a chip and cluster by the compiler.
#[derive(Clone, Debug)]
pub(crate) struct ClusterTask {
    pub(crate) chip: u32,
    pub(crate) cluster: u32,
    pub(crate) task: NativeDeviceTask,
}

/// A host endpoint and the per-chip transfer fragments joining it to the
/// device tensor (host range as source, device range as destination).
#[derive(Clone, Debug)]
pub(crate) struct HostTransfer {
    pub(crate) tensor_index: u64,
    pub(crate) fragments_by_chip: Vec<Vec<CopyFragment>>,
}

/// A public tensor: its block binding, its name, element type and logical
/// dimensions, and the host transfer that reaches it.
#[derive(Clone, Debug)]
pub(crate) struct TensorPort {
    pub(crate) binding: TaskTensorBinding,
    pub(crate) name: String,
    pub(crate) element_type: String,
    pub(crate) dimensions: Vec<u64>,
    pub(crate) host_transfer: Option<HostTransfer>,
}

/// An input tensor and its mutable flag (the stage updates it in place).
#[derive(Clone, Debug)]
pub(crate) struct InputPort {
    pub(crate) tensor: TensorPort,
    pub(crate) mutable: bool,
}

/// A memory block with the bytes it starts with (empty: zero-filled).
#[derive(Clone, Debug)]
pub(crate) struct Block {
    pub(crate) size: u64,
    pub(crate) kind: String,
    pub(crate) bytes: Vec<u8>,
}

impl Block {
    pub(crate) fn dram(size: u64, bytes: Vec<u8>) -> Self {
        Self {
            size,
            kind: "NpuDram".into(),
            bytes,
        }
    }
}

/// The constant block: host bytes read along `host` land on each chip along
/// `device`.
#[derive(Clone, Debug)]
pub(crate) struct Constants {
    pub(crate) block: Block,
    pub(crate) host: StridedShape,
    pub(crate) device: DistributedShape,
}

#[derive(Clone, Debug)]
pub(crate) struct Stack {
    pub(crate) block: Block,
    pub(crate) tensor_offsets: BTreeMap<u64, u64>,
}

/// One scheduled stage. X0 entry 0 carries the constant block, entry 1 is
/// reserved, entries from 2 carry the stack blocks and the I/O blocks follow;
/// device emitters receive those same entry indices.
#[derive(Clone, Debug)]
pub(crate) struct StageBuild {
    pub(crate) role: String,
    pub(crate) bucket: polytime_core::json::Value,
    pub(crate) name: String,
    pub(crate) chip_count: u32,
    pub(crate) clusters_per_chip: u32,
    pub(crate) tasks: Vec<ClusterTask>,
    pub(crate) inputs: Vec<InputPort>,
    pub(crate) outputs: Vec<TensorPort>,
    pub(crate) io_blocks: Vec<Block>,
    pub(crate) constants: Constants,
    pub(crate) stacks: Vec<Stack>,
    pub(crate) sram_stack_size: u64,
    /// Additional tensor slices sharing the stage's I/O block allocations.
    pub(crate) io_block_map: BTreeMap<u64, BlockRange>,
    /// Tensor aliases supplied by the graph's memory planner.
    pub(crate) tensor_aliases: BTreeMap<u64, u64>,
}

/// A stage the lowering produced, with the role and bucket it serves.
#[derive(Clone, Debug)]
pub(crate) struct CompiledStage {
    pub(crate) role: String,
    pub(crate) bucket: polytime_core::json::Value,
    pub(crate) name: String,
    pub(crate) stage: DeviceStage,
}

fn span(
    store: &dyn Store,
    name: &str,
    bytes: Vec<u8>,
) -> Result<FileSpan, String> {
    let length = bytes.len() as u64;
    let key = store.write(name, bytes)?;
    Ok(FileSpan {
        path: store.object_path(&key)?,
        offset: 0,
        length,
    })
}

fn memory(
    store: &dyn Store,
    name: &str,
    block: Block,
) -> Result<MemoryBlock, String> {
    let initial = if block.bytes.is_empty() {
        None
    } else {
        Some(span(store, name, block.bytes)?)
    };
    Ok(MemoryBlock {
        size: block.size,
        kind: block.kind,
        initial,
    })
}

impl StageBuild {
    /// The loader's stage: program, constant and initial bytes go to fs
    /// objects under `directory`.
    pub(crate) fn into_stage(
        self,
        store: &dyn Store,
        directory: &str,
    ) -> Result<CompiledStage, String> {
        let Self {
            role,
            bucket,
            name,
            chip_count,
            clusters_per_chip,
            tasks,
            inputs,
            outputs,
            io_blocks,
            constants,
            stacks,
            sram_stack_size,
            mut io_block_map,
            mut tensor_aliases,
        } = self;
        let base = format!("{directory}/{name}");
        let mut next_alias = (inputs.len() + outputs.len()) as u64 * 2;
        for target in tensor_aliases.values() {
            next_alias = next_alias.max(target + 1);
        }
        let mut copies = Vec::new();
        let mut task_inputs = Vec::with_capacity(inputs.len());
        let mut task_outputs = Vec::with_capacity(outputs.len());
        let mut public_inputs = Vec::with_capacity(inputs.len());
        let mut public_outputs = Vec::with_capacity(outputs.len());
        for InputPort { tensor, mutable } in inputs {
            let device = tensor.binding.tensor_index;
            io_block_map.insert(
                device,
                BlockRange {
                    block_index: tensor.binding.block_index,
                    offset: tensor.binding.offset,
                    size_in_bytes: tensor.binding.size_in_bytes,
                },
            );
            if mutable && !tensor_aliases.contains_key(&device) {
                tensor_aliases.insert(device, next_alias);
                next_alias += 1;
            }
            let (public, copy) = match &tensor.host_transfer {
                Some(host) => {
                    copies.push(HostCopy {
                        input: host.tensor_index,
                        output: device,
                        is_htod: true,
                        fragments_by_chip: host.fragments_by_chip.clone(),
                    });
                    (host.tensor_index, Some(copies.len() - 1))
                }
                None => (device, None),
            };
            public_inputs.push(PublicPort {
                public_tensor: public,
                device_tensor: device,
                name: tensor.name,
                element_type: tensor.element_type,
                dimensions: tensor.dimensions,
                mutable: mutable || tensor_aliases.contains_key(&device),
                copy,
            });
            task_inputs.push(tensor.binding);
        }
        for tensor in outputs {
            let device = tensor.binding.tensor_index;
            io_block_map.insert(
                device,
                BlockRange {
                    block_index: tensor.binding.block_index,
                    offset: tensor.binding.offset,
                    size_in_bytes: tensor.binding.size_in_bytes,
                },
            );
            let (public, copy) = match &tensor.host_transfer {
                Some(host) => {
                    // A device-to-host copy pairs each chip's device range
                    // (source) with its host range (destination).
                    let fragments = host
                        .fragments_by_chip
                        .iter()
                        .map(|chip| {
                            chip.iter()
                                .map(|fragment| CopyFragment {
                                    source: fragment.destination.clone(),
                                    destination: fragment.source.clone(),
                                })
                                .collect()
                        })
                        .collect();
                    copies.push(HostCopy {
                        input: device,
                        output: host.tensor_index,
                        is_htod: false,
                        fragments_by_chip: fragments,
                    });
                    (host.tensor_index, Some(copies.len() - 1))
                }
                None => (device, None),
            };
            public_outputs.push(PublicPort {
                public_tensor: public,
                device_tensor: device,
                name: tensor.name,
                element_type: tensor.element_type,
                dimensions: tensor.dimensions,
                mutable: false,
                copy,
            });
            task_outputs.push(tensor.binding);
        }
        // An updated mutable tensor keeps its input allocation: the alias
        // target names the same block range.
        for (&source, &target) in &tensor_aliases {
            let range = io_block_map
                .get(&source)
                .ok_or_else(|| {
                    format!("mutable source tensor allocation {source}")
                })?
                .clone();
            io_block_map.insert(target, range);
        }
        let tasks = tasks
            .into_iter()
            .map(|task| {
                let actual_bytes = task.task.bytes.len() as u64;
                Ok(TaskImage {
                    chip: task.chip as usize,
                    cluster: task.cluster as usize,
                    bytes: span(
                        store,
                        &format!(
                            "{base}-c{}-k{}.text",
                            task.chip, task.cluster
                        ),
                        task.task.bytes,
                    )?,
                    actual_bytes,
                    load_alignment: 256,
                    entry_offset: 0,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let io_blocks = io_blocks
            .into_iter()
            .enumerate()
            .map(|(index, block)| {
                memory(store, &format!("{base}-io{index}.bytes"), block)
            })
            .collect::<Result<Vec<_>, String>>()?;
        let stacks = stacks
            .into_iter()
            .enumerate()
            .map(|(index, stack)| {
                Ok(StackArena {
                    block: memory(
                        store,
                        &format!("{base}-stack{index}.bytes"),
                        stack.block,
                    )?,
                    tensor_offsets: stack.tensor_offsets,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let constants = Some(ConstantArena {
            block: memory(
                store,
                &format!("{base}-constants.bytes"),
                constants.block,
            )?,
            host: constants.host,
            device: constants.device,
        });
        Ok(CompiledStage {
            role,
            bucket,
            name,
            stage: DeviceStage {
                chip_count: chip_count as usize,
                clusters_per_chip: clusters_per_chip as usize,
                tasks,
                inputs: public_inputs,
                outputs: public_outputs,
                task_inputs,
                task_outputs,
                io_blocks,
                io_block_map,
                constants,
                stacks,
                sram_stack_bytes: sram_stack_size,
                copies,
                mutable_aliases: tensor_aliases,
            },
        })
    }
}
