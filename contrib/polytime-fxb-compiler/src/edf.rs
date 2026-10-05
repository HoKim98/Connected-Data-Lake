//! Write native device tasks and tensor bindings as file-backed EDF stages.

use std::{collections::BTreeMap, path::Path};

use polytime_machine_npu::model_binary::{
    BlockRange, CopyFragment, EdfArchiveSource, EdfBlock, EdfCopyNode,
    EdfNodePosition, EdfNpuTask, EdfSignature, FxbDeviceProgram, JsonValue,
    StackBlock, TaskTensorBinding, TensorPlaceholder, TensorSignature,
    WeightBlock, copy_fragments_by_chip,
};

use crate::{bundle::CompiledStage, device::NativeDeviceTask};

/// Device instructions assigned to a chip and cluster by the compiler.
#[derive(Clone, Debug)]
pub struct ClusterTask {
    pub chip: u32,
    pub cluster: u32,
    pub task: NativeDeviceTask,
}

impl ClusterTask {
    pub fn into_program(self) -> FxbDeviceProgram {
        FxbDeviceProgram {
            chip: self.chip,
            cluster: self.cluster,
            bytes: self.task.bytes,
            backtraces: None,
        }
    }
}

/// A host endpoint and the per-chip transfer fragments joining it to DRAM.
#[derive(Clone, Debug)]
pub struct HostTransfer {
    pub tensor_index: u64,
    pub placeholder: TensorPlaceholder,
    pub fragments_by_chip: Vec<Vec<CopyFragment>>,
}

/// A public tensor backed by an EDF I/O block and its X0 table entry.
///
/// `binding.block_index` selects the entry in `EdfStage::io_blocks`.
/// A host transfer places a host placeholder at the public boundary; a
/// direct port exposes the device placeholder at that boundary.
#[derive(Clone, Debug)]
pub struct TensorPort {
    pub binding: TaskTensorBinding,
    pub signature: TensorSignature,
    pub placeholder: TensorPlaceholder,
    pub host_transfer: Option<HostTransfer>,
}

/// An input tensor and the loader's mutable-input flag.
#[derive(Clone, Debug)]
pub struct InputPort {
    pub tensor: TensorPort,
    pub mutable: bool,
}

/// One scheduled loader stage ready for EDF serialization.
///
/// X0 entry 0 carries the weight block, entry 1 is reserved, entries starting
/// at 2 carry DRAM stack blocks, and I/O blocks follow those stack entries.
/// Device emitters receive those same entry indices.
/// `role`, `bucket`, and `edf_path` come from the serving manifest builder.
#[derive(Clone, Debug)]
pub struct EdfStage {
    pub role: String,
    pub bucket: JsonValue,
    pub edf_path: String,
    pub chip_count: u32,
    pub clusters_per_chip: u32,
    pub tasks: Vec<ClusterTask>,
    pub inputs: Vec<InputPort>,
    pub outputs: Vec<TensorPort>,
    pub io_blocks: Vec<EdfBlock>,
    pub weight_block: WeightBlock,
    pub dram_stack_blocks: Vec<StackBlock>,
    pub sram_stack_size: u64,
    /// Additional tensor slices sharing the stage's I/O block allocations.
    pub io_block_map: BTreeMap<u64, BlockRange>,
    /// Loader tensor aliases supplied by the graph's memory planner.
    pub tensor_aliases: BTreeMap<u64, u64>,
}

impl EdfStage {
    /// Stream instruction bytes, tensor descriptors, and weight bytes into
    /// the EDF CBOR file consumed by the FXB archive writer.
    pub fn write_file(self, cbor_payload_path: impl AsRef<Path>)
        -> Result<CompiledStage, String>
    {
        let Self {
            role, bucket, edf_path, chip_count, clusters_per_chip, tasks,
            inputs, outputs, io_blocks, weight_block, dram_stack_blocks,
            sram_stack_size, mut io_block_map, mut tensor_aliases,
        } = self;
        let mut next_alias = (inputs.len() + outputs.len()) as u64 * 2;
        for target in tensor_aliases.values() { next_alias = next_alias.max(target + 1); }
        let mut placeholders = BTreeMap::new();
        let mut task_inputs = Vec::with_capacity(inputs.len());
        let mut task_outputs = Vec::with_capacity(outputs.len());
        let mut public_inputs = Vec::with_capacity(inputs.len());
        let mut public_outputs = Vec::with_capacity(outputs.len());
        let mut input_signatures = Vec::with_capacity(inputs.len());
        let mut output_signatures = Vec::with_capacity(outputs.len());
        let mut copy_nodes = Vec::new();
        let mut node_order = vec![EdfNodePosition::Npu];

        for InputPort { tensor, mutable } in inputs {
            let TensorPort { binding, signature, placeholder, host_transfer } = tensor;
            let device_index = binding.tensor_index;
            placeholders.insert(device_index, placeholder);
            io_block_map.insert(device_index, BlockRange {
                block_index: binding.block_index,
                offset: binding.offset,
                size_in_bytes: binding.size_in_bytes,
            });
            if mutable && !tensor_aliases.contains_key(&device_index) {
                tensor_aliases.insert(device_index, next_alias);
                next_alias += 1;
            }
            let public_index = match host_transfer {
                Some(host) => {
                    let public_index = host.tensor_index;
                    placeholders.insert(public_index, host.placeholder);
                    node_order.push(EdfNodePosition::Copy(copy_nodes.len()));
                    copy_nodes.push(EdfCopyNode {
                        input: public_index,
                        output: device_index,
                        srcs_and_dsts: copy_fragments_by_chip(&host.fragments_by_chip),
                        is_htod: true,
                    });
                    public_index
                }
                None => device_index,
            };
            task_inputs.push(binding);
            public_inputs.push(public_index);
            input_signatures.push((signature, mutable));
        }

        for TensorPort { binding, signature, placeholder, host_transfer } in outputs {
            let device_index = binding.tensor_index;
            placeholders.insert(device_index, placeholder);
            io_block_map.insert(device_index, BlockRange {
                block_index: binding.block_index,
                offset: binding.offset,
                size_in_bytes: binding.size_in_bytes,
            });
            let public_index = match host_transfer {
                Some(host) => {
                    let public_index = host.tensor_index;
                    placeholders.insert(public_index, host.placeholder);
                    node_order.push(EdfNodePosition::Copy(copy_nodes.len()));
                    // A device-to-host copy pairs each chip's device range
                    // (source) with its host range (destination).
                    let fragments = host.fragments_by_chip.iter().map(|chip| chip.iter()
                        .map(|fragment| CopyFragment { source: fragment.destination.clone(),
                            destination: fragment.source.clone() })
                        .collect::<Vec<_>>()).collect::<Vec<_>>();
                    copy_nodes.push(EdfCopyNode {
                        input: device_index,
                        output: public_index,
                        srcs_and_dsts: copy_fragments_by_chip(&fragments),
                        is_htod: false,
                    });
                    public_index
                }
                None => device_index,
            };
            task_outputs.push(binding);
            public_outputs.push(public_index);
            output_signatures.push(signature);
        }

        // An updated mutable tensor keeps its input allocation: the alias
        // target names the same block range in the block map, as the vendor
        // attention EDFs declare their KV caches, and stays out of the task
        // outputs and placeholders.
        for (&source, &target) in &tensor_aliases {
            let range = io_block_map.get(&source)
                .ok_or_else(|| format!("mutable source tensor allocation {source}"))?.clone();
            io_block_map.insert(target, range);
        }

        let task = EdfNpuTask {
            chip_count,
            clusters_per_chip,
            images: tasks.into_iter().map(ClusterTask::into_program).collect(),
            inputs: task_inputs,
            outputs: task_outputs,
            io_blocks,
            io_block_map,
            weight_block,
            dram_stack_blocks,
            sram_stack_size,
            public_inputs,
            public_outputs,
            placeholders,
            copies: tensor_aliases,
            copy_nodes,
            signature: EdfSignature {
                inputs: input_signatures,
                outputs: output_signatures,
            },
        };
        let edf = task.encode_image_file_with_order(
            edf_path.clone(), cbor_payload_path.as_ref().to_path_buf(), &node_order,
        ).map_err(|error| format!("EDF writer: {error}"))?;
        Ok(CompiledStage {
            role,
            bucket,
            edf_path,
            edf: EdfArchiveSource::File(edf),
        })
    }
}
