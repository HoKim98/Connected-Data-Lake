//! Read an EDF's public tensor and physical memory contract for source lowering.

use std::{collections::BTreeMap, fs::File, io::{BufReader, Read, Seek, SeekFrom}, path::Path};

use polytime_machine_npu::model_binary::{
    AxisTag, BlockRange, CborValue, CopyFragment, CopySlice, DistributedShape,
    EdfNodePosition, StridedAxis, StridedShape, TaggedAxis, TaskTensorBinding,
    TensorPlaceholder, TensorSignature,
};

#[derive(Clone, Debug)]
pub struct TargetPort {
    pub name: String,
    pub element_type: String,
    pub logical_shape: Vec<u64>,
    pub public_tensor_index: u64,
    pub device_tensor_index: u64,
    pub updated_tensor_index: Option<u64>,
    pub host_shape: CborValue,
    pub device_shape: CborValue,
    pub host_placeholder: TensorPlaceholder,
    pub device_placeholder: TensorPlaceholder,
    pub device_physical: Option<DistributedShape>,
    pub copy: Option<TargetCopy>,
    pub binding: Option<TaskTensorBinding>,
    pub signature: Option<TensorSignature>,
    pub mutable: bool,
}

#[derive(Clone, Debug)]
pub struct TargetCopy {
    pub input: u64,
    pub output: u64,
    pub is_htod: bool,
    pub fragments_by_chip: Vec<Vec<CopyFragment>>,
}

#[derive(Clone, Debug)]
pub struct TargetBlock {
    pub size: u64,
    pub kind: String,
}

#[derive(Clone, Debug)]
pub struct TargetWeightBlock {
    pub block: TargetBlock,
    pub host_shape: CborValue,
    pub dram_shape: CborValue,
}

#[derive(Clone, Debug)]
pub struct TargetStackBlock {
    pub block: TargetBlock,
    pub tensor_offsets: BTreeMap<u64, u64>,
}

/// Logical host ports retain their EDF ordinal independently of device storage.
#[derive(Clone, Debug)]
pub struct TargetContract {
    pub inputs: Vec<TargetPort>,
    pub outputs: Vec<TargetPort>,
    pub chip_count: u64,
    pub clusters_per_chip: u64,
    pub task_inputs: Vec<TaskTensorBinding>,
    pub task_outputs: Vec<TaskTensorBinding>,
    pub io_blocks: Vec<TargetBlock>,
    pub io_block_map: BTreeMap<u64, BlockRange>,
    pub weight_block: Option<TargetWeightBlock>,
    pub dram_stack_blocks: Vec<TargetStackBlock>,
    pub sram_stack_size: u64,
    pub copies: BTreeMap<u64, u64>,
    pub placeholders: BTreeMap<u64, TensorPlaceholder>,
    pub copy_nodes: Vec<TargetCopy>,
    pub node_order: Vec<EdfNodePosition>,
}

/// Read the framed EDF metadata. Byte arenas advance the file cursor directly.
pub fn read_edf(path: impl AsRef<Path>) -> Result<TargetContract, String> {
    let path = path.as_ref();
    let file = File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut input = BufReader::new(file);
    let mut header = [0u8; 8];
    input.read_exact(&mut header).map_err(|error| format!("{}: {error}", path.display()))?;
    let end = u64::from_le_bytes(header).checked_add(8).ok_or("EDF payload length")?;
    let mut reader = CborReader { input, end };
    let value = reader.value().map_err(|error| format!("{}: {error}", path.display()))?;
    contract(field(&value, "Edf")?).map_err(|error| format!("{}: {error}", path.display()))
}

fn contract(edf: &CborValue) -> Result<TargetContract, String> {
    let mut copy_nodes = Vec::new();
    let mut node_order = Vec::new();
    let mut npu = None;
    for node in array(field(edf, "nodes")?)? {
        if let Some(copy) = get(node, "Copy") {
            node_order.push(EdfNodePosition::Copy(copy_nodes.len()));
            copy_nodes.push(read_copy(copy)?);
        } else if let Some(task) = get(node, "Npu") {
            node_order.push(EdfNodePosition::Npu);
            npu = Some(task);
        }
    }
    let npu = npu.ok_or("EDF Npu node")?;
    let data = field(npu, "task_data")?;
    let dimensions = array(field(field(npu, "task_binaries_map")?, "binary_shape")?)?;
    let task_inputs = array(field(data, "inputs")?)?.iter().map(binding)
        .collect::<Result<Vec<_>, _>>()?;
    let task_outputs = array(field(data, "outputs")?)?.iter().map(binding)
        .collect::<Result<Vec<_>, _>>()?;
    let placeholders = map(field(field(edf, "placeholders")?, "inner")?)?.iter()
        .map(|(index, value)| Ok((number(index)?, placeholder(value)?)))
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    let copies = numeric_map(field(edf, "copies")?)?;
    let signature = get(edf, "signature");
    let ports = |name: &str, is_input: bool, bindings: &[TaskTensorBinding]| {
        array(field(edf, name)?)?.iter().enumerate().map(|(ordinal, index)| {
            let index = number(index)?;
            let copy = copy_nodes.iter().find(|copy| {
                if is_input { copy.is_htod && copy.input == index }
                else { !copy.is_htod && copy.output == index }
            });
            let device_index = copy.map(|copy| if is_input { copy.output } else { copy.input })
                .unwrap_or(index);
            let host = placeholders.get(&index).ok_or_else(|| format!("EDF placeholder {index}"))?;
            let device = placeholders.get(&device_index)
                .ok_or_else(|| format!("EDF placeholder {device_index}"))?;
            let descriptor = signature.and_then(|signature| get(signature, name))
                .and_then(|values| match values { CborValue::Array(values) => values.get(ordinal), _ => None });
            let (signature, flag) = match descriptor {
                Some(CborValue::Array(pair)) if is_input => {
                    let tensor = pair.first().ok_or("EDF input signature")?;
                    let flag = pair.get(1).map(boolean).transpose()?.unwrap_or(false);
                    (Some(tensor_signature(tensor)?), flag)
                }
                Some(descriptor) => (Some(tensor_signature(descriptor)?), false),
                None => (None, false),
            };
            let logical_shape = match signature.as_ref() {
                Some(signature) => logical_shape(&signature.original_tensor)?,
                None => logical_shape(&host.shape)?,
            };
            Ok(TargetPort {
                name: if host.name.is_empty() { device.name.clone() } else { host.name.clone() },
                element_type: host.element_type.clone(), logical_shape,
                public_tensor_index: index, device_tensor_index: device_index,
                updated_tensor_index: copies.get(&device_index).copied(),
                host_shape: host.shape.clone(), device_shape: device.shape.clone(),
                host_placeholder: host.clone(), device_placeholder: device.clone(),
                device_physical: get(&device.shape, "DramShape")
                    .map(|shape| distributed_shape(field(shape, "inner")?)).transpose()?,
                copy: copy.cloned(),
                binding: bindings.iter().find(|binding| binding.tensor_index == device_index).cloned(),
                signature, mutable: flag || (is_input && copies.contains_key(&device_index)),
            })
        }).collect::<Result<Vec<_>, String>>()
    };
    let inputs = ports("inputs", true, &task_inputs)?;
    let outputs = ports("outputs", false, &task_outputs)?;
    let io_blocks = array(field(data, "io_blocks")?)?.iter().map(block)
        .collect::<Result<Vec<_>, _>>()?;
    let io_block_map = map(field(data, "io_block_map")?)?.iter().map(|(index, value)| {
        let values = array(value)?;
        Ok((number(index)?, BlockRange {
            block_index: number(at(values, 0)?)?, offset: number(at(values, 1)?)?,
            size_in_bytes: number(at(values, 2)?)?,
        }))
    }).collect::<Result<BTreeMap<_, _>, String>>()?;
    let weight_block = match field(data, "weight_block")? {
        CborValue::Null => None,
        value => Some(TargetWeightBlock {
            block: block(field(value, "block")?)?, host_shape: field(value, "host_shape")?.clone(),
            dram_shape: field(value, "dram_shape")?.clone(),
        }),
    };
    let dram_stack_blocks = array(field(data, "dram_stack_blocks")?)?.iter().map(|value| {
        let pair = array(value)?;
        Ok(TargetStackBlock { block: block(at(pair, 0)?)?, tensor_offsets: numeric_map(at(pair, 1)?)? })
    }).collect::<Result<Vec<_>, String>>()?;
    Ok(TargetContract {
        inputs, outputs,
        chip_count: number(at(dimensions, 0)?)?, clusters_per_chip: number(at(dimensions, 1)?)?,
        task_inputs, task_outputs, io_blocks, io_block_map, weight_block, dram_stack_blocks,
        sram_stack_size: number(field(data, "sram_stack_size")?)?, copies, placeholders, copy_nodes, node_order,
    })
}

fn read_copy(value: &CborValue) -> Result<TargetCopy, String> {
    let fragments_by_chip = array(field(value, "srcs_and_dsts")?)?.iter().map(|chip| {
        array(chip)?.iter().map(|value| {
            let pair = array(value)?;
            Ok(CopyFragment { source: copy_slice(at(pair, 0)?)?, destination: copy_slice(at(pair, 1)?)? })
        }).collect::<Result<Vec<_>, String>>()
    }).collect::<Result<Vec<_>, _>>()?;
    Ok(TargetCopy {
        input: number(field(value, "input")?)?, output: number(field(value, "output")?)?,
        is_htod: boolean(field(value, "is_htod")?)?, fragments_by_chip,
    })
}

fn copy_slice(value: &CborValue) -> Result<CopySlice, String> {
    Ok(CopySlice { axes: strided_axes(field(value, "axes")?)?, base: number(field(value, "base")?)? })
}

fn binding(value: &CborValue) -> Result<TaskTensorBinding, String> {
    Ok(TaskTensorBinding {
        tensor_index: number(field(value, "tensor_index")?)?,
        block_index: number(field(value, "block_index")?)?,
        offset: number(field(value, "offset")?)?, size_in_bytes: number(field(value, "size_in_bytes")?)?,
    })
}

fn block(value: &CborValue) -> Result<TargetBlock, String> {
    Ok(TargetBlock { size: number(field(value, "size")?)?, kind: text(field(value, "kind")?)?.into() })
}

fn placeholder(value: &CborValue) -> Result<TensorPlaceholder, String> {
    Ok(TensorPlaceholder {
        shape: field(value, "shape")?.clone(),
        element_type: text(field(value, "element_type")?)?.into(), buffer: Vec::new(),
        buffer_type: text(field(value, "buffer_type")?)?.into(), name: text(field(value, "name")?)?.into(),
        source: field(value, "source")?.clone(), metadata: array(field(value, "metadata")?)?.to_vec(),
    })
}

fn tensor_signature(value: &CborValue) -> Result<TensorSignature, String> {
    Ok(TensorSignature {
        npu_tensor: field(value, "npu_tensor")?.clone(),
        intra_chip_size: match field(value, "intra_chip_size")? { CborValue::Null => None, value => Some(number(value)?) },
        original_tensor: field(value, "original_tensor")?.clone(),
        element_type: text(field(value, "element_type")?)?.into(),
    })
}

fn logical_shape(value: &CborValue) -> Result<Vec<u64>, String> {
    if let Some(shape) = get(value, "UnlabeledShape") {
        return array(field(field(shape, "inner")?, "sizes")?)?.iter().map(number).collect();
    }
    if let Some(shape) = get(value, "TaggedShape") {
        return array(field(field(shape, "inner")?, "inner")?)?.iter()
            .map(|axis| number(field(axis, "size")?)).collect();
    }
    Err("EDF host shape requires UnlabeledShape or TaggedShape".into())
}

fn distributed_shape(value: &CborValue) -> Result<DistributedShape, String> {
    let inter_chip_axes = array(field(field(value, "inter_chip_axes")?, "inner")?)?.iter()
        .map(|axis| Ok(TaggedAxis { tag: axis_tag(field(axis, "tag")?)?, size: number(field(axis, "size")?)? }))
        .collect::<Result<Vec<_>, String>>()?;
    let intra = field(value, "intra_chip_axes")?;
    Ok(DistributedShape {
        inter_chip_axes,
        intra_chip_axes: StridedShape { axes: strided_axes(field(intra, "axes")?)?, offset: number(field(intra, "offset")?)? },
    })
}

fn strided_axes(value: &CborValue) -> Result<Vec<StridedAxis>, String> {
    array(value)?.iter().map(|axis| Ok(StridedAxis {
        tag: axis_tag(field(axis, "tag")?)?, size: number(field(axis, "size")?)?,
        stride: number(field(axis, "stride")?)?,
    })).collect()
}

fn axis_tag(value: &CborValue) -> Result<AxisTag, String> {
    match value {
        CborValue::Text(value) if value == "None" => Ok(AxisTag::None),
        CborValue::Text(value) if value == "Broadcast" => Ok(AxisTag::Broadcast),
        _ => match get(value, "LabelStride") {
            Some(label) => Ok(AxisTag::LabelStride {
                label: text(field(field(label, "label")?, "inner")?)?.into(),
                stride: number(field(label, "stride")?)?,
            }),
            None => Ok(AxisTag::Other(value.clone())),
        },
    }
}

fn get<'a>(value: &'a CborValue, name: &str) -> Option<&'a CborValue> {
    match value {
        CborValue::Map(fields) => fields.iter().find_map(|(key, value)| match key {
            CborValue::Text(key) if key == name => Some(value), _ => None,
        }),
        CborValue::Tag(_, value) => get(value, name),
        _ => None,
    }
}

fn field<'a>(value: &'a CborValue, name: &str) -> Result<&'a CborValue, String> {
    get(value, name).ok_or_else(|| format!("EDF field {name}"))
}

fn array(value: &CborValue) -> Result<&[CborValue], String> {
    match value { CborValue::Array(values) => Ok(values), _ => Err("EDF array".into()) }
}

fn map(value: &CborValue) -> Result<&[(CborValue, CborValue)], String> {
    match value { CborValue::Map(values) => Ok(values), _ => Err("EDF map".into()) }
}

fn at(values: &[CborValue], index: usize) -> Result<&CborValue, String> {
    values.get(index).ok_or_else(|| format!("EDF array entry {index}"))
}

fn number(value: &CborValue) -> Result<u64, String> {
    match value {
        CborValue::Unsigned(value) => Ok(*value),
        CborValue::Integer(value) => u64::try_from(*value).map_err(|error| error.to_string()),
        _ => Err("EDF unsigned integer".into()),
    }
}

fn text(value: &CborValue) -> Result<&str, String> {
    match value { CborValue::Text(value) => Ok(value), _ => Err("EDF text".into()) }
}

fn boolean(value: &CborValue) -> Result<bool, String> {
    match value { CborValue::Bool(value) => Ok(*value), _ => Err("EDF boolean".into()) }
}

fn numeric_map(value: &CborValue) -> Result<BTreeMap<u64, u64>, String> {
    map(value)?.iter().map(|(key, value)| Ok((number(key)?, number(value)?))).collect()
}

struct CborReader {
    input: BufReader<File>,
    end: u64,
}

impl CborReader {
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let mut value = [0u8; N];
        self.input.read_exact(&mut value).map_err(|error| error.to_string())?;
        Ok(value)
    }

    fn argument(&mut self, value: u8) -> Result<u64, String> {
        match value {
            0..=23 => Ok(u64::from(value)),
            24 => Ok(u64::from(self.bytes::<1>()?[0])),
            25 => Ok(u64::from(u16::from_be_bytes(self.bytes()?))),
            26 => Ok(u64::from(u32::from_be_bytes(self.bytes()?))),
            27 => Ok(u64::from_be_bytes(self.bytes()?)),
            _ => Err("EDF CBOR definite-length item".into()),
        }
    }

    fn value(&mut self) -> Result<CborValue, String> {
        if self.input.stream_position().map_err(|error| error.to_string())? >= self.end {
            return Err("EDF CBOR payload end".into());
        }
        let head = self.bytes::<1>()?[0];
        let major = head >> 5;
        let argument = self.argument(head & 31)?;
        Ok(match major {
            0 => CborValue::Unsigned(argument),
            1 => CborValue::Integer(i64::try_from(-1i128 - i128::from(argument))
                .map_err(|error| error.to_string())?),
            2 => {
                let position = self.input.stream_position().map_err(|error| error.to_string())?;
                let end = position.checked_add(argument).ok_or("EDF byte arena length")?;
                if end > self.end { return Err("EDF byte arena exceeds payload".into()); }
                self.input.seek(SeekFrom::Start(end)).map_err(|error| error.to_string())?;
                CborValue::Bytes(Vec::new())
            }
            3 => {
                let mut bytes = vec![0u8; usize::try_from(argument).map_err(|error| error.to_string())?];
                self.input.read_exact(&mut bytes).map_err(|error| error.to_string())?;
                CborValue::Text(String::from_utf8(bytes).map_err(|error| error.to_string())?)
            }
            4 => CborValue::Array((0..argument).map(|_| self.value()).collect::<Result<_, _>>()?),
            5 => CborValue::Map((0..argument).map(|_| Ok((self.value()?, self.value()?)))
                .collect::<Result<_, String>>()?),
            6 => CborValue::Tag(argument, Box::new(self.value()?)),
            7 => match head & 31 {
                20 => CborValue::Bool(false), 21 => CborValue::Bool(true), 22 | 23 => CborValue::Null,
                26 => CborValue::Float32(f32::from_bits(argument as u32)),
                27 => CborValue::Float64(f64::from_bits(argument)),
                _ => return Err("EDF CBOR scalar".into()),
            },
            _ => return Err("EDF CBOR major type".into()),
        })
    }
}
