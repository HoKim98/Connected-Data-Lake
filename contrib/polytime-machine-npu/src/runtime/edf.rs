//! File-backed FXB and EDF execution contracts for the own resident loader.

use std::{collections::BTreeMap, fs::File, io::{BufReader, Read, Seek, SeekFrom},
    path::{Path, PathBuf}};

use crate::model_binary::{BlockRange, CborValue, CopyFragment, CopySlice,
    StridedAxis, AxisTag, TaskTensorBinding};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSpan {
    pub path: PathBuf,
    pub offset: u64,
    pub length: u64,
}

impl FileSpan {
    pub fn slice(&self, offset: u64, length: u64) -> Result<Self, String> {
        if offset.checked_add(length).is_none_or(|end| end > self.length) {
            return Err(String::from("resident file span requires an in-range slice"));
        }
        Ok(Self { path: self.path.clone(),
            offset: self.offset.checked_add(offset).ok_or("resident file address overflow")?, length })
    }

    pub fn read(&self) -> Result<Vec<u8>, String> {
        let mut bytes = vec![0; usize::try_from(self.length).map_err(|error| error.to_string())?];
        self.read_at(0, &mut bytes)?;
        Ok(bytes)
    }

    pub fn read_at(&self, offset: u64, target: &mut [u8]) -> Result<(), String> {
        let span = self.slice(offset, target.len() as u64)?;
        let mut input = File::open(&span.path).map_err(|error| error.to_string())?;
        input.seek(SeekFrom::Start(span.offset)).map_err(|error| error.to_string())?;
        input.read_exact(target).map_err(|error| error.to_string())
    }
}

#[derive(Clone, Debug)]
pub struct ArchiveStage {
    pub ordinal: usize,
    pub role: String,
    pub bucket: serde_json::Value,
    pub member: String,
}

/// Stored ZIP members remain spans in the compiled archive, including arenas
/// larger than host scratch memory. EDF parsing seeks across byte payloads.
pub struct FxbArchive {
    pub path: PathBuf,
    pub manifest: serde_json::Value,
    pub stages: Vec<ArchiveStage>,
    members: BTreeMap<String, FileSpan>,
}

impl FxbArchive {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let members = zip_members(&path)?;
        let metadata = members.get("manifest.json").ok_or("FXB manifest.json member")?.read()?;
        let manifest: serde_json::Value = serde_json::from_slice(&metadata)
            .map_err(|error| format!("FXB manifest: {error}"))?;
        let kernels = manifest.get("kernels").and_then(serde_json::Value::as_object)
            .ok_or("FXB kernel table")?;
        let mut stages = Vec::new();
        for (role, variants) in kernels {
            for variant in variants.as_array().ok_or("FXB kernel variants")? {
                let member = variant.get("file").and_then(serde_json::Value::as_str)
                    .ok_or("FXB EDF member name")?.to_owned();
                if !members.contains_key(&member) { return Err(format!("FXB requires member {member}")); }
                stages.push(ArchiveStage { ordinal: stages.len(), role: role.clone(),
                    bucket: variant.get("bucket").cloned().ok_or("FXB bucket")?, member });
            }
        }
        Ok(Self { path, manifest, stages, members })
    }

    pub fn read_stage(&self, member: &str) -> Result<EdfProgram, String> {
        EdfProgram::read(self.members.get(member)
            .ok_or_else(|| format!("FXB requires EDF member {member}"))?.clone())
    }

    pub fn member(&self, name: &str) -> Option<&FileSpan> { self.members.get(name) }
}

#[derive(Clone, Debug)]
pub struct MemoryBlock {
    pub size: u64,
    pub kind: String,
    pub initial: Option<FileSpan>,
}

#[derive(Clone, Debug)]
pub struct StackArena {
    pub block: MemoryBlock,
    pub tensor_offsets: BTreeMap<u64, u64>,
}

#[derive(Clone, Debug)]
pub struct ConstantArena {
    pub block: MemoryBlock,
    pub host_shape: CborValue,
    pub dram_shape: CborValue,
}

impl ConstantArena {
    pub fn chip_copy(&self, chip: usize, chips: usize) -> Result<(u64, CopyFragment), String> {
        let inter = array(field(field(&self.dram_shape, "inter_chip_axes")?, "inner")?)?;
        let count = inter.iter().try_fold(1u64, |count, axis|
            count.checked_mul(number(field(axis, "size")?)?).ok_or_else(|| String::from("constant chip extent")))?;
        if count != chips as u64 || chip >= chips { return Err("constant chip geometry".into()); }
        let mut coordinates = vec![0; inter.len()];
        let mut remaining = chip as u64;
        for (index, axis) in inter.iter().enumerate().rev() {
            let size = number(field(axis, "size")?)?;
            coordinates[index] = remaining % size;
            remaining /= size;
        }
        let mut base = number(field(&self.host_shape, "offset")?)?;
        let mut source = Vec::new();
        for axis in array(field(&self.host_shape, "axes")?)? {
            let tag = field(axis, "tag")?;
            let mut size = number(field(axis, "size")?)?;
            let stride = number(field(axis, "stride")?)?;
            for (index, chip_axis) in inter.iter().enumerate() {
                if tag == field(chip_axis, "tag")? {
                    if size != number(field(chip_axis, "size")?)? {
                        return Err("constant host chip axis extent".into());
                    }
                    base = coordinates[index].checked_mul(stride).and_then(|at| base.checked_add(at))
                        .ok_or("constant host chip address")?;
                    size = 1;
                }
            }
            source.push(StridedAxis { tag: AxisTag::Other(tag.clone()), size, stride });
        }
        let shape = field(&self.dram_shape, "intra_chip_axes")?;
        let offset = number(field(shape, "offset")?)?;
        let destination = array(field(shape, "axes")?)?.iter().map(|axis| Ok(StridedAxis {
            tag: AxisTag::Other(field(axis, "tag")?.clone()),
            size: number(field(axis, "size")?)?, stride: number(field(axis, "stride")?)?,
        })).collect::<Result<Vec<_>, String>>()?;
        let size = if destination.iter().any(|axis| axis.size == 0) { 0 } else {
            destination.iter().try_fold(offset.checked_add(1).ok_or("constant device base")?, |end, axis|
                (axis.size - 1).checked_mul(axis.stride).and_then(|length| end.checked_add(length))
                    .ok_or("constant device extent"))?
        };
        Ok((size, CopyFragment { source: CopySlice { base, axes: source },
            destination: CopySlice { base: offset, axes: destination } }))
    }
}

#[derive(Clone, Debug)]
pub struct TaskImage {
    pub chip: usize,
    pub cluster: usize,
    pub bytes: FileSpan,
    pub actual_bytes: u64,
    pub load_alignment: u64,
    pub entry_offset: u64,
}

#[derive(Clone, Debug)]
pub struct HostCopy {
    pub input: u64,
    pub output: u64,
    pub is_htod: bool,
    pub fragments_by_chip: Vec<Vec<CopyFragment>>,
}

#[derive(Clone, Debug)]
pub struct PublicPort {
    pub public_tensor: u64,
    pub device_tensor: u64,
    pub name: String,
    pub element_type: String,
    pub dimensions: Vec<u64>,
    pub mutable: bool,
    pub copy: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct EdfProgram {
    pub source: FileSpan,
    pub chip_count: usize,
    pub clusters_per_chip: usize,
    pub tasks: Vec<TaskImage>,
    pub inputs: Vec<PublicPort>,
    pub outputs: Vec<PublicPort>,
    pub task_inputs: Vec<TaskTensorBinding>,
    pub task_outputs: Vec<TaskTensorBinding>,
    pub io_blocks: Vec<MemoryBlock>,
    pub io_block_map: BTreeMap<u64, BlockRange>,
    pub constants: Option<ConstantArena>,
    pub stacks: Vec<StackArena>,
    pub sram_stack_bytes: u64,
    pub copies: Vec<HostCopy>,
    pub mutable_aliases: BTreeMap<u64, u64>,
}

impl EdfProgram {
    pub fn read(source: FileSpan) -> Result<Self, String> {
        let mut input = BufReader::new(File::open(&source.path).map_err(|error| error.to_string())?);
        input.seek(SeekFrom::Start(source.offset)).map_err(|error| error.to_string())?;
        let mut prefix = [0u8; 8];
        input.read_exact(&mut prefix).map_err(|error| error.to_string())?;
        let length = u64::from_le_bytes(prefix);
        if length.checked_add(8).is_none_or(|end| end > source.length) {
            return Err(String::from("EDF framed payload requires a complete member"));
        }
        let end = source.offset.checked_add(8).and_then(|value| value.checked_add(length))
            .ok_or("EDF payload address overflow")?;
        let mut reader = CborReader { input, path: source.path.clone(), end };
        let value = reader.value()?;
        let edf = field(&value, "Edf")?;
        let mut copies = Vec::new();
        let mut npu = None;
        for node in array(field(edf, "nodes")?)? {
            if let Some(copy) = get(node, "Copy") { copies.push(read_copy(copy)?); }
            if let Some(task) = get(node, "Npu") {
                if npu.replace(task).is_some() { return Err("resident EDF requires one NPU task node".into()); }
            }
        }
        let npu = npu.ok_or("EDF NPU task node")?;
        let binaries = field(npu, "task_binaries_map")?;
        let dimensions = array(field(binaries, "binary_shape")?)?;
        let chip_count = count(at(dimensions, 0)?)?;
        let clusters_per_chip = count(at(dimensions, 1)?)?;
        let image_variants = count(at(dimensions, 2)?)?;
        if image_variants != 1 { return Err("resident EDF requires one image per chip/cluster".into()); }
        let image_bytes = number(at(dimensions, 3)?)?;
        let arena = span(field(binaries, "binaries")?)?.ok_or("EDF instruction arena")?;
        let info = field(binaries, "binary_info")?;
        let mut tasks = Vec::new();
        for chip in 0..chip_count {
            for cluster in 0..clusters_per_chip {
                let key = format!("chip{chip}_cluster{cluster}");
                let detail = at(array(field(info, &key)?)?, 0)?;
                let actual_bytes = number(field(detail, "actual_binary_size")?)?;
                if actual_bytes > image_bytes { return Err("EDF instruction extent exceeds its slot".into()); }
                let slot = (chip * clusters_per_chip + cluster) as u64;
                tasks.push(TaskImage { chip, cluster, bytes: arena.slice(slot * image_bytes, image_bytes)?,
                    actual_bytes, load_alignment: 256, entry_offset: 0 });
            }
        }
        let data = field(npu, "task_data")?;
        let task_inputs = array(field(data, "inputs")?)?.iter().map(binding).collect::<Result<Vec<_>, _>>()?;
        let task_outputs = array(field(data, "outputs")?)?.iter().map(binding).collect::<Result<Vec<_>, _>>()?;
        let placeholders = map(field(field(edf, "placeholders")?, "inner")?)?.iter()
            .map(|(id, value)| Ok((number(id)?, value))).collect::<Result<BTreeMap<_, _>, String>>()?;
        let mutable_aliases = numeric_map(field(edf, "copies")?)?;
        let ports = |name: &str, is_input: bool| -> Result<Vec<PublicPort>, String> {
            array(field(edf, name)?)?.iter().enumerate().map(|(ordinal, id)| {
                let public_tensor = number(id)?;
                let copy = copies.iter().position(|copy| if is_input {
                    copy.is_htod && copy.input == public_tensor
                } else { !copy.is_htod && copy.output == public_tensor });
                let device_tensor = copy.map(|index| if is_input { copies[index].output }
                    else { copies[index].input }).unwrap_or(public_tensor);
                let host = placeholders.get(&public_tensor).ok_or("EDF public placeholder")?;
                let device = placeholders.get(&device_tensor).ok_or("EDF device placeholder")?;
                let signature = get(edf, "signature").and_then(|value| get(value, name))
                    .and_then(|value| array(value).ok()).and_then(|value| value.get(ordinal));
                let (original, flag) = match signature {
                    Some(CborValue::Array(values)) if is_input =>
                        (values.first(), values.get(1).map(boolean).transpose()?.unwrap_or(false)),
                    Some(value) => (Some(value), false), None => (None, false),
                };
                let shape = original.and_then(|value| get(value, "original_tensor"))
                    .unwrap_or(field(host, "shape")?);
                let host_name = text(field(host, "name")?)?;
                Ok(PublicPort { public_tensor, device_tensor,
                    name: if host_name.is_empty() { text(field(device, "name")?)?.into() } else { host_name.into() },
                    element_type: text(field(host, "element_type")?)?.into(), dimensions: logical_shape(shape)?,
                    mutable: flag || (is_input && mutable_aliases.contains_key(&device_tensor)), copy })
            }).collect()
        };
        let inputs = ports("inputs", true)?;
        let outputs = ports("outputs", false)?;
        let io_blocks = array(field(data, "io_blocks")?)?.iter().map(block).collect::<Result<Vec<_>, _>>()?;
        let io_block_map = map(field(data, "io_block_map")?)?.iter().map(|(id, value)| {
            let values = array(value)?;
            Ok((number(id)?, BlockRange { block_index: number(at(values, 0)?)?,
                offset: number(at(values, 1)?)?, size_in_bytes: number(at(values, 2)?)? }))
        }).collect::<Result<BTreeMap<_, _>, String>>()?;
        let constants = match field(data, "weight_block")? {
            CborValue::Null => None, value => Some(ConstantArena { block: block(field(value, "block")?)?,
                host_shape: field(value, "host_shape")?.clone(), dram_shape: field(value, "dram_shape")?.clone() }),
        };
        let stacks = array(field(data, "dram_stack_blocks")?)?.iter().map(|value| {
            let pair = array(value)?;
            Ok(StackArena { block: block(at(pair, 0)?)?, tensor_offsets: numeric_map(at(pair, 1)?)? })
        }).collect::<Result<Vec<_>, String>>()?;
        Ok(Self { source, chip_count, clusters_per_chip, tasks, inputs, outputs,
            task_inputs, task_outputs, io_blocks, io_block_map, constants, stacks,
            sram_stack_bytes: number(field(data, "sram_stack_size")?)?, copies, mutable_aliases })
    }
}

fn zip_members(path: &Path) -> Result<BTreeMap<String, FileSpan>, String> {
    let mut input = File::open(path).map_err(|error| error.to_string())?;
    let size = input.metadata().map_err(|error| error.to_string())?.len();
    let tail_size = size.min(65_557);
    input.seek(SeekFrom::Start(size - tail_size)).map_err(|error| error.to_string())?;
    let mut tail = vec![0; tail_size as usize];
    input.read_exact(&mut tail).map_err(|error| error.to_string())?;
    let index = (0..tail.len().saturating_sub(21)).rev().find(|&index|
        tail[index..index + 4] == [0x50, 0x4b, 0x05, 0x06]
        && index + 22 + le16(&tail[index + 20..]) as usize == tail.len())
        .ok_or("FXB ZIP directory trailer")?;
    let trailer = &tail[index..];
    let mut count = u64::from(le16(&trailer[10..]));
    let mut directory = u64::from(le32(&trailer[16..]));
    if count == 0xffff || directory == 0xffff_ffff {
        let trailer_offset = size - tail_size + index as u64;
        input.seek(SeekFrom::Start(trailer_offset.checked_sub(20).ok_or("ZIP64 locator")?))
            .map_err(|error| error.to_string())?;
        let mut locator = [0; 20]; input.read_exact(&mut locator).map_err(|error| error.to_string())?;
        if locator[..4] != [0x50, 0x4b, 0x06, 0x07] { return Err("FXB ZIP64 locator".into()); }
        input.seek(SeekFrom::Start(le64(&locator[8..]))).map_err(|error| error.to_string())?;
        let mut record = [0; 56]; input.read_exact(&mut record).map_err(|error| error.to_string())?;
        if record[..4] != [0x50, 0x4b, 0x06, 0x06] { return Err("FXB ZIP64 directory".into()); }
        count = le64(&record[32..]); directory = le64(&record[48..]);
    }
    input.seek(SeekFrom::Start(directory)).map_err(|error| error.to_string())?;
    let mut result = BTreeMap::new();
    for _ in 0..count {
        let mut header = [0; 46]; input.read_exact(&mut header).map_err(|error| error.to_string())?;
        if header[..4] != [0x50, 0x4b, 0x01, 0x02] { return Err("FXB ZIP member header".into()); }
        if le16(&header[10..]) != 0 { return Err("resident FXB requires stored EDF members".into()); }
        let name_len = le16(&header[28..]) as usize;
        let extra_len = le16(&header[30..]) as usize;
        let comment_len = le16(&header[32..]) as i64;
        let mut name = vec![0; name_len]; input.read_exact(&mut name).map_err(|error| error.to_string())?;
        let mut extra = vec![0; extra_len]; input.read_exact(&mut extra).map_err(|error| error.to_string())?;
        input.seek(SeekFrom::Current(comment_len)).map_err(|error| error.to_string())?;
        let following = input.stream_position().map_err(|error| error.to_string())?;
        let mut length = u64::from(le32(&header[24..]));
        let mut compressed = u64::from(le32(&header[20..]));
        let mut local = u64::from(le32(&header[42..]));
        let mut at = 0;
        while at + 4 <= extra.len() {
            let kind = le16(&extra[at..]); let bytes = le16(&extra[at + 2..]) as usize;
            let payload = extra.get(at + 4..at + 4 + bytes).ok_or("FXB ZIP extra field")?;
            if kind == 1 {
                let mut part = 0;
                for value in [&mut length, &mut compressed, &mut local] {
                    if *value == 0xffff_ffff {
                        *value = le64(payload.get(part..part + 8).ok_or("FXB ZIP64 member extent")?);
                        part += 8;
                    }
                }
            }
            at += 4 + bytes;
        }
        if compressed != length { return Err("stored FXB member requires equal byte extents".into()); }
        input.seek(SeekFrom::Start(local)).map_err(|error| error.to_string())?;
        let mut local_header = [0; 30]; input.read_exact(&mut local_header).map_err(|error| error.to_string())?;
        if local_header[..4] != [0x50, 0x4b, 0x03, 0x04] { return Err("FXB local member header".into()); }
        let offset = local.checked_add(30 + u64::from(le16(&local_header[26..]))
            + u64::from(le16(&local_header[28..]))).ok_or("FXB member address overflow")?;
        if offset.checked_add(length).is_none_or(|end| end > size) { return Err("FXB member extent".into()); }
        let name = String::from_utf8(name).map_err(|error| error.to_string())?;
        if result.insert(name.clone(), FileSpan { path: path.into(), offset, length }).is_some() {
            return Err(format!("FXB repeats member {name}"));
        }
        input.seek(SeekFrom::Start(following)).map_err(|error| error.to_string())?;
    }
    Ok(result)
}

fn le16(bytes: &[u8]) -> u16 { u16::from_le_bytes(bytes[..2].try_into().unwrap()) }
fn le32(bytes: &[u8]) -> u32 { u32::from_le_bytes(bytes[..4].try_into().unwrap()) }
fn le64(bytes: &[u8]) -> u64 { u64::from_le_bytes(bytes[..8].try_into().unwrap()) }

fn span(value: &CborValue) -> Result<Option<FileSpan>, String> {
    match value { CborValue::FileBytes { path, offset, len } if *len != 0 =>
        Ok(Some(FileSpan { path: path.clone(), offset: *offset, length: *len })),
        CborValue::FileBytes { .. } | CborValue::Bytes(_) => Ok(None),
        _ => Err("EDF byte arena".into()) }
}

fn block(value: &CborValue) -> Result<MemoryBlock, String> {
    Ok(MemoryBlock { size: number(field(value, "size")?)?,
        kind: text(field(value, "kind")?)?.into(), initial: get(value, "buffer").map(span).transpose()?.flatten() })
}

fn binding(value: &CborValue) -> Result<TaskTensorBinding, String> {
    Ok(TaskTensorBinding { tensor_index: number(field(value, "tensor_index")?)?,
        block_index: number(field(value, "block_index")?)?, offset: number(field(value, "offset")?)?,
        size_in_bytes: number(field(value, "size_in_bytes")?)? })
}

fn read_copy(value: &CborValue) -> Result<HostCopy, String> {
    let fragments_by_chip = array(field(value, "srcs_and_dsts")?)?.iter().map(|chip|
        array(chip)?.iter().map(|value| {
            let pair = array(value)?;
            Ok(CopyFragment { source: copy_slice(at(pair, 0)?)?, destination: copy_slice(at(pair, 1)?)? })
        }).collect::<Result<Vec<_>, String>>()).collect::<Result<Vec<_>, String>>()?;
    Ok(HostCopy { input: number(field(value, "input")?)?, output: number(field(value, "output")?)?,
        is_htod: boolean(field(value, "is_htod")?)?, fragments_by_chip })
}

fn copy_slice(value: &CborValue) -> Result<CopySlice, String> {
    let axes = array(field(value, "axes")?)?.iter().map(|axis| Ok(StridedAxis {
        tag: match field(axis, "tag")? {
            CborValue::Text(tag) if tag == "None" => AxisTag::None,
            CborValue::Text(tag) if tag == "Broadcast" => AxisTag::Broadcast,
            value => AxisTag::Other(value.clone()),
        }, size: number(field(axis, "size")?)?, stride: number(field(axis, "stride")?)?,
    })).collect::<Result<Vec<_>, String>>()?;
    Ok(CopySlice { axes, base: number(field(value, "base")?)? })
}

fn logical_shape(value: &CborValue) -> Result<Vec<u64>, String> {
    if let Some(shape) = get(value, "UnlabeledShape") {
        return array(field(field(shape, "inner")?, "sizes")?)?.iter().map(number).collect();
    }
    if let Some(shape) = get(value, "TaggedShape") {
        return array(field(field(shape, "inner")?, "inner")?)?.iter()
            .map(|axis| number(field(axis, "size")?)).collect();
    }
    if let Some(shape) = get(value, "DramShape") {
        return array(field(field(field(shape, "inner")?, "intra_chip_axes")?, "axes")?)?
            .iter().map(|axis| number(field(axis, "size")?)).collect();
    }
    Err("EDF public logical shape".into())
}

fn get<'a>(value: &'a CborValue, name: &str) -> Option<&'a CborValue> {
    match value { CborValue::Map(values) => values.iter().find_map(|(key, value)|
        if matches!(key, CborValue::Text(key) if key == name) { Some(value) } else { None }),
        CborValue::Tag(_, value) => get(value, name), _ => None }
}
fn field<'a>(value: &'a CborValue, name: &str) -> Result<&'a CborValue, String> {
    get(value, name).ok_or_else(|| format!("EDF requires field {name}"))
}
fn array(value: &CborValue) -> Result<&[CborValue], String> {
    match value { CborValue::Array(values) => Ok(values), _ => Err("EDF array".into()) }
}
fn map(value: &CborValue) -> Result<&[(CborValue, CborValue)], String> {
    match value { CborValue::Map(values) => Ok(values), _ => Err("EDF map".into()) }
}
fn at(values: &[CborValue], index: usize) -> Result<&CborValue, String> {
    values.get(index).ok_or_else(|| format!("EDF requires array item {index}"))
}
fn number(value: &CborValue) -> Result<u64, String> {
    match value { CborValue::Unsigned(value) => Ok(*value), CborValue::Integer(value) =>
        u64::try_from(*value).map_err(|error| error.to_string()), _ => Err("EDF unsigned value".into()) }
}
fn count(value: &CborValue) -> Result<usize, String> {
    usize::try_from(number(value)?).map_err(|error| error.to_string())
}
fn text(value: &CborValue) -> Result<&str, String> {
    match value { CborValue::Text(value) => Ok(value), _ => Err("EDF text value".into()) }
}
fn boolean(value: &CborValue) -> Result<bool, String> {
    match value { CborValue::Bool(value) => Ok(*value), _ => Err("EDF boolean value".into()) }
}
fn numeric_map(value: &CborValue) -> Result<BTreeMap<u64, u64>, String> {
    map(value)?.iter().map(|(key, value)| Ok((number(key)?, number(value)?))).collect()
}

struct CborReader { input: BufReader<File>, path: PathBuf, end: u64 }

impl CborReader {
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let position = self.input.stream_position().map_err(|error| error.to_string())?;
        if position.checked_add(N as u64).is_none_or(|end| end > self.end) {
            return Err("EDF CBOR field requires complete bytes".into());
        }
        let mut bytes = [0; N]; self.input.read_exact(&mut bytes).map_err(|error| error.to_string())?;
        Ok(bytes)
    }
    fn argument(&mut self, value: u8) -> Result<u64, String> {
        match value { 0..=23 => Ok(u64::from(value)), 24 => Ok(u64::from(self.bytes::<1>()?[0])),
            25 => Ok(u64::from(u16::from_be_bytes(self.bytes()?))),
            26 => Ok(u64::from(u32::from_be_bytes(self.bytes()?))), 27 => Ok(u64::from_be_bytes(self.bytes()?)),
            _ => Err("EDF CBOR requires a definite extent".into()) }
    }
    fn value(&mut self) -> Result<CborValue, String> {
        let head = self.bytes::<1>()?[0];
        let argument = self.argument(head & 31)?;
        Ok(match head >> 5 {
            0 => CborValue::Unsigned(argument), 1 => CborValue::Integer(
                i64::try_from(-1i128 - i128::from(argument)).map_err(|error| error.to_string())?),
            2 => {
                let offset = self.input.stream_position().map_err(|error| error.to_string())?;
                let end = offset.checked_add(argument).filter(|end| *end <= self.end)
                    .ok_or("EDF byte arena extent")?;
                self.input.seek(SeekFrom::Start(end)).map_err(|error| error.to_string())?;
                CborValue::FileBytes { path: self.path.clone(), offset, len: argument }
            }
            3 => {
                let offset = self.input.stream_position().map_err(|error| error.to_string())?;
                if offset.checked_add(argument).is_none_or(|end| end > self.end) { return Err("EDF text extent".into()); }
                let mut bytes = vec![0; usize::try_from(argument).map_err(|error| error.to_string())?];
                self.input.read_exact(&mut bytes).map_err(|error| error.to_string())?;
                CborValue::Text(String::from_utf8(bytes).map_err(|error| error.to_string())?)
            }
            4 => CborValue::Array((0..argument).map(|_| self.value()).collect::<Result<_, _>>()?),
            5 => CborValue::Map((0..argument).map(|_| Ok((self.value()?, self.value()?))).collect::<Result<_, String>>()?),
            6 => CborValue::Tag(argument, Box::new(self.value()?)),
            7 => match head & 31 { 20 => CborValue::Bool(false), 21 => CborValue::Bool(true),
                22 | 23 => CborValue::Null, 26 => CborValue::Float32(f32::from_bits(argument as u32)),
                27 => CborValue::Float64(f64::from_bits(argument)), _ => return Err("EDF CBOR scalar value".into()) },
            _ => return Err("EDF CBOR value".into()),
        })
    }
}
