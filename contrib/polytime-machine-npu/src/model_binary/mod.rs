//! Independent writers for Furiosa Executable Bundles and EDF frames.
//!
//! The caller supplies model metadata and device program data. This module
//! serializes those values into the FXB v2 ZIP/JSON container and EDF CBOR
//! frame used by the serving loader.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

const EDF_PADDING: [u8; 16] = [0; 16];

#[derive(Debug)]
pub enum ModelBinaryError {
    Invalid(&'static str),
    Limit(&'static str),
    #[cfg(feature = "std")]
    Io(std::io::Error),
}

impl fmt::Display for ModelBinaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(message) | Self::Limit(message) => f.write_str(message),
            #[cfg(feature = "std")]
            Self::Io(error) => write!(f, "{error}"),
        }
    }
}

impl core::error::Error for ModelBinaryError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            #[cfg(feature = "std")]
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

pub type Result<T> = core::result::Result<T, ModelBinaryError>;

/// JSON values for model configuration and kernel bucket metadata.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Integer(i64),
    Unsigned(u64),
    Decimal(f64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl JsonValue {
    fn append_json(&self, output: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Null => output.extend_from_slice(b"null"),
            Self::Bool(true) => output.extend_from_slice(b"true"),
            Self::Bool(false) => output.extend_from_slice(b"false"),
            Self::Integer(value) => output.extend_from_slice(value.to_string().as_bytes()),
            Self::Unsigned(value) => output.extend_from_slice(value.to_string().as_bytes()),
            Self::Decimal(value) => {
                output.extend_from_slice(alloc::format!("{value}").as_bytes());
            }
            Self::String(value) => append_json_string(output, value),
            Self::Array(items) => {
                output.push(b'[');
                for (index, item) in items.iter().enumerate() {
                    if index != 0 {
                        output.push(b',');
                    }
                    item.append_json(output)?;
                }
                output.push(b']');
            }
            Self::Object(fields) => {
                output.push(b'{');
                for (index, (name, value)) in fields.iter().enumerate() {
                    if index != 0 {
                        output.push(b',');
                    }
                    append_json_string(output, name);
                    output.push(b':');
                    value.append_json(output)?;
                }
                output.push(b'}');
            }
        }
        Ok(())
    }
}

fn append_json_string(output: &mut Vec<u8>, value: &str) {
    output.push(b'"');
    for character in value.chars() {
        match character {
            '"' => output.extend_from_slice(b"\\\""),
            '\\' => output.extend_from_slice(b"\\\\"),
            '\n' => output.extend_from_slice(b"\\n"),
            '\r' => output.extend_from_slice(b"\\r"),
            '\t' => output.extend_from_slice(b"\\t"),
            '\u{0008}' => output.extend_from_slice(b"\\b"),
            '\u{000c}' => output.extend_from_slice(b"\\f"),
            character if (character as u32) < 0x20 => {
                output.extend_from_slice(b"\\u00");
                let byte = character as u8;
                output.push(hex_digit(byte >> 4));
                output.push(hex_digit(byte & 0x0f));
            }
            character => {
                let mut buffer = [0; 4];
                output.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    output.push(b'"');
}

fn hex_digit(value: u8) -> u8 {
    b"0123456789abcdef"[usize::from(value)]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxbVersion {
    pub version: String,
    pub revision: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParallelConfig {
    pub tensor_parallel_size: u32,
    pub pipeline_parallel_size: u32,
}

/// A kernel bucket and the EDF file that implements it.
#[derive(Clone, Debug, PartialEq)]
pub struct KernelVariant {
    /// One scheduler bucket discriminator and its metadata.
    pub bucket: JsonValue,
    pub file: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FxbManifest {
    pub uuid: String,
    pub created_at: String,
    pub furiosa_llm: FxbVersion,
    pub furiosa_compiler: FxbVersion,
    /// Architecture name and all model configuration fields used by the loader.
    pub model: BTreeMap<String, JsonValue>,
    pub parallel_config: ParallelConfig,
    pub kernels: BTreeMap<String, Vec<KernelVariant>>,
    pub extras: BTreeMap<String, JsonValue>,
}

impl FxbManifest {
    /// Serialize the observed FXB format version 2 manifest schema.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        output.extend_from_slice(b"{\"format_version\":2,\"uuid\":");
        append_json_string(&mut output, &self.uuid);
        output.extend_from_slice(b",\"created_at\":");
        append_json_string(&mut output, &self.created_at);
        output.extend_from_slice(b",\"versions\":{\"furiosa_llm\":");
        append_version(&mut output, &self.furiosa_llm);
        output.extend_from_slice(b",\"furiosa_compiler\":");
        append_version(&mut output, &self.furiosa_compiler);
        output.extend_from_slice(b"},\"model\":");
        JsonValue::Object(self.model.clone()).append_json(&mut output)?;
        output.extend_from_slice(b",\"parallel_config\":{\"tensor_parallel_size\":");
        output.extend_from_slice(self.parallel_config.tensor_parallel_size.to_string().as_bytes());
        output.extend_from_slice(b",\"pipeline_parallel_size\":");
        output.extend_from_slice(self.parallel_config.pipeline_parallel_size.to_string().as_bytes());
        output.extend_from_slice(b"},\"kernels\":{");
        for (index, (name, variants)) in self.kernels.iter().enumerate() {
            if index != 0 {
                output.push(b',');
            }
            append_json_string(&mut output, name);
            output.extend_from_slice(b":[");
            for (bucket_index, variant) in variants.iter().enumerate() {
                if bucket_index != 0 {
                    output.push(b',');
                }
                output.extend_from_slice(b"{\"bucket\":");
                variant.bucket.append_json(&mut output)?;
                output.extend_from_slice(b",\"file\":");
                append_json_string(&mut output, &variant.file);
                output.push(b'}');
            }
            output.push(b']');
        }
        output.extend_from_slice(b"},\"extras\":");
        JsonValue::Object(self.extras.clone()).append_json(&mut output)?;
        output.push(b'}');
        Ok(output)
    }
}

fn append_version(output: &mut Vec<u8>, version: &FxbVersion) {
    output.extend_from_slice(b"{\"version\":");
    append_json_string(output, &version.version);
    output.extend_from_slice(b",\"revision\":");
    append_json_string(output, &version.revision);
    output.push(b'}');
}

/// CBOR values for a self-generated EDF object, including NPU task bytes.
#[derive(Clone, Debug, PartialEq)]
pub enum CborValue {
    Null,
    Bool(bool),
    Integer(i64),
    Unsigned(u64),
    Float32(f32),
    Float64(f64),
    Bytes(Vec<u8>),
    #[cfg(feature = "std")]
    FileBytes { path: std::path::PathBuf, offset: u64, len: u64 },
    Text(String),
    Array(Vec<Self>),
    Map(Vec<(Self, Self)>),
    Tag(u64, Box<Self>),
}

pub fn encode_cbor(value: &CborValue) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    emit_cbor(value, &mut |bytes| {
        output.extend_from_slice(bytes);
        Ok(())
    })?;
    Ok(output)
}

/// Stream CBOR values, including file-backed byte strings, into a payload file.
#[cfg(feature = "std")]
pub fn write_cbor_file(path: impl AsRef<std::path::Path>, value: &CborValue) -> Result<()> {
    use std::io::Write;

    let file = std::fs::File::create(path).map_err(ModelBinaryError::Io)?;
    let mut output = std::io::BufWriter::new(file);
    emit_cbor(value, &mut |bytes| output.write_all(bytes).map_err(ModelBinaryError::Io))?;
    output.flush().map_err(ModelBinaryError::Io)
}

fn emit_cbor(
    value: &CborValue,
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    match value {
        CborValue::Null => emit(&[0xf6])?,
        CborValue::Bool(false) => emit(&[0xf4])?,
        CborValue::Bool(true) => emit(&[0xf5])?,
        CborValue::Integer(number) if *number >= 0 => {
            emit_cbor_head(emit, 0, *number as u64)?
        }
        CborValue::Integer(number) => emit_cbor_head(emit, 1, (-1_i128 - i128::from(*number)) as u64)?,
        CborValue::Unsigned(number) => emit_cbor_head(emit, 0, *number)?,
        CborValue::Float32(number) => {
            emit(&[0xfa])?;
            emit(&number.to_bits().to_be_bytes())?;
        }
        CborValue::Float64(number) => {
            emit(&[0xfb])?;
            emit(&number.to_bits().to_be_bytes())?;
        }
        CborValue::Bytes(bytes) => {
            emit_cbor_head(emit, 2, bytes.len() as u64)?;
            emit(bytes)?;
        }
        #[cfg(feature = "std")]
        CborValue::FileBytes { path, offset, len } => {
            emit_cbor_head(emit, 2, *len)?;
            read_file_range(path, *offset, *len, emit)?;
        }
        CborValue::Text(string) => {
            emit_cbor_head(emit, 3, string.len() as u64)?;
            emit(string.as_bytes())?;
        }
        CborValue::Array(items) => {
            emit_cbor_head(emit, 4, items.len() as u64)?;
            for item in items {
                emit_cbor(item, emit)?;
            }
        }
        CborValue::Map(fields) => {
            emit_cbor_head(emit, 5, fields.len() as u64)?;
            for (key, item) in fields {
                emit_cbor(key, emit)?;
                emit_cbor(item, emit)?;
            }
        }
        CborValue::Tag(tag, item) => {
            emit_cbor_head(emit, 6, *tag)?;
            emit_cbor(item, emit)?;
        }
    }
    Ok(())
}

fn emit_cbor_head(
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
    major: u8,
    value: u64,
) -> Result<()> {
    let mut output = [0_u8; 9];
    let tag = major << 5;
    let length = if value <= 23 {
        output[0] = tag | value as u8;
        1
    } else if value <= u64::from(u8::MAX) {
        output[0] = tag | 24;
        output[1] = value as u8;
        2
    } else if value <= u64::from(u16::MAX) {
        output[0] = tag | 25;
        output[1..3].copy_from_slice(&(value as u16).to_be_bytes());
        3
    } else if value <= u64::from(u32::MAX) {
        output[0] = tag | 26;
        output[1..5].copy_from_slice(&(value as u32).to_be_bytes());
        5
    } else {
        output[0] = tag | 27;
        output[1..9].copy_from_slice(&value.to_be_bytes());
        9
    };
    emit(&output[..length])
}

#[cfg(feature = "std")]
fn read_file_range(
    path: &std::path::Path,
    offset: u64,
    len: u64,
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = std::fs::File::open(path).map_err(ModelBinaryError::Io)?;
    file.seek(SeekFrom::Start(offset)).map_err(ModelBinaryError::Io)?;
    let mut remaining = len;
    let mut buffer = [0_u8; 1024 * 1024];
    while remaining != 0 {
        let take = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..take]).map_err(ModelBinaryError::Io)?;
        emit(&buffer[..take])?;
        remaining -= take as u64;
    }
    Ok(())
}

/// Frame a CBOR-encoded `{"Edf": ...}` object as an EDF file.
pub fn encode_edf(cbor_payload: &[u8]) -> Result<Vec<u8>> {
    let payload_len = u64::try_from(cbor_payload.len())
        .map_err(|_| ModelBinaryError::Limit("EDF payload exceeds u64"))?;
    let mut output = Vec::with_capacity(cbor_payload.len().saturating_add(24));
    output.extend_from_slice(&payload_len.to_le_bytes());
    output.extend_from_slice(cbor_payload);
    output.extend_from_slice(&EDF_PADDING);
    Ok(output)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdfImage {
    /// Bundle-relative path under `edfs/`.
    pub path: String,
    /// CBOR document with one top-level `Edf` map; the FXB writer adds framing.
    pub cbor_payload: Vec<u8>,
}

impl EdfImage {
    pub fn from_cbor_value(path: String, edf: &CborValue) -> Result<Self> {
        Ok(Self {
            path,
            cbor_payload: encode_cbor(edf)?,
        })
    }
}

/// One device instruction stream stored inside an FXB EDF node.
#[derive(Clone, Debug, PartialEq)]
pub struct FxbDeviceProgram {
    pub chip: u32,
    pub cluster: u32,
    pub bytes: Vec<u8>,
    /// Optional compiler source trace in the EDF `binary_info` format.
    pub backtraces: Option<CborValue>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskTensorBinding {
    pub tensor_index: u64,
    pub block_index: u64,
    pub offset: u64,
    pub size_in_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdfBlock {
    pub size: u64,
    /// `NpuDram`, `NpuDramShared`, or the exact loader buffer kind.
    pub kind: String,
    pub buffer: EdfBytes,
}

/// Bytes embedded in an EDF block; large weight arenas stay file-backed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EdfBytes {
    Inline(Vec<u8>),
    #[cfg(feature = "std")]
    File { path: std::path::PathBuf, offset: u64, len: u64 },
}

impl EdfBytes {
    fn cbor_value(&self) -> CborValue {
        match self {
            Self::Inline(bytes) => CborValue::Bytes(bytes.clone()),
            #[cfg(feature = "std")]
            Self::File { path, offset, len } => CborValue::FileBytes {
                path: path.clone(), offset: *offset, len: *len,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRange {
    pub block_index: u64,
    pub offset: u64,
    pub size_in_bytes: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WeightBlock {
    pub block: EdfBlock,
    /// EDF host shape descriptor, commonly `{axes, offset}`.
    pub host_shape: CborValue,
    /// EDF distributed DRAM shape descriptor.
    pub dram_shape: CborValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackBlock {
    pub block: EdfBlock,
    pub tensor_offsets: BTreeMap<u64, u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TensorSignature {
    pub npu_tensor: CborValue,
    pub intra_chip_size: Option<u64>,
    pub original_tensor: CborValue,
    pub element_type: String,
}

impl TensorSignature {
    pub fn distributed(
        shape: &DistributedShape,
        original_axes: &[TaggedAxis],
        element_type: String,
    ) -> Self {
        Self {
            npu_tensor: shape.as_tensor_shape(),
            intra_chip_size: None,
            original_tensor: tagged_tensor_shape(original_axes),
            element_type,
        }
    }
}

/// Axis labels carried by EDF tensor shapes and copy fragments.
#[derive(Clone, Debug, PartialEq)]
pub enum AxisTag {
    None,
    Broadcast,
    LabelStride { label: String, stride: u64 },
    Other(CborValue),
}

impl AxisTag {
    fn to_cbor(&self) -> CborValue {
        match self {
            Self::None => CborValue::Text("None".into()),
            Self::Broadcast => CborValue::Text("Broadcast".into()),
            Self::LabelStride { label, stride } => cbor_map_text([(
                "LabelStride",
                cbor_map_text([
                    ("label", cbor_map_text([("inner", CborValue::Text(label.clone()))])),
                    ("stride", CborValue::Unsigned(*stride)),
                ]),
            )]),
            Self::Other(value) => value.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TaggedAxis {
    pub tag: AxisTag,
    pub size: u64,
}

impl TaggedAxis {
    fn to_cbor(&self) -> CborValue {
        cbor_map_text([
            ("tag", self.tag.to_cbor()),
            ("size", CborValue::Unsigned(self.size)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct StridedAxis {
    pub tag: AxisTag,
    pub size: u64,
    pub stride: u64,
}

impl StridedAxis {
    fn to_cbor(&self) -> CborValue {
        cbor_map_text([
            ("tag", self.tag.to_cbor()),
            ("size", CborValue::Unsigned(self.size)),
            ("stride", CborValue::Unsigned(self.stride)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct StridedShape {
    pub axes: Vec<StridedAxis>,
    pub offset: u64,
}

impl StridedShape {
    pub fn to_cbor(&self) -> CborValue {
        cbor_map_text([
            ("axes", CborValue::Array(self.axes.iter().map(StridedAxis::to_cbor).collect())),
            ("offset", CborValue::Unsigned(self.offset)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DistributedShape {
    pub inter_chip_axes: Vec<TaggedAxis>,
    pub intra_chip_axes: StridedShape,
}

impl DistributedShape {
    /// Shape body used by `weight_block.dram_shape`.
    pub fn to_cbor(&self) -> CborValue {
        cbor_map_text([
            ("inter_chip_axes", cbor_map_text([(
                "inner",
                CborValue::Array(self.inter_chip_axes.iter().map(TaggedAxis::to_cbor).collect()),
            )])),
            ("intra_chip_axes", self.intra_chip_axes.to_cbor()),
        ])
    }

    /// Tagged `DramShape` used by tensor placeholders and signatures.
    pub fn as_tensor_shape(&self) -> CborValue {
        cbor_map_text([("DramShape", cbor_map_text([("inner", self.to_cbor())]))])
    }
}

/// Tagged model-space shape used by host placeholders and signatures.
pub fn tagged_tensor_shape(axes: &[TaggedAxis]) -> CborValue {
    cbor_map_text([("TaggedShape", cbor_map_text([(
        "inner",
        cbor_map_text([(
            "inner",
            CborValue::Array(axes.iter().map(TaggedAxis::to_cbor).collect()),
        )]),
    )]))])
}

/// Device placeholder metadata preserving its source model-space axes.
pub fn original_shape_metadata(axes: &[TaggedAxis]) -> CborValue {
    cbor_map_text([("OriginalShape", cbor_map_text([(
        "inner",
        CborValue::Array(axes.iter().map(TaggedAxis::to_cbor).collect()),
    )]))])
}

/// Device placeholder metadata describing inter-chip distribution.
pub fn inter_chip_context_metadata(
    chip: Option<&TaggedAxis>,
    cluster: Option<&TaggedAxis>,
    split: Vec<CborValue>,
) -> CborValue {
    cbor_map_text([("InterChipContext", cbor_map_text([
        ("chip", chip.map(TaggedAxis::to_cbor).unwrap_or(CborValue::Null)),
        ("cluster", cluster.map(TaggedAxis::to_cbor).unwrap_or(CborValue::Null)),
        ("split", CborValue::Array(split)),
    ]))])
}

#[derive(Clone, Debug, PartialEq)]
pub struct CopySlice {
    pub axes: Vec<StridedAxis>,
    pub base: u64,
}

impl CopySlice {
    fn to_cbor(&self) -> CborValue {
        cbor_map_text([
            ("axes", CborValue::Array(self.axes.iter().map(StridedAxis::to_cbor).collect())),
            ("base", CborValue::Unsigned(self.base)),
        ])
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CopyFragment {
    pub source: CopySlice,
    pub destination: CopySlice,
}

/// Copy fragments grouped by chip, matching EDF `srcs_and_dsts` nesting.
pub fn copy_fragments_by_chip(chips: &[Vec<CopyFragment>]) -> CborValue {
    CborValue::Array(chips.iter().map(|fragments| {
        CborValue::Array(fragments.iter().map(|fragment| {
            CborValue::Array(vec![fragment.source.to_cbor(), fragment.destination.to_cbor()])
        }).collect())
    }).collect())
}

#[derive(Clone, Debug, PartialEq)]
pub struct EdfSignature {
    /// Input signature and the EDF input flag for each input tensor.
    pub inputs: Vec<(TensorSignature, bool)>,
    pub outputs: Vec<TensorSignature>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TensorPlaceholder {
    pub shape: CborValue,
    pub element_type: String,
    pub buffer: Vec<u8>,
    pub buffer_type: String,
    pub name: String,
    pub source: CborValue,
    pub metadata: Vec<CborValue>,
}

impl TensorPlaceholder {
    /// Host-visible endpoint of an EDF tensor transfer.
    pub fn host(shape: CborValue, element_type: String) -> Self {
        Self {
            shape,
            element_type,
            buffer: Vec::new(),
            buffer_type: "Unknown".into(),
            name: String::new(),
            source: CborValue::Text("Unknown".into()),
            metadata: Vec::new(),
        }
    }

    /// NPU DRAM tensor with its original shape and chip distribution metadata.
    pub fn dram(
        name: String,
        shape: &DistributedShape,
        original_axes: &[TaggedAxis],
        element_type: String,
        chip: Option<&TaggedAxis>,
        cluster: Option<&TaggedAxis>,
        split: Vec<CborValue>,
    ) -> Self {
        Self {
            shape: shape.as_tensor_shape(),
            element_type,
            buffer: Vec::new(),
            buffer_type: "Dram".into(),
            name,
            source: CborValue::Text("Unknown".into()),
            metadata: vec![
                original_shape_metadata(original_axes),
                inter_chip_context_metadata(chip, cluster, split),
            ],
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct EdfCopyNode {
    pub input: u64,
    pub output: u64,
    /// The EDF copy-shape/fragment list for this transfer.
    pub srcs_and_dsts: CborValue,
    pub is_htod: bool,
}

/// Placement of one NPU task or one indexed copy in an EDF graph.
///
/// The order is supplied by the compiler's graph scheduler. In particular,
/// input copies can precede the task and output copies can follow it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdfNodePosition {
    Npu,
    Copy(usize),
}

/// Complete descriptors for one EDF `Npu` node and its surrounding graph.
///
/// `images` covers every chip/cluster pair. The resulting `EdfImage` can be
/// supplied directly to `write_fxb_file` or `encode_fxb`.
#[derive(Clone, Debug, PartialEq)]
pub struct EdfNpuTask {
    pub chip_count: u32,
    pub clusters_per_chip: u32,
    pub images: Vec<FxbDeviceProgram>,
    pub inputs: Vec<TaskTensorBinding>,
    pub outputs: Vec<TaskTensorBinding>,
    pub io_blocks: Vec<EdfBlock>,
    pub io_block_map: BTreeMap<u64, BlockRange>,
    pub weight_block: WeightBlock,
    pub dram_stack_blocks: Vec<StackBlock>,
    pub sram_stack_size: u64,
    /// EDF public input and output placeholder indices.
    pub public_inputs: Vec<u64>,
    pub public_outputs: Vec<u64>,
    pub placeholders: BTreeMap<u64, TensorPlaceholder>,
    pub copies: BTreeMap<u64, u64>,
    pub copy_nodes: Vec<EdfCopyNode>,
    pub signature: EdfSignature,
}

impl EdfNpuTask {
    /// Build an EDF image from device instructions and typed tensor/memory descriptors.
    pub fn encode_image(&self, path: String) -> Result<EdfImage> {
        let mut order = Vec::with_capacity(self.copy_nodes.len().saturating_add(1));
        order.push(EdfNodePosition::Npu);
        order.extend((0..self.copy_nodes.len()).map(EdfNodePosition::Copy));
        self.encode_image_with_order(path, &order)
    }

    /// Build an EDF image with graph node order chosen by the compiler.
    pub fn encode_image_with_order(
        &self,
        path: String,
        order: &[EdfNodePosition],
    ) -> Result<EdfImage> {
        let edf = self.cbor_value_with_order(order)?;
        EdfImage::from_cbor_value(path, &edf)
    }

    /// Write an EDF CBOR payload directly to disk for large model weights.
    #[cfg(feature = "std")]
    pub fn encode_image_file(
        &self,
        path: String,
        cbor_payload_path: std::path::PathBuf,
    ) -> Result<EdfFileSource> {
        let mut order = Vec::with_capacity(self.copy_nodes.len().saturating_add(1));
        order.push(EdfNodePosition::Npu);
        order.extend((0..self.copy_nodes.len()).map(EdfNodePosition::Copy));
        self.encode_image_file_with_order(path, cbor_payload_path, &order)
    }

    /// Write a file-backed EDF with explicit graph node order.
    #[cfg(feature = "std")]
    pub fn encode_image_file_with_order(
        &self,
        path: String,
        cbor_payload_path: std::path::PathBuf,
        order: &[EdfNodePosition],
    ) -> Result<EdfFileSource> {
        let edf = self.cbor_value_with_order(order)?;
        write_cbor_file(&cbor_payload_path, &edf)?;
        Ok(EdfFileSource { path, cbor_payload_path })
    }

    fn cbor_value_with_order(&self, order: &[EdfNodePosition]) -> Result<CborValue> {
        let binary_map = self.encode_binary_map()?;
        let task_data = cbor_map_text([
            ("inputs", CborValue::Array(self.inputs.iter().map(binding_value).collect())),
            ("outputs", CborValue::Array(self.outputs.iter().map(binding_value).collect())),
            ("io_blocks", CborValue::Array(self.io_blocks.iter().map(block_value).collect())),
            ("io_block_map", CborValue::Map(self.io_block_map.iter().map(|(tensor, range)| {
                (CborValue::Unsigned(*tensor), CborValue::Array(vec![
                    CborValue::Unsigned(range.block_index),
                    CborValue::Unsigned(range.offset),
                    CborValue::Unsigned(range.size_in_bytes),
                ]))
            }).collect())),
            ("weight_block", cbor_map_text([
                ("block", block_value(&self.weight_block.block)),
                ("host_shape", self.weight_block.host_shape.clone()),
                ("dram_shape", self.weight_block.dram_shape.clone()),
            ])),
            ("dram_stack_blocks", CborValue::Array(self.dram_stack_blocks.iter().map(|stack| {
                CborValue::Array(vec![
                    block_value(&stack.block),
                    CborValue::Map(stack.tensor_offsets.iter().map(|(tensor, offset)| {
                        (CborValue::Unsigned(*tensor), CborValue::Unsigned(*offset))
                    }).collect()),
                ])
            }).collect())),
            ("sram_stack_size", CborValue::Unsigned(self.sram_stack_size)),
        ]);
        let npu_node = cbor_map_text([("Npu", cbor_map_text([
            ("task_binaries_map", binary_map),
            ("task_data", task_data),
        ]))]);
        let mut nodes = Vec::with_capacity(order.len());
        for position in order {
            match *position {
                EdfNodePosition::Npu => nodes.push(npu_node.clone()),
                EdfNodePosition::Copy(index) => {
                    let copy = &self.copy_nodes[index];
                    nodes.push(cbor_map_text([("Copy", cbor_map_text([
                        ("input", CborValue::Unsigned(copy.input)),
                        ("output", CborValue::Unsigned(copy.output)),
                        ("srcs_and_dsts", copy.srcs_and_dsts.clone()),
                        ("is_htod", CborValue::Bool(copy.is_htod)),
                    ]))]));
                }
            }
        }
        let placeholders = CborValue::Map(self.placeholders.iter().map(|(index, placeholder)| {
            (CborValue::Unsigned(*index), cbor_map_text([
                ("shape", placeholder.shape.clone()),
                ("element_type", CborValue::Text(placeholder.element_type.clone())),
                ("buffer", CborValue::Bytes(placeholder.buffer.clone())),
                ("buffer_type", CborValue::Text(placeholder.buffer_type.clone())),
                ("name", CborValue::Text(placeholder.name.clone())),
                ("source", placeholder.source.clone()),
                ("metadata", CborValue::Array(placeholder.metadata.clone())),
            ]))
        }).collect());
        let signature = cbor_map_text([
            ("inputs", CborValue::Array(self.signature.inputs.iter().map(|(tensor, flag)| {
                CborValue::Array(vec![signature_value(tensor), CborValue::Bool(*flag)])
            }).collect())),
            ("outputs", CborValue::Array(self.signature.outputs.iter().map(signature_value).collect())),
        ]);
        let edf = cbor_map_text([("Edf", cbor_map_text([
            ("nodes", CborValue::Array(nodes)),
            ("inputs", CborValue::Array(self.public_inputs.iter().copied().map(CborValue::Unsigned).collect())),
            ("outputs", CborValue::Array(self.public_outputs.iter().copied().map(CborValue::Unsigned).collect())),
            ("placeholders", cbor_map_text([("inner", placeholders)])),
            ("copies", CborValue::Map(self.copies.iter().map(|(source, target)| {
                (CborValue::Unsigned(*source), CborValue::Unsigned(*target))
            }).collect())),
            ("signature", signature),
        ]))]);
        Ok(edf)
    }

    /// Build a complete framed `.edf` file for standalone storage.
    pub fn encode_framed_edf(&self, path: String) -> Result<Vec<u8>> {
        let image = self.encode_image(path)?;
        encode_edf(&image.cbor_payload)
    }

    fn encode_binary_map(&self) -> Result<CborValue> {
        let largest = self.images.iter().map(|image| image.bytes.len()).max().unwrap_or(0);
        let slot_size = largest.checked_add(255)
            .ok_or(ModelBinaryError::Limit("FXB device program length overflow"))? & !255;
        let total_size = slot_size.checked_mul(self.images.len())
            .ok_or(ModelBinaryError::Limit("FXB device binary array length overflow"))?;
        let mut binaries = Vec::with_capacity(total_size);
        let mut infos = Vec::with_capacity(self.images.len());
        let mut images: Vec<_> = self.images.iter().collect();
        images.sort_unstable_by_key(|image| (image.chip, image.cluster));
        for image in images {
            binaries.extend_from_slice(&image.bytes);
            binaries.resize(binaries.len() + slot_size - image.bytes.len(), 0);
            let backtraces = image.backtraces.clone().unwrap_or_else(empty_backtraces);
            let info = cbor_map_text([
                ("actual_binary_size", CborValue::Unsigned(image.bytes.len() as u64)),
                ("backtraces", backtraces),
            ]);
            infos.push((
                CborValue::Text(alloc::format!("chip{}_cluster{}", image.chip, image.cluster)),
                CborValue::Array(vec![info]),
            ));
        }
        Ok(cbor_map_text([
            ("binaries", CborValue::Bytes(binaries)),
            ("binary_shape", CborValue::Array(vec![
                CborValue::Unsigned(u64::from(self.chip_count)),
                CborValue::Unsigned(u64::from(self.clusters_per_chip)),
                CborValue::Unsigned(1),
                CborValue::Unsigned(slot_size as u64),
            ])),
            ("binary_info", CborValue::Map(infos)),
        ]))
    }
}

fn cbor_map_text<const N: usize>(fields: [(&str, CborValue); N]) -> CborValue {
    CborValue::Map(fields.into_iter().map(|(name, value)| {
        (CborValue::Text(name.to_string()), value)
    }).collect())
}

fn binding_value(binding: &TaskTensorBinding) -> CborValue {
    cbor_map_text([
        ("tensor_index", CborValue::Unsigned(binding.tensor_index)),
        ("block_index", CborValue::Unsigned(binding.block_index)),
        ("offset", CborValue::Unsigned(binding.offset)),
        ("size_in_bytes", CborValue::Unsigned(binding.size_in_bytes)),
    ])
}

fn block_value(block: &EdfBlock) -> CborValue {
    cbor_map_text([
        ("size", CborValue::Unsigned(block.size)),
        ("kind", CborValue::Text(block.kind.clone())),
        ("buffer", block.buffer.cbor_value()),
    ])
}

fn signature_value(signature: &TensorSignature) -> CborValue {
    cbor_map_text([
        ("npu_tensor", signature.npu_tensor.clone()),
        ("intra_chip_size", signature.intra_chip_size.map(CborValue::Unsigned).unwrap_or(CborValue::Null)),
        ("original_tensor", signature.original_tensor.clone()),
        ("element_type", CborValue::Text(signature.element_type.clone())),
    ])
}

fn empty_backtraces() -> CborValue {
    cbor_map_text([
        ("inner", CborValue::Array(Vec::new())),
        ("max_profile_count", cbor_map_text([
            ("Trace", CborValue::Unsigned(0)),
            ("Warn", CborValue::Unsigned(0)),
            ("Debug", CborValue::Unsigned(0)),
            ("Error", CborValue::Unsigned(0)),
            ("Info", CborValue::Unsigned(0)),
        ])),
    ])
}

/// Assemble a ZIP STORE FXB in memory.
pub fn encode_fxb(manifest: &FxbManifest, edfs: &[EdfImage]) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    write_archive(manifest, edfs, &mut |chunk| {
        output.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(output)
}

/// Stream an FXB to the exact requested output path.
#[cfg(feature = "std")]
pub fn write_fxb_file(
    path: impl AsRef<std::path::Path>,
    manifest: &FxbManifest,
    edfs: &[EdfImage],
) -> Result<()> {
    use std::io::Write;

    let file = std::fs::File::create(path).map_err(ModelBinaryError::Io)?;
    let mut file = std::io::BufWriter::new(file);
    write_archive(manifest, edfs, &mut |chunk| {
        file.write_all(chunk).map_err(ModelBinaryError::Io)
    })?;
    file.flush().map_err(ModelBinaryError::Io)
}

/// EDF payload stored outside the archive until the FXB writer streams it.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct EdfFileSource {
    pub path: String,
    pub cbor_payload_path: std::path::PathBuf,
}

/// Source for one EDF member of an FXB archive.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub enum EdfArchiveSource {
    Inline(EdfImage),
    File(EdfFileSource),
}

/// Write an FXB while retaining file-backed EDF payloads on disk.
#[cfg(feature = "std")]
pub fn write_fxb_file_streaming(
    path: impl AsRef<std::path::Path>,
    manifest: &FxbManifest,
    edfs: &[EdfArchiveSource],
) -> Result<()> {
    use std::io::Write;

    let file = std::fs::File::create(path).map_err(ModelBinaryError::Io)?;
    let mut file = std::io::BufWriter::new(file);
    write_archive_sources(manifest, edfs, &mut |chunk| {
        file.write_all(chunk).map_err(ModelBinaryError::Io)
    })?;
    file.flush().map_err(ModelBinaryError::Io)
}

/// Stream EDF members for an artifact directory's binary bundle.
#[cfg(feature = "std")]
pub fn write_edf_bundle_file_streaming(
    path: impl AsRef<std::path::Path>,
    created_at: &str,
    edfs: &[EdfArchiveSource],
) -> Result<()> {
    use std::io::Write;

    let file = std::fs::File::create(path).map_err(ModelBinaryError::Io)?;
    let mut file = std::io::BufWriter::new(file);
    let (dos_time, dos_date) = dos_timestamp(created_at)?;
    let mut entries = Vec::with_capacity(edfs.len());
    let mut offset = 0_u64;
    let mut emit = |chunk: &[u8]| file.write_all(chunk).map_err(ModelBinaryError::Io);
    write_edf_entries(edfs, &mut emit, &mut entries, &mut offset, dos_time, dos_date)?;
    finish_archive(&mut emit, entries, offset, dos_time, dos_date)?;
    file.flush().map_err(ModelBinaryError::Io)
}

#[derive(Debug)]
struct ZipEntry {
    name: String,
    size: u64,
    crc32: u32,
    offset: u64,
}

fn write_archive(
    manifest: &FxbManifest,
    edfs: &[EdfImage],
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let manifest_json = manifest.to_json_bytes()?;
    let (dos_time, dos_date) = dos_timestamp(&manifest.created_at)?;
    let mut entries = Vec::with_capacity(edfs.len().saturating_add(1));
    let mut offset = 0_u64;
    for edf in edfs {
        let length = u64::try_from(edf.cbor_payload.len())
            .map_err(|_| ModelBinaryError::Limit("EDF payload exceeds u64"))?;
        let frame = length.to_le_bytes();
        write_entry(
            emit,
            &mut entries,
            &mut offset,
            &edf.path,
            &[&frame, &edf.cbor_payload, &EDF_PADDING],
            dos_time,
            dos_date,
        )?;
    }
    write_entry(
        emit,
        &mut entries,
        &mut offset,
        "manifest.json",
        &[&manifest_json],
        dos_time,
        dos_date,
    )?;
    finish_archive(emit, entries, offset, dos_time, dos_date)
}

fn finish_archive(
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
    entries: Vec<ZipEntry>,
    mut offset: u64,
    dos_time: u16,
    dos_date: u16,
) -> Result<()> {
    let central_start = offset;
    for entry in &entries {
        let name = entry.name.as_bytes();
        let name_len = u16::try_from(name.len())
            .map_err(|_| ModelBinaryError::Limit("ZIP entry name exceeds u16"))?;
        let size64 = entry.size >= u32::MAX as u64;
        let offset64 = entry.offset >= u32::MAX as u64;
        let mut extra = Vec::new();
        if size64 || offset64 {
            let data_len = if size64 { 16 } else { 0 } + if offset64 { 8 } else { 0 };
            extra.extend_from_slice(&1_u16.to_le_bytes());
            extra.extend_from_slice(&(data_len as u16).to_le_bytes());
            if size64 {
                extra.extend_from_slice(&entry.size.to_le_bytes());
                extra.extend_from_slice(&entry.size.to_le_bytes());
            }
            if offset64 { extra.extend_from_slice(&entry.offset.to_le_bytes()); }
        }
        let mut header = [0_u8; 46];
        put_u32(&mut header, 0, 0x0201_4b50);
        put_u16(&mut header, 4, if size64 || offset64 { 0x032d } else { 0x030a });
        put_u16(&mut header, 6, if size64 || offset64 { 45 } else { 10 });
        put_u16(&mut header, 12, dos_time);
        put_u16(&mut header, 14, dos_date);
        put_u32(&mut header, 16, entry.crc32);
        put_u32(&mut header, 20, u32::try_from(entry.size).unwrap_or(u32::MAX));
        put_u32(&mut header, 24, u32::try_from(entry.size).unwrap_or(u32::MAX));
        put_u16(&mut header, 28, name_len);
        put_u16(&mut header, 30, extra.len() as u16);
        put_u32(&mut header, 38, 0x81a4_0000); // Unix regular file, mode 0644.
        put_u32(&mut header, 42, u32::try_from(entry.offset).unwrap_or(u32::MAX));
        write_chunk(emit, &mut offset, &header)?;
        write_chunk(emit, &mut offset, name)?;
        if !extra.is_empty() { write_chunk(emit, &mut offset, &extra)?; }
    }
    let central_size = offset - central_start;
    let count = entries.len() as u64;
    let zip64 = central_start >= u32::MAX as u64
        || central_size >= u32::MAX as u64
        || count >= u16::MAX as u64
        || entries.iter().any(|entry|entry.size >= u32::MAX as u64
            || entry.offset >= u32::MAX as u64);
    if zip64 {
        let zip64_offset = offset;
        let mut record = [0_u8; 56];
        put_u32(&mut record, 0, 0x0606_4b50);
        put_u64(&mut record, 4, 44);
        put_u16(&mut record, 12, 45);
        put_u16(&mut record, 14, 45);
        put_u64(&mut record, 24, count);
        put_u64(&mut record, 32, count);
        put_u64(&mut record, 40, central_size);
        put_u64(&mut record, 48, central_start);
        write_chunk(emit, &mut offset, &record)?;
        let mut locator = [0_u8; 20];
        put_u32(&mut locator, 0, 0x0706_4b50);
        put_u64(&mut locator, 8, zip64_offset);
        put_u32(&mut locator, 16, 1);
        write_chunk(emit, &mut offset, &locator)?;
    }
    let mut end = [0_u8; 22];
    put_u32(&mut end, 0, 0x0605_4b50);
    put_u16(&mut end, 8, u16::try_from(count).unwrap_or(u16::MAX));
    put_u16(&mut end, 10, u16::try_from(count).unwrap_or(u16::MAX));
    put_u32(&mut end, 12, u32::try_from(central_size).unwrap_or(u32::MAX));
    put_u32(&mut end, 16, u32::try_from(central_start).unwrap_or(u32::MAX));
    write_chunk(emit, &mut offset, &end)?;
    Ok(())
}

#[cfg(feature = "std")]
fn write_archive_sources(
    manifest: &FxbManifest,
    edfs: &[EdfArchiveSource],
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let manifest_json = manifest.to_json_bytes()?;
    let (dos_time, dos_date) = dos_timestamp(&manifest.created_at)?;
    let mut entries = Vec::with_capacity(edfs.len().saturating_add(1));
    let mut offset = 0_u64;
    write_edf_entries(edfs, emit, &mut entries, &mut offset, dos_time, dos_date)?;
    write_entry(
        emit, &mut entries, &mut offset, "manifest.json", &[&manifest_json],
        dos_time, dos_date,
    )?;
    finish_archive(emit, entries, offset, dos_time, dos_date)
}

#[cfg(feature = "std")]
fn write_edf_entries(
    edfs: &[EdfArchiveSource],
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
    entries: &mut Vec<ZipEntry>,
    offset: &mut u64,
    dos_time: u16,
    dos_date: u16,
) -> Result<()> {
    for edf in edfs {
        match edf {
            EdfArchiveSource::Inline(image) => {
                let length = u64::try_from(image.cbor_payload.len())
                    .map_err(|_| ModelBinaryError::Limit("EDF payload exceeds u64"))?;
                let frame = length.to_le_bytes();
                write_entry(
                    emit, entries, offset, &image.path,
                    &[&frame, &image.cbor_payload, &EDF_PADDING], dos_time, dos_date,
                )?;
            }
            EdfArchiveSource::File(image) => {
                write_entry_file(emit, entries, offset, image, dos_time, dos_date)?;
            }
        }
    }
    Ok(())
}

fn write_entry(
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
    entries: &mut Vec<ZipEntry>,
    offset: &mut u64,
    name: &str,
    segments: &[&[u8]],
    dos_time: u16,
    dos_date: u16,
) -> Result<()> {
    let name_len = u16::try_from(name.len())
        .map_err(|_| ModelBinaryError::Limit("ZIP entry name exceeds u16"))?;
    let mut size = 0_u64;
    let mut crc = !0_u32;
    for segment in segments {
        size = size
            .checked_add(segment.len() as u64)
            .ok_or(ModelBinaryError::Limit("ZIP entry length overflow"))?;
        crc = crc32_extend(crc, segment);
    }
    let size64 = size >= u32::MAX as u64;
    let local_offset = *offset;
    let mut header = [0_u8; 30];
    put_u32(&mut header, 0, 0x0403_4b50);
    put_u16(&mut header, 4, if size64 { 45 } else { 10 });
    put_u16(&mut header, 10, dos_time);
    put_u16(&mut header, 12, dos_date);
    put_u32(&mut header, 14, !crc);
    put_u32(&mut header, 18, u32::try_from(size).unwrap_or(u32::MAX));
    put_u32(&mut header, 22, u32::try_from(size).unwrap_or(u32::MAX));
    put_u16(&mut header, 26, name_len);
    put_u16(&mut header, 28, if size64 { 20 } else { 0 });
    write_chunk(emit, offset, &header)?;
    write_chunk(emit, offset, name.as_bytes())?;
    if size64 {
        let mut extra = [0_u8; 20];
        put_u16(&mut extra, 0, 1);
        put_u16(&mut extra, 2, 16);
        put_u64(&mut extra, 4, size);
        put_u64(&mut extra, 12, size);
        write_chunk(emit, offset, &extra)?;
    }
    for segment in segments {
        write_chunk(emit, offset, segment)?;
    }
    entries.push(ZipEntry {
        name: name.to_string(),
        size,
        crc32: !crc,
        offset: local_offset,
    });
    Ok(())
}

#[cfg(feature = "std")]
fn write_entry_file(
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
    entries: &mut Vec<ZipEntry>,
    offset: &mut u64,
    image: &EdfFileSource,
    dos_time: u16,
    dos_date: u16,
) -> Result<()> {
    let payload_len = std::fs::metadata(&image.cbor_payload_path)
        .map_err(ModelBinaryError::Io)?.len();
    let frame = payload_len.to_le_bytes();
    let size = payload_len.checked_add((frame.len() + EDF_PADDING.len()) as u64)
        .ok_or(ModelBinaryError::Limit("ZIP entry length overflow"))?;
    let mut crc = crc32_extend(!0_u32, &frame);
    read_edf_payload_file(&image.cbor_payload_path, payload_len, |chunk| {
        crc = crc32_extend(crc, chunk);
        Ok(())
    })?;
    crc = crc32_extend(crc, &EDF_PADDING);

    let name_len = u16::try_from(image.path.len())
        .map_err(|_| ModelBinaryError::Limit("ZIP entry name exceeds u16"))?;
    let size64 = size >= u32::MAX as u64;
    let local_offset = *offset;
    let mut header = [0_u8; 30];
    put_u32(&mut header, 0, 0x0403_4b50);
    put_u16(&mut header, 4, if size64 { 45 } else { 10 });
    put_u16(&mut header, 10, dos_time);
    put_u16(&mut header, 12, dos_date);
    put_u32(&mut header, 14, !crc);
    put_u32(&mut header, 18, u32::try_from(size).unwrap_or(u32::MAX));
    put_u32(&mut header, 22, u32::try_from(size).unwrap_or(u32::MAX));
    put_u16(&mut header, 26, name_len);
    put_u16(&mut header, 28, if size64 { 20 } else { 0 });
    write_chunk(emit, offset, &header)?;
    write_chunk(emit, offset, image.path.as_bytes())?;
    if size64 {
        let mut extra = [0_u8; 20];
        put_u16(&mut extra, 0, 1);
        put_u16(&mut extra, 2, 16);
        put_u64(&mut extra, 4, size);
        put_u64(&mut extra, 12, size);
        write_chunk(emit, offset, &extra)?;
    }
    write_chunk(emit, offset, &frame)?;
    read_edf_payload_file(&image.cbor_payload_path, payload_len, |chunk| {
        write_chunk(emit, offset, chunk)
    })?;
    write_chunk(emit, offset, &EDF_PADDING)?;
    entries.push(ZipEntry {
        name: image.path.clone(), size, crc32: !crc, offset: local_offset,
    });
    Ok(())
}

#[cfg(feature = "std")]
fn read_edf_payload_file(
    path: &std::path::Path,
    expected_len: u64,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    use std::io::Read;

    let file = std::fs::File::open(path).map_err(ModelBinaryError::Io)?;
    let mut reader = std::io::BufReader::new(file);
    let mut remaining = expected_len;
    let mut chunk = [0_u8; 1024 * 1024];
    while remaining != 0 {
        let take = remaining.min(chunk.len() as u64) as usize;
        reader.read_exact(&mut chunk[..take]).map_err(ModelBinaryError::Io)?;
        visit(&chunk[..take])?;
        remaining -= take as u64;
    }
    Ok(())
}

fn write_chunk(
    emit: &mut impl FnMut(&[u8]) -> Result<()>,
    offset: &mut u64,
    bytes: &[u8],
) -> Result<()> {
    *offset = offset
        .checked_add(bytes.len() as u64)
        .ok_or(ModelBinaryError::Limit("ZIP archive length overflow"))?;
    emit(bytes)
}

fn crc32_extend(mut state: u32, bytes: &[u8]) -> u32 {
    for byte in bytes {
        state ^= u32::from(*byte);
        for _ in 0..8 {
            state = (state >> 1) ^ (0xedb8_8320 & 0_u32.wrapping_sub(state & 1));
        }
    }
    state
}

fn put_u16(output: &mut [u8], offset: usize, value: u16) {
    output[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut [u8], offset: usize, value: u32) {
    output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(output: &mut [u8], offset: usize, value: u64) {
    output[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn dos_timestamp(created_at: &str) -> Result<(u16, u16)> {
    let bytes = created_at.as_bytes();
    if bytes.len() < 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(ModelBinaryError::Invalid("FXB created_at must be ISO 8601"));
    }
    let decimal = |start: usize, end: usize| -> Result<u16> {
        let mut value = 0_u16;
        for digit in &bytes[start..end] {
            if !digit.is_ascii_digit() {
                return Err(ModelBinaryError::Invalid("FXB created_at has invalid digit"));
            }
            value = value * 10 + u16::from(digit - b'0');
        }
        Ok(value)
    };
    let year = decimal(0, 4)?;
    let month = decimal(5, 7)?;
    let day = decimal(8, 10)?;
    let hour = decimal(11, 13)?;
    let minute = decimal(14, 16)?;
    let second = decimal(17, 19)?;
    let date = ((year - 1980) << 9) | (month << 5) | day;
    let time = (hour << 11) | (minute << 5) | (second / 2);
    Ok((time, date))
}
