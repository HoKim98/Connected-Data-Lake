//! Export checkpoint tensors and affine operands for the serving loader.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use crate::checkpoint::{CheckpointCatalog, Tensor};

#[derive(Clone, Debug)]
pub enum OperandTransform {
    /// Append bias to each row, then fill to a whole multiple of columns.
    Affine { weight: String, bias: String, output: String, columns_multiple: u64 },
    /// Materialize another output tensor from an existing tensor entry.
    Alias { source: String, output: String },
}

#[derive(Clone, Debug, Default)]
pub struct CheckpointExportPlan {
    pub transforms: Vec<OperandTransform>,
}

impl CheckpointExportPlan {
    /// Read `{ "transforms": [{ "op": "affine", "weight": "...",
    /// "bias": "...", "output": "...", "columns_multiple": 1 }, { "op": "alias",
    /// "source": "...", "output": "..." }] }`.
    pub fn from_json(value: &Value) -> Result<Self, String> {
        let Some(transforms) = value.get("transforms").and_then(Value::as_array) else {
            return Ok(Self::default());
        };
        let mut parsed = Vec::with_capacity(transforms.len());
        for transform in transforms {
            let string = |key: &str| transform.get(key).and_then(Value::as_str)
                .map(str::to_owned).ok_or_else(|| format!("checkpoint transform field {key}"));
            parsed.push(match transform.get("op").and_then(Value::as_str) {
                Some("affine") => OperandTransform::Affine {
                    weight: string("weight")?, bias: string("bias")?, output: string("output")?,
                    columns_multiple: transform.get("columns_multiple").and_then(Value::as_u64).unwrap_or(1),
                },
                Some("alias") => OperandTransform::Alias {
                    source: string("source")?, output: string("output")?,
                },
                op => return Err(format!("checkpoint transform operation {op:?}")),
            });
        }
        Ok(Self { transforms: parsed })
    }
}

#[derive(Clone, Debug)]
pub struct ExportedCheckpoint {
    pub model_directory: PathBuf,
    pub safetensors_path: PathBuf,
    pub tensor_count: usize,
    pub tensor_bytes: u64,
}

#[derive(Clone)]
enum Payload { Tensor(Tensor), Affine { weight: Tensor, bias: Tensor } }

#[derive(Clone)]
struct OutputTensor {
    dtype: String,
    shape: Vec<u64>,
    bytes: u64,
    payload: Payload,
}

fn output_tensors(catalog: &CheckpointCatalog, plan: &CheckpointExportPlan)
    -> Result<BTreeMap<String, OutputTensor>, String> {
    let mut tensors = catalog.iter().map(|(name, tensor)| (name.to_owned(), OutputTensor {
        dtype: tensor.dtype.clone(), shape: tensor.shape.clone(), bytes: tensor.byte_len,
        payload: Payload::Tensor(tensor.clone()),
    })).collect::<BTreeMap<_, _>>();
    for transform in &plan.transforms {
        match transform {
            OperandTransform::Affine { weight, bias, output, columns_multiple } => {
                let weight = catalog.get(weight).ok_or_else(|| format!("checkpoint tensor {weight}"))?;
                let bias = catalog.get(bias).ok_or_else(|| format!("checkpoint tensor {bias}"))?;
                let [rows, columns] = weight.shape.as_slice() else {
                    return Err(format!("affine matrix {} requires [rows, columns]", weight.name));
                };
                if bias.shape.as_slice() != [*rows] || weight.dtype != bias.dtype {
                    return Err(format!("affine bias {} requires [{}] {}", bias.name, rows, weight.dtype));
                }
                let output_columns = (columns + 1).next_multiple_of(*columns_multiple);
                tensors.insert(output.clone(), OutputTensor {
                    dtype: weight.dtype.clone(), shape: vec![*rows, output_columns],
                    bytes: rows * output_columns * u64::from(weight.element_bytes()?),
                    payload: Payload::Affine { weight: weight.clone(), bias: bias.clone() },
                });
            }
            OperandTransform::Alias { source, output } => {
                let tensor = tensors.get(source).cloned()
                    .ok_or_else(|| format!("checkpoint alias source {source}"))?;
                tensors.insert(output.clone(), tensor);
            }
        }
    }
    Ok(tensors)
}

fn tensor_stream(tensor: &Tensor) -> Result<BufReader<File>, String> {
    let mut file = File::open(&tensor.file)
        .map_err(|error| format!("{}: {error}", tensor.file.display()))?;
    file.seek(SeekFrom::Start(tensor.data_offset)).map_err(|error| error.to_string())?;
    Ok(BufReader::with_capacity(1024 * 1024, file))
}

fn write_payload(tensor: &OutputTensor, output: &mut impl Write) -> Result<(), String> {
    match &tensor.payload {
        Payload::Tensor(source) => {
            let input = tensor_stream(source)?;
            std::io::copy(&mut input.take(source.byte_len), output)
                .map_err(|error| error.to_string())?;
        }
        Payload::Affine { weight, bias } => {
            let width = weight.element_bytes()? as usize;
            let row_bytes = weight.shape[1] as usize * width;
            let mut row = vec![0_u8; tensor.shape[1] as usize * width];
            let mut weights = tensor_stream(weight)?;
            let mut biases = tensor_stream(bias)?;
            for _ in 0..weight.shape[0] {
                weights.read_exact(&mut row[..row_bytes]).map_err(|error| error.to_string())?;
                biases.read_exact(&mut row[row_bytes..row_bytes + width]).map_err(|error| error.to_string())?;
                output.write_all(&row).map_err(|error| error.to_string())?;
            }
        }
    }
    Ok(())
}

fn create_output(path: &Path) -> Result<File, String> {
    OpenOptions::new().write(true).create_new(true).open(path)
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn copy_model_assets(source: &Path, destination: &Path) -> Result<(), String> {
    for entry in fs::read_dir(source).map_err(|error| format!("{}: {error}", source.display()))? {
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        if !path.is_file() { continue; }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let asset = name == "config.json" || name == "generation_config.json"
            || name.starts_with("tokenizer") || name.starts_with("chat_template")
            || name.starts_with("vocab") || name == "merges.txt"
            || name == "special_tokens_map.json" || name == "added_tokens.json"
            || name == "LICENSE" || name == "NOTICE" || name == "USAGE_POLICY"
            || name.ends_with(".tiktoken") || name == "processor_config.json"
            || name == "preprocessor_config.json";
        if !asset { continue; }
        let mut output = create_output(&destination.join(name.as_ref()))?;
        if name == "config.json" {
            let mut config: Value = serde_json::from_reader(File::open(&path)
                .map_err(|error| format!("{}: {error}", path.display()))?)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            if let Some(theta) = config.pointer("/rope_parameters/rope_theta").cloned() {
                config["rope_theta"] = theta;
            }
            serde_json::to_writer_pretty(&mut output, &config).map_err(|error| error.to_string())?;
            output.write_all(b"\n").map_err(|error| error.to_string())?;
        } else {
            let mut input = File::open(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            std::io::copy(&mut input, &mut output).map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

/// Materialize a standalone model directory from source checkpoint operands.
/// All source tensors remain in the output table; a transform with an existing
/// output name replaces that entry. Aliases refer to the table in transform
/// order. Source files are opened for reading and destination files use
/// exclusive creation. Parameter values retain their original scalar bytes.
pub fn export_checkpoint(catalog: &CheckpointCatalog, source_model_directory: &Path,
    output_model_directory: &Path, transform_json: &Value) -> Result<ExportedCheckpoint, String> {
    let mut plan = CheckpointExportPlan::from_json(transform_json)?;
    // Tied input and output embeddings share one table; the exported
    // checkpoint names it under both conventional names.
    let tied = fs::read(source_model_directory.join("config.json")).ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|config| config.get("tie_word_embeddings").and_then(Value::as_bool))
        .unwrap_or(false);
    if tied {
        for (source, output) in [("lm_head.weight", "model.embed_tokens.weight"),
            ("model.embed_tokens.weight", "lm_head.weight")] {
            if catalog.get(source).is_some() && catalog.get(output).is_none() {
                plan.transforms.push(OperandTransform::Alias {
                    source: source.into(), output: output.into() });
                break;
            }
        }
    }
    let tensors = output_tensors(catalog, &plan)?;
    let mut offset = 0_u64;
    let mut header = serde_json::Map::new();
    header.insert("__metadata__".into(), json!({"format": "pt"}));
    for (name, tensor) in &tensors {
        header.insert(name.clone(), json!({"dtype": tensor.dtype, "shape": tensor.shape,
            "data_offsets": [offset, offset + tensor.bytes]}));
        offset += tensor.bytes;
    }
    let mut encoded = serde_json::to_vec(&Value::Object(header)).map_err(|error| error.to_string())?;
    encoded.resize(encoded.len().next_multiple_of(8), b' ');
    fs::create_dir_all(output_model_directory)
        .map_err(|error| format!("{}: {error}", output_model_directory.display()))?;
    let safetensors_path = output_model_directory.join("model.safetensors");
    let mut output = BufWriter::with_capacity(1024 * 1024, create_output(&safetensors_path)?);
    output.write_all(&(encoded.len() as u64).to_le_bytes()).map_err(|error| error.to_string())?;
    output.write_all(&encoded).map_err(|error| error.to_string())?;
    for tensor in tensors.values() { write_payload(tensor, &mut output)?; }
    output.flush().map_err(|error| error.to_string())?;
    copy_model_assets(source_model_directory, output_model_directory)?;
    Ok(ExportedCheckpoint { model_directory: output_model_directory.to_path_buf(), safetensors_path,
        tensor_count: tensors.len(), tensor_bytes: offset })
}
