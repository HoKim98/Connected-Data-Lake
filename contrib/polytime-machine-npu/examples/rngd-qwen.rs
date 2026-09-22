//! Direct BF16 dense Qwen3/Qwen2/Llama/Mistral decoder implementation. Host
//! code schedules and copies tensors; all tensor arithmetic runs through the
//! RNGD DPE/FP/commit engines.
use polytime_machine_npu::arch::furiosa::rngd::{
    compute::{Binary, Program, Value},
    float::Operation,
    runtime::Session,
};
use std::{
    collections::BTreeMap,
    error::Error,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
struct Shard {
    file: File,
    header: serde_json::Value,
    base: u64,
    length: u64,
}
impl Shard {
    fn open(path: &Path) -> Result<Self> {
        let mut file = File::open(path)?;
        let length = file.metadata()?.len();
        let mut size = [0; 8];
        file.read_exact(&mut size)?;
        let size = u64::from_le_bytes(size);
        if size > 64 * 1024 * 1024 || size + 8 > length {
            return Err("invalid safetensors header extent".into());
        }
        let mut bytes = vec![0; usize::try_from(size)?];
        file.read_exact(&mut bytes)?;
        Ok(Self {
            file,
            header: serde_json::from_slice(&bytes)?,
            base: 8 + size,
            length,
        })
    }

    fn bounds(&self, name: &str, shape: &[usize]) -> Result<(u64, usize)> {
        let t = &self.header[name];
        if t["dtype"] != "BF16" || t["shape"] != serde_json::json!(shape) {
            return Err(format!("unexpected tensor {name}: {t}").into());
        }
        let start = t["data_offsets"][0].as_u64().ok_or("tensor start")?;
        let end = t["data_offsets"][1].as_u64().ok_or("tensor end")?;
        let count = shape
            .iter()
            .try_fold(1_usize, |a, &b| a.checked_mul(b))
            .ok_or("tensor size overflow")?;
        if end.checked_sub(start)
            != Some(u64::try_from(
                count.checked_mul(2).ok_or("tensor byte size")?,
            )?)
            || self
                .base
                .checked_add(end)
                .is_none_or(|end| end > self.length)
        {
            return Err("invalid tensor extent".into());
        }
        Ok((self.base + start, count))
    }

    fn tensor(&mut self, name: &str, shape: &[usize]) -> Result<Vec<u16>> {
        let (start, count) = self.bounds(name, shape)?;
        self.read(start, count)
    }

    fn read(&mut self, start: u64, count: usize) -> Result<Vec<u16>> {
        self.file.seek(SeekFrom::Start(start))?;
        let mut bytes = vec![0; count * 2];
        self.file.read_exact(&mut bytes)?;
        Ok(bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|v| u16::from_le_bytes(*v))
            .collect())
    }

    fn embedding(
        &mut self,
        token: usize,
        vocab: usize,
        hidden: usize,
    ) -> Result<Vec<u16>> {
        if token >= vocab {
            return Err("token outside vocabulary".into());
        }
        let (start, _) =
            self.bounds("model.embed_tokens.weight", &[vocab, hidden])?;
        self.read(start + u64::try_from(token * hidden * 2)?, hidden)
    }
}
/// Resolves single-file and indexed BF16 checkpoints without loading every
/// shard into memory. Each tensor still passes the checked shape/extent reader.
struct Weights {
    root: PathBuf,
    index: Option<serde_json::Value>,
    shards: BTreeMap<String, Shard>,
}
impl Weights {
    fn open(root: &Path) -> Result<Self> {
        let index_path = root.join("model.safetensors.index.json");
        let index = if index_path.exists() {
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(index_path)?)?;
            if !value["weight_map"].is_object() {
                return Err("invalid checkpoint index".into());
            }
            Some(value)
        } else {
            None
        };
        Ok(Self {
            root: root.to_owned(),
            index,
            shards: BTreeMap::new(),
        })
    }

    fn shard(&mut self, tensor: &str) -> Result<&mut Shard> {
        let name = match &self.index {
            Some(index) => index["weight_map"][tensor]
                .as_str()
                .ok_or("tensor absent from checkpoint index")?,
            None => "model.safetensors",
        }
        .to_owned();
        if !name.ends_with(".safetensors")
            || !name.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
            })
            || name.contains("..")
        {
            return Err("invalid checkpoint shard filename".into());
        }
        if !self.shards.contains_key(&name) {
            self.shards
                .insert(name.clone(), Shard::open(&self.root.join(&name))?);
        }
        self.shards
            .get_mut(&name)
            .ok_or_else(|| "missing checkpoint shard".into())
    }

    fn tensor(&mut self, name: &str, shape: &[usize]) -> Result<Vec<u16>> {
        self.shard(name)?.tensor(name, shape)
    }

    fn contains(&mut self, name: &str) -> Result<bool> {
        if let Some(index) = &self.index {
            return Ok(index["weight_map"].get(name).is_some());
        }
        Ok(self.shard(name)?.header.get(name).is_some())
    }

    fn embedding(
        &mut self,
        token: usize,
        vocab: usize,
        hidden: usize,
    ) -> Result<Vec<u16>> {
        self.shard("model.embed_tokens.weight")?
            .embedding(token, vocab, hidden)
    }
}
fn widen(v: &[u16]) -> Vec<f32> {
    v.iter()
        .map(|&v| f32::from_bits(u32::from(v) << 16))
        .collect()
}
fn inputs(
    p: &mut Program,
    values: &[f32],
    data: &mut Vec<f32>,
) -> Result<Vec<Value>> {
    data.extend(values);
    Ok(values
        .iter()
        .map(|_| p.input())
        .collect::<std::result::Result<_, _>>()?)
}
fn rms(
    s: &mut Session,
    input: &[u16],
    weight: &[u16],
    epsilon: f32,
) -> Result<Vec<u16>> {
    if weight.is_empty() || !input.len().is_multiple_of(weight.len()) {
        return Err("RMS shape".into());
    }
    let mut result = Vec::with_capacity(input.len());
    for group in input.chunks(weight.len()) {
        result.extend(rms_group(s, group, weight, epsilon)?);
    }
    Ok(result)
}
fn rms_group(
    s: &mut Session,
    input: &[u16],
    weight: &[u16],
    epsilon: f32,
) -> Result<Vec<u16>> {
    if weight.is_empty() || !input.len().is_multiple_of(weight.len()) {
        return Err("RMS shape".into());
    }
    let mut p = Program::new();
    let mut data = Vec::new();
    let x = inputs(&mut p, &widen(input), &mut data)?;
    let mut output = Vec::new();
    for head in x.chunks(weight.len()) {
        let mut sum = p.constant(0.)?;
        for &v in head {
            let sq = p.binary(v, v, Binary::Multiply)?;
            sum = p.binary(sum, sq, Binary::Add)?;
        }
        let mean = p.unary(
            sum,
            Operation::Divide(f32::from(u16::try_from(weight.len())?)),
        )?;
        let eps = p.unary(mean, Operation::Add(epsilon))?;
        let root = p.unary(eps, Operation::Sqrt)?;
        for &v in head {
            output.push(p.binary(v, root, Binary::Divide)?);
        }
    }
    p.outputs(&output)?;
    let result = s.run_program(&p, &data)?;
    // BF16 reference normalization rounds before multiplying the learned weight.
    let normalized = s.to_bf16(&result)?;
    binary(s, &normalized, weight, Binary::Multiply)
}
fn binary(
    s: &mut Session,
    a: &[u16],
    b: &[u16],
    op: Binary,
) -> Result<Vec<u16>> {
    if a.len() != b.len() {
        return Err("binary shape".into());
    }
    let mut result = Vec::with_capacity(a.len());
    for (a, b) in a.chunks(8192).zip(b.chunks(8192)) {
        result.extend(binary_chunk(s, a, b, op)?);
    }
    Ok(result)
}
fn binary_chunk(
    s: &mut Session,
    a: &[u16],
    b: &[u16],
    op: Binary,
) -> Result<Vec<u16>> {
    if a.len() != b.len() {
        return Err("binary shape".into());
    }
    let mut p = Program::new();
    let mut data = Vec::new();
    let av = inputs(&mut p, &widen(a), &mut data)?;
    let bv = inputs(&mut p, &widen(b), &mut data)?;
    let out: Vec<_> = av
        .into_iter()
        .zip(bv)
        .map(|(a, b)| p.binary(a, b, op))
        .collect::<std::result::Result<_, _>>()?;
    p.outputs(&out)?;
    let out = s.run_program(&p, &data)?;
    Ok(s.to_bf16(&out)?)
}
fn silu(s: &mut Session, x: &[u16]) -> Result<Vec<u16>> {
    let mut result = Vec::with_capacity(x.len());
    for chunk in x.chunks(8192) {
        result.extend(silu_chunk(s, chunk)?);
    }
    Ok(result)
}
fn unary_bf16(s: &mut Session, x: &[u16], operation: Operation) -> Result<Vec<u16>> {
    let mut result = Vec::with_capacity(x.len());
    for chunk in x.chunks(8192) {
        let mut p = Program::new();
        let mut data = Vec::new();
        let values = inputs(&mut p, &widen(chunk), &mut data)?;
        let outputs = values.into_iter().map(|v| p.unary(v, operation))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        p.outputs(&outputs)?;
        let output = s.run_program(&p, &data)?;
        result.extend(s.to_bf16(&output)?);
    }
    Ok(result)
}
fn silu_chunk(s: &mut Session, x: &[u16]) -> Result<Vec<u16>> {
    let mut p = Program::new();
    let mut data = Vec::new();
    let x = inputs(&mut p, &widen(x), &mut data)?;
    let out: Vec<_> = x
        .into_iter()
        .map(|x| p.silu(x))
        .collect::<std::result::Result<_, _>>()?;
    p.outputs(&out)?;
    let result = s.run_program(&p, &data)?;
    Ok(s.to_bf16(&result)?)
}
#[derive(Clone, Copy)]
enum RotaryScaling {
    Default,
    Linear(f32),
    Llama3 {
        factor: f32,
        low: f32,
        high: f32,
        original: f32,
    },
}
impl RotaryScaling {
    fn parse(config: &serde_json::Value) -> Result<Self> {
        if config["partial_rotary_factor"]
            .as_f64()
            .is_some_and(|v| v != 1.0)
        {
            return Err("partial rotary dimension is unsupported".into());
        }
        let scaling = if config["rope_parameters"].is_object() {
            &config["rope_parameters"]
        } else {
            &config["rope_scaling"]
        };
        if scaling["partial_rotary_factor"]
            .as_f64()
            .is_some_and(|v| v != 1.0)
        {
            return Err("partial rotary dimension is unsupported".into());
        }
        if scaling.is_null() {
            return Ok(Self::Default);
        }
        let kind = scaling["rope_type"]
            .as_str()
            .or_else(|| scaling["type"].as_str())
            .ok_or("missing rotary scaling type")?;
        let value = |name: &str| -> Result<f32> {
            let v: f32 = scaling[name].to_string().parse()?;
            if !v.is_finite() || v <= 0.0 {
                return Err("invalid rotary scaling constant".into());
            }
            Ok(v)
        };
        match kind {
            "default" => Ok(Self::Default),
            "linear" => Ok(Self::Linear(value("factor")?)),
            "llama3" => {
                let low = value("low_freq_factor")?;
                let high = value("high_freq_factor")?;
                if high <= low {
                    return Err(
                        "rotary frequency thresholds must increase".into()
                    );
                }
                Ok(Self::Llama3 {
                    factor: value("factor")?,
                    low,
                    high,
                    original: value("original_max_position_embeddings")?,
                })
            }
            _ => Err("unsupported rotary scaling algorithm".into()),
        }
    }

    // Host calculation is limited to configuration-derived rotary constants.
    // Tensor products and sums using these constants execute on RNGD.
    fn frequency(self, frequency: f32) -> f32 {
        match self {
            Self::Default => frequency,
            Self::Linear(factor) => frequency / factor,
            Self::Llama3 {
                factor,
                low,
                high,
                original,
            } => {
                let wave = std::f32::consts::TAU / frequency;
                if wave < original / high {
                    frequency
                } else if wave > original / low {
                    frequency / factor
                } else {
                    let blend = (original / wave - low) / (high - low);
                    frequency * ((1.0 - blend) / factor + blend)
                }
            }
        }
    }
}
fn rope(
    s: &mut Session,
    x: &[u16],
    head: usize,
    position: usize,
    theta: f32,
    scaling: RotaryScaling,
) -> Result<Vec<u16>> {
    if head == 0 || !x.len().is_multiple_of(head) {
        return Err("rotary shape".into());
    }
    let mut result = Vec::with_capacity(x.len());
    for chunk in x.chunks(head) {
        result.extend(rope_head(s, chunk, head, position, theta, scaling)?);
    }
    Ok(result)
}
fn rope_head(
    s: &mut Session,
    x: &[u16],
    head: usize,
    position: usize,
    theta: f32,
    scaling: RotaryScaling,
) -> Result<Vec<u16>> {
    if position == 0 {
        return Ok(x.to_vec());
    }
    let mut cosines = Vec::with_capacity(head);
    let mut sines = Vec::with_capacity(head / 2);
    for j in 0..head / 2 {
        let frequency = 1.0 / theta.powf(
            2.0 * f32::from(u16::try_from(j)?)
                / f32::from(u16::try_from(head)?),
        );
        let angle = f32::from(u16::try_from(position)?)
            * scaling.frequency(frequency);
        let (sin, cos) = angle.sin_cos();
        cosines.push(cos);
        sines.push(sin);
    }
    cosines.extend_from_within(..);
    let signed_sines: Vec<_> = sines.iter().map(|v| -v)
        .chain(sines.iter().copied()).collect();
    // Rotary coefficients depend only on configuration and token position.
    // Device conversions and arithmetic preserve each BF16 rounding boundary.
    let cosines = s.to_bf16(&cosines)?;
    let sines = s.to_bf16(&signed_sines)?;
    let swapped: Vec<_> = x[head / 2..].iter()
        .chain(&x[..head / 2]).copied().collect();
    let cosine_term = binary(s, x, &cosines, Binary::Multiply)?;
    let sine_term = binary(s, &swapped, &sines, Binary::Multiply)?;
    binary(s, &cosine_term, &sine_term, Binary::Add)
}
fn attention(
    s: &mut Session,
    q: &[u16],
    keys: &[Vec<u16>],
    values: &[Vec<u16>],
    heads: usize,
    kv_heads: usize,
    head: usize,
    scale: f32,
) -> Result<Vec<u16>> {
    if keys.is_empty() || keys.len() != values.len() || keys.len() > 1024
        || heads == 0 || kv_heads == 0 || !heads.is_multiple_of(kv_heads)
        || head == 0 || q.len() != heads * head
        || keys.iter().chain(values).any(|v| v.len() != kv_heads * head)
    {
        return Err("attention context extent".into());
    }
    let mut result = Vec::with_capacity(heads * head);
    for h in 0..heads {
        let kh = h / (heads / kv_heads);
        // Each cached key is a matrix row. Host work only rearranges BF16 bits.
        let matrix: Vec<_> = keys.iter()
            .flat_map(|key| key[kh * head..(kh + 1) * head].iter().copied())
            .collect();
        let scores = s.matvec_large(&q[h * head..(h + 1) * head], &matrix, keys.len())?;
        // Eager BF16 attention rounds the matmul, the scaling, then softmax.
        let scores = s.to_bf16(&scores)?;
        let mut p = Program::new();
        let mut data = Vec::new();
        let scores = inputs(&mut p, &widen(&scores), &mut data)?;
        let scaled: Vec<_> = scores.into_iter()
            .map(|v| p.unary(v, Operation::Multiply(scale)))
            .collect::<std::result::Result<_, _>>()?;
        p.outputs(&scaled)?;
        let scaled = s.run_program(&p, &data)?;
        let scaled = s.to_bf16(&scaled)?;
        let mut p = Program::new();
        let mut data = Vec::new();
        let scores = inputs(&mut p, &widen(&scaled), &mut data)?;
        let probabilities = p.softmax(&scores)?;
        p.outputs(&probabilities)?;
        let probabilities = s.run_program(&p, &data)?;
        let probabilities = s.to_bf16(&probabilities)?;
        // Transpose the cached value view for a second DPE matrix contraction.
        let mut matrix = Vec::with_capacity(head * values.len());
        for column in 0..head {
            matrix.extend(values.iter().map(|v| v[kh * head + column]));
        }
        let output = s.matvec_large(&probabilities, &matrix, head)?;
        result.extend(s.to_bf16(&output)?);
    }
    Ok(result)
}

fn linear(
    s: &mut Session,
    w: &mut Weights,
    name: &str,
    x: &[u16],
    outputs: usize,
) -> Result<Vec<u16>> {
    let matrix = w.tensor(name, &[outputs, x.len()])?;
    let mut y = s.matvec_large(x, &matrix, outputs)?;
    let bias_name = name
        .strip_suffix(".weight")
        .map(|prefix| format!("{prefix}.bias"));
    if let Some(bias_name) = bias_name {
        if w.contains(&bias_name)? {
            let bias = widen(&w.tensor(&bias_name, &[outputs])?);
            for (output, bias) in y.chunks_mut(8192).zip(bias.chunks(8192)) {
                let mut p = Program::new();
                let mut data = Vec::new();
                let a = inputs(&mut p, output, &mut data)?;
                let b = inputs(&mut p, bias, &mut data)?;
                let result: Vec<_> = a
                    .into_iter()
                    .zip(b)
                    .map(|(a, b)| p.binary(a, b, Binary::Add))
                    .collect::<std::result::Result<_, _>>()?;
                p.outputs(&result)?;
                output.copy_from_slice(&s.run_program(&p, &data)?);
            }
        }
    }
    Ok(s.to_bf16(&y)?)
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 7 {
        return Err("usage: rngd-qwen CHIP BOOT FW MODEL_DIR INPUT_TOKEN_OR_COMMA_SEPARATED_PROMPT STEPS OUTPUT_PREFIX".into());
    }
    let root = Path::new(&args[3]);
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("config.json"))?)?;
    let family = config["model_type"]
        .as_str()
        .ok_or("missing model family")?;
    if !matches!(family, "qwen3" | "qwen2" | "llama" | "mistral" | "granite")
        || config["hidden_act"] != "silu"
        || config["use_sliding_window"] == true
        || config["num_local_experts"].as_u64().is_some_and(|v| v > 0)
    {
        return Err("unsupported dense decoder configuration".into());
    }
    let scaling = RotaryScaling::parse(&config)?;
    let tied = config["tie_word_embeddings"].as_bool().unwrap_or(false);
    let sliding = if family == "mistral" {
        config["sliding_window"]
            .as_u64()
            .map(usize::try_from)
            .transpose()?
    } else {
        None
    };
    if sliding == Some(0) {
        return Err("sliding attention window is empty".into());
    }
    let dim = |name: &str| -> Result<usize> {
        Ok(usize::try_from(
            config[name].as_u64().ok_or("missing model dimension")?,
        )?)
    };
    let (hidden, intermediate, layers, heads, kv_heads, head, vocab) = (
        dim("hidden_size")?,
        dim("intermediate_size")?,
        dim("num_hidden_layers")?,
        dim("num_attention_heads")?,
        dim("num_key_value_heads")?,
        config["head_dim"]
            .as_u64()
            .map(usize::try_from)
            .transpose()?
            .unwrap_or(
                dim("hidden_size")? / dim("num_attention_heads")?.max(1),
            ),
        dim("vocab_size")?,
    );
    if [hidden, intermediate, layers, heads, kv_heads, head, vocab].contains(&0)
        || layers > 128
        || vocab > 262144
        || hidden > 5120
        || intermediate > 32768
        || head > 4096
        || heads.checked_mul(head).is_none_or(|size| size > 32768)
        || heads % kv_heads != 0
        || head % 2 != 0
    {
        return Err("model dimensions outside direct decoder bounds".into());
    }
    let epsilon: f32 = config["rms_norm_eps"].to_string().parse()?;
    let granite_parameter = |name: &str| -> Result<f32> {
        let value = if family == "granite" {
            config[name].as_f64().ok_or("missing Granite scaling parameter")?
                .to_string().parse::<f32>()?
        } else { 1.0 };
        if !value.is_finite() {
            return Err("nonfinite model scaling parameter".into());
        }
        Ok(value)
    };
    let embedding_multiplier = granite_parameter("embedding_multiplier")?;
    let residual_multiplier = granite_parameter("residual_multiplier")?;
    let logits_scaling = granite_parameter("logits_scaling")?;
    if logits_scaling == 0.0 {
        return Err("zero logits scaling divisor".into());
    }
    let attention_scale = if family == "granite" {
        granite_parameter("attention_multiplier")?
    } else {
        1.0 / f32::from(u16::try_from(head)?).sqrt()
    };
    let theta = config["rope_parameters"]["rope_theta"]
        .as_f64()
        .or_else(|| config["rope_theta"].as_f64())
        .ok_or("missing rotary frequency base")?;
    let theta: f32 = theta.to_string().parse()?;
    if !epsilon.is_finite()
        || epsilon <= 0.0
        || !theta.is_finite()
        || theta <= 0.0
    {
        return Err("invalid normalization or rotary constant".into());
    }
    let prompt: Vec<usize> = args[4]
        .split(',')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    let steps: usize = args[5].parse()?;
    if prompt.is_empty()
        || steps == 0
        || prompt
            .len()
            .checked_add(steps)
            .is_none_or(|size| size > 1024)
        || prompt.iter().any(|&token| token >= vocab)
    {
        return Err("prompt and generated tokens must fit a nonempty 1024-token context".into());
    }
    let mut weights = Weights::open(root)?;
    let mut session = Session::open(
        args[0].parse()?,
        &std::fs::read(&args[1])?,
        &std::fs::read(&args[2])?,
        Duration::from_secs(10),
    )?;
    let mut key_cache = vec![Vec::<Vec<u16>>::new(); layers];
    let mut value_cache = key_cache.clone();
    let mut tokens = prompt.clone();
    let request_start = std::time::Instant::now();
    let mut token_times = Vec::with_capacity(steps);
    for position in 0..prompt.len() + steps - 1 {
        let token = tokens[position];
        let start = std::time::Instant::now();
        let mut x = weights.embedding(token, vocab, hidden)?;
        if embedding_multiplier != 1.0 {
            x = unary_bf16(&mut session, &x, Operation::Multiply(embedding_multiplier))?;
        }
        for layer in 0..layers {
            let layer_start = std::time::Instant::now();
            let base = format!("model.layers.{layer}");
            let norm = weights
                .tensor(&format!("{base}.input_layernorm.weight"), &[hidden])?;
            let normalized = rms(&mut session, &x, &norm, epsilon)?;
            let mut q = linear(
                &mut session,
                &mut weights,
                &format!("{base}.self_attn.q_proj.weight"),
                &normalized,
                heads * head,
            )?;
            let mut k = linear(
                &mut session,
                &mut weights,
                &format!("{base}.self_attn.k_proj.weight"),
                &normalized,
                kv_heads * head,
            )?;
            let v = linear(
                &mut session,
                &mut weights,
                &format!("{base}.self_attn.v_proj.weight"),
                &normalized,
                kv_heads * head,
            )?;
            if family == "qwen3" {
                q = rms(
                    &mut session,
                    &q,
                    &weights.tensor(
                        &format!("{base}.self_attn.q_norm.weight"),
                        &[head],
                    )?,
                    epsilon,
                )?;
                k = rms(
                    &mut session,
                    &k,
                    &weights.tensor(
                        &format!("{base}.self_attn.k_norm.weight"),
                        &[head],
                    )?,
                    epsilon,
                )?;
            }
            q = rope(&mut session, &q, head, position, theta, scaling)?;
            k = rope(&mut session, &k, head, position, theta, scaling)?;
            key_cache[layer].push(k);
            value_cache[layer].push(v);
            let cache_start = sliding.map_or(0, |window| {
                key_cache[layer].len().saturating_sub(window)
            });
            let a = attention(
                &mut session,
                &q,
                &key_cache[layer][cache_start..],
                &value_cache[layer][cache_start..],
                heads,
                kv_heads,
                head,
                attention_scale,
            )?;
            let mut projected = linear(
                &mut session,
                &mut weights,
                &format!("{base}.self_attn.o_proj.weight"),
                &a,
                hidden,
            )?;
            if residual_multiplier != 1.0 {
                projected = unary_bf16(&mut session, &projected, Operation::Multiply(residual_multiplier))?;
            }
            x = binary(&mut session, &x, &projected, Binary::Add)?;
            let norm = weights.tensor(
                &format!("{base}.post_attention_layernorm.weight"),
                &[hidden],
            )?;
            let normalized = rms(&mut session, &x, &norm, epsilon)?;
            let gate = linear(
                &mut session,
                &mut weights,
                &format!("{base}.mlp.gate_proj.weight"),
                &normalized,
                intermediate,
            )?;
            let up = linear(
                &mut session,
                &mut weights,
                &format!("{base}.mlp.up_proj.weight"),
                &normalized,
                intermediate,
            )?;
            let activated = silu(&mut session, &gate)?;
            let gated =
                binary(&mut session, &activated, &up, Binary::Multiply)?;
            let mut down = linear(
                &mut session,
                &mut weights,
                &format!("{base}.mlp.down_proj.weight"),
                &gated,
                hidden,
            )?;
            if residual_multiplier != 1.0 {
                down = unary_bf16(&mut session, &down, Operation::Multiply(residual_multiplier))?;
            }
            x = binary(&mut session, &x, &down, Binary::Add)?;
            println!(
                "position={position} layer={layer} elapsed_ms={}",
                layer_start.elapsed().as_millis()
            );
        }
        if position + 1 < prompt.len() {
            continue;
        }
        let decode_index = position + 1 - prompt.len();
        let norm = weights.tensor("model.norm.weight", &[hidden])?;
        x = rms(&mut session, &x, &norm, epsilon)?;
        let lm = weights.tensor(
            if tied {
                "model.embed_tokens.weight"
            } else {
                "lm_head.weight"
            },
            &[vocab, hidden],
        )?;
        let mut logits = session.matvec_large(&x, &lm, vocab)?;
        if family == "granite" {
            let rounded = session.to_bf16(&logits)?;
            logits = widen(&unary_bf16(&mut session, &rounded, Operation::Divide(logits_scaling))?);
        }
        if logits.iter().any(|v| !v.is_finite()) {
            return Err("nonfinite decoder logits".into());
        }
        let token = logits
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1).then_with(|| b.0.cmp(&a.0)))
            .ok_or("empty logits")?
            .0;
        tokens.push(token);
        std::fs::write(
            format!("{}-{decode_index}.f32", args[6]),
            logits
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect::<Vec<_>>(),
        )?;
        token_times.push(if decode_index == 0 {
            request_start.elapsed().as_millis()
        } else {
            start.elapsed().as_millis()
        });
        std::fs::write(
            format!("{}.json", args[6]),
            serde_json::to_vec_pretty(
                &serde_json::json!({"model":family,"tokens":tokens,"position":position,"prompt_tokens":prompt.len(),"generated_tokens":decode_index + 1,"token_elapsed_ms":token_times,"request_elapsed_ms":request_start.elapsed().as_millis(),"elapsed_ms":start.elapsed().as_millis(),"arithmetic":"RNGD direct DPE/FP/commit tasks"}),
            )?,
        )?;
        println!(
            "position={position} next_token={token} elapsed_ms={}",
            start.elapsed().as_millis()
        );
    }
    Ok(())
}
