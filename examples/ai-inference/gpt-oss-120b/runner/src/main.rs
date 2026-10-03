//! Runs the GPT-OSS-120B prefill on the CPU twice over the published
//! checkpoint: once through the guest's placement-requested stage decoder,
//! and once through the independent decoder in [`reference`]. It prints both
//! last-position logits rows' agreement as one JSON object.

mod reference;

use std::{collections::BTreeMap, fs::File, os::fd::AsRawFd, path::PathBuf, time::Instant};

use clap::Parser;
use guest::{config, consts::MESSAGES, stage_model};
use wasm_direct_service_ai_inference_protocol::request::Chat;

#[derive(Parser)]
struct Args {
    /// Directory holding the published config, tokenizer and safetensors shards.
    #[arg(long, default_value = "/mnt/build/models/furiosa-ai/gpt-oss-120b")]
    model: PathBuf,
    /// The user message of the one-turn conversation.
    #[arg(long, default_value = "What is 2 + 2?")]
    prompt: String,
    /// Seconds since the Unix epoch the Harmony system message dates.
    #[arg(long, default_value_t = 0)]
    unix_seconds: u64,
    /// Threads of the independent decoder.
    #[arg(long, default_value_t = 16)]
    threads: usize,
    /// Logits the report lists in descending order.
    #[arg(long, default_value_t = 10)]
    top: usize,
}

/// One read-only mapping of a whole shard.
struct Mapping {
    base: *mut libc::c_void,
    length: usize,
    _file: File,
}

impl Mapping {
    fn open(path: &std::path::Path) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let length = usize::try_from(file.metadata()?.len()).map_err(std::io::Error::other)?;
        // SAFETY: a private read-only mapping of an open regular file.
        let base = unsafe {
            libc::mmap(std::ptr::null_mut(), length, libc::PROT_READ, libc::MAP_PRIVATE,
                file.as_raw_fd(), 0)
        };
        if base == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { base, length, _file: file })
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the mapping covers `length` readable bytes while `self` lives.
        unsafe { std::slice::from_raw_parts(self.base.cast::<u8>(), self.length) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `base` and `length` describe this object's own mapping.
        unsafe { libc::munmap(self.base, self.length); }
    }
}

/// Every tensor of every shard, by name.
fn tensors(mappings: &[Mapping]) -> Result<BTreeMap<String, &[u8]>, Box<dyn std::error::Error>> {
    let mut map = BTreeMap::new();
    for mapping in mappings {
        let bytes = mapping.bytes();
        let header_length = usize::try_from(u64::from_le_bytes(bytes[..8].try_into()?))?;
        let header: serde_json::Value = serde_json::from_slice(&bytes[8..8 + header_length])?;
        let payload = &bytes[8 + header_length..];
        for (name, entry) in header.as_object().ok_or("header")? {
            let Some(offsets) = entry.get("data_offsets").and_then(|value| value.as_array()) else {
                continue;
            };
            let start = usize::try_from(offsets[0].as_u64().ok_or("offset")?)?;
            let end = usize::try_from(offsets[1].as_u64().ok_or("offset")?)?;
            map.insert(name.clone(), &payload[start..end]);
        }
    }
    Ok(map)
}

fn bf16_value(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

/// Token IDs of the `count` largest values, ties to the lower ID.
fn top(values: &[f32], count: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..values.len()).collect();
    order.sort_by(|&a, &b| values[b].total_cmp(&values[a]).then(a.cmp(&b)));
    order.truncate(count);
    order
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let tokenizer = guest::tokenizer::OfficialTokenizer::from_bytes(
        &std::fs::read(args.model.join("tokenizer.json"))?)
        .map_err(|error| format!("tokenizer: {error:?}"))?;
    let body = serde_json::json!({
        "model": guest::consts::MODEL,
        "messages": [{"role": "user", "content": args.prompt}],
    }).to_string();
    let request = Chat::<MESSAGES>::parse_gpt_oss(&body).ok_or("request")?;
    let prompt = guest::engine::conversation(&request, args.unix_seconds)
        .map_err(|refusal| format!("conversation: {refusal:?}"))?;
    let tokens = tokenizer.encode(&prompt).ok_or("encode")?;

    let mut shards = Vec::new();
    for shard in 0..15 {
        shards.push(Mapping::open(&args.model.join(format!("model-{shard:05}-of-00014.safetensors")))?);
    }
    let named = tensors(&shards)?;

    let started = Instant::now();
    let model = stage_model::Model::bind(
        |name| named.get(name).map(|bytes| (bytes.as_ptr() as usize as u64, bytes.len())),
        tokens.len() + 1).ok_or("bind")?;
    let mut decode = stage_model::Decode::new(tokens.len() + 1).ok_or("decode")?;
    decode.prefill(&model, &tokens).ok_or("prefill")?;
    let stage_seconds = started.elapsed().as_secs_f64();
    let stage: Vec<f32> = decode.logits().iter().map(|&bits| bf16_value(bits)).collect();

    let started = Instant::now();
    let independent = reference::prefill_logits(&named, &tokens, args.threads);
    let reference_seconds = started.elapsed().as_secs_f64();

    let mut equal = 0_usize;
    let mut largest = 0.0_f32;
    let mut total = 0.0_f64;
    let (mut dot, mut left, mut right) = (0.0_f64, 0.0_f64, 0.0_f64);
    for (&a, &b) in stage.iter().zip(&independent) {
        if a.to_bits() == b.to_bits() { equal += 1; }
        let difference = (a - b).abs();
        largest = largest.max(difference);
        total += f64::from(difference);
        dot += f64::from(a) * f64::from(b);
        left += f64::from(a) * f64::from(a);
        right += f64::from(b) * f64::from(b);
    }
    let stage_top = top(&stage, args.top);
    let reference_top = top(&independent, args.top);
    let report = serde_json::json!({
        "prompt": args.prompt,
        "prompt_tokens": tokens.len(),
        "prompt_token_ids": tokens,
        "vocabulary": config::VOCAB,
        "stage_seconds": stage_seconds,
        "reference_seconds": reference_seconds,
        "reference_threads": args.threads,
        "equal_logits": equal,
        "max_abs_difference": largest,
        "mean_abs_difference": total / stage.len() as f64,
        "cosine": dot / (left.sqrt() * right.sqrt()),
        "stage_top": stage_top.iter().map(|&token| (token, stage[token])).collect::<Vec<_>>(),
        "reference_top": reference_top.iter().map(|&token| (token, independent[token]))
            .collect::<Vec<_>>(),
        "top_order_equal": stage_top == reference_top,
        "stage_top_piece": tokenizer.piece_bytes(stage_top[0])
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
    });
    println!("{report}");
    Ok(())
}
