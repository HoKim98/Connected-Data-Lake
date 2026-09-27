//! Report the GPT-OSS-120B decoder shape and an explicitly supplied latency
//! reference for a later gateway measurement.
use clap::Parser;
use guest::config;

#[derive(Parser)]
struct Args {
    /// Output tokens the reproduction generates.
    #[arg(long, default_value_t = 64, env = "GPT_OSS_TOKENS")]
    tokens: usize,
    /// Source-backed reference time per output token, in milliseconds.
    #[arg(long, env = "GPT_OSS_PUBLISHED_TPOT_MS")]
    published_tpot_ms: Option<f64>,
    /// RNGD cards in the model card's tensor-parallel configuration.
    #[arg(long, default_value_t = 4, env = "GPT_OSS_CARDS")]
    cards: usize,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let report = serde_json::json!({
        "model": "furiosa-ai/gpt-oss-120b",
        "parameters": config::PARAMETERS,
        "active_parameters": config::ACTIVE_PARAMETERS,
        "layers": config::LAYERS,
        "width": config::WIDTH,
        "query_heads": config::QUERY_HEADS,
        "key_heads": config::KEY_HEADS,
        "head": config::HEAD,
        "experts": config::EXPERTS,
        "active_experts": config::ACTIVE_EXPERTS,
        "expert_hidden": config::EXPERT_HIDDEN,
        "vocab": config::VOCAB,
        "sliding_window": config::SLIDING_WINDOW,
        "rope_theta": config::ROPE_THETA,
        "rope_factor": config::ROPE_FACTOR,
        "swiglu_alpha": config::SWIGLU_ALPHA,
        "swiglu_limit": config::SWIGLU_LIMIT,
        "reference_tpot_ms": args.published_tpot_ms,
        "model_card_cards": args.cards,
        "requested_tokens": args.tokens,
        "measurement_endpoint": "wasm-direct gateway",
    });
    println!("{report}");
    Ok(())
}
