//! Report the GPT-OSS-120B decoder shape the guest carries and the published
//! latency the accelerator run reproduces.
//!
//! The measured run instantiates the guest on RNGD through
//! `wasm-direct run --machine rngd` and serves it through
//! `wasm-direct gateway`; this runner states the contract that run satisfies
//! and the shapes both sides agree on.
use clap::Parser;
use guest::config;

#[derive(Parser)]
struct Args {
    /// Output tokens the reproduction generates.
    #[arg(long, default_value_t = 64, env = "GPT_OSS_TOKENS")]
    tokens: usize,
    /// Published time per output token, in milliseconds.
    #[arg(long, default_value_t = 5.8, env = "GPT_OSS_PUBLISHED_TPOT_MS")]
    published_tpot_ms: f64,
    /// RNGD cards the published measurement used.
    #[arg(long, default_value_t = 2, env = "GPT_OSS_CARDS")]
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
        "published_tpot_ms": args.published_tpot_ms,
        "published_cards": args.cards,
        "reproduction_tokens": args.tokens,
        "execution": "wasm-direct run --machine rngd",
        "serving": "wasm-direct gateway",
    });
    println!("{report}");
    Ok(())
}
