# GPT request cache initialization

The clear-cache guest reuses a Decode allocation. Each request starts at
position0 and evaluates the full prompt. The cache arrays retain capacity for
the prompt and requested generation length.

A later request previously retained earlier generated KV rows beyond its
active prompt. At Decode step j, the runtime saw a longer input prefix whose
new row carried those earlier bytes. Its CPU-content comparison correctly
advanced the generation and uploaded the entire prefix before replacing row j.
The same pattern repeated across all layers and subsequent generated tokens.

The clear-cache `stage_model.rs::generate` fills each key/value array with zero
before full-prompt evaluation. Prefill supplies the active rows. Future rows
remain zero until their tokenwise stage writes them. This keeps the device
cache generation coherent while extending the active prefix.

The change follows request-state semantics and applies to ordinary CPU and
accelerated calls. It retains the allocation and its stable guest addresses.
A prior fresh-allocation17-token request already returned the reference's
first16 token IDs and probabilities after resident hardware initialization.
That run is `gpt-worker-pass-fresh-allocation.json` in the gateway experiment.

The shared-backing run's final512 physical chip0 calls uploaded6574688 bytes.
Those calls span256 logical stages. Full KV-prefix uploads account for the
observed scale and direct this request-initialization change. EDF KV Copy
coordinates and2097152-byte per-chip blocks match across tokenwise and
Attention stages:8192 rows, host stride1024, device stride256, width256.

[GPT_PROMPT_LOGITS_CACHE.md](GPT_PROMPT_LOGITS_CACHE.md) describes the later
exact-prompt reuse path, which retains prompt KV rows and initial logits.
