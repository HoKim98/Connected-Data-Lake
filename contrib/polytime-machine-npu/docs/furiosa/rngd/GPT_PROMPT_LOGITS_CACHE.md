# GPT identical-prompt state reuse

`guest/src/stage_model.rs::Decode` retains the preceding prompt tokens and
the logits immediately after its full Prefill. Its existing per-layer KV
arrays retain that prompt's rows alongside generated rows.

At a new request, compare the complete prompt token sequence. An exact match
restores position, prepared token, and the saved Prefill logits. Clear KV
rows from the prompt end onward. Generation then starts from the retained
prompt state and executes the ordinary tokenwise and attention functions.
A changed prompt clears all KV rows and evaluates the complete new prompt;
save its resulting logits before sampling applies output masks.

The cache belongs to the Decode allocation already transferred atomically
between requests. A larger context allocation starts with an empty prompt
cache. The reported cached-prompt count is the retained token count.
These operations use ordinary Rust vectors and scalar state. CPU execution
and accelerator marker execution follow the same request semantics.

The prepared guest is `gpt-http-prompt-logits.poly`,12794495 bytes, under
`/mnt/build/polytime-goal3-gpt`. An independent `cargo rustc` library build
produces the identical12794495 bytes in `gpt-ordinary-prompt-logits-library.poly`.
Both builds use the established polyasm target and LLVM emitter documented
for the GPT gateway. Deployment follows initial-request value alignment
with the clear-cache guest and the peer rendezvous initialization.

The prepared `gateway-prompt-logits.json` selects `layout-prompt-logits.json`;
its ordinary source points to the library above. `serve-prompt-logits`
contains the single updated `gpt-http.poly`. Keep the established VM,
LLVM cache, device configuration, and host benchmark client arguments.
