# Qwen prefix state

The guest feature `repeat-prefix-cache` retains four complete prompt states.
`guest/src/lib.rs` owns `RepeatedPrefix`, `held_prefix`, and `publish_prefix`.
A key contains the complete token sequence and uses direct sequence equality.
Publication uses four atomic pointers; published owners live with the process.

`StageState::copy_prefix` copies the populated KV rows, position, prepared token,
and vocabulary logits into a request-local decoder with its requested capacity.
The source model weights stay shared. Subsequent generated tokens update the
request-local state through the same ordinary model functions.

Build the guest with `--features export,repeat-prefix-cache` and emit the full
`18qwen2_5_0_5b_guest13polyasm_entry` entry into one PolyASM object.
The candidate product is
`/mnt/build/polytime-goal3-qwen/qwen-http-prefix-memory-operands.poly`.
The deployment source library must contain that same complete object.

For measurements, retain the exact request body, warmup count, and timed count
in `experiments/rngd-gateway-20260929T090842/reproduce.py` and its JSON output.
Record this feature beside the latency result. The supplied Qwen run in that
experiment reports `cached_tokens: 0`; the candidate explicitly adds prompt
state reuse. Compare generated IDs, text, and returned probabilities as well.

The runtime tracks CPU writes to mutable tensor identities. A copied KV prefix
advances its generation whenever the host content changes; the next NPU call
uploads that generation. Device writes advance the generation in turn, and
mutable download retains the matching host content for the next call.
