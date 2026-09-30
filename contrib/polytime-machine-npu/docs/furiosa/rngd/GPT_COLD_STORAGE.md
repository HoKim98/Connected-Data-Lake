# GPT initial resident storage

The runtime pools EDF stack blocks by ordinal and memory kind. Across all
297 GPT EDFs, ordinal0 reaches 323485696 bytes of private DRAM; ordinal1
reaches 3686400 bytes in the peer window. Each EDF stack initial blob is empty.

`ResidentProgram::load` initializes each pooled stack from a 4MiB zero buffer
through `copy_hbm_many`, after each PE group's runtime initialization. This
places all stack initialization in the model-loading period.

The next implementation initializes each newly allocated reusable output
buffer before its first PE execution. Existing input padding rules initialize
public input extents. Output allocation keeps exact size and Copy geometry.
A second output buffer created to separate concurrent input/output bindings
receives the same initial zero fill. Later execution keeps resident contents.

The single benchmark script in that experiment directory uses warmup1,
count3, tokens16, temperature0, and top_logprobs5. Inspect every choice in
`runs`, including ordinal0, beside the final supplied response in
`experiments/rngd-goal2-20260929T130617/gpt-supplied.json`.
