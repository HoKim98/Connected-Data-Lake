# GPT Harmony sampling

The supplied server installs its GPT output refiner by default.
Primary source: `furiosa_llm/server/output_refiners/harmony_output_refiner.py`,
Apache-2.0, in the 2026.3.0 environment. `server/serving_chat.py:280` attaches
its grammar to ordinary chat requests.

The prompt ends in `<|start|>assistant`. The first generated ID is 200005.
The next channel chooses analysis 35644, final 17196, or commentary 12606+815.
Analysis and final require message marker 200008 next.
Commentary optionally accepts recipient prefix 316,28,44580 and a nonempty
regular-token function name. Optional format marker 200003 requires 4108.
A body accepts IDs below 200000 and terminators 200007,200002,200012.
A subsequent message begins with 200006,173781,200005.

`guest/src/harmony.rs` expresses these transitions as an ordinary Rust state
machine. Before greedy selection and probability reporting, it writes BF16
negative infinity into excluded logits. The generated PE still supplies the
vocabulary logits. The grammar applies the serving protocol after that output.

The supplied first-token response in
`experiments/rngd-gateway-20260929T090842/gpt-official-prefill.json` reports
200005 with log probability 0. Excluded top-logprob entries use −9999 in JSON.
The common response writer already maps nonfinite log probabilities to −9999.

`OfficialTokenizer::channel_deltas` separates analysis and final text.
The JSON writer emits analysis as `message.reasoning`, an empty final channel
as `content: null`, and the stream writer emits ordered reasoning deltas.
