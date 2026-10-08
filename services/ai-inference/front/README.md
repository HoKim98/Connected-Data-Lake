# ai-inference front

The serving front every autoregressive guest links. The model enters through
its deployment record and checkpoint files, read through wasm-direct-fs, and
through the guest's own `Step`; the front holds the protocol, the tokenizer,
the chat template and the sampler.

| Module      | Role                                                                                                                                                                       |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `openai`    | One parser for `/v1/completions` and `/v1/chat/completions` (text or token-id prompts, sampling fields, `stream`, `return_token_ids`, `logprobs`), response and SSE bodies |
| `tokenizer` | `tokenizer.json`: added tokens, normalizers, pre-tokenizers, BPE, WordPiece and Unigram, post-processors, decoders                                                         |
| `regex`     | Backtracking engine with Oniguruma leftmost-first semantics for split patterns                                                                                             |
| `unicode`   | General categories and NFC/NFD/NFKC/NFKD from `UnicodeData.txt` and `CompositionExclusions.txt`                                                                            |
| `template`  | The Jinja subset of Hugging Face chat templates, rendered as `apply_chat_template` renders them                                                                            |
| `sampler`   | Greedy, temperature, top-k, top-p, min-p, repetition, presence and frequency penalties, seeded                                                                             |
| `step`      | `Step`, `Model`, `Slot` and `serve`: deployment loading, prefill of the prompt part the held state lacks, sampling, detokenizing, request recording                        |

## Deployments

`wasm-direct gateway --fs-root <root>` runs inside the root and serves the
records under `deployments/` (`--deployments` names another directory). The
record's name is the served model name:

```json
{"module": "guests/<crate>.poly", "capacity": 512, "replay": 8,
 "files": {"values": "models/<repo>/values", "tokenizer": "models/<repo>/tokenizer.json",
           "tokenizer_config": "…", "template": "…", "config": "…",
           "unicode": "unicode/<version>/UnicodeData.txt", "exclusions": "…"}}
```

- The gateway opens the module from its object (`Filesystem::object_path`),
  registers its route and replays the envelopes under `requests/<model>/`
  through its own listener. It attaches the root to the runtime, so the AOT
  shared objects (`artifacts/aot/`), the compiled stages (`artifacts/fxb/`)
  and the read telemetry (`telemetry/reads/`) of its guests live there too.
- The runtime serves each guest read of an object of the root into fresh
  pages as a private mapping of the object, and once no work runs on a guest
  memory, maps the object pages over every guest copy of object bytes; the
  model state then reads the page cache, one host copy for every instance.
- The front records each request envelope under
  `requests/<model>/<class>/`, at most `replay` distinct ones per class; the
  class is the route, the body length class and the numeric and boolean
  fields.
- A new, changed or removed record row deploys, redeploys or withdraws.
- Stop ids come from `generation_config.json`, `config.json` and the
  tokenizer's `eos_token`; the position limit from `Step::capacity`.
- One gateway process serves one OpenAI route; each LLM deployment runs in
  a gateway of its own.
- On a kernel whose io_uring lacks socket bind (6.8) the gateway runs with
  `--edma-kind blocking`.

The converter that emits these guests, and the measured runs, live in
`benchmarks/front-standin-*/reproduce.py`.
