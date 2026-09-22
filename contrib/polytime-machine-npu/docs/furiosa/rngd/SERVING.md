# GPT-OSS-120B Serving and Measurement Specification

This document defines the two HTTP serving paths that carry
`gpt-oss-120b`, the single cURL loop that measures both, the metrics the
loop produces, and the rule that compares them. One path is the PolyASM
guest that `wasm-direct gateway` serves; the other is the published
FuriosaAI path, `furiosa-llm serve furiosa-ai/gpt-oss-120b`. The two
paths receive the same request body, the same headers and the same
number of sequential requests, so the two series differ only in what
answers them.

**Contents**

- [1. Scope](#section-1)
- [2. Normative terms](#section-2)
- [3. What the gateway serves](#section-3)
- [4. The polytime serving path](#section-4)
- [5. The published FuriosaAI serving path](#section-5)
- [6. The cURL loop](#section-6)
- [7. Metric definitions](#section-7)
- [8. Comparison rule](#section-8)
- [9. Published target](#section-9)
- [10. Report schema](#section-10)
- [11. Conformance checklist](#section-11)

<a id="section-1"></a>

## 1. Scope

This specification governs the serving and measurement stage alone. It
defines how each endpoint comes up, how each request is issued, what each
request records and how the two records compare. Device bring-up,
instruction semantics and codegen belong to
[CONTROL.md](CONTROL.md), [OPERATIONS.md](OPERATIONS.md) and
[ENCODINGS.md](ENCODINGS.md).

The measurement harness is
`hack/polytime/furiosa-npu/measure-gpt-oss-serving.py`. It carries the
command forms and the metric arithmetic this document defines, and it
emits one JSON report per run.

<a id="section-2"></a>

## 2. Normative terms

| Term | Meaning |
| --- | --- |
| SHALL | A required condition of a conforming run |
| SHALL NOT | A condition a conforming run rejects |
| SHOULD | A recommended condition with a stated reason |
| MAY | An optional condition |
| unreachable | A request whose cURL exit code is nonzero, or whose HTTP status falls outside 2xx |

<a id="section-3"></a>

## 3. What the gateway serves

`wasm-direct gateway` is defined by `crates/wasm-direct/src/gateway.rs`.
It serves a **directory of guest artifacts**, not a single file, and it
serves every HTTP record those artifacts publish.

### 3.1 Command surface

| Flag | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `--watcher-dir DIR` | `WATCHER_FS_DIR` | `./target/debug` | Directory the gateway watches for guest artifacts |
| `--addr ADDR` | — | `127.0.0.1:9000` (debug), `0.0.0.0:9000` (release) | TCP bind address |
| `--backlog N` | — | `128` | `listen(2)` backlog |
| `--max-local-threads COUNT` | `WASM_DIRECT_MAX_LOCAL_THREADS` | host-derived | Serving worker threads |
| `--cpu-affinity` | `WASM_DIRECT_CPU_AFFINITY` | off | Bind each worker to a CPU |
| `--polytime-mode {aot,jit}` | `POLYTIME_MODE` | `aot` | Lane a PolyASM container is entered on |
| `--polytime-emitter NAME` | `POLYTIME_EMITTER` | build default | Lowering that emits a guest |
| `--polytime-interpreter BOOL` | `POLYTIME_INTERPRETER` | follows the build | Allow the interpreted lane |
| `--edma-kind KIND` | `WASM_DIRECT_EDMA_KIND` | host-derived | eDMA ring the runtime drives |

The gateway takes no positional artifact argument and no `--machine`
flag. `--machine` belongs to `wasm-direct run`, and its target list is
`ebpf`, `xdp`, `ubpf`, `verilog`, `ptx`, `cuda`, `dpu`, `rngd` (aliases
`npu` and `furiosa`), `p4`, `shader`, `x86_64`, `aarch64`, `rv64`. The
gateway therefore selects the device through the PolyASM lane and the
guest it serves, and `wasm-direct run --machine rngd` is the single-shot
counterpart of the same instantiation.

### 3.2 Artifact discovery

On start the gateway enumerates `--watcher-dir` and registers every
regular file whose extension selects an engine:

| Extension | Engine | Record selection |
| --- | --- | --- |
| `.poly` | PolyASM lane (`wasm-direct-dylib-polytime`) | The first record id whose manifest deserializes as an HTTP route |
| `.so` | Native loader | The record exported at namespace `rpc`, name `http` |
| `.wasm` | Wasmtime | The record exported at namespace `rpc`, name `http` |

A `notify` watcher then keeps the directory live: a file created in the
directory registers its handler, and a file removed from the directory
unregisters it. The registration key is the file path, so replacing a
file replaces its routes.

The watcher answers `Create(File)` and `Remove(File)` alone. A file moved
into the directory arrives as a rename event and registers no handler, so
the artifact SHALL be written into the watch directory by a copying tool,
and a measured run SHOULD place it before the gateway starts: the
start-up enumeration registers every regular file already present.

A PolyASM container that publishes no HTTP record is refused with
`InvalidData: PolyASM module publishes no HTTP work`.

### 3.3 Route manifest

Each guest record carries a NUL-terminated JSON manifest, emitted by the
`#[wasm_direct_http::offload(...)]` attribute into the symbols
`wasm-direct::guest::rpc::http::manifest-ptr` and
`wasm-direct::guest::rpc::http::manifest-len`. The gateway reads the
manifest as `HttpRoutePatternOwned`, whose fields are:

| Field | Source attribute | Meaning |
| --- | --- | --- |
| `path` | `route = "..."` | Route pattern |
| `method` | `method = "POST"` | Method constraint; absent means every method |

`StaticHttpRouter` compiles `path` with `regex::Regex::new` and matches
it with `is_match`, so the route is a **regular expression matched
anywhere in the request path**, and a route that must match one exact
path SHALL anchor itself with `^` and `$`. A manifest whose `path` fails
to compile registers no route.

The manifest reaches the gateway through the lane the artifact sits on.
The native loader resolves `manifest-ptr` and `manifest-len` with `dlsym`
and the Wasmtime loader resolves them as module exports, so on both lanes
the bytes a record published are the bytes the router reads. The PolyASM
lane reads `Work::manifest` out of the container's lifecycle section
instead, and `polytime_frontend_llvm::work::manifest` writes that field as
`"{namespace}::{name}"`, so a `.poly` the LLVM lane emits carries
`rpc::http` where the router expects JSON and the container is refused
with `InvalidData: PolyASM module publishes no HTTP work`. A conforming
PolyASM container carries the route JSON in `Work::manifest`, so the
frontend that emits one SHALL carry over the manifest a record publishes
rather than derive a manifest from the record's name.

Route selection walks the registered artifacts in path order and returns
the first route whose pattern matches and whose handler pool has a free
instance. A request that matches nothing receives
`HTTP/1.1 404\r\nContent-Length: 0\r\n\r\n` and the connection closes.

### 3.4 Invocation ABI

The PolyASM path accepts a record typed `(u32,) -> Return<()>` or
`(u64,) -> Return<()>`. For each handler instance the gateway allocates a
`LazyHttpHandle<u32|u64>` inside guest memory through `alloc_uninit`,
writes its default, and for each request copies the host `HttpHandle`
into that guest allocation with `clone_from`. The record is then entered
with the guest virtual address of the allocation. The copied state
carries the socket descriptor, the parsed method, scheme, version, host,
path, header table, content length and payload offsets, so the guest
reads the request and writes the response over the same descriptor.

The guest-side declaration is:

```rust
#[wasm_direct_http::offload(
    arch = "CPU",
    protocol = "L7/http",
    method = "POST",
    route = "^/v1/chat/completions$",
)]
async fn handle(mut handle: HttpHandle) -> Result<()> {
    let body = handle.body().await?;
    let answer = decode(&body)?;
    handle.ok().await?.body(answer).await?;
    Ok(())
}
```

The attribute requires the function to be named `handle`. The response
is built through `HttpResponseBuilder`: `append_header`,
`set_content_length`, `body`, `send`, `send_stream` and `chunked` for a
streamed answer.

`route` and `method` are the two manifest fields the router reads.
`arch` and `protocol` travel in the manifest as metadata and select no
device: the device comes from the lane the gateway enters the container
on and from the machine the guest's own code targets.

### 3.5 Connection handling

`HttpServerPool` binds the address, listens with the backlog and spawns
the worker pool. Each worker owns a `HttpConnectionPool` and its own
router copy, receives accepted descriptors, and drives each connection
through an HTTP/1.1 keep-alive loop: parse a request, select a route,
run the handler, repeat until the socket breaks. The gateway terminates
on SIGINT through `SignalFd`, closing the watcher, the server and the
signal descriptor in that order.

### 3.6 Current state

`examples/ai-inference/gpt-oss-120b/guest` is a `no_std` library crate
that depends on `wasm-direct-core` alone and publishes one `rpc`/`http`
record. `src/serving.rs` holds the route manifest §4.1 names, publishes it
through `manifest-ptr` and `manifest-len` as plain exported readers over a
constant, and carries the whole OpenAI exchange: `ChatRequest::parse`,
`Vocabulary`, `Serving::answer` and `Answer::http`, every failure a
`Refusal` that names its status code. The manifest the host-target library
publishes reads
`{"arch":["CPU"],"method":"POST","protocol":["L7/http"],"path":"^/v1/chat/completions$"}`,
which is the same text `#[offload]` serializes, so the declaration holds
the crate to its one dependency.

Two hops remain between that record and a served completion. The record
receives the guest address of a `wasm_direct_http::LazyHttpHandle<u32>`,
whose layout is the private `HttpState<T, S>` of
`crates/wasm-direct-http/src/lib.rs`, so reading the request out of that
allocation and writing the answer back over its descriptor belongs to that
crate. The `.poly` the LLVM lane emits carries `rpc::http` in
`Work::manifest` rather than the JSON, for the reason §3.3 states, so the
gateway discovers the route on the native and Wasmtime lanes and refuses
the PolyASM container until the frontend carries the published manifest
over.

`wasm-direct` carries `polytime-machine-npu` under its `machine-targets`
feature with `linux`, `polyasm` and `std`, and `--machine rngd` names the
RNGD target on `wasm-direct run`.

<a id="section-4"></a>

## 4. The polytime serving path

### 4.1 Guest requirements

The PolyASM guest SHALL publish exactly one HTTP record whose manifest
carries `route = "^/v1/chat/completions$"` and `method = "POST"`, and
whose handler:

1. Reads the request body as an OpenAI-shaped chat-completions request.
2. Decodes with the `gpt-oss-120b` decoder the guest already holds,
   offloaded onto RNGD.
3. Answers `200` with an OpenAI-shaped response carrying
   `choices[0].message.content` and a `usage` block whose
   `completion_tokens` states the output token count.
4. Answers every failure as a value: `handle_error` maps an error kind
   onto a status code, so the handler returns the error rather than
   unwinding.

A streamed answer SHALL send one server-sent event per generated token,
each carrying `choices[0].delta.content`, and SHALL close the stream
with a `usage` event and a `data: [DONE]` line.

### 4.2 Build

```sh
env CARGO_TARGET_DIR=target/gpt-oss-120b-guest \
  RUSTFLAGS=-Zcodegen-backend=cranelift \
  cargo +polyasm-stage1 build --offline --release --lib \
  --target polyasm32-unknown-unknown -p gpt-oss-120b-guest
```

The emitted container is
`target/gpt-oss-120b-guest/polyasm32-unknown-unknown/release/gpt_oss_120b_guest.poly`.
It SHALL be placed alone in the directory the gateway watches, so route
selection reaches it first and no second guest shadows its pattern:

```sh
install -D -m 0644 \
  target/gpt-oss-120b-guest/polyasm32-unknown-unknown/release/gpt_oss_120b_guest.poly \
  /mnt/build/polytime-gateway/gpt_oss_120b_guest.poly
```

### 4.3 Serve

```sh
cargo build --offline --profile production -p wasm-direct \
  --no-default-features --features dylib-polytime,machine-targets

./target/production/wasm-direct gateway \
  --watcher-dir /mnt/build/polytime-gateway \
  --addr 0.0.0.0:9000 \
  --polytime-mode aot
```

The endpoint is then `http://127.0.0.1:9000/v1/chat/completions`. The
gateway logs the registration of each artifact it loads under the
`tracing` feature; a build without that feature registers silently and
answers the first request instead.

<a id="section-5"></a>

## 5. The published FuriosaAI serving path

The model card at `https://huggingface.co/furiosa-ai/gpt-oss-120b`
states the serving command verbatim:

```sh
furiosa-llm serve furiosa-ai/gpt-oss-120b
```

The server listens on port 8000, exposes an OpenAI-compatible API, and
auto-detects the harmony response format, so the run carries no
`--reasoning-parser` flag. The card states that on RNGD the model runs
with a tensor-parallel size of 32 PEs, which maps to four RNGD cards at
8 PEs per card. The endpoint is then
`http://127.0.0.1:8000/v1/chat/completions`.

The local copy of the card and its weights is `/mnt/build/models/furiosa-ai/gpt-oss-120b`.

<a id="section-6"></a>

## 6. The cURL loop

Both endpoints receive the identical loop. One request is issued at a
time; requests never overlap.

### 6.1 The cURL invocation

```sh
curl --silent --show-error --no-buffer --request POST \
  --header 'Content-Type: application/json' \
  --data-binary @request.json \
  --max-time 120 \
  --write-out '\nCURL-WRITE-OUT %{json}\n' \
  "${ENDPOINT}"
```

The response body travels on stdout under `--no-buffer`, so every
server-sent event reaches the harness as the server flushes it and its
arrival is timestamped. The `--write-out` block follows the body on the
same stream, on a line the marker `CURL-WRITE-OUT ` announces: no
server-sent event line and no JSON body line begins with that text, so
the block is separable from the body by inspection. §7 states what the
arrival timestamps measure and why cURL's own `time_starttransfer` does
not measure it.

### 6.2 The request body

`request.json` differs between the two endpoints in the `model` field
alone: `gpt-oss-120b` for the gateway, `furiosa-ai/gpt-oss-120b` for
furiosa-llm. Every other field is byte-identical.

```json
{
 "model": "<model>",
 "messages": [{"role": "user", "content": "How many r's are in 'strawberry'?"}],
 "max_tokens": 256,
 "temperature": 0.0,
 "stream": true,
 "stream_options": {"include_usage": true}
}
```

### 6.3 The harness invocation

The harness issues the §6.1 loop for both endpoints. This is the command
a measured comparison runs:

```sh
python3 hack/polytime/furiosa-npu/measure-gpt-oss-serving.py \
  --polytime-url http://127.0.0.1:9000/v1/chat/completions \
  --baseline-url http://127.0.0.1:8000/v1/chat/completions \
  --requests 32 --warmup 4 --stream --max-tokens 256 \
  --cards 2 --card-note 'two RNGD cards, as the publication states' \
  --work-dir /mnt/build/polytime-npu-work/serving-harness/run \
  --output /mnt/build/reports/gpt-oss-serving.json
```

`--warmup` requests run before the recorded series and enter no record.
`--requests` counts the recorded series. The loop is sequential by
construction, so a measured latency covers one request against an
otherwise idle server. `--work-dir` names the directory the request
bodies, the response bodies and the cURL error text are written to; the
harness creates it and writes no scratch file anywhere else. `--cards`
and `--card-note` carry the §9 requirement that a run record its own
card count beside the measurement.

### 6.4 Rehearsal against a stand-in endpoint

The harness's own behaviour is established without an accelerator by
pointing it at a local endpoint whose prefill and inter-token delay are
set rather than measured. The stand-in is
`hack/polytime/furiosa-npu/stand-in-endpoint.py`, which sits beside the
harness, so a checkout carries everything this rehearsal needs. It
answers the chat-completions shape with a fixed body, emits one
server-sent event per token, and takes `--prefill-ms`, `--tpot-ms`,
`--tokens` and `--header-flush`. A rehearsal that holds the harness to
its arithmetic runs two profiles:

```sh
python3 hack/polytime/furiosa-npu/stand-in-endpoint.py \
  --port 9103 --prefill-ms 30 --tpot-ms 5.0 --tokens 32 \
  --header-flush early --quiet &

python3 hack/polytime/furiosa-npu/stand-in-endpoint.py \
  --port 9101 --prefill-ms 40 --tpot-ms 6.0 --tokens 32 \
  --header-flush early --quiet &

python3 hack/polytime/furiosa-npu/measure-gpt-oss-serving.py \
  --polytime-url http://127.0.0.1:9103/v1/chat/completions \
  --baseline-url http://127.0.0.1:9101/v1/chat/completions \
  --requests 24 --warmup 4 --stream --max-tokens 256 \
  --cards 2 --card-note 'stand-in endpoint; no accelerator occupied' \
  --work-dir /mnt/build/polytime-npu-work/serving-harness/run24 \
  --output /mnt/build/polytime-npu-work/serving-harness/run24/report.json
```

A conforming harness reports each endpoint's set `--tpot-ms` as its
`median_per_output_token_ms`, within the scheduling jitter of the
stand-in. The run above answered 24 of 24 requests on each endpoint and
reported:

| Endpoint | Set `--tpot-ms` | `median_per_output_token_ms` | `median_first_token_ms` | `meets_published_target` |
| --- | --- | --- | --- | --- |
| polytime, port 9103 | 5.0 ms | 5.084 ms | 28.947 ms | `true` |
| baseline, port 9101 | 6.0 ms | 6.093 ms | 38.946 ms | `false` |

`verdict` reads `polytime-faster` and `ratio_polytime_over_baseline`
reads 0.8343 against the set ratio 0.8333. `median_first_token_ms`
recovers each stand-in's set prefill, 30 ms and 40 ms, less the time the
stand-in spends building and flushing its first event.

The same run read against `starttransfer_per_output_token_ms` reports
6.058 ms for the polytime endpoint and places it above the 5.8 ms
target, which §7.1 shows is the prefill and not the endpoint.

The same two profiles rehearse the whole-response basis when `--stream`
is dropped and `--work-dir` and `--output` name a separate directory.
That run also answered 24 of 24 requests on each endpoint, reported
`metric_basis` `whole-request-inverse-rate`, and carried:

| Endpoint | `median_per_output_token_ms` | `median_ttft_ms` | `median_starttransfer_per_output_token_ms` |
| --- | --- | --- | --- |
| polytime, port 9103 | 5.811 ms | 185.911 ms | 0.00121 ms |
| baseline, port 9101 | 7.093 ms | 226.931 ms | 0.00132 ms |

Each whole-response median carries the prefill inside the divisor, which
is why it exceeds its endpoint's set `--tpot-ms`.
`starttransfer_per_output_token_ms` is a number under this basis exactly
as it is under the streamed one; it reads near zero because a
whole-response server sends its head and its body together, so
`request_ms - ttft_ms` covers the body transfer alone.

<a id="section-7"></a>

## 7. Metric definitions

Two clocks supply the figures. `%{json}` supplies cURL's own timing for
the request as a whole. The harness's monotonic clock supplies the
arrival of each server-sent event, timestamped as cURL hands the line
over on stdout. Every duration is reported in milliseconds.

| Metric | Definition |
| --- | --- |
| `request_ms` | `time_total` × 1000: the whole request, from invocation to the last response byte |
| `ttft_ms` | `time_starttransfer` × 1000: the first response byte, which is the response **head** |
| `connect_ms` | `time_connect` × 1000 |
| `first_token_ms` | The first generated token on cURL's own timeline: `request_ms − (write-out arrival − first-delta arrival)` |
| `generation_span_ms` | The span from the first generated token to the last, from the arrival timestamps of their events |
| `content_deltas` | Streamed deltas carrying `content` or `reasoning` |
| `output_tokens` | `usage.completion_tokens` the server reports; absent that, `content_deltas` |
| `per_output_token_ms` (stream) | `generation_span_ms / (content_deltas − 1)` |
| `per_output_token_ms` (whole response) | `request_ms / output_tokens` |
| `starttransfer_per_output_token_ms` | `(request_ms − ttft_ms) / (output_tokens − 1)`: recorded for audit under both bases, never compared |
| `response_bytes` | `size_download`: bytes the response body occupied |

### 7.1 Why the streamed form reads the stream

`time_starttransfer` marks the first byte cURL received, and the first
byte a streaming server sends is its response head, not its first token.
A server that generates for 40 ms before emitting a token still flushes
`HTTP/1.1 200`, `Content-Type: text/event-stream` and
`Transfer-Encoding: chunked` immediately, so `ttft_ms` lands under a
millisecond and the whole prefill falls inside `request_ms − ttft_ms`.
Dividing that by `output_tokens − 1` then charges the prefill to the
token intervals.

The stand-in endpoint of §6.4 isolates the effect, because its prefill
and its inter-token delay are set rather than measured. At 40 ms prefill,
6.0 ms per token and 32 tokens:

| Response head flushed | `ttft_ms` | `starttransfer_per_output_token_ms` | `per_output_token_ms` |
| --- | --- | --- | --- |
| Before the prefill delay | 0.621 ms | 7.383 ms | 6.086 ms |
| With the first token | 40.771 ms | 6.097 ms | 6.094 ms |

Each row is the median of twelve recorded requests after two warmups.
The set figure is 6.000 ms. The `time_starttransfer` form reads it only
when the server withholds its head until the first token, which a
streaming server does not do, and overstates it by `prefill / (n − 1)`
otherwise. The event-arrival form reads 6.08 ms under both flush orders,
because it never leaves the stream: it starts at the first generated
token and ends at the last.

The streamed form is therefore time per output token as the publication
defines it, with the prefill outside the divisor by construction rather
than by assumption. The whole-response form is an inverse output rate,
which includes prefill; a run that compares against the published target
SHALL pass `--stream` so the streamed form applies. The report names the
form in use as `metric_basis`, with the values `stream-tpot` and
`whole-request-inverse-rate`.

A stream carrying fewer than two content deltas states no interval, so
its `per_output_token_ms` is `null` while its `request_ms`, `ttft_ms`
and `output_tokens` stand.

### 7.2 Unreachable requests

A request SHALL be recorded as unreachable when cURL exits nonzero or
the HTTP status falls outside 2xx. An unreachable record carries the
cURL exit code and the cURL error text, and carries `null` for every
latency and token field. The harness SHALL NOT substitute a number for
an endpoint that did not answer.

Medians cover the answered requests of one series. A series with no
answered request carries `null` medians, and §8 rule 3 then makes the
verdict `unmeasured`.

<a id="section-8"></a>

## 8. Comparison rule

1. Both endpoints answer the same request body under the same cURL loop,
   with the same `--requests`, `--warmup`, `--max-time` and header set.
2. The comparison reads `median_per_output_token_ms` of each series.
3. A verdict exists only when both series carry at least one answered
   request. Otherwise the verdict is `unmeasured`.
4. `ratio_polytime_over_baseline` is the polytime median divided by the
   baseline median. A ratio below 1.0 places polytime ahead.
5. The verdict is `polytime-faster`, `baseline-faster`, `equal` or
   `unmeasured`.
6. Each endpoint is separately read against the published target:
   `meets_published_target` holds when that endpoint's median
   per-output-token latency is at or below 5.8 ms.

<a id="section-9"></a>

## 9. Published target

| Property | Value |
| --- | --- |
| Metric | Time per output token |
| Value | 5.8 ms |
| Model | gpt-oss-120b |
| Cards | 2 RNGD |
| Batch | Small, as the publication states |
| Source | <https://furiosa.ai/blog/serving-gpt-oss-120b-at-5-8-ms-tpot-with-two-rngd-cards-compiler-optimizations-in-practice> |
| Source title | Serving gpt-oss-120b at 5.8 ms TPOT with two RNGD cards: compiler optimizations in practice |
| Date the page carries | 2025-10-15 |
| Excerpt | "we demonstrated running gpt-oss-120b on two RNGD chips" |

The publication states the card count and the batch character. It states
no batch size, no tensor-parallel size and no sequence lengths, so a run
that reproduces the number SHALL record its own batch size, sequence
lengths and card count beside the measurement.

The model card's parallelism note (32 PEs, four cards) covers the
released bundle rather than the two-card demonstration the 5.8 ms figure
comes from; a comparison that uses four cards SHALL say so in the report
metadata.

<a id="section-10"></a>

## 10. Report schema

The harness emits one JSON object, `polytime.furiosa.rngd.gpt-oss-serving-comparison/1`:

| Key | Contents |
| --- | --- |
| `schema` | Schema identifier |
| `generated_at` | UTC timestamp of the run |
| `published_target` | The §9 table as fields, including `batch` and `source_url` |
| `run_context` | The run's own `batch_size`, `batch_note`, `max_output_tokens`, `prompt_characters`, `cards` and `card_note`, which §9 requires beside the measurement |
| `loop` | `requests`, `warmup`, `sequential`, `timeout_s`, `stream`, `headers`, `work_dir`, `metric_basis` |
| `metric_definitions` | The §7 definitions, verbatim in the report |
| `endpoints[]` | One entry per endpoint: `label`, `role`, `url`, `serve_command`, `curl_command`, `request_body`, `metric_basis`, `series[]`, `summary`, `published_target_comparison` |
| `comparison` | The §8 rule, the two medians, the ratio and the verdict |

Each `series[]` element carries `index`, `curl_exit`, `http_status`,
`reachable`, `error`, `request_ms`, `ttft_ms`, `connect_ms`,
`first_token_ms`, `generation_span_ms`, `content_deltas`,
`output_tokens`, `token_count_source`, `per_output_token_ms`,
`starttransfer_per_output_token_ms` and `response_bytes`.

`summary` carries `requests`, `reachable_requests`,
`unreachable_requests`, `median_request_ms`, `median_ttft_ms`,
`median_first_token_ms`, `median_generation_span_ms`,
`median_content_deltas`, `median_output_tokens`,
`median_per_output_token_ms` and
`median_starttransfer_per_output_token_ms`.

`curl_command` carries the invocation that ran, with the body path and
the URL it was given, so the report states its own §6.1 loop rather
than a form written beside it.

An absent endpoint produces records of this form, which is what a run
against a closed port emits:

```json
{
 "index": 0,
 "curl_exit": 7,
 "http_status": 0,
 "reachable": false,
 "error": "Failed to connect to 127.0.0.1 port 9109 after 0 ms: Couldn't connect to server",
 "request_ms": null,
 "ttft_ms": null,
 "connect_ms": null,
 "first_token_ms": null,
 "generation_span_ms": null,
 "content_deltas": null,
 "output_tokens": null,
 "token_count_source": null,
 "per_output_token_ms": null,
 "starttransfer_per_output_token_ms": null,
 "response_bytes": null
}
```

A live endpoint that answers outside 2xx produces the same shape with
its own status and its own error text, for example `"curl_exit": 0`,
`"http_status": 404`, `"error": "endpoint answered HTTP 404"`. Both are
unreachable by §2, and neither carries a number.

<a id="section-11"></a>

## 11. Conformance checklist

A conforming comparison run satisfies every line:

1. The PolyASM guest publishes one `rpc`/`http` record at
   `^/v1/chat/completions$`, method POST.
2. The guest artifact sits alone in the gateway's watch directory.
3. `wasm-direct gateway` serves it at a stated address.
4. `furiosa-llm serve furiosa-ai/gpt-oss-120b` serves the published path
   at a stated address.
5. Both endpoints receive the same body, headers, request count, warmup
   count and timeout.
6. The run passes `--stream`, so `metric_basis` reads `stream-tpot`.
7. Every request appears in the report, answered or unreachable.
8. The report carries both series, both medians, the published 5.8 ms
   target and its source URL.
9. The verdict is `unmeasured` unless both series carry an answered
   request.
10. The report carries `run_context` with the run's own batch size,
    output-token limit and card count, which §9 requires beside any
    reading against the published figure.
11. The run states `--work-dir`, so every scratch file the loop writes
    lands in one named directory.
