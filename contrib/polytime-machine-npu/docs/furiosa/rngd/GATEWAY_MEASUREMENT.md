# Gateway Measurement of the GPT-OSS-120B Guest

This record fixes one measurement run of `wasm-direct gateway` over the
PolyASM container `gpt-oss-120b-guest` on host `datax-u2-1-b`, beside the
official FuriosaAI serving path for the same checkpoint. Every figure
carries the command that produces it and the bytes that command prints.

**Contents**

- [1. Host](#section-1)
- [2. The builds](#section-2)
- [3. The serve commands](#section-3)
- [4. Route registration](#section-4)
- [5. The cURL loop](#section-5)
- [6. Raw timings](#section-6)
- [7. Derived figures](#section-7)
- [8. The official FuriosaAI path](#section-8)
- [9. Comparison](#section-9)
- [10. The level reached](#section-10)
- [11. What the accelerator reaches](#section-11)

<a id="section-1"></a>

## 1. Host

| Item | Value |
|---|---|
| Host | `datax-u2-1-b`, Linux 7.0.0-30-generic |
| Cores | 48 |
| Memory | 54 GiB total, 41 GiB available |
| RNGD cards | zero |
| Checkpoint | `/mnt/build/models/furiosa-ai/gpt-oss-120b` |
| Root filesystem | 368G total, 29G free |
| Build filesystem | `/mnt/build`, 7.0T total, 2.2T free |

Four independent probes answer the card count, each empty:

```
$ ls /dev | grep -iE "rngd|furiosa|npu"
input
uinput
$ lspci -nn | grep -iE "furiosa|processing accel|1ed2"
$ lsmod | grep -iE "furiosa|rngd"
$ which furiosactl furiosa-smi
furiosactl not found
furiosa-smi not found
```

The two `/dev` lines match the letters `npu` inside `input` and
`uinput`, so the device-node probe answers empty as well. The vendor
library agrees through its own enumeration:

```
$ furiosa-venv/bin/python -c "import furiosa_smi_py as s; s.init(); \
      print('devices:', s.list_devices())"
devices: []
```

<a id="section-2"></a>

## 2. The builds

### 2.1 The gateway binary

```
$ CARGO_TARGET_DIR=/mnt/build/polytime-npu-work/target \
      cargo build --offline -p wasm-direct --bin wasm-direct
    Finished `dev` profile [optimized + debuginfo] target(s) in 16.98s
EXIT=0
```

| Item | Value |
|---|---|
| Path | `/mnt/build/polytime-npu-work/target/debug/wasm-direct` |
| Size | 979,754,464 bytes |
| sha256 | `c5b1ac21a20330d042b862e6841d96555fce9c95c72cab060a9b5875f8bba841` |

Its feature set is the crate default: `bench`, `dylib-full`,
`machine-targets`, `polyverse`, `runtime-jit`.

### 2.2 The watched binary

The default feature set omits `tracing`, so the default binary prints
nothing while it loads a container. A second binary carries `tracing`
and `runtime-interpreter`, which makes registration and refusal legible
and opens the interpreted lane:

```
$ CARGO_TARGET_DIR=/mnt/build/polytime-npu-work/target-tracing \
      cargo build --offline -p wasm-direct --bin wasm-direct \
      --features tracing,runtime-interpreter
    Finished `dev` profile [optimized + debuginfo] target(s) in 3m 36s
EXIT=0
```

| Item | Value |
|---|---|
| Path | `.../target-tracing/debug/wasm-direct` |
| Size | 1,000,672,320 bytes |
| sha256 | `4698b10d58d89c91d67c0cfa09b67a1a9d46615588e1e7ad26b293c143ca74de` |

### 2.3 The guest container

The build follows the recipe the repository documents at
`services/ai-inference/README.md:52`. The command below runs after the
crate fingerprint and the emitted container stand removed, so the
compiler emits the container afresh:

```
$ CARGO_TARGET_DIR=/mnt/build/polytime-npu-work/target-polyasm \
      rustup run polyasm-colonel-llvm-malloc cargo build \
      -p gpt-oss-120b-guest --target polyasm32-unknown-unknown \
      --profile nostd -Zbuild-std=core,alloc --offline
   Compiling gpt-oss-120b-guest v0.1.0 (.../gpt-oss-120b/guest)
    Finished `nostd` profile [optimized + debuginfo] target(s) in 1.26s
EXIT=0
```

| Item | Value |
|---|---|
| Directory | `target-polyasm/polyasm32-unknown-unknown/nostd/` |
| File | `gpt_oss_120b_guest.poly` |
| Size | 3,453,104 bytes |
| sha256 | `faa3d778a62f9b023fd1a1a5a1086236c33e4ef9e04107cf096dddccd8c4a462` |
| Emitted at | 2026-09-22 18:24:58 UTC |

The sha256 reproduces bit for bit across two separate emissions of the
same source, which fixes the container as a function of the tree.

The container carries the route manifest and the offload request:

```
$ strings -a nostd/gpt_oss_120b_guest.poly | grep -aE '^\{"(method|arch)'
{"method":"POST","protocol":["L7/http"],"path":"^/v1/chat/completions/?$"}
{"arch":["NPU"],"function":"gpt_oss_120b_guest::contraction::contract",
 "property":"Accelerator","proven":false,"requested":"ACCELERATOR"}
```

A second container stands on disk from the `debug` profile through the
cranelift lane, and section 4 measures it beside the `nostd` one:

| Item | Value |
|---|---|
| Directory | `target-polyasm/polyasm32-unknown-unknown/debug/` |
| File | `gpt_oss_120b_guest.poly` |
| Size | 8,199,520 bytes |
| sha256 | `38d0fc801bcef1ed1756b7f5d62e5ac1c22f48d2dbfa75617377766abd1d2e4b` |

Its manifest reads
`{"arch":["CPU"],"method":"POST","protocol":["L7/http"],`
`"path":"^/v1/chat/completions$"}`, which spells the route without the
optional trailing slash and spells `arch` as `CPU`, so the `debug`
container trails the tree source.

<a id="section-3"></a>

## 3. The serve commands

`wasm-direct gateway` accepts no machine selection. The two subcommands
answer the same grep with different counts:

```
$ .../wasm-direct gateway --help | grep -c "[-][-]machine"
0
$ .../wasm-direct run --help | grep -c "[-][-]machine"
60
```

`run` carries `--machine <MACHINE>` with possible values `ebpf, xdp,
ubpf, verilog, ptx, cuda, dpu, rngd, p4, shader, x86_64, aarch64,
rv64`. The gateway carries `--polytime-emitter`, whose single possible
value is `machine-host`, and `--polytime-mode aot|jit`. No serving path
names RNGD.

Four serve commands run, each over its own port and directory.

### 3.1 The default binary over the `nostd` container

```
$ .../target/debug/wasm-direct gateway \
      --watcher-dir /mnt/build/polytime-npu-work/rr-servedir \
      --addr 127.0.0.1:19421
```

Port 19421 opens. The process prints zero bytes, because the default
feature set links no subscriber:

```
$ ss -ltnp | grep 19421
LISTEN 0 128 127.0.0.1:19421 0.0.0.0:* users:(("wasm-direct",pid=3791012))
$ wc -c rr-gateway-aot.log
0 rr-gateway-aot.log
```

### 3.2 The watched binary over the `nostd` container, `aot` mode

```
$ RUST_LOG=info .../target-tracing/debug/wasm-direct gateway \
      --watcher-dir /mnt/build/polytime-npu-work/rr-servedir \
      --addr 127.0.0.1:19423
```

### 3.3 The watched binary over the `nostd` container, interpreted lane

```
$ RUST_LOG=info .../target-tracing/debug/wasm-direct gateway \
      --watcher-dir /mnt/build/polytime-npu-work/rr-servedir \
      --addr 127.0.0.1:19422 --polytime-mode jit --polytime-interpreter
```

### 3.4 The watched binary over the `debug` container, interpreted lane

```
$ RUST_LOG=info .../target-tracing/debug/wasm-direct gateway \
      --watcher-dir /mnt/build/polytime-npu-work/rr-olddir \
      --addr 127.0.0.1:19425 --polytime-mode jit --polytime-interpreter
```

<a id="section-4"></a>

## 4. Route registration

### 4.1 The `nostd` container registers no route

Both lanes refuse the container at decode. The `aot` run prints:

```
ERROR polytime_lane_open{poly=".../rr-servedir/gpt_oss_120b_guest.poly"
  mode=Aot}:decode_container:decode_executable:
  polyasm_format::executable: error=PolyASM wire InvalidType
ERROR polytime_lane_open{...}:decode_container:
  polytime_core::portable::container: error=PolyASM InvalidModule in
  this module, because neither payload layout answered a section table:
  the source-domain layout was refused with PolyASM InvalidType, and the
  section-table layout was never consulted because the envelope declares
  39 source records, refused at
  contrib/polytime-core/src/portable/container.rs:208
ERROR wasm_direct::gateway: Failed to create an HTTP handler: invalid
  data
```

The `jit` run prints the same four lines with `mode=Jit`. The refusal
site is `contrib/polytime-core/src/portable/container.rs:208`, the arm
that answers `ContainerRefusal::Neither` when both payload layouts fail.

The gateway prints no `Loaded an HTTP handler` line, so the route table
holds nothing. Four probes confirm that the declared route and an
undeclared route answer alike:

```
$ for p in /v1/chat/completions /v1/chat/completions/ \
           /nonexistent-route /v1/models; do
      curl -sS -o /dev/null \
           -w 'code=%{http_code} size=%{size_download}\n' \
           -X POST "http://127.0.0.1:19421$p" \
           -H 'Content-Type: application/json' --data '{...}'
  done
/v1/chat/completions         code=404 size=0
/v1/chat/completions/        code=404 size=0
/nonexistent-route           code=404 size=0
/v1/models                   code=404 size=0
```

A route that answers a request the same way an unregistered path
answers one stands as an unregistered path. The 404 measures an empty
route table.

### 4.2 The `debug` container registers its route

```
$ grep -a "Loaded an HTTP handler" rr-gateway-old-jit.log
INFO wasm_direct::gateway: Loaded an HTTP handler:
  /mnt/build/polytime-npu-work/rr-olddir/gpt_oss_120b_guest.poly
```

One registration line, one handler. The same container on the `aot`
lane also registers, and answers 404 through a path with three named
sites: the `Aot` arm of `alloc_uninit` answers `Unsupported` at
`crates/wasm-direct-dylib-polytime/src/lane.rs:809-813`, the factory at
`crates/wasm-direct/src/gateway.rs:182` answers `None`, and
`HttpHandlerPool::pop` at `crates/wasm-direct-http/src/server.rs:1223`
turns that `None` into the 404.

### 4.3 The interpreted lane reaches the guest and the guest traps

On the interpreted lane the `debug` container instantiates and runs.
Each POST produces three log lines:

```
WARN  wasm_direct_core::error: an address has no linked placement,
  refused at contrib/polytime-backend-interpret/src/step.rs:1735:17
ERROR wasm_direct_dylib_polytime::work: Polytime refused a placement:
  PolyASM Trap in record 4709, refused at
  contrib/polytime/src/lib.rs:1550
ERROR polytime_core: polytime-core: the PolyASM run stopped where it
  stood: PolyASM Trap in record 4709
```

```
$ grep -ac "PolyASM Trap in record 4709" rr-gateway-old-jit.log
243
$ grep -ao "Trap in record [0-9]*" rr-gateway-old-jit.log | sort -u
Trap in record 4709
$ grep -ac "Loaded an HTTP handler" rr-gateway-old-jit.log
1
```

243 lines over 81 requests, three per request, one distinct record. The
HTTP answer stays 404 with a zero-length body.

<a id="section-5"></a>

## 5. The cURL loop

`/mnt/build/polytime-npu-work/rr-loop.sh`, verbatim:

```sh
#!/bin/sh
# Independent timed POSTs against one chat-completions endpoint.
#   $1 base URL, e.g. http://127.0.0.1:19421
#   $2 iteration count
#   $3 output file for the raw per-request lines
# One curl process per request, so no connection is reused and every
# line is one whole exchange from connect to last byte. Fields, in
# order: index http_code time_total time_connect time_starttransfer
# size_download
URL="$1/v1/chat/completions"
COUNT="$2"
OUT="$3"
BODY='{"model":"gpt-oss-120b",'
BODY="$BODY"'"messages":[{"role":"user","content":"Say hello."}],'
BODY="$BODY"'"max_tokens":16,"stream":false}'
FORMAT='%{http_code} %{time_total} %{time_connect}'
FORMAT="$FORMAT"' %{time_starttransfer} %{size_download}'
: > "$OUT"
i=1
while [ "$i" -le "$COUNT" ]; do
    line=$(curl -sS -o /dev/null -w "$FORMAT" -m 300 \
        -X POST "$URL" \
        -H 'Content-Type: application/json' \
        --data "$BODY" 2>&1)
    echo "$i $line" >> "$OUT"
    i=$((i + 1))
done
```

One `curl` process per request holds each line to one whole exchange,
from connect through the last byte, with no connection reuse. The
request body asks for sixteen output tokens.

Three runs use it:

| Run | Endpoint | Container | Lane | Host load |
|---|---|---|---|---|
| A1 | 127.0.0.1:19421 | `nostd` | `aot` | one cargo build |
| A2 | 127.0.0.1:19421 | `nostd` | `aot` | idle |
| B | 127.0.0.1:19425 | `debug` | jit, interpreted | idle |

A1 and A2 differ in host load alone, and both stand here so the effect
of that load reads off the pair.

<a id="section-6"></a>

## 6. Raw timings

Columns, in order: index, status, `time_total`, `time_connect`,
`time_starttransfer`, `size_download`. Seconds, as cURL writes them.

### 6.1 Run A1, `nostd` container, `aot` lane, under build load

`rr-raw-aot-loaded.txt`, all forty lines.

```
1 404 0.006615 0.000424 0.006560 0    21 404 0.002154 0.000925 0.002084 0
2 404 0.003383 0.000486 0.003319 0    22 404 0.001468 0.000581 0.001403 0
3 404 0.005429 0.000440 0.005372 0    23 404 0.003305 0.000568 0.003208 0
4 404 0.002941 0.000475 0.002876 0    24 404 0.001767 0.000420 0.001709 0
5 404 0.004633 0.000455 0.004556 0    25 404 0.013562 0.004415 0.013482 0
6 404 0.004039 0.000426 0.003981 0    26 404 0.001165 0.000605 0.001113 0
7 404 0.001592 0.000638 0.001437 0    27 404 0.004640 0.000637 0.004576 0
8 404 0.001486 0.001074 0.001411 0    28 404 0.003745 0.000474 0.003640 0
9 404 0.001007 0.000631 0.000954 0    29 404 0.001084 0.000569 0.001031 0
10 404 0.000729 0.000316 0.000688 0   30 404 0.004648 0.000358 0.004565 0
11 404 0.001727 0.000451 0.001676 0   31 404 0.001273 0.000717 0.001210 0
12 404 0.001076 0.000434 0.001016 0   32 404 0.004561 0.000458 0.004490 0
13 404 0.001898 0.000411 0.001835 0   33 404 0.001775 0.000402 0.001724 0
14 404 0.001323 0.000547 0.001252 0   34 404 0.001808 0.000731 0.001751 0
15 404 0.006182 0.004518 0.006096 0   35 404 0.002054 0.000386 0.002003 0
16 404 0.001780 0.000597 0.001698 0   36 404 0.002052 0.000328 0.001986 0
17 404 0.001697 0.000909 0.001604 0   37 404 0.002037 0.000464 0.001965 0
18 404 0.001651 0.001360 0.001591 0   38 404 0.002526 0.000459 0.002435 0
19 404 0.001597 0.000522 0.001520 0   39 404 0.002408 0.000431 0.002340 0
20 404 0.000985 0.000404 0.000934 0   40 404 0.003725 0.000530 0.003664 0
```

### 6.2 Run A2, `nostd` container, `aot` lane, idle host

`rr-raw-aot-unloaded.txt`, all forty lines.

```
1 404 0.000438 0.000096 0.000416 0    21 404 0.000380 0.000071 0.000370 0
2 404 0.000471 0.000094 0.000453 0    22 404 0.000426 0.000068 0.000410 0
3 404 0.000249 0.000077 0.000231 0    23 404 0.000185 0.000086 0.000170 0
4 404 0.000243 0.000073 0.000232 0    24 404 0.000172 0.000066 0.000163 0
5 404 0.000169 0.000073 0.000158 0    25 404 0.000154 0.000067 0.000140 0
6 404 0.000178 0.000066 0.000166 0    26 404 0.000303 0.000064 0.000293 0
7 404 0.000490 0.000066 0.000473 0    27 404 0.000148 0.000071 0.000136 0
8 404 0.000711 0.000069 0.000697 0    28 404 0.000159 0.000068 0.000147 0
9 404 0.000209 0.000074 0.000192 0    29 404 0.000156 0.000067 0.000147 0
10 404 0.000214 0.000076 0.000198 0   30 404 0.000632 0.000065 0.000615 0
11 404 0.000188 0.000071 0.000173 0   31 404 0.000690 0.000080 0.000678 0
12 404 0.000674 0.000072 0.000657 0   32 404 0.000191 0.000072 0.000176 0
13 404 0.000200 0.000079 0.000184 0   33 404 0.000138 0.000072 0.000127 0
14 404 0.000183 0.000068 0.000166 0   34 404 0.000152 0.000066 0.000142 0
15 404 0.000375 0.000072 0.000365 0   35 404 0.000506 0.000068 0.000489 0
16 404 0.000360 0.000072 0.000350 0   36 404 0.000358 0.000068 0.000348 0
17 404 0.000466 0.000070 0.000455 0   37 404 0.000438 0.000074 0.000428 0
18 404 0.000401 0.000096 0.000387 0   38 404 0.000367 0.000065 0.000357 0
19 404 0.000148 0.000077 0.000137 0   39 404 0.000158 0.000068 0.000142 0
20 404 0.000150 0.000068 0.000139 0   40 404 0.000488 0.000072 0.000478 0
```

### 6.3 Run B, `debug` container, interpreted lane, idle host

`rr-raw-jit-old.txt`, all forty lines.

```
1 404 3.203792 0.000099 3.203766 0    21 404 3.229604 0.000089 3.229581 0
2 404 3.248899 0.000105 3.248874 0    22 404 3.211675 0.000103 3.211653 0
3 404 3.378853 0.000094 3.378835 0    23 404 3.363712 0.000105 3.363688 0
4 404 3.881317 0.000100 3.881287 0    24 404 3.253456 0.000107 3.253432 0
5 404 3.199768 0.000105 3.199745 0    25 404 3.199310 0.000100 3.199288 0
6 404 3.303389 0.000109 3.303365 0    26 404 3.218009 0.000098 3.217986 0
7 404 3.211646 0.000097 3.211619 0    27 404 3.284189 0.000092 3.284164 0
8 404 3.235786 0.000116 3.235762 0    28 404 3.210046 0.000101 3.210023 0
9 404 3.229552 0.000084 3.229528 0    29 404 3.304237 0.000105 3.304213 0
10 404 3.244272 0.000109 3.244252 0   30 404 3.194140 0.000097 3.194108 0
11 404 3.303004 0.000107 3.302982 0   31 404 3.376203 0.000105 3.376174 0
12 404 3.205793 0.000106 3.205769 0   32 404 3.387548 0.000117 3.387523 0
13 404 3.211751 0.000112 3.211728 0   33 404 3.257229 0.000104 3.257203 0
14 404 3.247023 0.000109 3.247000 0   34 404 3.193709 0.000103 3.193686 0
15 404 3.236861 0.000092 3.236833 0   35 404 3.188484 0.000106 3.188462 0
16 404 3.212547 0.000090 3.212524 0   36 404 3.193987 0.000109 3.193966 0
17 404 3.247624 0.000107 3.247594 0   37 404 3.188571 0.000107 3.188551 0
18 404 3.979641 0.000198 3.979616 0   38 404 3.182659 0.000105 3.182636 0
19 404 3.248667 0.000126 3.248647 0   39 404 3.351427 0.000110 3.351402 0
20 404 3.250755 0.000108 3.250734 0   40 404 3.399454 0.000126 3.399435 0
```

<a id="section-7"></a>

## 7. Derived figures

Every block below comes from `rr-stats.py`, which reads one raw file
and computes from its lines alone.

```
$ python3 rr-stats.py rr-raw-aot-loaded.txt
count                40
status codes         {'404': 40}
response sizes       [0] bytes
min      ms          0.729
median   ms          1.968
mean     ms          2.838
max      ms          13.562
spread max-min ms    12.833
stdev    ms          2.305
p90      ms          5.429
p95      ms          6.615
ms per output token  not derivable: no token is produced
```

```
$ python3 rr-stats.py rr-raw-aot-unloaded.txt
count                40
status codes         {'404': 40}
response sizes       [0] bytes
min      ms          0.138
median   ms          0.246
mean     ms          0.318
max      ms          0.711
spread max-min ms    0.573
stdev    ms          0.171
p90      ms          0.632
p95      ms          0.690
ms per output token  not derivable: no token is produced
```

```
$ python3 rr-stats.py rr-raw-jit-old.txt
count                40
status codes         {'404': 40}
response sizes       [0] bytes
min      ms          3182.659
median   ms          3240.566
mean     ms          3286.715
max      ms          3979.641
spread max-min ms    796.982
stdev    ms          162.058
p90      ms          3387.548
p95      ms          3881.317
ms per output token  not derivable: no token is produced
```

All three runs answer 404 forty times out of forty and download zero
bytes forty times out of forty. A1 and A2 time an empty route table. B
times one guest instantiation and one trap at record 4709. Each figure
describes the refusal path that produces it, and none of them describes
inference.

The token count stands at zero in all three runs, so the time per
output token stays undefined. The guest reaches 503 `CheckpointAbsent`
on every path that gets as far as the engine, because `checkpoint::hold`
at `examples/ai-inference/gpt-oss-120b/guest/src/checkpoint.rs:54` has
zero callers across `examples`, `crates`, `contrib`, `hack` and
`services`, so `checkpoint::held()` answers `None` at `engine.rs:209`.

<a id="section-8"></a>

## 8. The official FuriosaAI path

### 8.1 The environment

The vendor stack installs into
`/mnt/build/polytime-npu-work/furiosa-venv`.

```
$ furiosa-venv/bin/pip list | grep -iE "^furiosa"
furiosa-kernels              2026.3.0
furiosa-llm                  2026.4.0b7
furiosa-llm-native           2026.4.0b7
furiosa-models               2026.2.0
furiosa-native-llm-common    2026.4.0b7
furiosa-smi-py               2026.1.2
furiosa-tcc                  2026.4.0b7
furiosa-torch                2026.2.0
furiosa-torch-ext            2026.4.0b7
```

### 8.2 The serve command and its output

```
$ furiosa-venv/bin/furiosa-llm serve \
      /mnt/build/models/furiosa-ai/gpt-oss-120b \
      --host 127.0.0.1 --port 19431
INFO:furiosa_llm.server.models:Loading LLM:
  /mnt/build/models/furiosa-ai/gpt-oss-120b
INFO:furiosa_llm.utils:Using FXB:
  .../gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb
Traceback (most recent call last):
  ...
  File ".../furiosa_llm/api.py", line 460, in _init_from_v3_engine
    devices = resolve_devices(devices)
  File ".../furiosa_llm/device.py", line 203, in resolve_devices
    raise ValueError(
ValueError: No available devices found. Please specify `devices`
argument or ensure that the devices are available in the system.
EXIT=1
```

The server opens no port, so the loop has nothing to run against. This
side stands **NOT MEASURED**.

### 8.3 The exact reason, and what the path needs

`resolve_devices` at `furiosa_llm/device.py:190-205` calls
`get_available_devices()` and raises when the answer holds nothing. The
four host probes in section 1 and the vendor library's own `devices: []`
place that answer at zero. The path needs RNGD cards, their kernel
driver, and their device nodes, none of which stand on this host.

Naming devices explicitly walks past detection and reaches the native
engine, which refuses the bundle:

```
$ furiosa-venv/bin/furiosa-llm serve \
      /mnt/build/models/furiosa-ai/gpt-oss-120b \
      --devices "npu:0,npu:1" --host 127.0.0.1 --port 19431
  File ".../furiosa_llm/api.py", line 464, in _init_from_v3_engine
    self.engine = NativeLLMEngine(
ValueError: invalid configuration: failed to read architecture from FXB
manifest: parsing manifest.json in
.../gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb
EXIT=1
```

The bundle itself holds a well-formed manifest:

| Item | Value |
|---|---|
| File | `gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb` |
| Size | 2,843,952,669 bytes |
| Kind | Zip archive, 373 entries, compression `store` |
| `format_version` | 2 |
| `model.architecture` | `GptOssForCausalLM` |
| Built by | `furiosa_llm` 2026.4.0-rc.0, revision `c03e58497` |
| Compiler | `furiosa_compiler` 0.11.0-dev, revision `fc43f6a779` |

The manifest spells `architecture` under `model`, and its top-level keys
are `created_at, format_version, kernels, model, parallel_config, uuid,
versions`. The engine binary spells a schema with the flat fields
`ir_version, ir_revision, llm_version, llm_revision, fxb_format_version`
in place of the bundle's nested `versions` object, which accounts for
the refusal. The bundle names SDK revision 2026.4.0-rc.0, and the
package index publishes 2026.4.0b7 as its nearest build:

```
$ furiosa-venv/bin/pip download furiosa-llm==2026.4.0rc0 -d /tmp/x \
      --no-deps
ERROR: Could not find a version that satisfies the requirement
furiosa-llm==2026.4.0rc0 (from versions: ..., 2026.3.0, 2026.4.0b7)
```

Both SDK generations answer the same way. Under 2026.3.0 the bundle
refusal arrives first; under 2026.4.0b7 device resolution refuses first,
and the bundle refusal arrives when devices are named by hand. The
device is the terminal blocker in both, and it needs hardware.

### 8.4 Fraud boundary

Nothing substitutes for this side. No CPU server, no other engine and no
estimate stands in its place. The comparison in section 9 carries an
absence where its numbers belong.

<a id="section-9"></a>

## 9. Comparison

| Field | Run A2 | Run B | furiosa-llm |
|---|---|---|---|
| Command runs | yes | yes | yes |
| Port opens | 19421 | 19425 | none |
| Container decodes | no | yes | n/a |
| Route registers | no | yes | n/a |
| Requests accepted | 40 | 40 | 0 |
| Guest instantiates | no | yes | no |
| HTTP status | 404 x40 | 404 x40 | none |
| Response bytes | 0 | 0 | none |
| Output tokens | 0 | 0 | none |
| count | 40 | 40 | not measured |
| median ms | 0.246 | 3240.566 | not measured |
| mean ms | 0.318 | 3286.715 | not measured |
| min ms | 0.138 | 3182.659 | not measured |
| max ms | 0.711 | 3979.641 | not measured |
| spread ms | 0.573 | 796.982 | not measured |
| stdev ms | 0.171 | 162.058 | not measured |
| p95 ms | 0.690 | 3881.317 | not measured |
| ms per token | undefined | undefined | not measured |
| NPU offload | none | none | none |

What the comparison shows: one side produces timings of refusal paths,
and the other side produces no timings. Neither side produces a token.
The two columns of figures share a unit and share nothing else, so the
pair supports no ratio and no speedup.

FuriosaAI publishes 5.8 ms per output token on two RNGD cards. All three
runs here produce zero output tokens, so the distance to that figure
stays undefined, and the figure stands unreached on this host.

<a id="section-10"></a>

## 10. The level reached

**builds.**

The ladder, and the rung each artifact stands on:

| Rung | Test | Verdict |
|---|---|---|
| builds | binary and container emit, EXIT=0 | reached |
| serves | a route registers and the endpoint answers its own record | short |
| answers | a POST returns a status the guest chose, with a body | short |
| measured | timings of that body, with a token rate | short |

The `nostd` container from tree source registers no route, so the
gateway carrying it serves nothing. The `debug` container registers a
route and traps at record 4709, so the endpoint answers 404 with zero
bytes and the guest chooses no status. Zero tokens exist, so no rate
exists.

The figures in section 7 stand as timings of refusal paths, under their
own names. Publishing any median as a serving latency, or dividing one
by sixteen to reach a per-token figure, would manufacture the proof it
then checks.

<a id="section-11"></a>

## 11. What the accelerator reaches

### 11.1 Reachable on this host

- The gateway binary and the guest container build, with EXIT=0 and a
  sha256 that reproduces across emissions.
- The container carries the route manifest and the offload request, and
  both read back out of the bytes.
- The gateway opens a port, watches a directory, and answers HTTP.
- The container decode path, the registration path and the interpreted
  execution path each answer with a precise refusal, at a named line.
- The official vendor stack installs, reads the checkpoint directory,
  finds the FXB, and refuses for a reason it names.

### 11.2 Needs the accelerator

- Any timing of the offloaded contraction. `Capabilities::NPU` demands
  `Attributes::STATIC_MEMORY` and requires `Role::Bounds`, and the RNGD
  lane lowers a contraction onto real tiles.
- The official baseline. `furiosa-llm serve` resolves devices before it
  builds an engine, so the whole command needs cards.
- Any comparison against 5.8 ms per output token.

### 11.3 The seams that stand between the tree and a measurement

Five, each at a named line, and each outside a measurement of latency:

1. `wasm-direct gateway` names no machine. The builder at
   `crates/wasm-direct/src/gateway.rs:333` flattens the engine, the HTTP
   pool and the watcher, and flattens no `crate::machine::Selection`,
   which `crates/wasm-direct/src/run.rs:404` does flatten.
2. `run --machine rngd` refuses a serving container by design. The
   `debug` container reaches
   `crates/wasm-direct/src/machine/program.rs:102` and answers `this
   container declares runtime works; the selected machine requires a
   record ABI`, because `linked.lifecycle.is_some()` holds. A container
   that serves HTTP declares a lifecycle, and the machine path requires
   its absence. The `nostd` container reaches the decode refusal of
   section 4.1 at `program.rs:90` ahead of that check.
3. The `aot` lane opens no door onto the guest heap.
   `crates/wasm-direct-dylib-polytime/src/lane.rs:809-813` answers
   `Unsupported` for `alloc_uninit`, which turns into the 404 at
   `crates/wasm-direct-http/src/server.rs:1223`.
4. The `nostd` container fails its own decode at
   `contrib/polytime-core/src/portable/container.rs:208`, with the
   envelope declaring 39 source records and neither payload layout
   answering a section table.
5. `checkpoint::hold` at
   `examples/ai-inference/gpt-oss-120b/guest/src/checkpoint.rs:54` has
   zero callers, so the decoder holds no weights and the engine answers
   503 on every request that reaches it.

### 11.4 The request the container carries

The guest states its target, and the host proves its own verdict. The
container publishes
`{"arch":["NPU"],"function":"gpt_oss_120b_guest::contraction::contract",`
`"property":"Accelerator","proven":false,"requested":"ACCELERATOR"}`
under the symbol `wasm-direct::guest::offload::contraction::hint`. The
`"proven":false` field spells the guest's own standing: the request
travels as a claim, and a host verdict stands separate from it. A
measurement of that offload stands one accelerator away.
