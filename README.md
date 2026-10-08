# Connected Data Lake

![Logo](assets/logo.png)

## PolyASM

PolyASM compiles ordinary Rust functions into portable bytecode. `wasm-direct`
loads the resulting `.poly`, selects a machine, and provides `run`, `build`,
and `bench`. Compiler-derived `Always` traits state the target conditions on
actual functions and closures. Machine implementations share the opcode,
Emitter, Plugin, and Guard contracts defined by the language.

Start with the [short examples](examples/README.md). Each new example has one
`lib.rs` and one purpose. The [PolyASM guide](contrib/polyasm/README.md) describes
the compiler and command-line workflow.

With the repository's linked PolyASM toolchain, compile a GPU function and
present it through Polyverse:

```sh
cargo run -p polyasm-examples --features std -- gradient \
  --toolchain polyasm-stage1 --backend cranelift
cargo run -p wasm-direct -- run --gui \
  target/polyasm-examples/polyverse_gradient_example.poly
```

`--gui-engine polyverse` selects the same wgpu engine. The `polyverse` feature
is enabled by default in `wasm-direct`. Native windows and browser canvases
use the same generated WGSL. The [shader machine guide](contrib/polytime-machine-shader/README.md)
explains compute execution, AOT artifacts, register inputs and `PERF.csv`
measurements. [Polyverse](contrib/polyverse/README.md) also integrates with an
existing wgpu device and render target.

The [eBPF tutorials](contrib/polyasm/docs/ebpf-eligibility.md) explain source
proofs. The [QEMU machine](contrib/polytime-machine-qemu/README.md)
owns CPU VM and bare-metal execution, with explicit guest architecture and
transport requests.

The [Furiosa NPU machine](contrib/polytime-machine-npu/README.md) directly
emits RNGD matrix, integer and FP32 tensor bytecode without an external NPU
compiler. Its Linux runtime executes dense networks, gradient/SGD graphs,
FFT, sparse matrix products, nonlinear functions and a bounded pretrained
Qwen3-0.6B decoder. Recorded native and
Linux/QEMU fixtures establish the documented numerical subset.

[Example verification](examples/polyasm-examples/runner/README.md) covers real guest
compilation, native wgpu calculations and pixels, and actual browser WebGPU
and canvas presentation. Software-GPU and QEMU results establish those execution
paths; they do not establish physical CUDA, DPA, FPGA, P4, or cross-CPU performance.

## Installation

To build the GStreamer bindings or anything depending on them, you need to have `just` installed.
In addition, some of the examples/tutorials require various `GStreamer` or `Python` packages to be available.

### Linux

You need to install `just` with your distributions package manager, or build them from source.

On Debian/Ubuntu they can be installed with

```bash
sudo -n apt-get install -y just
```

The other suggested packages can be installed with

```bash
just install-dev
```

### Container images

You can download the latest prebuilt container image with

```bash
docker pull harbor.mobilex.kr/ulagbulag/wasm-direct:latest
```

## Getting Started

### AWS S3-Compatible Object Store

```bash
# Build wasm services
cargo build --release --target wasm32-wasip2 --package 'wasm-direct-service-s3-*'

# Open an gateway
just dev-opt gateway
```

The gateway exposes no object-root option. Every S3 guest resolves its
buckets, KMS records, and objects under the fixed `./data` directory relative
to the gateway's working directory, so the container example mounts the host
tree onto the image's `/usr/local/bin` working directory.

The PolyASM-only gateway requires all five nonzero service boundaries. This
example admits at most 1,000,000 Poll/heap calls and 64 MiB in each I/O
direction per request; choose values from the API and storage policy rather
than treating these examples as defaults:

```bash
cargo +polyasm-stage1 build --locked --profile production \
    --target polyasm-unknown-unknown \
    --package 'wasm-direct-service-s3-*'

cargo run --locked --profile production \
    -p wasm-direct \
    --no-default-features \
    --features dylib-polytime \
    --bin wasm-direct -- \
    gateway \
    --watcher-dir ./target/polyasm-unknown-unknown/production \
    --edma-kind blocking \
    --polyasm-max-poll-calls-per-request 1000000 \
    --polyasm-max-heap-alloc-calls-per-request 1000000 \
    --polyasm-max-heap-dealloc-calls-per-request 1000000 \
    --polyasm-max-input-bytes-per-request 67108864 \
    --polyasm-max-output-bytes-per-request 67108864
```

The five values are required operator limits, not inferred measurements or
optional tuning hints. The gateway combines them with `Q=1`, enforces actual
per-request call counts and conservatively precharged buffered/requested I/O
byte lengths, and rejects a request that exceeds its envelope. Its placement is
closed over local fixed-memory lanes;
it rejects a remote guest-path DRA candidate instead of inventing an unbounded
transfer claim.

A `polyasm-unknown-unknown` image carries a 32-bit and a 64-bit port of every
body: rustc compiles the crate at 32 bits and a companion session compiles it
under `polyasm64-unknown-unknown`, with the companion outputs in a
`polyasm64-unknown-unknown` directory beside each output. `--polyasm-width 32`
or `--polyasm-width 64` (`POLYASM_WIDTH`, the host width by default) names the
port a run, a gateway or a build instantiates; a fixed-width image runs at its
own width. A run or a gateway keeps each port it instantiates in its
wasm-direct-fs root under `artifacts/ports/<width>/`, so each further open of
the same port reuses its AOT image. A record-ABI machine (`--machine`) takes
the port of the width its capabilities state: eBPF, XDP, uBPF, Verilog and WGSL
take 32, and PTX, CUDA, DPU and the x86_64, aarch64 and rv64 CPUs take 64.

If you want to run it with containers

```bash
docker run \
        --rm \
        --net host \
        --volume $(pwd)/data:/usr/local/bin/data:rw \
    "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" wasm-direct gateway \
    --watcher-dir /var/lib/wasm-direct/services/s3
```

### Real-time Media Streaming with GStreamer

#### Automatic Speech Recognition (ASR)

You can convert voice from audio input with

```bash
# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

just gst-launch --quiet autoaudiosrc \
    ! audioconvert \
    ! audioresample \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="${MODEL_HOME}/ggml-large-v3.bin" \
    ! fdsink
```

If you want to run it with containers

```bash
# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

docker run \
        --gpus all \
        --rm \
        --privileged \
        --volume "${MODEL_HOME}$:/data:ro" \
        "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" \
    gst-launch-1.0 --quiet autoaudiosrc \
    ! audioconvert \
    ! audioresample \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="/data/ggml-large-v3.bin" \
    ! fdsink
```

##### Automatic Speech Recognition (ASR) + Apache Kafka Sink

Please modify the Apache Kafka's bootstrap server and topic to your own.

```bash
# TODO(user): To be modified
export KAFKA_BOOTSTRAP_SERVER="127.0.0.1:32100"
export KAFKA_TOPIC="user.localhost.asr-demo.plain"

# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

just gst-launch --quiet autoaudiosrc \
    ! audioconvert \
    ! audioresample \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="${MODEL_HOME}/ggml-large-v3.bin" \
    ! fdsink fd=1 \
    | just kafka-sink --bootstrap-server "${KAFKA_BOOTSTRAP_SERVER}" --topic "${KAFKA_TOPIC}"
```

If you want to run it with containers

```bash
# TODO(user): To be modified
export KAFKA_BOOTSTRAP_SERVER="127.0.0.1:32100"
export KAFKA_TOPIC="user.localhost.asr-demo.plain"

# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

docker run \
        --gpus all \
        --rm \
        --privileged \
        --volume "${MODEL_HOME}:/data:ro" \
        "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" \
    gst-launch-1.0 --quiet autoaudiosrc \
    ! audioconvert \
    ! audioresample \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="/data/ggml-large-v3.bin" \
    ! fdsink fd=1 \
    | docker run -i --rm "docker.io/apache/kafka:latest" /opt/kafka/bin/kafka-console-producer.sh \
        --bootstrap-server "${KAFKA_BOOTSTRAP_SERVER}" \
        --topic "${KAFKA_TOPIC}"
```

##### Automatic Speech Recognition (ASR) + Denoise

Please install `gst-plugin-rsaudiofx` before running the command below.

```bash
# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

pw-record --format f32 --channels 1 --rate 48000 - \
    | docker run -i \
        --gpus all \
        --rm \
        --privileged \
        --volume "${MODEL_HOME}:/data:ro" \
        --volume "/run/user:/run/user:ro" \
        "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" \
    gst-launch-1.0 --quiet fdsrc \
    ! audio/x-raw,format=F32LE,channels=1,rate=48000 \
    ! queue ! audiornnoise voice-activity-threshold=0.98 ! audioresample \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="/data/ggml-large-v3.bin" language=ko \
    ! fdsink
```

##### Automatic Speech Recognition (ASR) + Record Desktop Audio Source

```bash
# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

pw-record --format f32 --channels 1 --rate 16000 - \
    | docker run -i \
        --gpus all \
        --rm \
        --privileged \
        --volume "${MODEL_HOME}:/data:ro" \
        --volume "/run/user:/run/user:ro" \
        "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" \
    gst-launch-1.0 --quiet fdsrc \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="/data/ggml-large-v3.bin" \
    ! fdsink
```

pw-record --channels 1 --format f32 --rate 16000 - | gst-launch-1.0 audiotestsrc ! 'audio/x-raw,format=F32LE,rate=16000,channels=1' ! queue ! asrfilter device=gpu:0 whisper-model-path=/data/ggml-large-v3.bin ! fdsink

## License

Please check the [LICENSE](/LICENSE) file.

## Contribution

Any kinds of contributions are welcome as a pull request.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion by you, as defined in the GPL-3.0 license, without any additional terms or conditions.
