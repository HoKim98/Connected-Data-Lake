# Connected Data Lake

![Logo](assets/logo.png)

## Installation

To build the GStreamer bindings or anything depending on them, you need to have `just` installed.
In addition, some of the examples/tutorials require various `GStreamer` or `Python` packages to be available.

### Linux

You need to install `just` with your distributions package manager, or build them from source.

On Debian/Ubuntu they can be installed with

```bash
apt-get install just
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
just dev-opt gateway --fs-local-root ./data
```

If you want to run it with containers

```bash
docker run \
        --rm \
        --net host \
        --volume $(pwd)/data:/data:rw \
    "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" wasm-direct gateway \
    --fs-local-root ./data \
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
