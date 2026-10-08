# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Load a `.env` file, if present.
set dotenv-load

# Configure environment variables

## AI inference
export AI_INFERENCE_ADDR := env('AI_INFERENCE_ADDR', '127.0.0.1:8000')
export AI_INFERENCE_MODEL_DIR := env('AI_INFERENCE_MODEL_DIR', './data/ai-inference/Qwen3-0.6B')
export AI_INFERENCE_TARGET := env('AI_INFERENCE_TARGET', 'polyasm32-unknown-unknown')
export AI_INFERENCE_TARGET_DIR := env('AI_INFERENCE_TARGET_DIR', './target/ai-inference')
export AI_INFERENCE_TOOLCHAIN := env('AI_INFERENCE_TOOLCHAIN', 'polyasm-ai-inference')

## Apache Kafka
export APACHE_KAFKA_IMAGE := env('APACHE_KAFKA_IMAGE', 'docker.io/apache/kafka')
export APACHE_KAFKA_TAG := env('APACHE_KAFKA_TAG', '4.1.0')

## AWS S3
export AWS_ACCESS_KEY_ID := env('AWS_ACCESS_KEY_ID', '')
export AWS_SECRET_ACCESS_KEY := env('AWS_SECRET_ACCESS_KEY', '')
export AWS_REGION := env('AWS_REGION', 'us-east-1')

## Benchmark
export BENCHMARK_BUCKET := env('BENCHMARK_BUCKET', 'warp-benchmark-bucket')
export BENCHMARK_PREFIX := env('BENCHMARK_PREFIX', '')

## Containers
export CONTAINER_RUNTIME := env('CONTAINER_RUNTIME', 'podman')
export IMAGE_NAME := env('IMAGE_NAME', 'wasm-direct')
export IMAGE_TAG := env('IMAGE_TAG', 'latest')

## GStreamer
export BLAS_INCLUDE_DIRS := env('BLAS_INCLUDE_DIRS', '')
export CUDA_HOME := env('CUDA_HOME', '/usr/local/cuda')
export CUDACXX := env('CUDACXX', CUDA_HOME + '/bin/nvcc')

## Jaeger Tracing
export OTEL_EXPORTER_OTLP_ENDPOINT := env('OTEL_EXPORTER_OTLP_ENDPOINT', 'http://127.0.0.1:4317')
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT := env('OTEL_EXPORTER_OTLP_LOGS_ENDPOINT', OTEL_EXPORTER_OTLP_ENDPOINT)
export OTEL_EXPORTER_OTLP_METRICS_ENDPOINT := env('OTEL_EXPORTER_OTLP_METRICS_ENDPOINT', OTEL_EXPORTER_OTLP_ENDPOINT)
export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT := env('OTEL_EXPORTER_OTLP_TRACES_ENDPOINT', OTEL_EXPORTER_OTLP_ENDPOINT)
export OTEL_SERVICE_NAME := env('OTEL_SERVICE_NAME', 'wasm-direct-dev')

## Logging
export RUST_BACKTRACE := env('RUST_BACKTRACE', '1')
export RUST_LOG := env('RUST_LOG', 'INFO')

## MinIO
export MINIO_VERSION := env('MINIO_VERSION', 'RELEASE.2025-07-23T15-54-02Z')

## Runtime
export FS_LOCAL_ROOT := env('FS_LOCAL_ROOT', './data')
export IO_URING_CAPACITY := env('IO_URING_CAPACITY', '128')

## Rust
export CARGO_HOME := env('CARGO_HOME', x"${HOME}/.cargo")

# Internal functions

_ai-inference-model:
    @mkdir -p "$AI_INFERENCE_MODEL_DIR"
    @set -eu; for name in config.json generation_config.json merges.txt tokenizer.json tokenizer_config.json vocab.json model.safetensors; do \
        if ! test -s "$AI_INFERENCE_MODEL_DIR/$name"; then \
            curl --fail --location --show-error --retry 3 \
                "https://huggingface.co/Qwen/Qwen3-0.6B/resolve/c1899de289a04d12100db370d81485cdf75e47ca/$name" \
                --output "$AI_INFERENCE_MODEL_DIR/$name.part"; \
            mv "$AI_INFERENCE_MODEL_DIR/$name.part" "$AI_INFERENCE_MODEL_DIR/$name"; \
        fi; \
    done
    @set -eu; if ! test -s "$AI_INFERENCE_MODEL_DIR/DerivedGeneralCategory.txt"; then \
        curl --fail --location --show-error --retry 3 \
            "https://www.unicode.org/Public/16.0.0/ucd/extracted/DerivedGeneralCategory.txt" \
            --output "$AI_INFERENCE_MODEL_DIR/DerivedGeneralCategory.txt.part"; \
        mv "$AI_INFERENCE_MODEL_DIR/DerivedGeneralCategory.txt.part" \
            "$AI_INFERENCE_MODEL_DIR/DerivedGeneralCategory.txt"; \
    fi

_cargo COMMAND *ARGS:
    @cargo {{ COMMAND }} {{ ARGS }}

_cargo_run COMMAND *ARGS:
    @just _cargo {{ COMMAND }} {{ ARGS }}

_service_jaeger *ARGS:
    @"{{ CONTAINER_RUNTIME }}" ps | \
        grep -Posq ' jaeger$' || \
        "{{ CONTAINER_RUNTIME }}" run -d --rm --net host --name 'jaeger' \
            --env ALLOW_NONE_AUTHENTICATION='yes' \
            "cr.jaegertracing.io/jaegertracing/jaeger:2.8.0" {{ ARGS }}

_service_minio *ARGS:
    @"{{ CONTAINER_RUNTIME }}" ps | \
        grep -Posq ' minio$' || \
        numactl -N 0 "{{ CONTAINER_RUNTIME }}" run --rm --net host --name 'minio' \
            --cpuset-cpus "$(numactl -H | grep -Po '^node 0 cpus: \K([0-9]+( |$))+' | sed 's/ /,/g')" \
            --env MINIO_ROOT_USER="${AWS_ACCESS_KEY_ID}" \
            --env MINIO_ROOT_PASSWORD="${AWS_SECRET_ACCESS_KEY}" \
            --volume "$(realpath "${FS_LOCAL_ROOT}"):/mnt/data:rw" \
            "quay.io/minio/minio:${MINIO_VERSION}" \
            server '/mnt/data' {{ ARGS }}

_service_minio_local *ARGS:
    @MINIO_ROOT_USER="${AWS_ACCESS_KEY_ID}" \
     MINIO_ROOT_PASSWORD="${AWS_SECRET_ACCESS_KEY}" \
        numactl -N 0 minio \
            server "$(realpath "${FS_LOCAL_ROOT}")" {{ ARGS }}

# Core Functions

bench-module *ARGS: install-dev
    @numactl -N 0 just _cargo_run "run --package 'wasm-direct' --profile 'bench'" -- bench \
        --features 'std' \
        --target 'x86_64-unknown-linux-gnu' --target 'wasm32-unknown-unknown' \
        {{ ARGS }}

bench-s3:
    @./hack/benchmark.sh

build-s3-services *ARGS: install-dev
    @find ./services/s3/ -name Cargo.toml -type f -exec \
        just _cargo_run build --features 'std' --manifest-path '{}' {{ ARGS }} \;

check:
    @./hack/check.sh

dev *ARGS: install-dev
    @just build-s3-services --target 'wasm32-unknown-unknown'
    @numactl -N 0 just _cargo_run "run --package 'wasm-direct'" {{ ARGS }}

dev-ai-inference: _ai-inference-model
    rustup run "$AI_INFERENCE_TOOLCHAIN" cargo build \
        -p wasm-direct-service-ai-inference-chat \
        -p wasm-direct-service-ai-inference-models \
        --target "$AI_INFERENCE_TARGET" --target-dir "$AI_INFERENCE_TARGET_DIR/guest" \
        --profile nostd --no-default-features -Zbuild-std=core,alloc
    cargo build -p wasm-direct --no-default-features --features dylib-polytime,runtime-jit,runtime-interpreter \
        --target-dir "$AI_INFERENCE_TARGET_DIR/host"
    "$AI_INFERENCE_TARGET_DIR/host/debug/wasm-direct" gateway \
        --addr "$AI_INFERENCE_ADDR" \
        --polytime-mode jit --polytime-interpreter \
        --watcher-dir "$AI_INFERENCE_TARGET_DIR/guest/$AI_INFERENCE_TARGET/nostd"

dev-bench *ARGS: install-dev
    @clear
    @just _cargo_run "build --package 'wasm-direct-example-hello-world-guest'"
    @just _cargo_run "build --package 'wasm-direct-example-hello-world-guest' --target '$(uname -m)-unknown-$(uname -s | tr '[:upper:]' '[:lower:]')-musl'"
    @just _cargo_run "build --package 'wasm-direct-example-hello-world-guest' --target 'wasm32-unknown-unknown'"

dev-clippy: install-dev
    @./hack/hygiene/lints.sh
    just _cargo_run "clippy --package 'wasm-direct'"

dev-opt *ARGS: install-dev
    @just build-s3-services --release --target 'wasm32-unknown-unknown'
    @numactl -N 0 just _cargo_run "run --package 'wasm-direct' --release" {{ ARGS }}

dev-opt-full *ARGS: install-dev
    @just build-s3-services --profile production --target 'wasm32-unknown-unknown'
    @numactl -N 0 just _cargo_run "run --package 'wasm-direct' --profile 'production'" {{ ARGS }}

dev-pipe *ARGS: install-dev
    @numactl -N 0 just _cargo_run "run --package 'wasm-direct'" -- pipeline {{ ARGS }}

dev-pipe-opt *ARGS: install-dev
    @numactl -N 0 just _cargo_run "run --package 'wasm-direct' --release" -- pipeline {{ ARGS }}

dev-pipe-opt-full *ARGS: install-dev
    @just _cargo_run "build --package 'wasm-direct' --profile 'production'"
    @numactl -N 0 ./target/production/wasm-direct -- pipeline {{ ARGS }}

# Development Environment Functions

install-dependencies:
    @./hack/install-dependencies.sh

install-dev: install-dependencies
    @command -v "${CARGO_HOME}/bin/bpf-linker" >/dev/null 2>&1 || cargo install 'bpf-linker'
    @command -v "${CARGO_HOME}/bin/cargo-flamegraph" >/dev/null 2>&1 || cargo install 'flamegraph'
    @command -v perf >/dev/null 2>&1 || ( \
        sudo apt-get update && sudo apt-get install -y \
            "linux-tools-$(uname -r)" \
    )

# Render a deployment or SQL template using local .env settings.
[positional-arguments]
render-env FILE:
    @cargo run --quiet --release --manifest-path examples/base/runner/Cargo.toml -- render "$1"

# Run a command with local .env settings exported.
[positional-arguments]
with-env +ARGS:
    @"$@"

# Examples

# Run an example runner in release mode, forwarding all remaining arguments.
[positional-arguments]
example NAME *ARGS:
    @name="$1"; shift; cargo run --release --manifest-path "examples/$name/runner/Cargo.toml" -- "$@"

# Run a web example runner in release mode, forwarding all remaining arguments.
[positional-arguments]
example-web NAME *ARGS:
    @name="$1"; shift; cargo run --release --manifest-path "examples/web/$name/runner/Cargo.toml" -- "$@"

# Extended Functions

bench-nvme PCI_ADDR *ARGS: install-dev
    @./hack/nvme/bench.sh {{ PCI_ADDR }} {{ ARGS }}

gst-inspect *ARGS: install-dev
    @cargo build --release --package 'wasm-direct-gstreamer-plugins'
    @GST_PLUGIN_PATH="$(pwd)/target/release/" gst-inspect-1.0 {{ ARGS }} <&0

gst-launch *ARGS: install-dev
    @cargo build --release --package 'wasm-direct-gstreamer-plugins'
    @GST_PLUGIN_PATH="$(pwd)/target/release/" gst-launch-1.0 {{ ARGS }} <&0

kafka-sink *ARGS:
    @"${CONTAINER_RUNTIME}" run --rm -i "${APACHE_KAFKA_IMAGE}:${APACHE_KAFKA_TAG}" \
        /opt/kafka/bin/kafka-console-producer.sh {{ ARGS }}
