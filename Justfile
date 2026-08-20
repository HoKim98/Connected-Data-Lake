# Copyright (c) 2025 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Load a `.env` file, if present.
set dotenv-load

# Configure environment variables

## Apache Kafka
export APACHE_KAFKA_IMAGE := env('APACHE_KAFKA_IMAGE', 'docker.io/apache/kafka')
export APACHE_KAFKA_TAG := env('APACHE_KAFKA_TAG', '4.1.0')

## AWS S3
export AWS_ACCESS_KEY_ID := env('AWS_ACCESS_KEY_ID', 'admin')
export AWS_SECRET_ACCESS_KEY := env('AWS_SECRET_ACCESS_KEY', 'password')
export AWS_REGION := env('AWS_REGION', 'us-east-1')

## Benchmark
export BENCHMARK_BUCKET := env('BENCHMARK_BUCKET', 'warp-benchmark-bucket')
export BENCHMARK_PREFIX := env('BENCHMARK_PREFIX', '')
export BENCHMARK_TARGET_DIR := env('BENCHMARK_TARGET_DIR', './target/experiments')
export INFLUXDB3_AUTH_TOKEN := env('INFLUXDB3_AUTH_TOKEN', '')
export INFLUXDB3_BUCKET := env('INFLUXDB3_BUCKET', 'benchmark-test')

## Containers
export CONTAINER_RUNTIME := env('CONTAINER_RUNTIME', 'podman')
export IMAGE_NAME := env('IMAGE_NAME', 'harbor.mobilex.kr/ulagbulag/wasm-direct')
export IMAGE_TAG := env('IMAGE_TAG', 'latest')

## GStreamer
export BLAS_INCLUDE_DIRS := env('BLAS_INCLUDE_DIRS', '')
export CUDA_HOME := env('CUDA_HOME', '/usr/local/cuda')
export CUDACXX := env('CUDACXX', x"${CUDA_HOME}/bin/nvcc")

## Jaeger Tracing
export OTEL_EXPORTER_OTLP_ENDPOINT := env('OTEL_EXPORTER_OTLP_ENDPOINT', 'http://127.0.0.1:4317')
export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT := env('OTEL_EXPORTER_OTLP_LOGS_ENDPOINT', x"${OTEL_EXPORTER_OTLP_ENDPOINT}")
export OTEL_EXPORTER_OTLP_METRICS_ENDPOINT := env('OTEL_EXPORTER_OTLP_METRICS_ENDPOINT', x"${OTEL_EXPORTER_OTLP_ENDPOINT}")
export OTEL_EXPORTER_OTLP_TRACES_ENDPOINT := env('OTEL_EXPORTER_OTLP_TRACES_ENDPOINT', x"${OTEL_EXPORTER_OTLP_ENDPOINT}")
export OTEL_SERVICE_NAME := env('OTEL_SERVICE_NAME', 'wasm-direct-dev')

## Logging
export RUST_BACKTRACE := env('RUST_BACKTRACE', '1')
export RUST_LOG := env('RUST_LOG', 'INFO')

## MinIO
export MINIO_VERSION := env('MINIO_VERSION', 'RELEASE.2025-07-23T15-54-02Z')

## Runtime
export FS_LOCAL_ROOT := env('FS_LOCAL_ROOT', './data')
export IO_URING_CAPACITY := env('IO_URING_CAPACITY', '128')
export PARALLEL_COMPILATION := env('PARALLEL_COMPILATION', 'true')
export POOL_CPU_AFFINITY := env('POOL_CPU_AFFINITY', 'true')
export POOL_MAX_PIPE_SIZE := env('POOL_MAX_PIPE_SIZE', '1048576')

## Rust
export CARGO_HOME := env('CARGO_HOME', x"${HOME}/.cargo")

# Internal functions

_cargo COMMAND *ARGS:
    @# just _service_etcd
    @# just _service_valkey
    @cargo {{ COMMAND }} {{ ARGS }}

_cargo_build_artifact PATH *ARGS: install-dev
    @just _cargo_run build -Z 'unstable-options' --artifact-dir "{{ PATH }}" --profile production {{ ARGS }}

_cargo_build_wasip2 *ARGS:
    @just _cargo "+nightly build --target 'wasm32-wasip2'" {{ ARGS }}

_cargo_run COMMAND *ARGS:
    @just _cargo {{ COMMAND }} {{ ARGS }}

_cargo_test_component *ARGS:
    @just _cargo_test_native {{ ARGS }} --features runtime-wasmtime
    @just _cargo_test_native {{ ARGS }} --all-features

_cargo_test_model *ARGS:
    @just _cargo_test_native {{ ARGS }}
    @just _cargo_test_native {{ ARGS }} --all-features

_cargo_test_native *ARGS:
    just _cargo clippy {{ ARGS }} -- \
        -D 'clippy::all' \
        -D 'warnings'
    just _cargo valgrind test {{ ARGS }}

_cargo_test_runtime *ARGS:
    @just _cargo_test_native {{ ARGS }}
    @just _cargo_test_native {{ ARGS }} --all-features

_cargo_test_wasip2 *ARGS:
    just _cargo "+nightly clippy --target 'wasm32-wasip2'" {{ ARGS }} -- \
        -D 'clippy::all' \
        -D 'warnings'
    just _cargo "+nightly test --target 'wasm32-wasip2'" {{ ARGS }}

_service_etcd *ARGS:
    @"{{ CONTAINER_RUNTIME }}" ps | \
        grep -Posq ' etcd$' || \
        "{{ CONTAINER_RUNTIME }}" run -d --rm --net host --name 'etcd' \
            --env ALLOW_NONE_AUTHENTICATION='yes' \
            "docker.io/bitnami/etcd:3.6.2" {{ ARGS }}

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

_service_influxdb *ARGS:
    @mkdir -p "$(realpath "${FS_LOCAL_ROOT}")/influxdb"
    @"{{ CONTAINER_RUNTIME }}" ps | \
        grep -Posq ' influxdb$' || \
        "{{ CONTAINER_RUNTIME }}" run --rm --net host --name 'influxdb' \
            --env INFLUXDB3_DB_DIR='/var/lib/influxdb3/data' \
            --env INFLUXDB3_NODE_IDENTIFIER_PREFIX='node-0' \
            --env INFLUXDB3_OBJECT_STORE='file' \
            --user "0" \
            --volume "$(realpath "${FS_LOCAL_ROOT}")/influxdb:/var/lib/influxdb3/data:rw" \
            "docker.io/library/influxdb:3-core" {{ ARGS }}

_influxdb_cleanup:
    @"{{ CONTAINER_RUNTIME }}" ps | grep -Posq ' influxdb$' && "{{ CONTAINER_RUNTIME }}" rm 'influxdb'

_influxdb_cli *ARGS:
    @"{{ CONTAINER_RUNTIME }}" exec -it \
        --env INFLUXDB3_AUTH_TOKEN="${INFLUXDB3_AUTH_TOKEN}" \
        'influxdb' influxdb3 {{ ARGS }}

_kafka *CMD:
    @"${CONTAINER_RUNTIME}" run --rm -i "${APACHE_KAFKA_IMAGE}:${APACHE_KAFKA_TAG}" {{ CMD }}

_service_valkey *ARGS:
    @"{{ CONTAINER_RUNTIME }}" ps | \
        grep -Posq ' valkey$' || \
        "{{ CONTAINER_RUNTIME }}" run -d --rm --net host --name 'valkey' \
            "docker.io/valkey/valkey:8.1.1" {{ ARGS }}

_valkey_cleanup:
    @"{{ CONTAINER_RUNTIME }}" ps | grep -Posq ' valkey$' && "{{ CONTAINER_RUNTIME }}" rm 'valkey'

_valkey_cli *ARGS:
    @"{{ CONTAINER_RUNTIME }}" ps | grep -Posq ' valkey$' || "{{ CONTAINER_RUNTIME }}" run -d --rm --net host --name 'valkey' "docker.io/valkey/valkey:8.1.1"
    @"{{ CONTAINER_RUNTIME }}" exec 'valkey' valkey-cli {{ ARGS }}

_valkey_init:
    @just _valkey_cli set "kms/${AWS_ACCESS_KEY_ID}" "${AWS_SECRET_ACCESS_KEY}" >/dev/null
    @just _valkey_cli set "buckets/${AWS_ACCESS_KEY_ID}" '{\"Bucket\":[{\"Name\":\"foo\",\"CreationDate\":\"2025-07-14T02:36:57+0000\"}]}' >/dev/null

# Core Functions

bench-module *ARGS: install-dev
    @numactl -N 0 just _cargo_run "run --package 'wasm-direct' --profile 'production'" -- bench \
        --features 'std' \
        --target 'x86_64-unknown-linux-gnu' --target 'wasm32-unknown-unknown' \
        {{ ARGS }}

bench-module-polyasm *ARGS:
    @./hack/polyasm/bench-module-replacement.sh 'production' {{ ARGS }}

bench-s3:
    @./hack/benchmark.sh

build-benchmark-artifacts: install-dev
    # Build an HTTP gateway
    just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct --no-default-features --features gateway-wasmtime

    # Build `dynstat`
    just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package dynstat

build-benchmark-artifacts-s3-services: build-benchmark-artifacts
    # Build all S3 modules
    @find ./services/s3/ -name Cargo.toml -type f -exec \
        just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --features 'std' --manifest-path '{}' --target wasm32-unknown-unknown \;

build-benchmark-artifacts-scenarios: build-benchmark-artifacts
    # Build an HTTP server module (get)
    just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct-scenario-get-http-server --features std
    just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct-scenario-get-http-server --features std --target wasm32-unknown-unknown

    # Build an HTTP server module (log-filter)
    just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct-scenario-log-filter-http-server --features std
    just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct-scenario-log-filter-http-server --features std --target wasm32-unknown-unknown
    just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct-scenario-log-filter-pipe --features std
    just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct-scenario-log-filter-pipe --features std --target wasm32-unknown-unknown

    # Build a local program
    just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct-scenario-log-filter-local


build-s3-services *ARGS: install-dev
    @find ./services/s3/ -name Cargo.toml -type f -exec \
        just _cargo_run build --features 'std' --manifest-path '{}' {{ ARGS }} \;

check:
    @./hack/check.sh

dev *ARGS: install-dev
    @just build-s3-services --target 'wasm32-unknown-unknown'
    @numactl -N 0 just _cargo_run "run --package 'wasm-direct'" {{ ARGS }}

dev-bench *ARGS: install-dev
    @clear
    @just _cargo_run "build --package 'hello-world'"
    # @just _cargo_run "build --package 'hello-world' --target '$(uname -m)-unknown-none'"
    @just _cargo_run "build --package 'hello-world' --target '$(uname -m)-unknown-$(uname -s | tr '[:upper:]' '[:lower:]')-musl'"
    @just _cargo_run "build --package 'hello-world' --target 'wasm32-unknown-unknown'"
    @just _cargo_run "run --package 'hello-world-runner'"
    # @just _cargo_run "build --package 'wasm-direct-core' --profile 'bench' --benches --features 'builtins-extra,standalone'"
    # @numactl --physcpubind=47 --membind=0 just _cargo_run "bench -p wasm-direct-core --features 'builtins-extra,standalone'" {{ ARGS }}

dev-clippy: install-dev
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features alloc"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features builtins-full"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features builtins-fs"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features builtins-pipe"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features builtins-socket"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features builtins-time"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features coroutine"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features dylib-full"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features edma-full"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features fs"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features macros"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features opentelemetry-all"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features panic"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features std"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features std,runtime"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features tracing"
    just _cargo_run "clippy --package 'wasm-direct-core' --no-default-features --features unwind"
    just _cargo_run "clippy --package 'wasm-direct-core'"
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

dev-test *ARGS: install-dev
    @just _cargo_run "nextest run --package 'wasm-direct-core' --features 'builtins-extra,standalone'" {{ ARGS }}
    @just _cargo_run "miri nextest run --package 'wasm-direct-core' --features 'builtins-extra,standalone'" {{ ARGS }}

polyasm-target-build:
    @cargo +polyasm-stage1 build --locked \
        --package polyasm-cargo-example \
        --no-default-features \
        --target polyasm-unknown-unknown

polyasm-target-run: polyasm-target-build
    @cargo build --locked \
        --package polyasm-cli \
        --no-default-features \
        --features hosted,jit,pinned-memory \
        --bin polytime
    @./target/debug/polytime validate \
        target/polyasm-unknown-unknown/debug/polyasm_cargo_example.poly
    @./target/debug/polytime run \
        target/polyasm-unknown-unknown/debug/polyasm_cargo_example.poly \
        --show-placement

polyasm-target-test:
    @cargo test --locked \
        --package polyasm-cli \
        --no-default-features \
        --features hosted,jit,pinned-memory \
        --test cargo_recovery \
        -- --nocapture --test-threads=1

validate-polyasm:
    @env -u CARGO_HOME -u CARGO_NET_GIT_FETCH_WITH_CLI -u IO_URING_CAPACITY ./hack/polyasm/validate.sh

# Development Environment Functions

install-dependencies:
    @./hack/install-dependencies.sh

install-dev: install-dependencies
    @command -v "${CARGO_HOME}/bin/bpf-linker" >/dev/null 2>&1 || cargo install 'bpf-linker'
    @command -v "${CARGO_HOME}/bin/cargo-flamegraph" >/dev/null 2>&1 || cargo install 'flamegraph'
    @command -v "${CARGO_HOME}/bin/cargo-valgrind" >/dev/null 2>&1 || cargo install 'cargo-valgrind'
    @command -v perf >/dev/null 2>&1 || ( \
        sudo apt-get update && sudo apt-get install -y \
            "linux-tools-$(uname -r)" \
    )

# Extended Functions

bench-nvme PCI_ADDR *ARGS: install-dev
    @./hack/nvme/bench.sh {{ PCI_ADDR }} {{ ARGS }}

gst-inspect *ARGS: install-dev
    @cargo build --release --package 'wasm-direct-gstreamer-plugins'
    @GST_PLUGIN_PATH="$(pwd)/target/release/" gst-inspect-1.0 {{ ARGS }} <&0

gst-launch *ARGS: install-dev
    @cargo build --release --package 'wasm-direct-gstreamer-plugins'
    @GST_PLUGIN_PATH="$(pwd)/target/release/" gst-launch-1.0 {{ ARGS }} <&0
