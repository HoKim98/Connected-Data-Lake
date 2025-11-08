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

## OpenDAL
export OPENDAL_FS_ROOT := env('OPENDAL_FS_ROOT', './data')

# Internal functions

_cargo COMMAND *ARGS:
    @# just _service_etcd
    @# just _service_valkey
    @cargo {{ COMMAND }} {{ ARGS }}

_cargo_build_wasip2 *ARGS:
    @just _cargo "+nightly build --target 'wasm32-wasip2'" {{ ARGS }}

_cargo_run COMMAND *ARGS:
    @just _cargo {{ COMMAND }} -- {{ ARGS }}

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
        numactl -N 0 ~/Library/minio/minio \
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

# Functions

bench:
    @killall "minio" "wasm-direct" >/dev/null 2>/dev/null || true
    @trap 'killall "minio"' EXIT; \
        just '_service_minio_local' & \
        sleep 3 && BENCHMARK_STORAGE='minio' ./hack/benchmark.sh
    @trap 'killall "wasm-direct"' EXIT; \
        numactl -N 0 just 'dev-opt' gateway & \
        sleep 3 && BENCHMARK_STORAGE='cdl' ./hack/benchmark.sh

build-image:
    @clear
    tar -czh $(cat './.containerinclude') | "${CONTAINER_RUNTIME}" build \
        --security-opt 'seccomp=unconfined' \
        --tag "${IMAGE_NAME}:${IMAGE_TAG}" -
    "${CONTAINER_RUNTIME}" push "${IMAGE_NAME}:${IMAGE_TAG}"

build-python-services GROUP="python":
    @mkdir -p './target/wasm32-wasip2/release'
    @rm -rf './python/wasm_direct_bindgen'
    @componentize-py \
        --wit-path "wit/wasi/p2/io" \
        --wit-path "wit/wasi/p2/clocks" \
        --wit-path "wit/wasi/p2/filesystem" \
        --wit-path "wit/wasi/p2/random" \
        --wit-path "wit/wasi/p2/sockets" \
        --wit-path "wit/wasi/p2/cli" \
        --wit-path "wit/wasi/p2/http" \
        --wit-path "wit/core" \
        --wit-path "wit/proto" \
        --wit-path "wit" \
        --world 'wasm-direct:bindgen/abi@0.1.0' \
        --world-module 'wasm_direct_bindgen' \
        bindings './python'
    @for file in $(ls services/{{ GROUP }}/*.py); do \
        echo -n "* ${file}: " && \
        componentize-py \
            --wit-path "wit/wasi/p2/io" \
            --wit-path "wit/wasi/p2/clocks" \
            --wit-path "wit/wasi/p2/filesystem" \
            --wit-path "wit/wasi/p2/random" \
            --wit-path "wit/wasi/p2/sockets" \
            --wit-path "wit/wasi/p2/cli" \
            --wit-path "wit/wasi/p2/http" \
            --wit-path "wit/core" \
            --wit-path "wit/proto" \
            --wit-path "wit" \
            --world 'wasm-direct:bindgen/abi@0.1.0' \
            --world-module 'wasm_direct_bindgen' \
            componentize "$(basename "${file}" | sed 's/\.py$//')" \
            --output "./target/wasm32-wasip2/release/$(basename "${file}" | sed 's/\.py$//').wasm" \
            --python-path './python' \
            --python-path './services/{{ GROUP }}' \
        ; done

build-services: install-dev
    @cargo build --package 'wasm-direct-service-s3-*' --profile 'release' --target 'wasm32-wasip2'

check:
    @./hack/check.sh

cleanup:
    @just _valkey_cleanup

dev *ARGS: build-services
    @ \
        WASMTIME_DEBUG_BINDGEN=1 \
        WIT_BINDGEN_DEBUG=1 \
        just _cargo_run "run --package 'wasm-direct'" {{ ARGS }}

dev-bench *ARGS: install-dev
    @just _cargo_run "run --quiet --release --package 'wasm-direct-async-runtime-bench'" {{ ARGS }}

dev-flamegraph *ARGS: build-services
    @if [ "$(cat '/proc/sys/kernel/kptr_restrict')" != '-1' ]; then \
        echo 0 | sudo tee '/proc/sys/kernel/kptr_restrict' >/dev/null \
    ; fi
    @if [ "$(cat '/proc/sys/kernel/perf_event_paranoid')" != '-1' ]; then \
        echo -1 | sudo tee '/proc/sys/kernel/perf_event_paranoid' >/dev/null \
    ; fi
    @env CARGO_PROFILE_RELEASE_DEBUG=true \
        just _cargo_run "flamegraph --flamechart --package 'wasm-direct' --profile bench" {{ ARGS }}

dev-miri *ARGS: install-dev
    @just _cargo_run "miri run" {{ ARGS }}

dev-opt *ARGS: build-services
    @just _cargo_run "run --release --package 'wasm-direct'" {{ ARGS }}

dev-stress *ARGS: build-services
    @just _cargo_run "run --release --package 'wasm-direct-stress'" {{ ARGS }}

gst-inspect *ARGS: install-dev
    @cargo build --release --package 'wasm-direct-gstreamer-plugins'
    @GST_PLUGIN_PATH="$(pwd)/target/release/" gst-inspect-1.0 {{ ARGS }} <&0

gst-launch *ARGS: install-dev
    @cargo build --release --package 'wasm-direct-gstreamer-plugins'
    @GST_PLUGIN_PATH="$(pwd)/target/release/" gst-launch-1.0 {{ ARGS }} <&0

install-demo-ponds: check
    @./hack/install-demo-pond.sh 'pond-1'
    @./hack/install-demo-pond.sh 'pond-2'
    @./hack/install-demo-pond.sh 'pond-3'

install-dependencies: 
    @./hack/install-dependencies.sh

install-dev: install-dependencies
    @# just _valkey_init
    @which "${CARGO_HOME}/bin/cargo-flamegraph" >/dev/null || cargo install 'flamegraph'
    @which "${CARGO_HOME}/bin/cargo-valgrind" >/dev/null || cargo install 'cargo-valgrind'
    @which "${CARGO_HOME}/bin/bpf-linker" >/dev/null || cargo install 'bpf-linker'
    @which perf >/dev/null || ( \
        sudo apt-get update && sudo apt-get install -y \
            "linux-tools-$(uname -r)" \
    )

kafka-src *ARGS:
    @just _kafka '/opt/kafka/bin/kafka-console-consumer.sh' {{ ARGS }}

kafka-sink *ARGS:
    @just _kafka '/opt/kafka/bin/kafka-console-producer.sh' {{ ARGS }}

uninstall-demo: check
    @kubectl delete ns -l org.ulagbulag.io/demo='connected-data-lake'
