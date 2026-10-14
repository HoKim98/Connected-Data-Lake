#!/bin/sh
set -eu

state=${1:?SQL state directory}
runtime=${2:?wasm-direct executable path}
shift 2
runtime=$(realpath "$runtime")
mkdir -p "$state"
state=$(CDPATH= cd -- "$state" && pwd)
repository=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
stage=$(mktemp -d)
gateway_pid=

cleanup() {
    if [ -n "$gateway_pid" ]; then
        kill "$gateway_pid" 2>/dev/null || :
        wait "$gateway_pid" 2>/dev/null || :
    fi
    rm -rf -- "$stage"
}
trap cleanup 0
trap 'exit 130' 2
trap 'exit 143' 15

cd "$repository"
cargo +polyasm-stage1 \
    --config 'target.polyasm32-unknown-unknown.rustflags=["-Zcodegen-backend=cranelift", "-Cdebuginfo=0"]' \
    build --offline -p wasm-direct-service-db-sql \
    --no-default-features --features guest --profile nostd \
    --target polyasm32-unknown-unknown \
    --artifact-dir "$stage/modules" -Zunstable-options

"$runtime" gateway --polytime-mode aot \
    --watcher-dir "$stage/modules" --fs-root "$state" "$@" &
gateway_pid=$!
wait "$gateway_pid"
gateway_pid=
