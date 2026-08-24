#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -euo pipefail

function usage() {
    cat >&2 <<'EOF'
Usage: bench-module-replacement.sh PROFILE \
  hello-world wasm-direct-scenario-get-http-server \
  wasm-direct-scenario-log-filter-http-server

Builds the three unchanged Wasm workloads for both targets, executes each
through one-engine runners/gateways in both engine orders, verifies its
independent output oracle, and records paired CLOCK_MONOTONIC_RAW samples.
EOF
    exit 64
}

if [ "$#" -ne 4 ]; then
    usage
fi

PROFILE="$1"
shift
EXPECTED_PACKAGES=(
    hello-world
    wasm-direct-scenario-get-http-server
    wasm-direct-scenario-log-filter-http-server
)
if [ "$*" != "${EXPECTED_PACKAGES[*]}" ]; then
    echo 'Error: the replacement campaign requires the exact ordered package set.' >&2
    exit 1
fi

REPOSITORY_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd -- "${REPOSITORY_ROOT}"
export CARGO_INCREMENTAL=0

case "${PROFILE}" in
    dev | test) PROFILE_DIRECTORY='debug' ;;
    bench) PROFILE_DIRECTORY='release' ;;
    *) PROFILE_DIRECTORY="${PROFILE}" ;;
esac

TARGET_DIRECTORY="${REPOSITORY_ROOT}/target/bench-module-replacement"
POLYASM_SYSROOT="$(rustc +polyasm-stage1 --print sysroot)"
function polyasm_compiler_epoch() {
    python3 - "${POLYASM_SYSROOT}" <<'PY'
# polyasm-compiler-epoch-python-v3-begin
from pathlib import Path
import hashlib
import os
import stat
import sys


def fail(message):
    raise SystemExit(f"invalid PolyASM compiler epoch: {message}")


def checked_directory(path, label):
    try:
        metadata = path.lstat()
    except OSError as error:
        fail(f"cannot inspect {label}: {error}")
    if not stat.S_ISDIR(metadata.st_mode) or path.is_symlink():
        fail(f"{label} is not a real directory")
    try:
        if path.resolve(strict=True) != path:
            fail(f"{label} has a symbolic or noncanonical ancestor")
    except OSError as error:
        fail(f"cannot resolve {label}: {error}")


def checked_executable(path, label):
    try:
        metadata = path.lstat()
    except OSError as error:
        fail(f"cannot inspect {label}: {error}")
    if (
        not stat.S_ISREG(metadata.st_mode)
        or path.is_symlink()
        or metadata.st_nlink < 1
        or metadata.st_mode & 0o111 == 0
    ):
        fail(f"{label} is not an executable regular nonsymlink file with nlink>=1")


def matching_files(directory, prefix, suffixes):
    checked_directory(directory, str(directory))
    try:
        entries = tuple(directory.iterdir())
    except OSError as error:
        fail(f"cannot enumerate {directory}: {error}")
    return [
        entry
        for entry in entries
        if entry.name.startswith(prefix)
        and any(entry.name.endswith(suffix) for suffix in suffixes)
    ]


def recursive_matching_files(directory, suffixes):
    checked_directory(directory, str(directory))
    pending = [directory]
    selected = []
    while pending:
        current = pending.pop()
        try:
            entries = tuple(current.iterdir())
        except OSError as error:
            fail(f"cannot enumerate {current}: {error}")
        for entry in entries:
            try:
                metadata = entry.lstat()
            except OSError as error:
                fail(f"cannot inspect {entry}: {error}")
            if stat.S_ISDIR(metadata.st_mode):
                checked_directory(entry, str(entry))
                pending.append(entry)
            elif any(entry.name.endswith(suffix) for suffix in suffixes):
                selected.append(entry)
    return selected


def require_paired_libraries(directory, candidates, label):
    def stems(suffix):
        return {
            path.relative_to(directory).as_posix()[: -len(suffix)]
            for path in candidates
            if path.name.endswith(suffix)
        }

    rlib_stems = stems(".rlib")
    rmeta_stems = stems(".rmeta")
    if not rlib_stems or not rmeta_stems:
        fail(f"the {label} lacks rlib or rmeta inputs")
    if rlib_stems != rmeta_stems:
        fail(f"the {label} rlib/rmeta pairs differ")


def require_host_std_so(candidates):
    matches = [
        path
        for path in candidates
        if path.name.startswith("libstd-") and path.name.endswith(".so")
    ]
    if len(matches) != 1:
        fail(f"expected one host libstd SO, found {len(matches)}")
    shared = matches[0]
    if (
        shared.with_suffix(".rlib") not in candidates
        or shared.with_suffix(".rmeta") not in candidates
    ):
        fail("the host libstd SO lacks its rlib/rmeta pair")


def file_signature(metadata):
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def content_digest(path, label):
    try:
        before = path.lstat()
    except OSError as error:
        fail(f"cannot inspect {label}: {error}")
    if (
        not stat.S_ISREG(before.st_mode)
        or path.is_symlink()
        or before.st_nlink < 1
    ):
        fail(f"{label} is not a regular nonsymlink file with nlink>=1")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow == 0:
        fail("this host cannot open compiler inputs without following links")
    flags |= nofollow
    digest = hashlib.sha256()
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            opened = os.fstat(stream.fileno())
            if file_signature(opened) != file_signature(before):
                fail(f"{label} changed before hashing")
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
            finished = os.fstat(stream.fileno())
        after = path.lstat()
    except OSError as error:
        fail(f"cannot hash {label}: {error}")
    if (
        file_signature(finished) != file_signature(before)
        or file_signature(after) != file_signature(before)
    ):
        fail(f"{label} changed while hashing")
    return digest.hexdigest()


if len(sys.argv) != 2:
    fail("one stage1 sysroot is required")
sysroot = Path(sys.argv[1])
if not sysroot.is_absolute():
    fail("the stage1 sysroot is not absolute")
checked_directory(sysroot, "stage1 sysroot")
rustc = sysroot / "bin" / "rustc"
cargo = sysroot / "bin" / "cargo"
checked_executable(cargo, "stage1 cargo")
driver_candidates = matching_files(
    sysroot / "lib", "librustc_driver-", (".so",)
)
if len(driver_candidates) != 1:
    fail(f"expected one rustc driver SO, found {len(driver_candidates)}")
rustlib = sysroot / "lib" / "rustlib"
checked_directory(rustlib, "stage1 rustlib")
backend_candidates = []
for host in rustlib.iterdir():
    backend_directory = host / "codegen-backends"
    if os.path.lexists(backend_directory):
        backend_candidates.extend(matching_files(
            backend_directory,
            "librustc_codegen_cranelift-",
            (".so",),
        ))
if len(backend_candidates) != 1:
    fail(f"expected one Cranelift backend SO, found {len(backend_candidates)}")
backend = backend_candidates[0]
host_library = backend.parent.parent / "lib"
host_candidates = recursive_matching_files(host_library, (".rlib", ".rmeta", ".so"))
require_paired_libraries(host_library, host_candidates, "host sysroot")
require_host_std_so(host_candidates)
target_library = rustlib / "polyasm-unknown-unknown" / "lib"
target_candidates = recursive_matching_files(target_library, (".rlib", ".rmeta"))
require_paired_libraries(target_library, target_candidates, "PolyASM sysroot")
selected = (
    [rustc, cargo]
    + driver_candidates
    + backend_candidates
    + host_candidates
    + target_candidates
)
records = []
for path in selected:
    try:
        relative = path.relative_to(sysroot).as_posix()
    except ValueError:
        fail(f"compiler input escapes the sysroot: {path}")
    if not relative or "\n" in relative or "\0" in relative:
        fail(f"compiler input has a noncanonical path: {path}")
    records.append((relative, content_digest(path, relative)))
if len(records) != len({path for path, _ in records}):
    fail("compiler input paths are not unique")
epoch = hashlib.sha256(b"polyasm-stage1-compiler-epoch-v3\0")
for relative, digest in sorted(records):
    epoch.update(relative.encode("utf-8"))
    epoch.update(b"\0")
    epoch.update(digest.encode("ascii"))
    epoch.update(b"\n")
print(epoch.hexdigest())
# polyasm-compiler-epoch-python-v3-end
PY
}
POLYASM_COMPILER_EPOCH="$(polyasm_compiler_epoch)"
if [[ ! "${POLYASM_COMPILER_EPOCH}" =~ ^[0-9a-f]{64}$ ]]; then
    echo 'Error: the PolyASM compiler epoch is not canonical SHA-256.' >&2
    exit 1
fi
GUEST_TARGET="${TARGET_DIRECTORY}/guest/${POLYASM_COMPILER_EPOCH}"
HELLO_POLYASM_TARGET="${TARGET_DIRECTORY}/hello-polyasm"
HELLO_WASMTIME_TARGET="${TARGET_DIRECTORY}/hello-wasmtime"
POLYASM_GATEWAY_TARGET="${TARGET_DIRECTORY}/gateway-polyasm"
WASMTIME_GATEWAY_TARGET="${TARGET_DIRECTORY}/gateway-wasmtime"
CLIENT_TARGET="${TARGET_DIRECTORY}/client"
REPORT="${TARGET_DIRECTORY}/wasm-replacement-report.json"
RUNTIME_PREFIX='/usr/bin/sudo -n --'
ROUTE_ONLY_FRESH_AFTER_NS="$(python3 -B -c 'import time; print(time.time_ns())')"
PACKAGE_ARGUMENTS=()
for PACKAGE in "${EXPECTED_PACKAGES[@]}"; do
    PACKAGE_ARGUMENTS+=('--package' "${PACKAGE}")
done

python3 hack/polyasm/wasm_replacement_campaign.py \
    --preflight-runtime-prefix "${RUNTIME_PREFIX}"
# The route-only authority consumes these exact outputs and their compiler
# dep-info. Remove only those owned outputs so Cargo must publish artifacts
# newer than this invocation's freshness boundary, including on a rerun.
rm -f -- \
    "${GUEST_TARGET}/polyasm-unknown-unknown/${PROFILE_DIRECTORY}/wasm_direct_scenario_log_filter_http_server.poly" \
    "${GUEST_TARGET}/polyasm-unknown-unknown/${PROFILE_DIRECTORY}/wasm_direct_scenario_log_filter_http_server.d" \
    "${POLYASM_GATEWAY_TARGET}/${PROFILE_DIRECTORY}/wasm-direct" \
    "${POLYASM_GATEWAY_TARGET}/${PROFILE_DIRECTORY}/wasm-direct.d" \
    "${CLIENT_TARGET}/${PROFILE_DIRECTORY}/wasm-direct" \
    "${CLIENT_TARGET}/${PROFILE_DIRECTORY}/wasm-direct.d"
cargo +polyasm-stage1 build --locked --profile "${PROFILE}" \
    --target polyasm-unknown-unknown --target-dir "${GUEST_TARGET}" \
    "${PACKAGE_ARGUMENTS[@]}"
POST_BUILD_COMPILER_EPOCH="$(polyasm_compiler_epoch)"
if [ "${POST_BUILD_COMPILER_EPOCH}" != "${POLYASM_COMPILER_EPOCH}" ]; then
    echo 'Error: the PolyASM compiler epoch changed during the guest build.' >&2
    exit 1
fi
cargo build --locked --profile "${PROFILE}" \
    --target wasm32-unknown-unknown --target-dir "${GUEST_TARGET}" \
    "${PACKAGE_ARGUMENTS[@]}"
cargo build --locked --profile "${PROFILE}" --package hello-world-runner \
    --no-default-features --features polyasm \
    --target-dir "${HELLO_POLYASM_TARGET}"
cargo build --locked --profile "${PROFILE}" --package hello-world-runner \
    --no-default-features --features wasmtime \
    --target-dir "${HELLO_WASMTIME_TARGET}"
cargo build --locked --profile "${PROFILE}" --package wasm-direct \
    --no-default-features --features polyasm-engine \
    --bin wasm-direct --target-dir "${POLYASM_GATEWAY_TARGET}"
cargo build --locked --profile "${PROFILE}" --package wasm-direct \
    --no-default-features --features gateway-wasmtime \
    --bin wasm-direct --target-dir "${WASMTIME_GATEWAY_TARGET}"
cargo build --locked --profile "${PROFILE}" --package wasm-direct \
    --no-default-features --features bench-http \
    --bin wasm-direct --target-dir "${CLIENT_TARGET}"

POLYASM_MODULES="${GUEST_TARGET}/polyasm-unknown-unknown/${PROFILE_DIRECTORY}"
WASM_MODULES="${GUEST_TARGET}/wasm32-unknown-unknown/${PROFILE_DIRECTORY}"

# A focused route check fails fast before the long paired campaign. It binds
# the exact just-built artifact paths to their top-level Cargo dep-info, runs
# once, and preserves its exclusive report and copied evidence for inspection.
ROUTE_ONLY_GATEWAY="${POLYASM_GATEWAY_TARGET}/${PROFILE_DIRECTORY}/wasm-direct"
ROUTE_ONLY_GATEWAY_DEP_INFO="${POLYASM_GATEWAY_TARGET}/${PROFILE_DIRECTORY}/wasm-direct.d"
ROUTE_ONLY_CLIENT="${CLIENT_TARGET}/${PROFILE_DIRECTORY}/wasm-direct"
ROUTE_ONLY_CLIENT_DEP_INFO="${CLIENT_TARGET}/${PROFILE_DIRECTORY}/wasm-direct.d"
ROUTE_ONLY_MODULE="${POLYASM_MODULES}/wasm_direct_scenario_log_filter_http_server.poly"
ROUTE_ONLY_MODULE_DEP_INFO="${POLYASM_MODULES}/wasm_direct_scenario_log_filter_http_server.d"
ROUTE_ONLY_SOURCE_DIGEST="$(
    python3 -B hack/polyasm/wasm_replacement_route_only.py source-digest
)"
if [[ ! "${ROUTE_ONLY_SOURCE_DIGEST}" =~ ^[0-9a-f]{64}$ ]]; then
    echo 'Error: the route-only source digest is not canonical SHA-256.' >&2
    exit 1
fi
ROUTE_ONLY_DEPENDENCY_DIGEST="$(
    python3 -B hack/polyasm/wasm_replacement_route_only.py \
        dependency-authority \
        --polyasm-gateway "${ROUTE_ONLY_GATEWAY}" \
        --client "${ROUTE_ONLY_CLIENT}" \
        --log-poly "${ROUTE_ONLY_MODULE}" \
        --gateway-dep-info "${ROUTE_ONLY_GATEWAY_DEP_INFO}" \
        --client-dep-info "${ROUTE_ONLY_CLIENT_DEP_INFO}" \
        --log-poly-dep-info "${ROUTE_ONLY_MODULE_DEP_INFO}" |
        python3 -B -c '
import json
import sys
authority = json.load(sys.stdin)
digest = authority.get("digest") if authority.get("schema") == "wasm-replacement-route-dependencies-v1" else None
if not isinstance(digest, str) or len(digest) != 64 or any(byte not in "0123456789abcdef" for byte in digest):
    raise SystemExit("route-only dependency digest is not canonical SHA-256")
print(digest)
'
)"
ROUTE_ONLY_EVIDENCE_ROOT="$(
    mktemp -d "${TARGET_DIRECTORY}/wasm-replacement-route-only.XXXXXXXXXX"
)"
ROUTE_ONLY_REPORT="${ROUTE_ONLY_EVIDENCE_ROOT}/report.json"
python3 -B hack/polyasm/wasm_replacement_route_only.py run \
    --evidence-root "${ROUTE_ONLY_EVIDENCE_ROOT}" \
    --report "${ROUTE_ONLY_REPORT}" \
    --polyasm-gateway "${ROUTE_ONLY_GATEWAY}" \
    --client "${ROUTE_ONLY_CLIENT}" \
    --log-poly "${ROUTE_ONLY_MODULE}" \
    --gateway-dep-info "${ROUTE_ONLY_GATEWAY_DEP_INFO}" \
    --client-dep-info "${ROUTE_ONLY_CLIENT_DEP_INFO}" \
    --log-poly-dep-info "${ROUTE_ONLY_MODULE_DEP_INFO}" \
    --runtime-prefix "${RUNTIME_PREFIX}" \
    --expected-source-digest "${ROUTE_ONLY_SOURCE_DIGEST}" \
    --expected-dependency-digest "${ROUTE_ONLY_DEPENDENCY_DIGEST}" \
    --fresh-after-ns "${ROUTE_ONLY_FRESH_AFTER_NS}"
python3 - \
    "${ROUTE_ONLY_REPORT}" \
    "${ROUTE_ONLY_SOURCE_DIGEST}" \
    "${ROUTE_ONLY_DEPENDENCY_DIGEST}" <<'PY'
from pathlib import Path
import json
import sys


def object_pairs(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise ValueError(f"duplicate route-only report key: {key}")
        output[key] = value
    return output


path = Path(sys.argv[1])
payload = path.read_bytes()
report = json.loads(
    payload.decode("utf-8", errors="strict"),
    object_pairs_hook=object_pairs,
    parse_constant=lambda value: (_ for _ in ()).throw(
        ValueError(f"non-finite route-only report value: {value}")
    ),
)
expected_keys = {
    "artifact_copies", "artifacts", "cell", "client_seconds",
    "dependencies", "gateway_pid", "idle", "input_bytes",
    "members_after", "members_before", "module_identity", "process_group",
    "readiness_seconds", "receipts", "response_bytes", "response_sha256",
    "runtime", "schema", "source_digest", "target", "timing", "workload",
}
receipts = report.get("receipts")
idle = report.get("idle")
intervals = idle.get("intervals") if isinstance(idle, dict) else None
dependencies = report.get("dependencies")
if (
    set(report) != expected_keys
    or report.get("schema") != "wasm-replacement-route-only-v1"
    or report.get("source_digest") != sys.argv[2]
    or not isinstance(dependencies, dict)
    or dependencies.get("schema") != "wasm-replacement-route-dependencies-v1"
    or dependencies.get("digest") != sys.argv[3]
    or type(report.get("response_bytes")) is not int
    or report.get("response_bytes") != 20
    or report.get("members_after") != []
    or not isinstance(receipts, list)
    or len(receipts) != 2
    or [record.get("cell") for record in receipts if isinstance(record, dict)]
        != ["-", "log-filter-route-only-polyasm"]
    or not isinstance(intervals, list)
    or len(intervals) != 3
    or [interval.get("index") for interval in intervals if isinstance(interval, dict)]
        != [1, 2, 3]
    or any(interval.get("syscr") != 0 for interval in intervals)
):
    raise SystemExit("route-only production report authority differs")
canonical = (
    json.dumps(report, allow_nan=False, sort_keys=True, separators=(",", ":"))
    + "\n"
).encode("utf-8")
if payload != canonical:
    raise SystemExit("route-only production report is not canonical JSON")
print(f"Wasm replacement route-only report verified: {path}")
PY

python3 hack/polyasm/wasm_replacement_campaign.py \
    --hello-polyasm "${HELLO_POLYASM_TARGET}/${PROFILE_DIRECTORY}/hello-world-runner" \
    --hello-wasmtime "${HELLO_WASMTIME_TARGET}/${PROFILE_DIRECTORY}/hello-world-runner" \
    --hello-poly "${POLYASM_MODULES}/hello_world.poly" \
    --hello-wasm "${WASM_MODULES}/hello_world.wasm" \
    --polyasm-gateway "${POLYASM_GATEWAY_TARGET}/${PROFILE_DIRECTORY}/wasm-direct" \
    --wasm-gateway "${WASMTIME_GATEWAY_TARGET}/${PROFILE_DIRECTORY}/wasm-direct" \
    --client "${CLIENT_TARGET}/${PROFILE_DIRECTORY}/wasm-direct" \
    --get-poly "${POLYASM_MODULES}/wasm_direct_scenario_get_http_server.poly" \
    --get-wasm "${WASM_MODULES}/wasm_direct_scenario_get_http_server.wasm" \
    --log-poly "${POLYASM_MODULES}/wasm_direct_scenario_log_filter_http_server.poly" \
    --log-wasm "${WASM_MODULES}/wasm_direct_scenario_log_filter_http_server.wasm" \
    --runtime-prefix "${RUNTIME_PREFIX}" \
    --report "${REPORT}"

echo "Wasm replacement campaign passed: ${REPORT}"
