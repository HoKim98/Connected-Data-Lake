#!/bin/bash -p
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -euo pipefail

if [ "$#" -ne 0 ]; then
    echo 'Usage: validate.sh' >&2
    exit 64
fi

# The gate has no configuration surface. In particular, a caller cannot swap
# the compiler, target, output directory, linker, or code-generation policy.
FORBIDDEN_ENVIRONMENT=()
while IFS= read -r EXPORTED_NAME; do
    case "${EXPORTED_NAME}" in
        BPF_CONFORMANCE_* | POLYASM_* | VALIDATE_POLYASM_* | VALIDATION_* | \
            INSTA_* | IO_URING_* | WASM_DIRECT_* | WASMTIME_MEMORY_SIZE | \
            WATCHER_FS_DIR | \
            CARGO_* | GIT_CONFIG_* | GIT_DIR | GIT_EXEC_PATH | GIT_SSH* | \
            GIT_WORK_TREE | BASH_ENV | RUSTC* | RUSTDOC* | \
            RUSTFLAGS | RUSTUP_HOME | RUSTUP_TOOLCHAIN | CC | CFLAGS | CPPFLAGS | CXX | \
            CXXFLAGS | CUDA_* | CUDACXX | AR | LD | LDFLAGS)
            FORBIDDEN_ENVIRONMENT+=("${EXPORTED_NAME}")
            ;;
    esac
done < <(compgen -e)
if [ "${#FORBIDDEN_ENVIRONMENT[@]}" -ne 0 ]; then
    echo 'Usage: validate.sh' >&2
    echo "Error: configuration environment variables are forbidden: ${FORBIDDEN_ENVIRONMENT[*]}" >&2
    exit 64
fi

REQUIRED_COMMANDS=(
    aarch64-linux-gnu-gcc
    bpftool
    c++
    cargo
    chmod
    cmp
    cp
    diff
    dirname
    find
    iverilog
    ldd
    llc
    llvm-as
    llvm-objdump
    llvm-readelf
    mkdir
    mktemp
    podman
    ptxas
    python3
    qemu-aarch64
    qemu-riscv64
    realpath
    rg
    riscv64-linux-gnu-gcc
    rm
    rustc
    rustup
    sed
    sort
    stat
    strace
    sudo
    systemctl
    systemd-run
    taskset
    tee
    uname
    vvp
    wasm-tools
    wc
    xargs
)
MISSING_COMMANDS=()
for REQUIRED_COMMAND in "${REQUIRED_COMMANDS[@]}"; do
    if ! command -v "${REQUIRED_COMMAND}" >/dev/null 2>&1; then
        MISSING_COMMANDS+=("${REQUIRED_COMMAND}")
    fi
done
if [ "${#MISSING_COMMANDS[@]}" -ne 0 ]; then
    echo "Error: missing required validation tools: ${MISSING_COMMANDS[*]}" >&2
    exit 127
fi
SCRIPT_DIRECTORY="$(realpath "$(dirname "${BASH_SOURCE[0]}")")"
REPOSITORY_ROOT="$(realpath "${SCRIPT_DIRECTORY}/../..")"
if [ ! -f "${REPOSITORY_ROOT}/Cargo.toml" ] ||
    [ ! -f "${REPOSITORY_ROOT}/LANG.md" ]; then
    echo 'Error: failed to locate the PolyASM repository root.' >&2
    exit 1
fi
cd "${REPOSITORY_ROOT}"
python3 hack/polyasm/audit_python_heredocs.py \
    --file hack/polyasm/validate.sh \
    --expected 47
if [ "$(uname -s)" != Linux ]; then
    echo 'Error: complete PolyASM validation requires Linux.' >&2
    exit 77
fi
if ! sudo -n true; then
    echo 'Error: Linux eBPF validation requires non-interactive sudo.' >&2
    exit 77
fi

# A single target directory is reused inside each workload phase and removed
# before the next phase. This is independent of the 26 GB Q6 data set below.
VALIDATION_ARTIFACT_REQUIRED_BYTES=16000000000
VALIDATION_ARTIFACT_AVAILABLE_BYTES="$(python3 - /tmp <<'PY'
import os
import sys

stats = os.statvfs(sys.argv[1])
print(stats.f_bavail * stats.f_frsize)
PY
)"
if [ "${VALIDATION_ARTIFACT_AVAILABLE_BYTES}" -lt \
    "${VALIDATION_ARTIFACT_REQUIRED_BYTES}" ]; then
    echo "Error: complete PolyASM validation requires ${VALIDATION_ARTIFACT_REQUIRED_BYTES} bytes of artifact space on /tmp; ${VALIDATION_ARTIFACT_AVAILABLE_BYTES} bytes are available." >&2
    exit 77
fi

TEMPORARY_DIRECTORY="$(mktemp -d '/tmp/polyasm-validate.XXXXXXXXXX')"
NO_GIT_DIRECTORY="${REPOSITORY_ROOT}/3rd/contrib/rust/src/bootstrap/no-git"
GIT_ATTEMPT_LOG="${TEMPORARY_DIRECTORY}/git-attempts.log"
if [ ! -x "${NO_GIT_DIRECTORY}/git" ]; then
    echo 'Error: the no-Git execution boundary is missing or not executable.' >&2
    exit 1
fi
: >"${GIT_ATTEMPT_LOG}"
chmod 600 "${GIT_ATTEMPT_LOG}"
export POLYASM_GIT_ATTEMPT_LOG="${GIT_ATTEMPT_LOG}"
export PATH="${NO_GIT_DIRECTORY}:${PATH}"
export CARGO_NET_GIT_FETCH_WITH_CLI=false
export CARGO_NET_OFFLINE=true
export CARGO_REGISTRIES_CRATES_IO_PROTOCOL=sparse
# The export above proves nothing: Cargo, not this script, resolves the value
# it will honour. Ask Cargo for the configuration it actually resolved.
CARGO_RESOLVED_OFFLINE="$(cargo -Zunstable-options config get net.offline \
    --format json-value 2>/dev/null || true)"
if [ "${CARGO_RESOLVED_OFFLINE}" != true ]; then
    echo "Error: Cargo validation must remain offline; Cargo resolved net.offline=${CARGO_RESOLVED_OFFLINE:-unset}." >&2
    exit 1
fi
if [ "$(command -v git)" != "${NO_GIT_DIRECTORY}/git" ]; then
    echo 'Error: failed to install the no-Git execution boundary.' >&2
    exit 1
fi
BENCHMARK_CPU="$(python3 - <<'PY'
import os

available = {cpu for cpu in os.sched_getaffinity(0) if cpu < 1024}
if not available:
    raise SystemExit("validation has no CPU in the 1024-CPU affinity ABI")
print(min(available))
PY
)"
Q6_DATA_DIRECTORY=''
Q6_PRODUCTION_SERVER_PID=''
Q6_PRODUCTION_TRACE=''
Q6_PRODUCTION_TRACES=()
Q6_PRODUCTION_WARMUP_TRACES=()
ORIGINAL_RUSTUP_OVERRIDE=''
PROTECTED_SOURCE_PATHS=()
PROTECTED_SOURCE_SNAPSHOT=''
PROTECTED_SOURCE_SNAPSHOT_READY=false
RUSTUP_OVERRIDE_CHANGED=false
S3_GATEWAY_PID=''
EPIPE_GUEST_PRODUCER_PID=''

function compare_protected_source() {
    local SOURCE="$1"
    local SNAPSHOT="$2"

    [ -e "${SOURCE}" ] && \
        [ -e "${SNAPSHOT}" ] && \
        diff --no-dereference -qr \
            --exclude .git \
            --exclude target \
            -- \
            "${SOURCE}" \
            "${SNAPSHOT}"
}

function copy_protected_source() {
    local SOURCE="$1"
    local SNAPSHOT="$2"

    if [ ! -d "${SOURCE}" ] || [ -L "${SOURCE}" ]; then
        cp -a --parents -- "${SOURCE}" "${SNAPSHOT}"
        return
    fi
    # Directories are recreated first so that a directory whose only children
    # are pruned still reaches the snapshot; every remaining entry, including a
    # symlink to a directory, is copied verbatim. Both passes are batched
    # because this closure holds hundreds of thousands of entries and a
    # per-entry process would dominate the whole validation run.
    find "${SOURCE}" \
        \( -type d \( -name .git -o -name target \) -prune \) \
        -o -type d -printf "${SNAPSHOT}/%p\\0" |
        xargs -0 -r -- mkdir -p --
    find "${SOURCE}" \
        \( -type d \( -name .git -o -name target \) -prune \) \
        -o \! -type d -print0 |
        xargs -0 -r -- cp -a --parents -t "${SNAPSHOT}" --
}

function remove_validation_directory() {
    local DIRECTORY="$1"

    if [ -z "${DIRECTORY}" ] || [ -L "${DIRECTORY}" ]; then
        echo 'Error: refusing to remove an unsafe validation directory.' >&2
        return 1
    fi
    case "${DIRECTORY}" in
        "${TEMPORARY_DIRECTORY}/"*) rm -rf -- "${DIRECTORY}" ;;
        *)
            echo "Error: refusing to remove validation path outside the temporary root: ${DIRECTORY}" >&2
            return 1
            ;;
    esac
}

function remove_q6_data_directory() {
    if [ -z "${Q6_DATA_DIRECTORY}" ]; then
        return 0
    fi
    case "${Q6_DATA_DIRECTORY}" in
        /dev/shm/polyasm-q6.* | /tmp/polyasm-q6.*)
            if [ -L "${Q6_DATA_DIRECTORY}" ]; then
                echo 'Error: refusing to remove a symlinked Q6 data path.' >&2
                return 1
            fi
            rm -rf -- "${Q6_DATA_DIRECTORY}"
            Q6_DATA_DIRECTORY=''
            ;;
        *)
            echo 'Error: refusing to remove an unsafe Q6 data path.' >&2
            return 1
            ;;
    esac
}

function audit_polyasm_execve_trace() {
    local LABEL="$1"
    local TRACE="$2"
    local EXECUTABLE="$3"
    local REQUIRED_KIND="${4-}"

    python3 - \
        "${LABEL}" \
        "${TRACE}" \
        "${EXECUTABLE}" \
        "${REQUIRED_KIND}" <<'PY'
from pathlib import Path
import re
import shutil
import sys


label = sys.argv[1]
trace = Path(sys.argv[2])
expected = Path(sys.argv[3]).resolve()
required_kind = sys.argv[4]
if not trace.is_file() or trace.stat().st_size == 0:
    raise SystemExit(f"{label}: missing execve process-closure trace")

invocations = []
for line in trace.read_text(encoding="utf-8", errors="replace").splitlines():
    match = re.search(r'execve\("([^"\\]*(?:\\.[^"\\]*)*)"', line)
    if match is None:
        continue
    executable = Path(bytes(match.group(1), "utf-8").decode("unicode_escape"))
    invocations.append((executable, line.rstrip()))

if not invocations:
    raise SystemExit(f"{label}: execve trace contains no process invocation")
runner_invocations = [
    line
    for executable, line in invocations
    if executable.resolve() == expected
]
if len(runner_invocations) != 1 or not runner_invocations[0].endswith("= 0"):
    raise SystemExit(
        f"{label}: execve trace must enter {expected} successfully once"
    )
if required_kind and f'"--kind", "{required_kind}"' not in runner_invocations[0]:
    raise SystemExit(
        f"{label}: execve trace did not run {expected} with "
        f"--kind {required_kind}"
    )
# Linux eBPF offload may invoke only the explicitly registered kernel helper
# boundary. Every other process, including an external Wasm runtime or Git,
# makes the production closure fail closed.
allowed_helpers = {
    Path(path).resolve()
    for name in ("bpftool", "rm", "sudo")
    if (path := shutil.which(name)) is not None
}
unexpected = []
for executable, line in invocations:
    if executable.resolve() == expected or executable.resolve() in allowed_helpers:
        continue
    unexpected.append(line)
if unexpected:
    raise SystemExit(
        f"{label}: unexpected process escaped the PolyASM closure:\n"
        + "\n".join(unexpected[:20])
    )
PY
}

function stop_s3_gateway() {
    local EXIT_STATUS=0
    local POLL

    if [ -z "${S3_GATEWAY_PID}" ]; then
        return 0
    fi
    if kill -0 "${S3_GATEWAY_PID}" 2>/dev/null; then
        kill -INT "${S3_GATEWAY_PID}" 2>/dev/null || true
        for ((POLL = 0; POLL < 200; POLL++)); do
            if ! kill -0 "${S3_GATEWAY_PID}" 2>/dev/null; then
                break
            fi
            python3 -c 'import time; time.sleep(0.05)'
        done
    fi
    if kill -0 "${S3_GATEWAY_PID}" 2>/dev/null; then
        kill -KILL "${S3_GATEWAY_PID}" 2>/dev/null || true
        EXIT_STATUS=124
    fi
    if wait "${S3_GATEWAY_PID}"; then
        :
    else
        local WAIT_STATUS=$?
        if [ "${EXIT_STATUS}" -eq 0 ]; then
            EXIT_STATUS="${WAIT_STATUS}"
        fi
    fi
    S3_GATEWAY_PID=''
    return "${EXIT_STATUS}"
}

function stop_q6_production_server() {
    local POLL

    if [ -z "${Q6_PRODUCTION_SERVER_PID}" ]; then
        return 0
    fi
    if kill -0 "${Q6_PRODUCTION_SERVER_PID}" 2>/dev/null; then
        kill -TERM "${Q6_PRODUCTION_SERVER_PID}" 2>/dev/null || true
        for ((POLL = 0; POLL < 200; POLL++)); do
            if ! kill -0 "${Q6_PRODUCTION_SERVER_PID}" 2>/dev/null; then
                break
            fi
            python3 -c 'import time; time.sleep(0.05)'
        done
    fi
    if kill -0 "${Q6_PRODUCTION_SERVER_PID}" 2>/dev/null; then
        kill -KILL "${Q6_PRODUCTION_SERVER_PID}" 2>/dev/null || true
    fi
    wait "${Q6_PRODUCTION_SERVER_PID}" 2>/dev/null || true
    Q6_PRODUCTION_SERVER_PID=''
}

function stop_epipe_guest_producer() {
    if [ -z "${EPIPE_GUEST_PRODUCER_PID}" ]; then
        return 0
    fi
    if kill -0 "${EPIPE_GUEST_PRODUCER_PID}" 2>/dev/null; then
        kill -TERM "${EPIPE_GUEST_PRODUCER_PID}" 2>/dev/null || true
    fi
    wait "${EPIPE_GUEST_PRODUCER_PID}" 2>/dev/null || true
    EPIPE_GUEST_PRODUCER_PID=''
}

function cleanup() {
    local EXIT_STATUS=$?
    local PROTECTED_STATUS=0

    trap - EXIT
    stop_epipe_guest_producer
    stop_q6_production_server
    stop_s3_gateway || true
    if [ -s "${GIT_ATTEMPT_LOG}" ]; then
        echo 'Error: validation attempted to execute Git:' >&2
        sed -n '1,80p' "${GIT_ATTEMPT_LOG}" >&2
        PROTECTED_STATUS=1
    fi
    if [ "${RUSTUP_OVERRIDE_CHANGED}" = true ]; then
        if [ -n "${ORIGINAL_RUSTUP_OVERRIDE}" ]; then
            rustup override set \
                --path "${REPOSITORY_ROOT}" \
                "${ORIGINAL_RUSTUP_OVERRIDE}" >/dev/null || true
        else
            rustup override unset \
                --path "${REPOSITORY_ROOT}" >/dev/null || true
        fi
        RUSTUP_OVERRIDE_CHANGED=false
    fi
    if [ "${PROTECTED_SOURCE_SNAPSHOT_READY}" != true ] || \
        [ -z "${PROTECTED_SOURCE_SNAPSHOT}" ] || \
        [ ! -d "${PROTECTED_SOURCE_SNAPSHOT}" ]; then
        echo 'Error: protected workload source snapshot is missing or incomplete.' >&2
        PROTECTED_STATUS=1
    else
        for PROTECTED_SOURCE_PATH in "${PROTECTED_SOURCE_PATHS[@]}"; do
            if ! compare_protected_source \
                "${PROTECTED_SOURCE_PATH}" \
                "${PROTECTED_SOURCE_SNAPSHOT}/${PROTECTED_SOURCE_PATH}"; then
                echo "Error: validation modified protected workload source: ${PROTECTED_SOURCE_PATH}" >&2
                PROTECTED_STATUS=1
            fi
        done
    fi
    remove_q6_data_directory || PROTECTED_STATUS=1
    for Q6_PRODUCTION_TRACE in \
        "${Q6_PRODUCTION_TRACES[@]}" \
        "${Q6_PRODUCTION_WARMUP_TRACES[@]}"; do
        if [ -z "${Q6_PRODUCTION_TRACE}" ]; then
            continue
        fi
        case "${Q6_PRODUCTION_TRACE}" in
            /tmp/indis26-trace/timed-polyasm-production-*.json | \
            /tmp/indis26-trace/warmup-polyasm-production-*.json)
                rm -f -- "${Q6_PRODUCTION_TRACE}"
                ;;
            *)
                echo 'Error: refusing to remove an unsafe Q6 trace path.' >&2
                PROTECTED_STATUS=1
                ;;
        esac
    done
    case "${TEMPORARY_DIRECTORY}" in
        /tmp/polyasm-validate.*) rm -rf -- "${TEMPORARY_DIRECTORY}" ;;
        *) echo 'Error: refusing to remove an unsafe temporary path.' >&2 ;;
    esac
    if [ "${EXIT_STATUS}" -eq 0 ] && [ "${PROTECTED_STATUS}" -ne 0 ]; then
        EXIT_STATUS="${PROTECTED_STATUS}"
    fi
    exit "${EXIT_STATUS}"
}
trap cleanup EXIT

# These are the immutable specifications plus the registered guest and
# workload sources used for direct Wasmtime/PolyASM comparisons. Validation
# may read, build, and execute them, but it may never rewrite them. A direct
# tree comparison avoids a second source-of-truth manifest.
PROTECTED_SOURCE_SNAPSHOT="${TEMPORARY_DIRECTORY}/protected-source"
PROTECTED_SOURCE_PATHS=(
    3rd/contrib/openark
    3rd/contrib/pprof
    3rd/contrib/ring
    3rd/contrib/rust-bio
    3rd/contrib/rust/.cargo/config.toml
    3rd/contrib/rust/compiler/rustc_codegen_cranelift
    3rd/contrib/rust/src/bootstrap/bootstrap.py
    3rd/contrib/rust/src/bootstrap/no-git
    3rd/contrib/rust/src/bootstrap/src
    3rd/contrib/rust/src/build_helper/src
    3rd/contrib/rust/x.py
    3rd/contrib/string-combiner
    Justfile
    LANG.md
    PROMPTS.md
    contrib/cxl-experiments
    contrib/demo-cxl-guest-runner
    contrib/demo-epipe-guest
    contrib/indis26-lakehouse-q6/Containerfile.tpchgen
    contrib/indis26-lakehouse-q6/guest
    contrib/polyasm-runtime
    crates/dynstat
    crates/hello-world-runner
    crates/wasm-direct
    hack/benchmark.sh
    hack/indis26-lakehouse-q6/deployment/generate-lineitem.sh
    scenarios/log-filter-http-server
    scenarios/log-filter-pipe
    services/s3
)
PROTECTED_SOURCE_CLOSURE="${TEMPORARY_DIRECTORY}/protected-source-closure"
python3 - \
    "${REPOSITORY_ROOT}" \
    "${PROTECTED_SOURCE_PATHS[@]}" \
    >"${PROTECTED_SOURCE_CLOSURE}" <<'PY'
from pathlib import Path
import sys
import tomllib


repository = Path(sys.argv[1]).resolve()
initial = [Path(path) for path in sys.argv[2:]]
required_execution_roots = (
    Path("contrib/polyasm-runtime"),
    Path("crates/hello-world-runner"),
    Path("crates/wasm-direct"),
)
if any(initial.count(root) != 1 for root in required_execution_roots):
    raise SystemExit("protected execution-root inventory changed")
documents = {}
protected = set()
queued = []


def relative(path):
    resolved = path.resolve()
    try:
        return resolved.relative_to(repository)
    except ValueError as error:
        raise SystemExit(
            f"protected dependency escapes the repository: {resolved}"
        ) from error


def document(manifest):
    manifest = manifest.resolve()
    if manifest not in documents:
        try:
            documents[manifest] = tomllib.loads(
                manifest.read_text(encoding="utf-8")
            )
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise SystemExit(f"cannot read protected manifest {manifest}: {error}")
    return documents[manifest]


def add_file(path):
    path = path.resolve()
    relative(path)
    if path.exists():
        protected.add(path)


def add_package(path):
    package = path.resolve()
    if package.is_file() and package.name == "Cargo.toml":
        package = package.parent
    manifest = package / "Cargo.toml"
    relative(package)
    if package == repository:
        raise SystemExit("a protected local dependency resolved to the repository root")
    if not manifest.is_file():
        raise SystemExit(f"protected local dependency has no manifest: {package}")
    protected.add(package)
    if manifest.resolve() not in queued:
        queued.append(manifest.resolve())


def workspace(manifest):
    directory = manifest.parent
    while True:
        candidate = directory / "Cargo.toml"
        if candidate.is_file() and "workspace" in document(candidate):
            return candidate.resolve(), document(candidate)
        if directory == repository:
            break
        if repository not in directory.parents:
            break
        directory = directory.parent
    raise SystemExit(f"cannot locate workspace for protected manifest: {manifest}")


def dependency_tables(data):
    for name in ("dependencies", "dev-dependencies", "build-dependencies"):
        table = data.get(name, {})
        if isinstance(table, dict):
            yield table
    targets = data.get("target", {})
    if isinstance(targets, dict):
        for target in targets.values():
            if not isinstance(target, dict):
                continue
            for name in (
                "dependencies",
                "dev-dependencies",
                "build-dependencies",
            ):
                table = target.get(name, {})
                if isinstance(table, dict):
                    yield table


def path_specifications(data):
    for table in dependency_tables(data):
        for name, specification in table.items():
            yield name, specification


def local_patch(data, name):
    patches = data.get("patch", {})
    if isinstance(patches, dict):
        for table in patches.values():
            if isinstance(table, dict):
                specification = table.get(name)
                if isinstance(specification, dict) and "path" in specification:
                    return specification
    return None


for item in initial:
    path = (repository / item).resolve()
    relative(path)
    if path.is_dir():
        manifests = sorted(
            candidate
            for candidate in path.rglob("Cargo.toml")
            if "target" not in candidate.relative_to(path).parts
        )
        queued.extend(candidate.resolve() for candidate in manifests)
    elif path.name == "Cargo.toml":
        queued.append(path)

position = 0
while position < len(queued):
    manifest = queued[position]
    position += 1
    data = document(manifest)
    workspace_manifest, workspace_data = workspace(manifest)
    add_file(workspace_manifest)
    add_file(workspace_manifest.parent / "Cargo.lock")

    workspace_dependencies = workspace_data.get("workspace", {}).get(
        "dependencies", {}
    )
    for name, specification in path_specifications(data):
        origin = manifest.parent
        optional = (
            isinstance(specification, dict)
            and specification.get("optional") is True
        )
        if (
            isinstance(specification, dict)
            and specification.get("workspace") is True
        ):
            workspace_specification = workspace_dependencies.get(name)
            specification = workspace_specification
            origin = workspace_manifest.parent
        if isinstance(specification, dict) and "path" in specification:
            add_package(origin / specification["path"])
            continue
        package = (
            specification.get("package", name)
            if isinstance(specification, dict)
            else name
        )
        patch = local_patch(workspace_data, package)
        if patch is not None:
            add_package(workspace_manifest.parent / patch["path"])
            continue
        # Optional registry/git dependencies are not repository source. Local
        # path and workspace-local dependencies were already protected above,
        # regardless of whether their feature is currently enabled.
        if optional:
            continue

pulley32_transitive_source = Path(
    "3rd/contrib/wasmtime/cranelift/codegen/src/isa/pulley_shared/inst.isle"
)
pulley32_transitive_owner = Path("3rd/contrib/wasmtime/cranelift/codegen")
pulley32_immutable_sources = (
    Path(
        "3rd/contrib/rust/vendor/cranelift-codegen-0.134.0/"
        "src/isa/pulley_shared/inst.isle"
    ),
    pulley32_transitive_source,
    Path("3rd/wasmtime/cranelift/codegen/src/isa/pulley_shared/inst.isle"),
    Path(
        "3rd/contrib/rust/vendor/cranelift-codegen-0.134.0/"
        ".cargo-checksum.json"
    ),
    Path(
        "3rd/contrib/wasmtime/cranelift/filetests/filetests/isa/"
        "pulley32/load.clif"
    ),
    Path(
        "3rd/contrib/wasmtime/cranelift/filetests/filetests/isa/"
        "pulley32/store.clif"
    ),
    Path(
        "3rd/wasmtime/cranelift/filetests/filetests/isa/pulley32/load.clif"
    ),
    Path(
        "3rd/wasmtime/cranelift/filetests/filetests/isa/pulley32/store.clif"
    ),
    Path("3rd/contrib/wasmtime/tests/disas/pulley/pulley32_memory32.wat"),
    Path("3rd/wasmtime/tests/disas/pulley/pulley32_memory32.wat"),
    Path("3rd/contrib/wasmtime/cranelift/Cargo.toml"),
    Path("3rd/contrib/wasmtime/cranelift/src/clif-util.rs"),
    Path("3rd/contrib/wasmtime/cranelift/filetests/Cargo.toml"),
    Path("3rd/contrib/wasmtime/cranelift/filetests/src/lib.rs"),
    Path("3rd/contrib/wasmtime/tests/disas.rs"),
)
if (
    len(pulley32_immutable_sources) != 15
    or len(set(pulley32_immutable_sources)) != 15
):
    raise SystemExit("Pulley32 immutable source inventory changed")
for source in pulley32_immutable_sources:
    candidate = repository / source
    if (
        candidate.is_symlink()
        or not candidate.is_file()
        or candidate.stat().st_nlink != 1
    ):
        raise SystemExit(
            f"Pulley32 authority is not one regular single-link file: {source}"
        )
    if source != pulley32_transitive_source:
        add_file(candidate)

authorities = initial + sorted(relative(path) for path in protected)
for source in pulley32_immutable_sources:
    expected_owner = (
        pulley32_transitive_owner
        if source == pulley32_transitive_source
        else source
    )
    owners = [
        authority
        for authority in authorities
        if authority == source or authority in source.parents
    ]
    if owners != [expected_owner]:
        raise SystemExit(
            f"Pulley32 immutable authority is not exact-once: "
            f"{source}: {owners!r}"
        )

pulley32_mirror_pairs = (
    (
        pulley32_transitive_source,
        Path("3rd/wasmtime/cranelift/codegen/src/isa/pulley_shared/inst.isle"),
    ),
    (
        Path(
            "3rd/contrib/wasmtime/cranelift/filetests/filetests/isa/"
            "pulley32/load.clif"
        ),
        Path(
            "3rd/wasmtime/cranelift/filetests/filetests/isa/pulley32/load.clif"
        ),
    ),
    (
        Path(
            "3rd/contrib/wasmtime/cranelift/filetests/filetests/isa/"
            "pulley32/store.clif"
        ),
        Path(
            "3rd/wasmtime/cranelift/filetests/filetests/isa/pulley32/store.clif"
        ),
    ),
    (
        Path("3rd/contrib/wasmtime/tests/disas/pulley/pulley32_memory32.wat"),
        Path("3rd/wasmtime/tests/disas/pulley/pulley32_memory32.wat"),
    ),
)
if len(pulley32_mirror_pairs) != 4:
    raise SystemExit("Pulley32 mirror inventory changed")
for source, mirror in pulley32_mirror_pairs:
    if (repository / source).read_bytes() != (repository / mirror).read_bytes():
        raise SystemExit(f"Pulley32 source mirror drifted: {source}: {mirror}")

for path in sorted(protected):
    print(relative(path).as_posix())
PY
if ! rg -qx 'crates/wasm-direct-http-bindgen' \
    "${PROTECTED_SOURCE_CLOSURE}"; then
    echo 'Error: protected closure omitted an optional workspace-local dependency.' >&2
    exit 1
fi
while IFS= read -r PROTECTED_SOURCE_PATH; do
    if [ -n "${PROTECTED_SOURCE_PATH}" ]; then
        PROTECTED_SOURCE_PATHS+=("${PROTECTED_SOURCE_PATH}")
    fi
done <"${PROTECTED_SOURCE_CLOSURE}"
mkdir -p "${PROTECTED_SOURCE_SNAPSHOT}"
for PROTECTED_SOURCE_PATH in "${PROTECTED_SOURCE_PATHS[@]}"; do
    if [ ! -e "${PROTECTED_SOURCE_PATH}" ]; then
        echo "Error: protected workload source is missing: ${PROTECTED_SOURCE_PATH}" >&2
        exit 1
    fi
    copy_protected_source \
        "${PROTECTED_SOURCE_PATH}" \
        "${PROTECTED_SOURCE_SNAPSHOT}"
done
PROTECTED_SOURCE_SNAPSHOT_READY=true

# Cargo's internal Git transport does not execute the `git` program, so the
# PATH boundary alone cannot detect a Git dependency. Reject every active Git
# source in the workspaces and lockfiles exercised by this validator.
python3 - "${REPOSITORY_ROOT}" <<'PY'
from pathlib import Path
import json
import sys
import tomllib


repository = Path(sys.argv[1]).resolve()
manifest_roots = (
    "Cargo.toml",
    "contrib",
    "crates",
    "ebpf",
    "models",
    "scenarios",
    "services",
    "3rd/contrib/openark",
    "3rd/contrib/pprof",
    "3rd/contrib/ring",
    "3rd/contrib/rust-bio",
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift",
    "3rd/contrib/string-combiner",
)
manifests = set()
for name in manifest_roots:
    path = repository / name
    if path.is_file():
        manifests.add(path)
    elif path.is_dir():
        manifests.update(
            manifest
            for manifest in path.rglob("Cargo.toml")
            if "target" not in manifest.relative_to(path).parts
        )
manifests.update(
    repository / name
    for name in (
        "3rd/contrib/rust/Cargo.toml",
        "3rd/contrib/rust/library/Cargo.toml",
        "3rd/contrib/rust/library/compiler-builtins/Cargo.toml",
        "3rd/contrib/rust/src/bootstrap/Cargo.toml",
        "3rd/contrib/rust/src/tools/cargo/Cargo.toml",
    )
)


def reject_git(value, location):
    if isinstance(value, dict):
        if "git" in value:
            raise SystemExit(f"active Git dependency is forbidden: {location}")
        for key, nested in value.items():
            reject_git(nested, f"{location}.{key}")
    elif isinstance(value, list):
        for index, nested in enumerate(value):
            reject_git(nested, f"{location}[{index}]")


for manifest in sorted(manifests):
    reject_git(
        tomllib.loads(manifest.read_text(encoding="utf-8")),
        manifest.relative_to(repository).as_posix(),
    )

configurations = (
    repository / ".cargo/config.toml",
    repository / "3rd/contrib/rust/.cargo/config.toml",
    repository / "3rd/contrib/rust/library/.cargo/config.toml",
    repository / "3rd/contrib/rust/src/tools/cargo/.cargo/config.toml",
    Path.home() / ".cargo/config",
    Path.home() / ".cargo/config.toml",
)
for configuration in configurations:
    if not configuration.is_file():
        continue
    data = tomllib.loads(configuration.read_text(encoding="utf-8"))
    reject_git(data, configuration.as_posix())
    sources = data.get("source", {})
    if isinstance(sources, dict):
        for source in sources:
            if isinstance(source, str) and source.startswith("git+"):
                raise SystemExit(
                    f"active Git Cargo source is forbidden: "
                    f"{configuration}: {source}"
                )

locks = (
    repository / "Cargo.lock",
    repository / "contrib/indis26-lakehouse-q6/Cargo.lock",
    repository / "3rd/contrib/rust/Cargo.lock",
    repository / "3rd/contrib/rust/compiler/rustc_codegen_cranelift/Cargo.lock",
    repository / "3rd/contrib/rust/compiler/rustc_codegen_cranelift/build_system/Cargo.lock",
    repository / "3rd/contrib/rust/library/Cargo.lock",
    repository / "3rd/contrib/rust/src/bootstrap/Cargo.lock",
    repository / "3rd/contrib/rust/src/tools/cargo/Cargo.lock",
)
for lock in locks:
    document = tomllib.loads(lock.read_text(encoding="utf-8"))
    for package in document.get("package", []):
        source = package.get("source", "")
        if source.startswith("git+"):
            raise SystemExit(
                f"Git lock source is forbidden: "
                f"{lock.relative_to(repository)}: {package.get('name')}"
            )

# Reject direct process construction in the bootstrap implementation as well
# as Cargo-level Git sources. All retained helpers fail before constructing an
# operating-system command, and PATH remains a runtime backstop for children.
import re

command_patterns = (
    re.compile(
        r'(?:Command::new|BootstrapCommand::new|\.command)\s*\('
        r'\s*["\']git["\']'
    ),
    re.compile(
        r'subprocess\.(?:run|Popen|check_output|check_call)\('
        r'[^\n]*["\']git["\']'
    ),
    re.compile(r'os\.exec[a-z]*\s*\(\s*["\']git["\']'),
)
vendored_build_scripts = (
    repository / "3rd/contrib/rust/vendor/cranelift-codegen-0.134.0/build.rs",
    repository / "3rd/contrib/wasmtime/build.rs",
    repository / "3rd/contrib/wasmtime/cranelift/codegen/build.rs",
    repository / "3rd/contrib/wasmtime/crates/cache/build.rs",
)
libssh2_build_script = (
    repository / "3rd/contrib/rust/vendor/libssh2-sys-0.3.2/build.rs"
)
sources = [
    repository / "3rd/contrib/rust/x.py",
    *vendored_build_scripts,
    libssh2_build_script,
]
for source_root in (
    repository / "3rd/contrib/rust/src/bootstrap",
    repository / "3rd/contrib/rust/src/build_helper/src",
):
    sources.extend(source_root.rglob("*"))
for source in sources:
    if not source.is_file() or source.suffix not in ("", ".py", ".rs", ".sh"):
        continue
    text = source.read_text(encoding="utf-8", errors="replace")
    if any(pattern.search(text) for pattern in command_patterns):
        raise SystemExit(
            "direct Git process construction is forbidden: "
            f"{source.relative_to(repository)}"
        )

# The path-vendored Wasmtime and Cranelift build scripts execute in production
# Cargo closures. They must derive embedded version strings from Cargo package
# metadata without probing a repository or constructing a child command. This
# source-level regression complements the PATH trap, which cannot prove that a
# dormant rev-parse branch is absent.
for source in vendored_build_scripts:
    text = source.read_text(encoding="utf-8", errors="replace")
    if text.count("CARGO_PKG_VERSION") != 1:
        raise SystemExit(
            "vendored build script must use exactly one Cargo package version: "
            f"{source.relative_to(repository)}"
        )
    forbidden = (
        re.search(r"\brev[-_]parse\b", text, flags=re.IGNORECASE),
        re.search(r"(?:std::)?process::Command", text),
        re.search(r"\bCommand::new\s*\(", text),
        re.search(r"[\"']git[\"']", text, flags=re.IGNORECASE),
    )
    if any(forbidden):
        raise SystemExit(
            "vendored build script may not construct a repository probe: "
            f"{source.relative_to(repository)}"
        )

libssh2_source = libssh2_build_script.read_text(encoding="utf-8")
for fragment in (
    'Path::new("libssh2/include/libssh2.h").is_file()',
    'Path::new("libssh2/src/libssh2_config_cmake.h.in").is_file()',
    'panic!("the vendored libssh2 source is incomplete")',
):
    if libssh2_source.count(fragment) != 1:
        raise SystemExit(
            "vendored libssh2 completeness boundary changed: " + fragment
        )
if re.search(r"\bsubmodule\b|[\"']git[\"']|process::Command", libssh2_source):
    raise SystemExit("vendored libssh2 build script may not probe a repository")

import hashlib
import json


def unique_checksum_object(pairs):
    document = {}
    for key, value in pairs:
        if key in document:
            raise SystemExit(f"vendored checksum repeats JSON key {key!r}")
        document[key] = value
    return document


for source in (*vendored_build_scripts, libssh2_build_script):
    checksum = source.parent / ".cargo-checksum.json"
    if not checksum.is_file():
        continue
    document = json.loads(
        checksum.read_text(encoding="utf-8"),
        object_pairs_hook=unique_checksum_object,
    )
    if (
        set(document) != {"$comment", "files", "package"}
        or not isinstance(document["$comment"], str)
        or not isinstance(document["files"], dict)
        or not isinstance(document["package"], str)
    ):
        raise SystemExit(
            "vendored checksum has a noncanonical JSON schema: "
            f"{checksum.relative_to(repository)}"
        )
    recorded = document["files"][source.name]
    actual = hashlib.sha256(source.read_bytes()).hexdigest()
    if recorded != actual:
        raise SystemExit(
            "intentional vendored build-script patch has a stale checksum: "
            f"{source.relative_to(repository)}"
        )

pulley32_vendor_source = (
    repository
    / "3rd/contrib/rust/vendor/cranelift-codegen-0.134.0/"
    "src/isa/pulley_shared/inst.isle"
)
pulley32_vendor_root = pulley32_vendor_source.parents[3]
pulley32_vendor_checksum = json.loads(
    (pulley32_vendor_root / ".cargo-checksum.json").read_text(
        encoding="utf-8"
    ),
    object_pairs_hook=unique_checksum_object,
)
pulley32_vendor_key = pulley32_vendor_source.relative_to(
    pulley32_vendor_root
).as_posix()
if pulley32_vendor_checksum["files"].get(pulley32_vendor_key) != hashlib.sha256(
    pulley32_vendor_source.read_bytes()
).hexdigest():
    raise SystemExit(
        "intentional vendored Pulley32 ISLE patch has a stale checksum"
    )

no_git_fragments = {
    "3rd/contrib/rust/x.py": (
        'os.environ["PATH"] = no_git_dir + os.pathsep + os.environ.get("PATH", "")',
        'os.environ["CFG_OMIT_GIT_HASH"] = "1"',
    ),
    "3rd/contrib/rust/src/bootstrap/bootstrap.py": (
        'def get_latest_commit(self):',
        'return "<commit>"',
    ),
    "3rd/contrib/rust/src/bootstrap/src/core/config/config.rs": (
        "let default_src_dir = {",
        "compute_src_directory(flags_src, &exec_ctx)",
        "default_src_dir.clone()",
        "fn compute_src_directory(",
        "src_dir\n}",
    ),
    "3rd/contrib/rust/src/bootstrap/src/utils/helpers.rs": (
        "pub fn git(source_dir: Option<&Path>) -> BootstrapCommand {",
        'panic!("Git execution is disabled by the PolyASM source policy")',
    ),
    "3rd/contrib/rust/src/bootstrap/src/utils/build_stamp.rs": (
        "#[cfg(not(test))]\n    let (diff, status) = {",
        "let diff = helpers::git(Some(dir))",
        "let status = helpers::git(Some(dir))",
        "#[cfg(test)]\n    let (diff, status) = {",
        "(String::new(), String::new())",
        "hasher.update(additional_input);",
    ),
    "3rd/contrib/rust/src/bootstrap/src/core/build_steps/setup/tests.rs": (
        "fn may_update_hashes(value: Option<&str>) -> bool {",
        'value == Some("always")',
        'if may_update_hashes(option_env!("INSTA_UPDATE")) {',
    ),
    "3rd/contrib/rust/src/bootstrap/no-git/git": (
        '${POLYASM_GIT_ATTEMPT_LOG:-}',
        '>>"${POLYASM_GIT_ATTEMPT_LOG}"',
        "exit 86",
    ),
}
for source_name, fragments in no_git_fragments.items():
    source = (repository / source_name).read_text(encoding="utf-8")
    for fragment in fragments:
        if source.count(fragment) != 1:
            raise SystemExit(f"no-Git bootstrap boundary changed: {source_name}: {fragment}")

stale_git_test = repository / "3rd/contrib/rust/src/bootstrap/src/utils/tests/git.rs"
if stale_git_test.exists():
    raise SystemExit("Git-backed bootstrap test helper must not exist")
for source_name in (
    "3rd/contrib/rust/src/bootstrap/src/core/builder/tests.rs",
    "3rd/contrib/rust/src/bootstrap/src/core/config/tests.rs",
    "3rd/contrib/rust/src/bootstrap/src/utils/tests/mod.rs",
):
    source = (repository / source_name).read_text(encoding="utf-8")
    for stale in ("utils::tests::git", "git_test", "GitCtx"):
        if stale in source:
            raise SystemExit(f"Git-backed bootstrap test remains: {source_name}: {stale}")
build_helper_tests = (
    repository / "3rd/contrib/rust/src/build_helper/src/git.rs"
).read_text(encoding="utf-8")
for test in (
    "freshness_is_unavailable_without_repository_inspection",
    "change_queries_fail_closed_without_repository_inspection",
):
    if build_helper_tests.count(test) != 1:
        raise SystemExit(f"no-Git build-helper regression test changed: {test}")

pins = {
    "3rd/contrib/openark/UPSTREAM.md": "57665139cc7fec9799bc8ffa08b805fc400e2074",
    "3rd/contrib/pprof/UPSTREAM.md": "307bc7b143bff9405e394dfa079f15bdee582cbb",
    "3rd/contrib/ring/UPSTREAM.md": "12e0ad13042c325222f91ae34ad5661914370021",
    "3rd/contrib/rust-bio/UPSTREAM.md": "8c6e4b44af1e3c42110616daf569c8129d316ee5",
    "3rd/contrib/string-combiner/UPSTREAM.md": "b0252f55a42412dcf0a72e5ee5a67f9e94dbacdc",
}
for name, commit in pins.items():
    provenance = (repository / name).read_text(encoding="utf-8")
    if provenance.count(commit) != 1:
        raise SystemExit(f"vendored source pin changed: {name}")
for vendor in (
    "3rd/contrib/openark",
    "3rd/contrib/pprof",
    "3rd/contrib/ring",
    "3rd/contrib/rust-bio",
    "3rd/contrib/string-combiner",
):
    if any(path.name == ".git" for path in (repository / vendor).rglob(".git")):
        raise SystemExit(f"vendored source contains repository metadata: {vendor}")

combiner = tomllib.loads(
    (repository / "3rd/contrib/string-combiner/Cargo.toml").read_text(encoding="utf-8")
)
bio = combiner.get("dependencies", {}).get("bio", {})
if bio.get("path") != "../rust-bio" or "git" in bio:
    raise SystemExit("string-combiner must use the pinned rust-bio path vendor")
rust_bio_fuzz = tomllib.loads(
    (repository / "3rd/contrib/rust-bio/fuzz/Cargo.toml").read_text(encoding="utf-8")
)
rust_bio_libfuzzer = rust_bio_fuzz.get("dependencies", {}).get("libfuzzer-sys")
if isinstance(rust_bio_libfuzzer, dict):
    rust_bio_libfuzzer = (
        rust_bio_libfuzzer.get("version")
        if set(rust_bio_libfuzzer) == {"version"}
        else None
    )
if rust_bio_libfuzzer != "=0.4.12":
    raise SystemExit("rust-bio fuzzing must use the exact registry libfuzzer-sys release")
rust_bio_provenance = (repository / "3rd/contrib/rust-bio/UPSTREAM.md").read_text(
    encoding="utf-8"
)
if rust_bio_provenance.count(
    "f12a681b7dd8ce12bff52488013ba614b869148d54dd79836ab85aafdd53f08d"
) != 1:
    raise SystemExit("rust-bio registry-only fuzz dependency provenance changed")

# The local sparse registry index is the validation authority for the newest
# non-yanked LALRPOP release. The exact registry checksum is then tied to both
# the workspace declaration and Cargo.lock without contacting a repository.
lalrpop_version = "0.23.1"
lalrpop_checksums = {
    "lalrpop": "98a80a963123205c7157323c99611bc4abb65dcbd62ef46dc4bac74a3941bc75",
    "lalrpop-util": "884f3e747ed2dcee867cda1b0c31a048f9e20de2d916a248949319921a2e666e",
}


def unique_registry_object(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise SystemExit(f"local crates.io index record repeats JSON key {key!r}")
        record[key] = value
    return record


def registry_records(name):
    paths = set()
    index_root = Path.home() / ".cargo/registry/index"
    if index_root.is_dir():
        paths.update(index_root.glob(f"*/.cache/la/lr/{name}"))
        paths.update(index_root.glob(f"*/la/lr/{name}"))
    records = []
    for path in sorted(paths):
        raw = path.read_bytes().replace(b"\n", b"\0")
        for entry in raw.split(b"\0"):
            entry = entry.strip()
            if not entry.startswith(b"{"):
                continue
            try:
                record = json.loads(entry, object_pairs_hook=unique_registry_object)
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if record.get("name") == name:
                records.append(record)
    if not records:
        raise SystemExit(f"local crates.io index record is missing: {name}")
    return records


def stable_version(version):
    fields = version.split(".")
    if len(fields) != 3 or not all(field.isdigit() for field in fields):
        return None
    return tuple(int(field) for field in fields)


for name, checksum in lalrpop_checksums.items():
    records = registry_records(name)
    releases = [
        (stable_version(record.get("vers", "")), record)
        for record in records
        if not record.get("yanked", False)
        and stable_version(record.get("vers", "")) is not None
    ]
    if not releases:
        raise SystemExit(f"local crates.io index has no stable release: {name}")
    _, latest = max(releases, key=lambda item: item[0])
    if latest.get("vers") != lalrpop_version or latest.get("cksum") != checksum:
        raise SystemExit(
            f"pinned {name} is not the newest trusted local index release: "
            f"{latest.get('vers')} {latest.get('cksum')}"
        )

workspace = tomllib.loads((repository / "Cargo.toml").read_text(encoding="utf-8"))
workspace_dependencies = workspace.get("workspace", {}).get("dependencies", {})
lalrpop_requirement = "=0.23"
root_lock = tomllib.loads((repository / "Cargo.lock").read_text(encoding="utf-8"))
for name, checksum in lalrpop_checksums.items():
    specification = workspace_dependencies.get(name, {})
    if specification != {
        "version": lalrpop_requirement,
        "default-features": False,
    }:
        raise SystemExit(
            f"workspace {name} must pin {lalrpop_requirement} without features"
        )
    locked = [
        package
        for package in root_lock.get("package", [])
        if package.get("name") == name
    ]
    if len(locked) != 1 or locked[0].get("vers", locked[0].get("version")) != (
        lalrpop_version
    ) or locked[0].get("checksum") != checksum:
        raise SystemExit(f"Cargo.lock does not resolve {name} to {lalrpop_version}")

expected_patches = (
    "aho-corasick",
    "aws-sign-v4",
    "cranelift-codegen",
    "cranelift-frontend",
    "getrandom",
    "httparse",
    "memchr",
    "num-traits",
    "portable-atomic",
    "pprof",
    "regex-automata",
    "regex-syntax",
    "ring",
    "wamr-rust-sdk",
    "wasmtime",
    "zerocopy",
    "zerocopy-derive",
    "zmij",
)
patches = workspace.get("patch", {}).get("crates-io", {})
if tuple(patches) != expected_patches:
    raise SystemExit(
        "root crates.io path patches must remain complete and alphabetically ordered"
    )
for name, specification in patches.items():
    if set(specification) != {"path"}:
        raise SystemExit(f"root patch must remain path-only: {name}")

getrandom = repository / "3rd/contrib/getrandom/src"
getrandom_sources = {
    "lib": getrandom / "lib.rs",
    "owner": getrandom / "utils.rs",
    "bool_child": getrandom / "utils/lazy_bool.rs",
    "errno_child": getrandom / "utils/get_errno.rs",
    "fill_child": getrandom / "utils/sys_fill_exact.rs",
    "ptr_child": getrandom / "utils/lazy_ptr.rs",
    "sanitizer_child": getrandom / "utils/sanitizer.rs",
    "efi_rng": getrandom / "backends/efi_rng.rs",
    "getentropy": getrandom / "backends/getentropy.rs",
    "getrandom": getrandom / "backends/getrandom.rs",
    "linux_android": getrandom / "backends/linux_android_with_fallback.rs",
    "linux_raw": getrandom / "backends/linux_raw.rs",
    "netbsd": getrandom / "backends/netbsd.rs",
    "rdrand": getrandom / "backends/rdrand.rs",
    "rndr": getrandom / "backends/rndr.rs",
    "use_file": getrandom / "backends/use_file.rs",
}
if any(path.is_symlink() or not path.is_file() for path in getrandom_sources.values()):
    raise SystemExit("getrandom lazy module closure is not regular")
texts = {
    name: path.read_text(encoding="utf-8")
    for name, path in getrandom_sources.items()
}
if texts["lib"].count("mod utils;\n") != 1 or texts["owner"] != (
    "#[cfg(any(\n"
    "    getrandom_backend = \"linux_getrandom\",\n"
    "    target_os = \"aix\",\n"
    "    target_os = \"android\",\n"
    "    target_os = \"cygwin\",\n"
    "    target_os = \"dragonfly\",\n"
    "    target_os = \"emscripten\",\n"
    "    target_os = \"freebsd\",\n"
    "    target_os = \"haiku\",\n"
    "    all(target_os = \"horizon\", target_arch = \"arm\"),\n"
    "    target_os = \"hurd\",\n"
    "    target_os = \"illumos\",\n"
    "    target_os = \"linux\",\n"
    "    target_os = \"macos\",\n"
    "    target_os = \"netbsd\",\n"
    "    target_os = \"nto\",\n"
    "    target_os = \"openbsd\",\n"
    "    target_os = \"redox\",\n"
    "    target_os = \"vita\",\n"
    "))]\n"
    "pub(crate) mod get_errno;\n\n"
    "pub(crate) mod lazy_bool;\n\n"
    "#[cfg(any(\n"
    "    getrandom_backend = \"efi_rng\",\n"
    "    target_os = \"android\",\n"
    "    target_os = \"linux\",\n"
    "    target_os = \"netbsd\",\n"
    "))]\n"
    "pub(crate) mod lazy_ptr;\n\n"
    "#[cfg(any(\n"
    "    getrandom_backend = \"linux_getrandom\",\n"
    "    getrandom_backend = \"linux_raw\",\n"
    "    target_os = \"aix\",\n"
    "    target_os = \"android\",\n"
    "    target_os = \"cygwin\",\n"
    "    target_os = \"dragonfly\",\n"
    "    target_os = \"freebsd\",\n"
    "    target_os = \"haiku\",\n"
    "    all(target_os = \"horizon\", target_arch = \"arm\"),\n"
    "    target_os = \"hurd\",\n"
    "    target_os = \"illumos\",\n"
    "    target_os = \"linux\",\n"
    "    target_os = \"netbsd\",\n"
    "    target_os = \"nto\",\n"
    "    target_os = \"redox\",\n"
    "))]\n"
    "pub(crate) mod sanitizer;\n\n"
    "#[cfg(any(\n"
    "    getrandom_backend = \"linux_getrandom\",\n"
    "    target_os = \"aix\",\n"
    "    target_os = \"android\",\n"
    "    target_os = \"cygwin\",\n"
    "    target_os = \"dragonfly\",\n"
    "    target_os = \"freebsd\",\n"
    "    target_os = \"haiku\",\n"
    "    all(target_os = \"horizon\", target_arch = \"arm\"),\n"
    "    target_os = \"hurd\",\n"
    "    target_os = \"illumos\",\n"
    "    target_os = \"linux\",\n"
    "    target_os = \"netbsd\",\n"
    "    target_os = \"nto\",\n"
    "    target_os = \"redox\",\n"
    "))]\n"
    "pub(crate) mod sys_fill_exact;\n"
):
    raise SystemExit("getrandom shared modules lost their natural owner or target cfg")
for backend in ("rdrand", "rndr"):
    if "#[path" in texts[backend] or texts[backend].count(
        "use crate::utils::lazy_bool::LazyBool;\n"
    ) != 1:
        raise SystemExit(f"getrandom {backend} retained a reverse source include")
for backend in ("efi_rng", "linux_android", "netbsd"):
    if (
        '#[path = "../utils/lazy_ptr.rs"]' in texts[backend]
        or "mod lazy;" in texts[backend]
        or texts[backend].count("lazy_ptr::LazyPtr") != 1
        or "lazy::LazyPtr" in texts[backend]
    ):
        raise SystemExit(f"getrandom {backend} retained a lazy-pointer reverse include")
for backend in ("getrandom", "use_file", "netbsd"):
    if (
        '#[path = "../utils/sys_fill_exact.rs"]' in texts[backend]
        or texts[backend].count("sys_fill_exact as utils") != 1
    ):
        raise SystemExit(f"getrandom {backend} retained a fill-loop reverse include")
if (
    "#[path" in texts["fill_child"]
    or texts["fill_child"].count(
        "pub(crate) use super::get_errno::get_errno;\n"
    ) != 1
    or texts["fill_child"].count("use super::sanitizer;\n") != 1
    or texts["fill_child"].count("sanitizer::unpoison") != 1
):
    raise SystemExit("getrandom fill loop retained a reverse include")
if (
    "#[path" in texts["getentropy"]
    or texts["getentropy"].count("utils::get_errno::get_errno") != 1
    or texts["getentropy"].count("Error::from_errno(get_errno())") != 1
):
    raise SystemExit("getrandom getentropy retained an errno reverse include")
if (
    '#[path = "../utils/sanitizer.rs"]' in texts["linux_raw"]
    or texts["linux_raw"].count("utils::sanitizer") != 1
    or texts["linux_raw"].count("sanitizer::unpoison") != 1
):
    raise SystemExit("getrandom linux_raw retained a sanitizer reverse include")

rust_build_helper_manifest_path = (
    repository / "3rd/contrib/rust/src/build_helper/Cargo.toml"
)
rust_build_helper_lib = repository / "3rd/contrib/rust/src/build_helper/src/lib.rs"
rust_arg_file_command = (
    repository / "3rd/contrib/rust/src/build_helper/src/arg_file_command.rs"
)
rust_compiletest_manifest_path = (
    repository / "3rd/contrib/rust/src/tools/compiletest/Cargo.toml"
)
rust_compiletest_util = (
    repository / "3rd/contrib/rust/src/tools/compiletest/src/util.rs"
)
rust_helper_paths = (
    rust_build_helper_manifest_path,
    rust_build_helper_lib,
    rust_arg_file_command,
    rust_compiletest_manifest_path,
    rust_compiletest_util,
)
if any(path.is_symlink() or not path.is_file() for path in rust_helper_paths):
    raise SystemExit("rust build-helper ownership is not regular")
rust_build_helper_text = rust_build_helper_lib.read_text(encoding="utf-8")
rust_build_helper_manifest = tomllib.loads(
    rust_build_helper_manifest_path.read_text(encoding="utf-8")
)
rust_compiletest_util_text = rust_compiletest_util.read_text(encoding="utf-8")
rust_compiletest_manifest = tomllib.loads(
    rust_compiletest_manifest_path.read_text(encoding="utf-8")
)
if (
    rust_build_helper_manifest.get("dependencies", {}).get("tempfile")
    != {"version": "3.23.0", "optional": True}
    or rust_build_helper_manifest.get("features", {}).get("arg-file")
    != ["dep:tempfile"]
    or rust_compiletest_manifest.get("dependencies", {}).get("build_helper")
    != {"path": "../../build_helper", "features": ["arg-file"]}
    or rust_build_helper_text.count(
        '#[cfg(feature = "arg-file")]\npub mod arg_file_command;\n'
    )
    != 1
    or "#[path" in rust_compiletest_util_text
    or "../../../build_helper/src/arg_file_command.rs" in rust_compiletest_util_text
    or rust_compiletest_util_text.count(
        "pub(crate) use build_helper::arg_file_command::ArgFileCommand;\n"
    )
    != 1
):
    raise SystemExit("compiletest retained reverse build-helper ownership")

cg_clif = repository / "3rd/contrib/rust/compiler/rustc_codegen_cranelift"
cg_clif_manifest_path = cg_clif / "build_system/Cargo.toml"
cg_clif_paths = {
    "manifest": cg_clif_manifest_path,
    "owner": cg_clif / "build_system/shared_utils.rs",
    "main": cg_clif / "build_system/main.rs",
    "backend": cg_clif / "build_system/build_backend.rs",
    "sysroot": cg_clif / "build_system/build_sysroot.rs",
    "tests": cg_clif / "build_system/tests.rs",
    "utils": cg_clif / "build_system/utils.rs",
    "cargo": cg_clif / "scripts/cargo-clif.rs",
}
if any(path.is_symlink() or not path.is_file() for path in cg_clif_paths.values()):
    raise SystemExit("cg_clif wrapper-support ownership is not regular")
cg_clif_texts = {
    name: path.read_text(encoding="utf-8") for name, path in cg_clif_paths.items()
}
cg_clif_manifest = tomllib.loads(cg_clif_texts["manifest"])
cg_clif_rust_sources = tuple(
    source
    for owner in (cg_clif / "build_system", cg_clif / "scripts")
    for source in owner.rglob("*.rs")
)
if any(
    "include!(" in source.read_text(encoding="utf-8")
    or "#[path" in source.read_text(encoding="utf-8")
    for source in cg_clif_rust_sources
):
    raise SystemExit("cg_clif retained reverse Rust source ownership")


def check_cg_clif_owner(manifest, texts):
    if manifest.get("lib") != {
        "name": "cg_clif_build_system",
        "path": "shared_utils.rs",
    }:
        raise ValueError("cg_clif shared flags lost their single library owner")
    if any("include!(" in text or "#[path" in text for text in texts.values()):
        raise ValueError("cg_clif retained reverse Rust source ownership")
    imports = {
        "backend": "use cg_clif_build_system::{rustflags_from_env, rustflags_to_cmd_env};\n",
        "tests": "use cg_clif_build_system::rustflags_from_env;\n",
        "utils": "use cg_clif_build_system::rustflags_to_cmd_env;\n",
        "cargo": "use cg_clif_build_system::{rustflags_from_env, rustflags_to_cmd_env};\n",
    }
    if any(texts[name].count(declaration) != 1 for name, declaration in imports.items()):
        raise ValueError("cg_clif shared-flag API consumers changed")
    if (
        "mod shared_utils;" in texts["main"]
        or any("crate::shared_utils" in text for text in texts.values())
        or texts["owner"].count("pub fn rustflags_from_env(") != 1
        or texts["owner"].count("pub fn rustflags_to_cmd_env(") != 1
        or texts["owner"].count("fn encodes_flags_without_shell_quoting()") != 1
        or texts["sysroot"].count(
            '.arg(dirs.source_dir.join("build_system/shared_utils.rs"))'
        )
        != 1
        or texts["sysroot"].count('.arg("--crate-name=cg_clif_build_system")') != 1
        or texts["sysroot"].count('.arg("--crate-type=rlib")') != 1
        or texts["sysroot"].count(
            'format!("cg_clif_build_system={}", shared_utils_rlib.display())'
        )
        != 1
    ):
        raise ValueError("cg_clif shared-flag crate/API boundary changed")


try:
    check_cg_clif_owner(cg_clif_manifest, cg_clif_texts)
except ValueError as error:
    raise SystemExit(error) from error

mutated_cg_clif_texts = dict(cg_clif_texts)
mutated_cg_clif_texts["cargo"] = mutated_cg_clif_texts["cargo"].replace(
    "use cg_clif_build_system::{rustflags_from_env, rustflags_to_cmd_env};",
    'include!("../build_system/shared_utils.rs");',
)
try:
    check_cg_clif_owner(cg_clif_manifest, mutated_cg_clif_texts)
except ValueError:
    pass
else:
    raise SystemExit("cg_clif reverse-include negative mutation was accepted")

mutated_cg_clif_manifest = dict(cg_clif_manifest)
mutated_cg_clif_manifest["lib"] = {
    "name": "cg_clif_build_system",
    "path": "../scripts/cargo-clif.rs",
}
try:
    check_cg_clif_owner(mutated_cg_clif_manifest, cg_clif_texts)
except ValueError:
    pass
else:
    raise SystemExit("cg_clif reverse-owner manifest mutation was accepted")

portable_atomic = repository / "3rd/contrib/portable-atomic"
portable_manifest_path = portable_atomic / "Cargo.toml"
portable_build = portable_atomic / "build.rs"
portable_generated = portable_atomic / "generated.rs"
portable_old_version = portable_atomic / "version.rs"
portable_version = portable_atomic / "version/mod.rs"
portable_version_tests = portable_atomic / "version/tests.rs"
portable_library_tests = portable_atomic / "src/tests/mod.rs"
portable_imp = portable_atomic / "src/imp/mod.rs"
portable_detect = portable_atomic / "src/imp/detect.rs"
portable_detect_common = portable_atomic / "src/imp/detect/common.rs"
portable_detect_children = tuple(
    portable_atomic / f"src/imp/detect/{name}.rs"
    for name in (
        "auxv",
        "aarch64_aa64reg",
        "aarch64_apple",
        "aarch64_fuchsia",
        "aarch64_illumos",
        "aarch64_windows",
        "powerpc64_aix",
        "riscv_linux",
        "x86_64",
    )
)
portable_riscv_detect = portable_atomic / "src/imp/detect/riscv_linux.rs"
portable_old_generated = portable_atomic / "src/gen/build.rs"
portable_utils = portable_atomic / "src/utils.rs"
portable_utils_generated = portable_atomic / "src/utils/generated.rs"
portable_old_utils_generated = portable_atomic / "src/gen/utils.rs"
portable_fallback = portable_atomic / "src/imp/fallback/mod.rs"
portable_wide_lock = portable_atomic / "src/imp/fallback/seq_lock_wide.rs"
portable_outline = portable_atomic / "src/imp/fallback/outline_atomics.rs"
portable_atomic64 = portable_atomic / "src/imp/atomic64/mod.rs"
portable_atomic64_macros = portable_atomic / "src/imp/atomic64/macros.rs"
portable_atomic64_consumers = tuple(
    portable_atomic / f"src/imp/atomic64/{name}.rs"
    for name in ("arm_linux", "riscv32")
)
portable_atomic128 = portable_atomic / "src/imp/atomic128/mod.rs"
portable_atomic128_macros = portable_atomic / "src/imp/atomic128/macros.rs"
portable_atomic128_consumers = tuple(
    portable_atomic / f"src/imp/atomic128/{name}.rs"
    for name in ("aarch64", "intrinsics", "powerpc64", "riscv64", "s390x", "x86_64")
)
if (
    portable_build.is_symlink()
    or not portable_build.is_file()
    or portable_manifest_path.is_symlink()
    or not portable_manifest_path.is_file()
    or portable_generated.is_symlink()
    or not portable_generated.is_file()
    or portable_old_version.exists()
    or portable_old_version.is_symlink()
    or portable_version.is_symlink()
    or not portable_version.is_file()
    or portable_version_tests.is_symlink()
    or not portable_version_tests.is_file()
    or portable_library_tests.is_symlink()
    or not portable_library_tests.is_file()
    or portable_utils.is_symlink()
    or not portable_utils.is_file()
    or portable_utils_generated.is_symlink()
    or not portable_utils_generated.is_file()
    or portable_old_generated.exists()
    or portable_old_generated.is_symlink()
    or portable_old_utils_generated.exists()
    or portable_old_utils_generated.is_symlink()
    or portable_fallback.is_symlink()
    or not portable_fallback.is_file()
    or portable_wide_lock.is_symlink()
    or not portable_wide_lock.is_file()
    or portable_outline.is_symlink()
    or not portable_outline.is_file()
    or any(path.is_symlink() or not path.is_file() for path in portable_detect_children)
    or any(
        path.is_symlink() or not path.is_file()
        for path in (
            portable_atomic64,
            portable_atomic64_macros,
            *portable_atomic64_consumers,
            portable_atomic128,
            portable_atomic128_macros,
            *portable_atomic128_consumers,
        )
    )
):
    raise SystemExit("portable-atomic module ownership is not canonical")
portable_build_text = portable_build.read_text(encoding="utf-8")
portable_manifest = tomllib.loads(portable_manifest_path.read_text(encoding="utf-8"))
portable_generated_text = portable_generated.read_text(encoding="utf-8")
portable_version_text = portable_version.read_text(encoding="utf-8")
portable_version_tests_text = portable_version_tests.read_text(encoding="utf-8")
portable_library_tests_text = portable_library_tests.read_text(encoding="utf-8")
portable_utils_text = portable_utils.read_text(encoding="utf-8")
portable_fallback_text = portable_fallback.read_text(encoding="utf-8")
portable_outline_text = portable_outline.read_text(encoding="utf-8")
portable_atomic64_text = portable_atomic64.read_text(encoding="utf-8")
portable_atomic64_macros_text = portable_atomic64_macros.read_text(encoding="utf-8")
portable_atomic64_consumer_texts = [
    path.read_text(encoding="utf-8") for path in portable_atomic64_consumers
]
portable_atomic128_text = portable_atomic128.read_text(encoding="utf-8")
portable_atomic128_macros_text = portable_atomic128_macros.read_text(encoding="utf-8")
portable_atomic128_consumer_texts = [
    path.read_text(encoding="utf-8") for path in portable_atomic128_consumers
]
portable_imp_text = portable_imp.read_text(encoding="utf-8")
portable_detect_text = portable_detect.read_text(encoding="utf-8")
portable_detect_common_text = portable_detect_common.read_text(encoding="utf-8")
portable_detect_child_texts = [
    path.read_text(encoding="utf-8") for path in portable_detect_children
]
portable_rust_paths = tuple(portable_atomic.rglob("*.rs"))
if any(path.is_symlink() or not path.is_file() for path in portable_rust_paths):
    raise SystemExit("portable-atomic Rust ownership contains a non-regular path")
portable_rust_texts = [
    path.read_text(encoding="utf-8") for path in portable_rust_paths
]
portable_riscv_consumer_texts = [
    (portable_atomic / "src/imp/atomic64/riscv32.rs").read_text(encoding="utf-8"),
    (portable_atomic / "src/imp/atomic128/riscv64.rs").read_text(encoding="utf-8"),
]
if (
    portable_manifest.get("test") != [{"name": "version", "path": "version/mod.rs"}]
    or portable_build_text.count("mod version;\n") != 1
    or '#[path = "version.rs"]' in portable_build_text
    or portable_build_text.count(
        'println!("cargo:rerun-if-changed=version/mod.rs");\n'
    ) != 1
    or portable_version_text.count(
        "#![cfg_attr(test, allow(dead_code))]\n"
    ) != 1
    or portable_version_text.count("#[cfg(test)]\nmod tests;\n") != 1
    or portable_version_tests_text.count("fn test_rustc_version()") != 1
    or "test_rustc_version" in portable_library_tests_text
):
    raise SystemExit("portable-atomic version source/test ownership is not canonical")
if (
    portable_build_text.count("mod generated;\n") != 1
    or "#[path" in portable_build_text.split("mod generated;\n", 1)[0].rsplit(
        "mod version;\n", 1
    )[-1]
    or portable_build_text.count(
        'println!("cargo:rerun-if-changed=generated.rs");\n'
    ) != 1
    or "src/gen/build.rs" in portable_build_text
):
    raise SystemExit("portable-atomic build module retained reverse ownership")
if (
    portable_utils_text.count("#[macro_use]\nmod generated;\n") != 1
    or '#[path = "gen/utils.rs"]' in portable_utils_text
    or "src/gen/utils.rs" in portable_utils_text
    or portable_utils_text.count("src/utils/generated.rs") != 1
):
    raise SystemExit("portable-atomic utility module retained reverse ownership")
if (
    '#[path = "seq_lock_wide.rs"]' in portable_fallback_text
    or portable_fallback_text.count("mod seq_lock_wide;\n") != 1
    or portable_fallback_text.count("use self::seq_lock_wide as seq_lock;\n") != 1
):
    raise SystemExit("portable-atomic fallback lock retained reverse ownership")
if (
    portable_atomic64_text.count(
        "#[allow(unused_macros)]\n#[macro_use]\nmod macros;\n"
    ) != 1
    or len(re.findall(r"^macro_rules! atomic64 \{", portable_atomic64_macros_text, re.M)) != 1
    or any('include!("macros.rs");' in text for text in portable_atomic64_consumer_texts)
    or sum(text.count("atomic64!(") for text in portable_atomic64_consumer_texts) != 4
):
    raise SystemExit("portable-atomic atomic64 macros retained duplicate ownership")
if (
    portable_atomic128_text.count(
        "#[allow(unused_macros)]\n#[macro_use]\nmod macros;\n"
    ) != 1
    or len(re.findall(r"^macro_rules! atomic128 \{", portable_atomic128_macros_text, re.M)) != 1
    or any('include!("macros.rs");' in text for text in portable_atomic128_consumer_texts)
    or sum(text.count("atomic128!(") for text in portable_atomic128_consumer_texts) != 12
):
    raise SystemExit("portable-atomic atomic128 macros retained duplicate ownership")
if (
    any("#[path" in text or 'include!(' in text for text in portable_rust_texts)
    or portable_detect_text.count("mod common;\n") != 1
    or any(
        portable_detect_text.count(f"pub(crate) mod {path.stem};\n") != 1
        for path in portable_detect_children
    )
    or any(
        text.count("use super::common::{") != 1
        or text.count("DetectCache};\n") != 1
        or text.count("static CACHE: DetectCache = DetectCache::new();\n") != 1
        or text.count("CACHE.detect(_detect)") != 1
        for text in portable_detect_child_texts
    )
):
    raise SystemExit("portable-atomic detection retained reverse source ownership")
if (
    portable_fallback_text.count("pub(crate) mod outline_atomics;\n") != 1
    or any(
        text.count(
            "use crate::imp::fallback::outline_atomics as fallback;\n"
        ) != 1
        for text in (
            *portable_atomic64_consumer_texts,
            portable_atomic128_consumer_texts[1],
            portable_atomic128_consumer_texts[2],
            portable_atomic128_consumer_texts[3],
            portable_atomic128_consumer_texts[5],
        )
    )
    or "super::super::super::fallback" in portable_outline_text
):
    raise SystemExit("portable-atomic outline atomics retained duplicate ownership")
if (
    any(path.is_symlink() or not path.is_file() for path in (portable_imp, portable_detect, portable_riscv_detect))
    or portable_imp_text.count("mod detect;\n") != 1
    or portable_detect_text.count("pub(crate) mod riscv_linux;\n") != 1
    or any('#[path = "../detect/riscv_linux.rs"]' in text for text in portable_riscv_consumer_texts)
    or any(text.count("use crate::imp::detect::riscv_linux as detect;\n") != 1 for text in portable_riscv_consumer_texts)
    or sum(text.count("detect::detect().zacas()") for text in portable_riscv_consumer_texts) != 30
):
    raise SystemExit("portable-atomic RISC-V detection retained duplicate ownership")
for symbol in ("NO_ATOMIC_CAS", "NO_ATOMIC_64", "NO_ATOMIC"):
    if len(re.findall(rf"^pub\(crate\) static {symbol}:", portable_generated_text, re.M)) != 1:
        raise SystemExit(f"portable-atomic generated definition changed: {symbol}")
    if len(re.findall(rf"\bgenerated::{symbol}\b", portable_build_text)) != 1:
        raise SystemExit(f"portable-atomic generated use changed: {symbol}")

core_manifest = tomllib.loads(
    (repository / "crates/wasm-direct-core/Cargo.toml").read_text(encoding="utf-8")
)
if core_manifest.get("package", {}).get("include") != {"workspace": True}:
    raise SystemExit("wasm-direct-core packaging must stay workspace-inherited")
build_lalrpop = core_manifest.get("build-dependencies", {}).get("lalrpop", {})
runtime_lalrpop = core_manifest.get("dependencies", {}).get("lalrpop-util", {})
parser_feature = core_manifest.get("features", {}).get("epipe-parser", [])
if build_lalrpop != {
    "workspace": True,
    "optional": True,
    "features": ["lexer", "pico-args", "unicode"],
}:
    raise SystemExit("wasm-direct-core must generate its parser with workspace LALRPOP")
if runtime_lalrpop != {
    "workspace": True,
    "optional": True,
    "features": ["lexer", "unicode"],
}:
    raise SystemExit(
        "wasm-direct-core must use the optional workspace lalrpop-util runtime"
    )
if parser_feature != [
    "dep:byte-unit",
    "dep:lalrpop",
    "dep:lalrpop-util",
    "epipe-runtime",
]:
    raise SystemExit(
        "epipe-parser must activate only the LALRPOP generator, its official "
        "runtime, and the allocation-only ePipe model"
    )

# AST reductions belong to the newest pinned LALRPOP grammar. The Rust facade
# may normalize generated errors and re-export the generated parsers; it may
# not contain a handwritten parser or a copied state-machine runtime.
grammar_path = repository / "crates/wasm-direct-core/src/epipe/grammar.lalrpop"
parser_path = repository / "crates/wasm-direct-core/src/epipe/parser.rs"
build_path = repository / "crates/wasm-direct-core/build.rs"
generated_path = repository / "crates/wasm-direct-core/src/epipe/grammar.rs"
if generated_path.exists():
    raise SystemExit("generated LALRPOP source must remain an OUT_DIR artifact")
grammar = grammar_path.read_text(encoding="utf-8")
parser = parser_path.read_text(encoding="utf-8")
build = build_path.read_text(encoding="utf-8")
grammar_fragments = (
    "grammar;",
    "pub Seq: Vec<Plan<'input>>",
    "pub Args: Arguments<'input>",
    "=> Plan {",
    "=> Argument {",
    "=> Value::Number(<>)",
    "=> Value::String(<>.into())",
    "=> Number::Dynamic(<>.into())",
    "match {",
)
for fragment in grammar_fragments:
    if fragment not in grammar:
        raise SystemExit(f"LALRPOP AST grammar changed or lost a reduction: {fragment}")
facade_fragments = {
    '::lalrpop_util::lalrpop_mod!(grammar, "epipe/grammar.rs");': 1,
    "pub use self::grammar::{ArgsParser, SeqParser};": 1,
}
for fragment, expected in facade_fragments.items():
    if parser.count(fragment) != expected:
        raise SystemExit(f"generated LALRPOP facade changed: {fragment}")
parser_production = parser.split("#[cfg(test)]", 1)[0]
for handwritten in (
    "fn parse_args",
    "fn parse_argument",
    "fn parse_plan",
    "fn parse_seq",
    "split_once(",
    ".split(",
    "Plan {",
    "Argument {",
    "=> Value::",
    "=> Number::Dynamic",
):
    if handwritten in parser_production:
        raise SystemExit(f"handwritten ePipe AST parser remains in parser.rs: {handwritten}")
if build.count("::lalrpop::process_src().unwrap();") != 1:
    raise SystemExit("wasm-direct-core must run the pinned LALRPOP build hook exactly once")
for postprocess in (
    "state_machine",
    "grammar.rs\");",
    "read_to_string(",
    "write_all(",
    "fs::write(",
    ".replace(",
):
    if postprocess in build:
        raise SystemExit(f"generated LALRPOP output may not be postprocessed: {postprocess}")
for source in (repository / "crates/wasm-direct-core/src/epipe").rglob("*.rs"):
    if source != parser_path:
        text = source.read_text(encoding="utf-8", errors="replace")
        if "lalrpop_mod!" in text or "state_machine" in text:
            raise SystemExit(
                f"duplicate generated-parser runtime found: {source.relative_to(repository)}"
            )

# The Rust/C/C++ PolyASM source frontend is the other AST-producing boundary.
# LANG rule 6 develops this project in Rust alone and rule 16 restricts main
# code to `wasm-direct-core` and quasi-core libraries, so the frontend owns its
# parser outright: no grammar file, no generator, no generated runtime, no
# build hook, and every AST node reduced by its own recursive descent.
frontend_root = repository / "contrib/polyasm-frontend"
frontend_manifest = tomllib.loads(
    (frontend_root / "Cargo.toml").read_text(encoding="utf-8")
)
if frontend_manifest.get("build-dependencies"):
    raise SystemExit("polyasm-frontend may not acquire a build-time generator")
for table in ("dependencies", "dev-dependencies"):
    for name in frontend_manifest.get(table, {}):
        if name.startswith("lalrpop"):
            raise SystemExit(
                f"polyasm-frontend may not link a parser generator: {table}.{name}"
            )
if set(frontend_manifest.get("dependencies", {})) != {"polyasm", "wasm-direct-core"}:
    raise SystemExit(
        "polyasm-frontend main code must be PolyASM and wasm-direct-core alone"
    )
if frontend_manifest.get("package", {}).get("include") != [
    "Cargo.toml",
    "src/**/*.rs",
]:
    raise SystemExit("polyasm-frontend packaging must stay Rust-only")
if (frontend_root / "build.rs").exists():
    raise SystemExit("polyasm-frontend may not gain a code-generation build hook")
for grammar_file in frontend_root.rglob("*.lalrpop"):
    raise SystemExit(
        f"a grammar file returned to polyasm-frontend: "
        f"{grammar_file.relative_to(repository)}"
    )

frontend_parser_path = frontend_root / "src/parser.rs"
frontend_expression_path = frontend_root / "src/parser/expression.rs"
frontend_lexer_path = frontend_root / "src/lexer.rs"
frontend_literal_path = frontend_root / "src/literal.rs"
frontend_parser = frontend_parser_path.read_text(encoding="utf-8")
frontend_expression = frontend_expression_path.read_text(encoding="utf-8")
frontend_lexer = frontend_lexer_path.read_text(encoding="utf-8")
frontend_literal = frontend_literal_path.read_text(encoding="utf-8")
for reduction in (
    "struct Parser",
    "fn parse_program",
    "fn parse_rust_function",
    "fn parse_rust_block",
    "fn parse_rust_conditional",
    "fn parse_c_function",
    "fn parse_c_block",
    "fn parse_c_if_statement",
):
    if reduction not in frontend_parser:
        raise SystemExit(f"the self-authored source parser lost: {reduction}")
for reduction in (
    "RUST_PRECEDENCE",
    "C_PRECEDENCE",
    "fn parse_expression",
    "fn parse_binary_from",
    "fn parse_unary",
    "fn parse_primary",
):
    if reduction not in frontend_expression:
        raise SystemExit(f"the self-authored expression parser lost: {reduction}")

# AST construction belongs to the parser modules alone. The lexer emits tokens,
# the literal reader decodes one literal, and nothing downstream fabricates a
# node the source did not spell.
ast_names = (
    "Program",
    "Function",
    "Block",
    "Statement",
    "Expression",
    "Parameter",
    "IntegerLiteral",
    "FloatLiteral",
)
constructor = re.compile(rf"\b({'|'.join(ast_names)})\s*\{{")
frontend_owners = {
    Path("src/ast.rs"),
    Path("src/parser.rs"),
    Path("src/parser/expression.rs"),
}
for source in sorted((frontend_root / "src").rglob("*.rs")):
    text = source.read_text(encoding="utf-8")
    for generated in ("lalrpop_mod!", "lalrpop_util", "state_machine"):
        if generated in text:
            raise SystemExit(
                "generated-parser runtime found in the frontend: "
                f"{source.relative_to(repository)}: {generated}"
            )
    if source.relative_to(frontend_root) in frontend_owners:
        continue
    for match in constructor.finditer(text):
        prefix = text[: match.start()]
        line_prefix = prefix.rsplit("\n", 1)[-1]
        if re.search(r"\blet\s*$", line_prefix):
            continue
        line = prefix.count("\n") + 1
        raise SystemExit(
            "PolyASM AST construction escaped the parser modules: "
            f"{source.relative_to(repository)}:{line}: {match.group(1)}"
        )
if "fn parse_" in frontend_lexer:
    raise SystemExit("the frontend lexer may not reduce syntax")
if "Lexer" in frontend_literal or "Token" in frontend_literal:
    raise SystemExit("the literal reader may not see tokens")

# The production Verilog emulator parses the exact emitted RTL surface. LANG
# rule 21 forbids any external library there, so its lexer, syntax tree,
# parser, elaborator and execution are self-authored: this package carries no
# grammar, no build-time generator and no generated parser module.
runtime_root = repository / "contrib/polyasm-runtime"
runtime_manifest = tomllib.loads(
    (runtime_root / "Cargo.toml").read_text(encoding="utf-8")
)
if runtime_manifest.get("package", {}).get("include") != [
    "Cargo.toml",
    "src/**/*.rs",
]:
    raise SystemExit("polyasm-runtime packaging changed")
if runtime_manifest.get("build-dependencies"):
    raise SystemExit("polyasm-runtime may not acquire a build-time generator")
if "lalrpop-util" in runtime_manifest.get("dependencies", {}):
    raise SystemExit("the self-authored Verilog parser may not link lalrpop-util")
if runtime_manifest.get("features", {}).get("compiler") != [
    "dep:polyasm-compiler",
]:
    raise SystemExit("polyasm-runtime compiler feature closure changed")
if (runtime_root / "build.rs").exists():
    raise SystemExit("polyasm-runtime may not gain a code-generation build hook")
runtime_verilog = runtime_root / "src/verilog"
runtime_parser = (runtime_verilog / "parser.rs").read_text(encoding="utf-8")
runtime_lexer = (runtime_verilog / "lexer.rs").read_text(encoding="utf-8")
runtime_tests = (runtime_verilog / "tests.rs").read_text(encoding="utf-8")
runtime_facade = (runtime_root / "src/verilog.rs").read_text(encoding="utf-8")
runtime_parser_production = runtime_parser.split("#[cfg(test)]", 1)[0]
for generated in (
    "lalrpop_mod!",
    "grammar::DesignParser",
    "grammar::ExpressionParser",
):
    if generated in runtime_parser_production or generated in runtime_lexer:
        raise SystemExit(f"the Verilog parser may not be generated: {generated}")
for handwritten in (
    "split_once(",
    ".lines()",
    "indexed_case_bodies",
    "validate_atomic_primitive",
):
    if handwritten in runtime_parser_production or handwritten in runtime_lexer:
        raise SystemExit(
            f"Verilog text scanning may not replace the syntax tree: {handwritten}"
        )
for fragment in (
    "performs no reductions and creates no syntax nodes",
    "pub(super) struct Lexer<'input>",
    "impl Iterator for Lexer<'_>",
):
    if fragment not in runtime_lexer:
        raise SystemExit(f"Verilog lexical-only boundary changed: {fragment}")
for handwritten in (
    "split_once(",
    ".lines()",
    "indexed_case_bodies",
    "validate_atomic_primitive",
):
    if handwritten in runtime_facade:
        raise SystemExit(f"handwritten Verilog reducer returned: {handwritten}")
# The facade emits for one board and must elaborate that same board's text,
# then verify the emitted contract against the tree it just parsed.
if runtime_facade.count(
    "elaborate::parse(&source, &self.board, function)"
) != 1 or runtime_facade.count(
    "elaborate::verify_contract(&design, function)"
) != 1:
    raise SystemExit("Verilog emulator facade no longer consumes the parsed AST")
for regression in (
    "generated_elaboration_is_independent_of_emitter_whitespace",
    "elaboration_executes_the_emitted_text_not_the_source_instruction",
    "elaboration_rejects_an_atomic_primitive_semantic_change",
):
    if runtime_tests.count(regression) != 1:
        raise SystemExit(f"Verilog re-parse regression changed: {regression}")

# The Cargo recovery integration test is split by independently testable
# responsibility.  Keep the facade inventories exact and bind each authority
# helper to its owning module so a later mechanical move cannot silently make
# the mixed-artifact validator inspect a stale facade instead of live code.
cargo_recovery_manifest = tomllib.loads(
    (repository / "contrib/polyasm-cli/Cargo.toml").read_text(encoding="utf-8")
)
if [
    target
    for target in cargo_recovery_manifest.get("test", [])
    if target.get("name") == "cargo_recovery"
] != [
    {
        "name": "cargo_recovery",
        "path": "tests/cargo_recovery/mod.rs",
        "required-features": ["hosted", "jit", "pinned-memory"],
    }
]:
    raise SystemExit("cargo_recovery manifest target identity changed")
cargo_recovery_root = repository / "contrib/polyasm-cli/tests/cargo_recovery"
cargo_recovery_facade_path = cargo_recovery_root / "mod.rs"
cargo_recovery_legacy_facade_path = (
    repository / "contrib/polyasm-cli/tests/cargo_recovery.rs"
)
cargo_recovery_paths = tuple(
    path
    for path in cargo_recovery_root.glob("*.rs")
    if path != cargo_recovery_facade_path
)


def no_link_components(path):
    current = repository
    for component in path.relative_to(repository).parts:
        current /= component
        if current.is_symlink():
            return False
    return True


if (
    not no_link_components(cargo_recovery_root)
    or not cargo_recovery_root.is_dir()
    or cargo_recovery_legacy_facade_path.exists()
    or cargo_recovery_legacy_facade_path.is_symlink()
    or not no_link_components(cargo_recovery_facade_path)
    or not cargo_recovery_facade_path.is_file()
    or any(
        not no_link_components(path) or not path.is_file()
        for path in cargo_recovery_paths
    )
):
    raise SystemExit("cargo_recovery modules must have no-link regular paths")
cargo_recovery_facade = cargo_recovery_facade_path.read_text(encoding="utf-8")
cargo_recovery_modules = {
    path.relative_to(cargo_recovery_root).as_posix()
    for path in cargo_recovery_paths
}
expected_cargo_recovery_modules = {
    "actual_target.rs",
    "endian_diagnostics.rs",
    "entry_linking.rs",
    "mixed_artifact.rs",
    "test_support.rs",
}
if cargo_recovery_modules != expected_cargo_recovery_modules:
    raise SystemExit(
        "cargo_recovery responsibility inventory changed: "
        f"{sorted(cargo_recovery_modules)}"
    )
expected_cargo_recovery_bindings = (
    "actual_target",
    "endian_diagnostics",
    "entry_linking",
    "mixed_artifact",
    "test_support",
)
if (
    tuple(re.findall(r"^mod ([a-z_][a-z0-9_]*);$", cargo_recovery_facade, re.MULTILINE))
    != expected_cargo_recovery_bindings
    or not cargo_recovery_facade.startswith(
        "".join(f"mod {module};\n" for module in expected_cargo_recovery_bindings) + "\n"
    )
):
    raise SystemExit("cargo_recovery facade natural bindings changed")

mixed_facade_path = cargo_recovery_root / "mixed_artifact.rs"
mixed_facade = mixed_facade_path.read_text(encoding="utf-8")
mixed_root = cargo_recovery_root / "mixed_artifact"
mixed_paths = tuple(mixed_root.glob("*.rs"))
if (
    not no_link_components(mixed_root)
    or not mixed_root.is_dir()
    or any(
        not no_link_components(path) or not path.is_file()
        for path in mixed_paths
    )
):
    raise SystemExit("mixed artifact modules must have no-link regular paths")
mixed_modules = {
    path.relative_to(mixed_root).as_posix() for path in mixed_paths
}
expected_mixed_modules = {
    "embedded_graph.rs",
    "entry_evidence.rs",
    "execution.rs",
    "lane_evidence.rs",
    "module_contract.rs",
    "report.rs",
    "runtime_contract.rs",
    "scope_contract.rs",
    "source_contract.rs",
}
if mixed_modules != expected_mixed_modules:
    raise SystemExit(
        "mixed artifact responsibility inventory changed: "
        f"{sorted(mixed_modules)}"
    )
expected_mixed_bindings = tuple(
    name.removesuffix(".rs") for name in sorted(expected_mixed_modules)
)
if (
    tuple(re.findall(r"^mod ([a-z_][a-z0-9_]*);$", mixed_facade, re.MULTILINE))
    != expected_mixed_bindings
    or not mixed_facade.startswith(
        "".join(f"mod {module};\n" for module in expected_mixed_bindings) + "\n"
    )
):
    raise SystemExit("mixed artifact facade natural bindings changed")

owned_helpers = {
    "actual_target.rs": (
        "pub(super) fn "
        "actual_release_fallback_recovers_and_executes_the_exact_poly_artifact"
    ),
    "mixed_artifact/entry_evidence.rs": (
        "pub(super) fn assert_complete_reachable_evidence"
    ),
}
for relative, fragments in owned_helpers.items():
    if isinstance(fragments, str):
        fragments = (fragments,)
    source = (cargo_recovery_root / relative).read_text(encoding="utf-8")
    for fragment in fragments:
        if source.count(fragment) != 1:
            raise SystemExit(
                f"cargo_recovery authority helper changed: {relative}: {fragment}"
            )

cargo_recovery_wrappers = {}
for match in re.finditer(
    r"root_tests!\s*\{\s*([a-z_][a-z0-9_]*):(?P<body>.*?)\n\}",
    cargo_recovery_facade,
    re.DOTALL,
):
    module = match.group(1)
    names = tuple(
        re.findall(r"^\s*([a-z_][a-z0-9_]*),\s*$", match.group("body"), re.MULTILINE)
    )
    if module in cargo_recovery_wrappers:
        raise SystemExit(f"duplicate cargo_recovery root wrapper: {module}")
    cargo_recovery_wrappers[module] = names
for module in ("actual_target", "entry_linking", "endian_diagnostics"):
    source = (cargo_recovery_root / f"{module}.rs").read_text(encoding="utf-8")
    authorities = tuple(
        re.findall(
            r"^pub\(super\) fn ([a-z_][a-z0-9_]*)\s*\(",
            source,
            re.MULTILINE,
        )
    )
    if cargo_recovery_wrappers.get(module) != authorities:
        raise SystemExit(
            f"cargo_recovery root wrapper is incomplete for {module}: "
            f"{cargo_recovery_wrappers.get(module)!r} != {authorities!r}"
        )
if set(cargo_recovery_wrappers) != {
    "actual_target",
    "entry_linking",
    "endian_diagnostics",
}:
    raise SystemExit("cargo_recovery root wrapper module set changed")


def verify_nested_test_modules(module_directory, parents):
    root = repository / module_directory
    observed = {path.name for path in root.iterdir() if path.is_dir()}
    if observed != set(parents):
        raise SystemExit(
            f"{module_directory} nested test inventory changed: {sorted(observed)}"
        )
    for parent in parents:
        source = (root / f"{parent}.rs").read_text(encoding="utf-8")
        children = {path.name for path in (root / parent).glob("*.rs")}
        if children != {"tests.rs"}:
            raise SystemExit(
                f"{module_directory}/{parent} test inventory changed: "
                f"{sorted(children)}"
            )
        if source.count("#[cfg(test)]\nmod tests;") != 1:
            raise SystemExit(
                f"{module_directory}/{parent}.rs lost its exact test module"
            )


verify_nested_test_modules(
    "contrib/polyasm-compiler/src/cost",
    ("additive", "evaluation", "paper"),
)
verify_nested_test_modules(
    "contrib/polyasm-compiler/src/placement",
    ("demand", "evidence", "fixed_charge"),
)
verify_nested_test_modules(
    "contrib/polyasm-runtime/src/hybrid",
    ("execution", "lane_measurement", "measured", "plan_transaction"),
)

public_path_contracts = {
    "contrib/polyasm-format/src/lib.rs": (
        "pub mod executable;",
        "\nmod pulley;\n",
        "pub mod compiler_private {",
    ),
    "contrib/polyasm-format/src/executable.rs": (
        "pub const ABI_VERSION: u16 = 1;",
        "pub const ISA_VERSION: u16 = 2;",
        "pub const RELOCATION_VERSION: u16 = 1;",
        "const MAGIC: [u8; 4] = *b\"PXE2\";",
    ),
    "contrib/polyasm-format/src/pulley.rs": (
        "codec::{decode, decode_atomic, encode, encode_atomic},",
        "RelocationTarget, VERSION,",
        "validation::{verify, verify_atomic},",
    ),
    "contrib/polyasm-compiler/src/lib.rs": ("pub mod emit;",),
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/object/executable_translation.rs": (
        "use polyasm_format::{Section, compiler_private as pulley};",
        "pub(super) fn translate(source: &pulley::Image)",
    ),
    "contrib/polyasm-compiler/src/emit/mod.rs": (
        "canonical::CanonicalAotFunction,",
        "ebpf::{EbpfEmitter, EbpfProgramKind, UserEbpfEmitter},",
        "rust::{RustEmitMode, RustEmitter},",
        "wasm::{WasmEmission, WasmEmitter},",
    ),
    "contrib/polyasm-runtime/src/feedback.rs": (
        "optimizer::RuntimeOptimizer,",
        "types::{AdaptiveError, AdaptiveUpdate},",
    ),
    "contrib/polyasm-runtime/src/portable/work.rs": (
        "pub use self::demand::{WorkDemand, WorkPollDemand};",
        "WorkExecutionEvidence, WorkExecutionSummary, WorkInvocationEvidence,",
        "WorkSelectedExecutionEngine, WorkSelectedExecutionReceipt,",
        "WorkSelectedOutputReceipt,",
        "pub use self::lifecycle::PolyasmWork;",
    ),
    "contrib/polyasm-runtime/src/portable/mod.rs": (
        "WorkExecutionEvidence, WorkExecutionSummary,",
        "WorkSelectedExecutionEngine, WorkSelectedExecutionReceipt,",
        "WorkSelectedOutputReceipt,",
    ),
    "contrib/polyasm-runtime/src/wasm.rs": (
        "artifact::WasmArtifact,",
        "WasmExecutionProfile, WasmMemoryProtection, WasmProtectionPlan,",
    ),
    "contrib/polyasm-runtime/src/lib.rs": (
        "AUTO_FPGA_TARGET, AUTO_VERILOG_EMULATOR_DEVICE, AutoPlacement,",
        "BackendExecution, Tier1RegionExecutor,",
        "feedback::{AdaptiveError, AdaptiveUpdate, RuntimeOptimizer},",
        "ExecutionIdentity, ExecutionScope, ExecutionStats, FallbackEngine,",
        "HybridExecutor, LaneMeasurement, LaneMeasurements, MonotonicClock,",
        "HostAdapter as PortableHostAdapter, PORTABLE_MAX_MEMORY_PAGES,",
        "PORTABLE_STACK_BASE, PORTABLE_STACK_BYTES, PolyasmWork,",
        "PolyasmWorkModule, PolyasmWorkTemplate, PortableArtifact,",
        "PortableGuestMemory, PortableHost, PortableInstance,",
        "WorkDemand, WorkExecutionEvidence, WorkExecutionSummary,",
        "WorkSelectedExecutionEngine, WorkSelectedExecutionReceipt,",
        "WorkSelectedOutputReceipt,",
        "verilog::{VerilogEmulator, VerilogExecution},",
        "WasmArtifact, WasmExecutionProfile, WasmMemoryProtection,",
    ),
    "contrib/polyasm-host/src/lib.rs": (
        "pub use self::budgeted_core_host::BudgetedCorePortableHost;",
        "pub use self::core_host::{CoreAbi, CorePortableHost, UnavailableCoreAbi};",
        "pub use self::error::map_result;",
    ),
}
for relative, fragments in public_path_contracts.items():
    source = (repository / relative).read_text(encoding="utf-8")
    for fragment in fragments:
        if source.count(fragment) != 1:
            raise SystemExit(
                f"public facade/re-export path changed: {relative}: {fragment}"
            )

selected_receipt_source_contracts = {
    "hack/polyasm/wasm_replacement_campaign.py": (
        "def hello_fields(output: str) -> dict[str, str]:\n",
        'line for line in output.splitlines() if line.startswith(prefix + " ")',
        "if output.count(prefix) != 1 or len(candidates) != 1:\n",
        'if record.get("schema") != "hello-world-v2":\n',
        "                        record = hello_fields(result.stdout)\n",
        "artifact_authorities[engine] = hello_artifact_digest(",
        'if record["artifact"] != artifact_authorities[engine]:',
        "verify_hello_artifact_copies(modules, artifact_authorities)",
        "def self_test_hello_fields() -> None:\n",
        '        "missing": "Foo linking diagnostics\\nFoo execution diagnostics\\n",\n',
        '        "duplicate": record + "\\n" + record + "\\n",\n',
        '        "embedded": "diagnostic: " + record + "\\n",\n',
        '        "exact plus embedded": record + "\\ndiagnostic: " + record + "\\n",\n',
        '        "indented": "  " + record + "\\n",\n',
        '        "old schema": record.replace("hello-world-v2", "hello-world-v1"),\n',
        "    for label, output in rejections.items():\n",
        "        self_test_hello_artifact_copies()\n",
        "        self_test_hello_fields()\n",
    ),
    "crates/hello-world-runner/src/main.rs": (
        "HELLO_WORLD_EXECUTION schema=hello-world-v2 integrity=verified \\",
        "fn selected_receipts(\n",
        ".verify_selected_output_oracle(\n",
        "WorkSelectedExecutionEngine::PolyasmMachine => {",
        "identity.region_sequence,\n",
    ),
    "crates/wasm-direct/src/gateway/polyasm.rs": (
        "schema=selected-plan-v7 integrity=verified cell={} method={} \\",
        "fn retained_candidates(evidence: &WorkExecutionEvidence)",
        "fn selected_receipts(\n",
        ".verify_selected_output_oracle(response.output, response.oracle),",
        "WorkSelectedExecutionEngine::PolyasmMachine => {",
        "identity.region_sequence,\n",
    ),
}
for relative, fragments in selected_receipt_source_contracts.items():
    source = (repository / relative).read_text(encoding="utf-8")
    for fragment in fragments:
        if source.count(fragment) != 1:
            raise SystemExit(
                f"selected-receipt producer identity changed: {relative}: {fragment}"
            )

# `HttpState::byte_chunks` is shared by the native route and guest-facing HTTP
# facade. A sized Content-Length body is raw bytes; only an explicitly chunked
# transfer may enter httparse's framing parser.
http_body_path = repository / "crates/wasm-direct-http/src/lib.rs"
http_body_source = http_body_path.read_text(encoding="utf-8")
http_body_start = "    fn byte_chunks(&mut self) -> impl Stream<Item = Result<Bytes>> + use<T> {\n"
http_body_end = (
    "\n    /// Downloads chunks as a stream. If part of the buffer is consumed, the\n"
)
http_body_tests = (
    "content_length_byte_chunks_yield_cached_body_verbatim",
    "content_length_byte_chunks_join_cached_and_socket_body",
    "content_length_byte_chunks_stop_at_exact_boundary",
    "content_length_byte_chunks_reject_truncated_eof",
)


def validate_http_body_source(text):
    if text.count(http_body_start) != 1 or text.count(http_body_end) != 1:
        raise SystemExit("HTTP byte-chunk stream boundary changed")
    start = text.index(http_body_start)
    section = text[start:text.index(http_body_end, start)]
    requirements = {
        "let chunked = self.chunk_mode.chunked;": 1,
        "remaining.min(const { CHUNK_SIZE.to_u64() })": 2,
        "if !chunked {": 1,
        "content_length.checked_sub(payload_used)": 2,
        "if !buf.is_empty() {": 1,
        "while remaining != 0 {": 1,
        "builtins::socket::recv(fd, &mut buf, count, true)": 1,
        "UnexpectedEof,": 1,
        '"incomplete Content-Length HTTP body",': 1,
        "remaining -= recv;": 1,
        "let content_length = match content_length {": 1,
        "match ::httparse::parse_chunk_size(&buf) {": 1,
    }
    for fragment, expected in requirements.items():
        if section.count(fragment) != expected:
            raise SystemExit(
                f"HTTP Content-Length/chunked authority changed: {fragment!r}"
            )
    ordered = (
        "let chunked = self.chunk_mode.chunked;",
        "if !chunked {",
        "content_length.checked_sub(payload_used)",
        "if !buf.is_empty() {",
        "while remaining != 0 {",
        "remaining.min(const { CHUNK_SIZE.to_u64() })",
        "UnexpectedEof,",
        "remaining -= recv;",
        "return;\n            }\n\n            let content_length = match content_length {",
        "match ::httparse::parse_chunk_size(&buf) {",
    )
    offset = 0
    for fragment in ordered:
        offset = section.find(fragment, offset)
        if offset < 0:
            raise SystemExit(
                f"HTTP raw/chunked split lost or reordered {fragment!r}"
            )
        offset += len(fragment)
    if text.count("#[cfg(all(test, feature = \"runtime\", feature = \"std\", unix))]") != 1:
        raise SystemExit("HTTP body-stream regression cfg changed")
    for name in http_body_tests:
        declaration = re.compile(rf"#\[test\]\s*fn {re.escape(name)}\s*\(")
        if len(declaration.findall(text)) != 1:
            raise SystemExit(f"HTTP body-stream exact test changed: {name}")


validate_http_body_source(http_body_source)
http_body_mutations = (
    ("if !chunked {", "if chunked {", "raw/chunked direction"),
    ("remaining.min(const { CHUNK_SIZE.to_u64() })",
     "remaining", "64-KiB bound"),
    ("UnexpectedEof,", "BrokenPipe,", "truncated body error"),
    ("remaining -= recv;", "remaining = 0;", "exact remaining count"),
    ("content_length_byte_chunks_stop_at_exact_boundary",
     "content_length_byte_chunks_stop_after_socket_eof", "exact-boundary regression"),
)
for old, new, label in http_body_mutations:
    if http_body_source.count(old) < 1:
        raise SystemExit(f"HTTP body mutation premise changed: {label}")
    try:
        validate_http_body_source(http_body_source.replace(old, new, 1))
    except SystemExit:
        pass
    else:
        raise SystemExit(f"HTTP body mutation escaped: {label}")

http_design_clause = (
    "s3v4 owns signing; HTTP owns methods/body prefetch/URL serde/core paths. "
    "Content-Length streams exact raw bytes; only chunked transfer parses chunks. "
    "Artifact inference excludes pacing; route-client groups die at the 30s deadline."
)
if (repository / "DESIGN-POLY-OTHERS.md").read_text(encoding="utf-8").count(
    http_design_clause
) != 1:
    raise SystemExit("HTTP Content-Length/chunked design contract changed")

# Portable dispatch is an instruction hot path. The linked function starts are
# monotonic, so dispatch must select their predecessor in logarithmic time,
# reject the predecessor's end/gaps, and then require an exact instruction PC.
portable_decode_path = (
    repository / "contrib/polyasm-runtime/src/portable/decode.rs"
)
portable_decode_bytes = portable_decode_path.read_bytes()
portable_decode_source = portable_decode_bytes.decode("utf-8", errors="strict")
portable_decode_sha256 = (
    "12bdca746d2c4249e52153d5d4214695a3af3c4264aef15da942d7455f91162b"
)
portable_decode_tests = (
    "program_instruction_finds_exact_starts_and_interior_instructions",
    "program_instruction_rejects_boundaries_and_alignment_gaps",
    "program_instruction_matches_linear_reference_for_large_inventory",
)
if hashlib.sha256(portable_decode_bytes).hexdigest() != portable_decode_sha256:
    raise SystemExit("portable dispatch byte identity changed")


def validate_portable_dispatch_source(text):
    start = (
        "    pub(super) fn instruction(\n"
        "        &self,\n"
        "        pc: u32,\n"
        "    ) -> Option<(&Function, &Instruction)> {\n"
    )
    end = "\n    pub(super) fn function_by_pc(&self, pc: u32) -> Option<&Function> {\n"
    if text.count(start) != 1 or text.count(end) != 1:
        raise SystemExit("portable dispatch function boundary changed")
    begin = text.index(start)
    section = text[begin:text.index(end, begin + len(start))]
    requirements = {
        ".partition_point(|function| function.start <= pc)": 1,
        ".checked_sub(1)?,": 1,
        "if pc >= function.end {": 1,
        "return None;": 1,
        "Some((function, function.instruction(pc)?))": 1,
    }
    for fragment, expected in requirements.items():
        if section.count(fragment) != expected:
            raise SystemExit(
                f"portable predecessor dispatch changed: {fragment!r}"
            )
    ordered = (
        ".partition_point(|function| function.start <= pc)",
        ".checked_sub(1)?,",
        "if pc >= function.end {",
        "return None;",
        "Some((function, function.instruction(pc)?))",
    )
    offset = 0
    for fragment in ordered:
        offset = section.find(fragment, offset)
        if offset < 0:
            raise SystemExit(
                f"portable predecessor dispatch lost/reordered {fragment!r}"
            )
        offset += len(fragment)
    for name in portable_decode_tests:
        declaration = re.compile(rf"#\[test\]\s*fn {re.escape(name)}\s*\(")
        if len(declaration.findall(text)) != 1:
            raise SystemExit(f"portable dispatch exact test changed: {name}")


validate_portable_dispatch_source(portable_decode_source)
portable_dispatch_mutations = (
    (
        ".partition_point(|function| function.start <= pc)",
        ".iter().position(|function| function.start <= pc && pc < function.end)",
        "linear function lookup",
    ),
    (
        ".partition_point(|function| function.start <= pc)",
        ".partition_point(|function| function.start == pc)",
        "exact-start-only lookup",
    ),
    ("if pc >= function.end {", "if pc > function.end {", "function end bound"),
    (".checked_sub(1)?,", ".saturating_sub(1),", "predecessor underflow"),
    (
        "Some((function, function.instruction(pc)?))",
        "Some((function, function.instructions.first()?))",
        "exact instruction PC",
    ),
)
for old, new, label in portable_dispatch_mutations:
    if portable_decode_source.count(old) != 1:
        raise SystemExit(f"portable dispatch mutation premise changed: {label}")
    try:
        validate_portable_dispatch_source(
            portable_decode_source.replace(old, new, 1)
        )
    except SystemExit:
        pass
    else:
        raise SystemExit(f"portable dispatch mutation escaped: {label}")

portable_runtime_design = repository / "DESIGN-POLY-RUNTIME.md"
portable_runtime_design_bytes = portable_runtime_design.read_bytes()
if (
    len(portable_runtime_design_bytes) != 14_051
    or hashlib.sha256(portable_runtime_design_bytes).hexdigest()
    != "1eee63ee3955c1fc1362d634c707d27f4be21e4c0677733024f88a725109821b"
):
    raise SystemExit("portable dispatch design byte identity changed")
portable_dispatch_clause = (
    "Dispatch finds the predecessor in monotonically linked function starts, "
    "then proves the function end and exact instruction PC; gaps and "
    "out-of-range PCs remain invalid."
)
normalized_runtime_design = " ".join(
    portable_runtime_design_bytes.decode("utf-8", errors="strict").split()
)
if normalized_runtime_design.count(portable_dispatch_clause) != 1:
    raise SystemExit("portable predecessor dispatch design contract changed")

# The route-only production check is separate from the general campaign. Pin
# its bytes and exercise its descriptor, dependency, publication, cleanup,
# log, orphan, and idle authorities here without launching a gateway.
import importlib.util
import os
import tempfile
from types import SimpleNamespace


route_only_path = repository / "hack/polyasm/wasm_replacement_route_only.py"
route_only_bytes = route_only_path.read_bytes()
route_only_source = route_only_bytes.decode("utf-8", errors="strict")
route_only_sha256 = (
    "2204bf61f7475ae463becbfe7cc2456216cea2b00d89365ab2780074b1d081e1"
)
route_only_source_digest = (
    "fa14f510ea054394edd7d82f13d17d8182dc9ef40fbb51b2f7b466c47202b714"
)
if hashlib.sha256(route_only_bytes).hexdigest() != route_only_sha256:
    raise SystemExit("route-only runner byte identity changed")


def route_section(text, start, end, label):
    if text.count(start) != 1 or text.count(end) != 1:
        raise SystemExit(f"route-only {label} boundary changed")
    begin = text.index(start)
    return text[begin:text.index(end, begin + len(start))]


def route_once(text, fragment, label):
    if text.count(fragment) != 1:
        raise SystemExit(f"route-only authority lost exact {label}")


def route_ordered(text, fragments, label):
    offset = 0
    for fragment in fragments:
        offset = text.find(fragment, offset)
        if offset < 0:
            raise SystemExit(f"route-only {label} lost/reordered {fragment!r}")
        offset += len(fragment)


def validate_route_source(text):
    for fragment, label in (
        ("MAX_SOURCE_BYTES = 1024 * 1024", "source byte cap"),
        ("MAX_DEPENDENCY_BYTES = 8 * 1024 * 1024", "dependency file cap"),
        ("MAX_DEPENDENCY_AGGREGATE_BYTES = 64 * 1024 * 1024", "dependency union cap"),
        ("MAX_DEPENDENCY_COUNT = 4096", "dependency entry cap"),
        ("MAX_ARTIFACT_BYTES = 512 * 1024 * 1024", "artifact byte cap"),
        ("IDLE_INTERVALS = 3", "idle interval count"),
        ("MAX_MAIN_TICKS_PER_INTERVAL = 1", "idle main-tick cap"),
        ("MAX_PROCESS_CPU_PERCENT = 1.0", "idle CPU cap"),
        ('Path("contrib/polyasm-runtime/Cargo.toml"),', "runtime manifest source"),
        ('Path("contrib/polyasm-runtime/src"),', "runtime implementation source"),
        ('Path("crates/wasm-direct-http/Cargo.toml"),', "HTTP manifest source"),
        ('Path("crates/wasm-direct-http/src"),', "HTTP implementation source"),
    ):
        route_once(text, fragment, label)
    scopes = {
        "source": route_section(text, "def source_file(", "\ndef source_digest(", "source reader"),
        "artifact": route_section(text, "def artifact_file(", "\ndef artifact_authority(", "artifact reader"),
        "tree": route_section(text, "def dependency_token_files(", "\ndef dep_info_tokens(", "dependency tree"),
        "dep_info": route_section(text, "def dep_info_tokens(", "\ndef dependency_closure(", "dep-info parser"),
        "dependency": route_section(text, "def dependency_closure(", "\ndef canonical_sha256(", "dependency closure"),
        "copy": route_section(text, "def copy_artifact(", "\ndef privileged_json(", "artifact copy"),
        "idle": route_section(text, "def idle_authority(", "\ndef verify_gateway_logs(", "idle authority"),
        "logs": route_section(text, "def verify_gateway_logs(", "\ndef report_bytes(", "log authority"),
        "report": route_section(text, "def exclusive_report(", "\ndef run_route(", "report publication"),
        "run": route_section(text, "def run_route(", "\ndef parse_args(", "route execution"),
        "args": route_section(text, "def parse_args(", "\ndef main(", "CLI"),
    }
    requirements = {
        "source": (
            "resolved != path", "or path.is_symlink()",
            "or before.st_nlink != 1", "or before.st_size > MAX_SOURCE_BYTES",
            'nofollow = getattr(os, "O_NOFOLLOW", 0)',
            "file_signature(finished) != file_signature(before)",
            "file_signature(after) != file_signature(before)",
        ),
        "artifact": (
            "resolved != path", "or path.is_symlink()", "or before.st_nlink < 1",
            "or before.st_size <= 0", "or before.st_size > MAX_ARTIFACT_BYTES",
            'nofollow = getattr(os, "O_NOFOLLOW", 0)',
            "file_signature(finished) != file_signature(before)",
            "file_signature(after) != file_signature(before)",
        ),
        "tree": (
            "if resolved != path or path.is_symlink():",
            "if stat.S_ISREG(before.st_mode):", "if not stat.S_ISDIR(before.st_mode):",
            "if entry_resolved != entry or entry.is_symlink():",
            "if len(directories) + len(files) > MAX_DEPENDENCY_COUNT:",
            "if file_signature(after) != signature:",
        ),
        "dep_info": (
            "payload = source_file(path)", 'prefix = os.fsencode(artifact) + b": "',
            "not payload.startswith(prefix)", 'or not payload.endswith(b"\\n")',
            'or payload.count(b"\\n") != 1',
            'raw_tokens = payload[len(prefix):-1].split(b" ")',
            "not token or any(byte <= 0x20 or byte == 0x7f for byte in token)",
            "if not token.is_absolute():", "if len(tokens) > MAX_DEPENDENCY_COUNT:",
        ),
        "dependency": (
            '("client", args.client_dep_info, args.client),',
            '("gateway", args.gateway_dep_info, args.polyasm_gateway),',
            '("module", args.log_poly_dep_info, args.log_poly),',
            "if len(paths) > MAX_DEPENDENCY_COUNT:", "len(union) > MAX_DEPENDENCY_COUNT",
            "or aggregate_bytes > MAX_DEPENDENCY_AGGREGATE_BYTES",
            '"schema": "wasm-replacement-route-dependencies-v1",',
        ),
        "copy": (
            "data = artifact_file(source)", "source_metadata = source.lstat()",
            "os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow",
            "owned_modes.add(opened.st_mode)", "written = os.write(descriptor, data[offset:])",
            "owned_modes.add(finished.st_mode)", "bytes(copied) != data",
            "artifact_file(source) != data", "same_inode = (", "owned_identity = (",
            "and stat.S_ISREG(current.st_mode)", "and current.st_mode in owned_modes",
            "and current.st_uid == opened.st_uid", "and current.st_gid == opened.st_gid",
            "if owned_identity:", "elif same_inode:",
        ),
        "idle": (
            "for _ in range(IDLE_INTERVALS):", "syscr != 0",
            "main_ticks > MAX_MAIN_TICKS_PER_INTERVAL",
            "cpu_percent >= MAX_PROCESS_CPU_PERCENT",
            '"gateway idle slope authority failed: "',
        ),
        "logs": (
            'if "POLYASM_WORK_EXECUTION_ERROR" in logs:',
            "records.append(CAMPAIGN.fields(line, prefix))", "if len(records) != 2:",
            'expected_cells = ["-", CELL]',
            'record["oracle_identity"] != response_identity',
            'record["output_identity"] != response_identity',
        ),
        "report": (
            "os.O_RDWR | os.O_CREAT | os.O_EXCL | nofollow",
            "write_report_stream(stream, payload)",
            'report_bytes(json.loads(bytes(readback).decode("utf-8")))',
            "os.link(\n                temp_name, path.name,",
            "linked_temp.st_nlink != 2",
            "final.st_nlink != 1", "os.fsync(parent_descriptor)\n        parent_synced = True",
            "if owned_report_temp(current, opened):", "if parent_dirty and not parent_synced:",
        ),
        "run": (
            "expected_source = canonical_sha256(", "if source_digest() != expected_source:",
            "expected_dependencies = canonical_sha256(", "dependencies = dependency_closure(args)",
            'if dependencies["digest"] != expected_dependencies:',
            "or dependency_closure(args) != dependencies", "CAMPAIGN.wait_route(",
            "CAMPAIGN.client(", "idle = idle_authority(", "CAMPAIGN.close_process_group(",
            "members_after = group_members(prefix, process_group)",
            "if CAMPAIGN.process_group_exists(process_group) or members_after:",
            '"dependencies": dependencies,', "exclusive_report(args.report, report)",
        ),
        "args": (
            'dependency.add_argument("--gateway-dep-info", type=Path, required=True)',
            'dependency.add_argument("--client-dep-info", type=Path, required=True)',
            'dependency.add_argument("--log-poly-dep-info", type=Path, required=True)',
            'route.add_argument("--gateway-dep-info", type=Path, required=True)',
            'route.add_argument("--client-dep-info", type=Path, required=True)',
            'route.add_argument("--log-poly-dep-info", type=Path, required=True)',
            'route.add_argument("--expected-dependency-digest", required=True)',
        ),
    }
    for name, fragments in requirements.items():
        for fragment in fragments:
            route_once(scopes[name], fragment, f"{name}: {fragment}")
    route_ordered(
        scopes["report"],
        ("write_report_stream(stream, payload)", "os.fsync(descriptor)",
         "os.link(\n                temp_name, path.name,",
         "os.unlink(temp_name, dir_fd=parent_descriptor)",
         "os.fsync(parent_descriptor)\n        parent_synced = True"),
        "atomic temp-link publication",
    )
    route_ordered(
        scopes["run"],
        ("if source_digest() != expected_source:",
         'if dependencies["digest"] != expected_dependencies:',
         "source_digest() != expected_source", "CAMPAIGN.wait_route(",
         "CAMPAIGN.client(", "idle = idle_authority(",
         "CAMPAIGN.close_process_group(",
         "if CAMPAIGN.process_group_exists(process_group) or members_after:",
         "exclusive_report(args.report, report)"),
        "route authority lifecycle",
    )


validate_route_source(route_only_source)
route_source_mutations = (
    ("or before.st_nlink != 1\n        or file_signature(checked)",
     "or before.st_nlink < 1\n        or file_signature(checked)", "source hardlink"),
    ("or before.st_nlink < 1", "or before.st_nlink != 1", "artifact hardlink"),
    ('or payload.count(b"\\n") != 1', 'or payload.count(b"\\n") < 1', "dep-info rules"),
    ("if len(directories) + len(files) > MAX_DEPENDENCY_COUNT:",
     "if len(files) > MAX_DEPENDENCY_COUNT:", "directory count"),
    ('("module", args.log_poly_dep_info, args.log_poly),',
     '("module", args.log_poly_dep_info, args.client),', "module descriptor"),
    ("if owned_identity:", "if owned_identity and current.st_nlink == 1:", "hardlink cleanup"),
    ("os.link(\n                temp_name, path.name,",
     "os.replace(\n                temp_name, path.name,", "report overwrite"),
    ('if "POLYASM_WORK_EXECUTION_ERROR" in logs:',
     'if "POLYASM_WORK_EXECUTION_ERROR" == logs:', "error log"),
    ("if len(records) != 2:", "if len(records) < 2:", "duplicate receipt"),
    ("if CAMPAIGN.process_group_exists(process_group) or members_after:",
     "if CAMPAIGN.process_group_exists(process_group) and members_after:", "orphan"),
    ("syscr != 0", "syscr < 0", "idle syscall reads"),
    ('"dependencies": dependencies,', '"dependencies": {},', "report dependencies"),
    ('Path("contrib/polyasm-runtime/Cargo.toml"),',
     'Path("contrib/polyasm-runtime/Cargo.lock"),', "runtime manifest source authority"),
    ('Path("contrib/polyasm-runtime/src"),',
     'Path("contrib/polyasm-runtime/tests"),', "runtime implementation source authority"),
    ('Path("crates/wasm-direct-http/src"),',
     'Path("crates/wasm-direct-http/tests"),', "HTTP source authority"),
)
for old, new, label in route_source_mutations:
    if route_only_source.count(old) != 1:
        raise SystemExit(f"route-only mutation premise changed: {label}")
    try:
        validate_route_source(route_only_source.replace(old, new, 1))
    except SystemExit:
        pass
    else:
        raise SystemExit(f"route-only source mutation escaped: {label}")

route_spec = importlib.util.spec_from_file_location("polyasm_route_only_validate", route_only_path)
if route_spec is None or route_spec.loader is None:
    raise SystemExit("cannot import route-only runner authority")
route_only = importlib.util.module_from_spec(route_spec)
sys.modules[route_spec.name] = route_only
route_spec.loader.exec_module(route_only)
if route_only.source_digest() != route_only_source_digest:
    raise SystemExit("route-only functional source digest changed")

route_decode_path = (
    repository / "contrib/polyasm-runtime/src/portable/decode.rs"
).resolve(strict=True)
route_source_file = route_only.source_file
route_decode_visits = []


def mutate_route_decode(path):
    data = route_source_file(path)
    if path == route_decode_path:
        route_decode_visits.append(path)
        marker = b"partition_point"
        if data.count(marker) != 1:
            raise SystemExit("route-only decode mutation marker changed")
        data = data.replace(marker, b"partition_poinu", 1)
    return data


route_only.source_file = mutate_route_decode
try:
    mutated_route_source_digest = route_only.source_digest()
finally:
    route_only.source_file = route_source_file
if route_decode_visits != [route_decode_path]:
    raise SystemExit("route-only decode source was not hashed exactly once")
if mutated_route_source_digest == route_only_source_digest:
    raise SystemExit("route-only decode mutation did not change source digest")


def expect_route_failure(label, callback):
    try:
        callback()
    except Exception:
        return
    raise SystemExit(f"route-only self-test did not fail closed: {label}")


with tempfile.TemporaryDirectory(prefix="polyasm-route-only-authority-") as raw:
    fixture = Path(raw).resolve(strict=True)
    source = fixture / "source.py"
    source.write_bytes(b"source\n")
    if route_only.source_file(source) != b"source\n":
        raise SystemExit("route-only source descriptor positive control failed")
    (fixture / "source-alias.py").hardlink_to(source)
    expect_route_failure("hardlinked source", lambda: route_only.source_file(source))
    artifact = fixture / "artifact"
    artifact.write_bytes(b"artifact-bytes")
    (fixture / "artifact-alias").hardlink_to(artifact)
    if route_only.artifact_file(artifact) != b"artifact-bytes":
        raise SystemExit("route-only artifact hardlink positive control failed")

    dependency_file = fixture / "dependency-file"
    dependency_file.write_bytes(b"one")
    dependency_directory = fixture / "dependency-directory"
    dependency_directory.mkdir()
    (dependency_directory / "nested").write_bytes(b"two")
    artifacts, dep_infos = [], []
    for index in range(3):
        target = fixture / f"target-{index}"
        target.write_bytes(f"target-{index}".encode("ascii"))
        dep_info = fixture / f"target-{index}.d"
        dep_info.write_bytes(
            os.fsencode(target) + b": " + os.fsencode(dependency_file)
            + b" " + os.fsencode(dependency_directory) + b"\n"
        )
        artifacts.append(target)
        dep_infos.append(dep_info)
    closure = route_only.dependency_closure(SimpleNamespace(
        client=artifacts[0], polyasm_gateway=artifacts[1], log_poly=artifacts[2],
        client_dep_info=dep_infos[0], gateway_dep_info=dep_infos[1],
        log_poly_dep_info=dep_infos[2],
    ))
    if (set(closure["roles"]) != {"client", "gateway", "module"}
            or closure["files"] != 2 or closure["bytes"] != 6
            or len(closure["digest"]) != 64):
        raise SystemExit("route-only three-role dependency positive control failed")
    malformed = fixture / "malformed.d"
    for label, payload in {
        "wrong target": os.fsencode(artifacts[1]) + b": /tmp/x\n",
        "missing newline": os.fsencode(artifacts[0]) + b": /tmp/x",
        "multiple rules": os.fsencode(artifacts[0]) + b": /tmp/x\nx: /tmp/y\n",
        "carriage return": os.fsencode(artifacts[0]) + b": /tmp/x\r\n",
        "empty token": os.fsencode(artifacts[0]) + b":  /tmp/x\n",
        "relative token": os.fsencode(artifacts[0]) + b": relative\n",
    }.items():
        malformed.write_bytes(payload)
        expect_route_failure(
            f"dep-info {label}",
            lambda path=malformed: route_only.dep_info_tokens(path, artifacts[0]),
        )

    copies = fixture / "copies"
    copies.mkdir(mode=0o700)
    copied = copies / "copied"
    route_only.copy_artifact(artifact, copied, False)
    if copied.read_bytes() != b"artifact-bytes" or copied.stat().st_mode & 0o777 != 0o600:
        raise SystemExit("route-only copied artifact differs")
    expect_route_failure("preexisting copy", lambda: route_only.copy_artifact(artifact, copied, False))
    original_write, original_link = route_only.os.write, route_only.os.link
    race_destination, race_alias = copies / "hardlink-race", copies / "hardlink-race-alias"

    def hardlink_then_fail(descriptor, payload):
        del descriptor, payload
        original_link(race_destination, race_alias)
        return 0

    route_only.os.write = hardlink_then_fail
    try:
        expect_route_failure(
            "hardlink-race copy",
            lambda: route_only.copy_artifact(artifact, race_destination, False),
        )
    finally:
        route_only.os.write = original_write
    if race_destination.exists() or not race_alias.is_file():
        raise SystemExit("route-only hardlink-race cleanup differs")

    reports = fixture / "reports"
    reports.mkdir(mode=0o700)
    report = {"schema": "wasm-replacement-route-only-v1", "value": "control"}
    report_path = reports / "report.json"
    route_only.exclusive_report(report_path, report)
    if report_path.read_bytes() != route_only.report_bytes(report):
        raise SystemExit("route-only atomic report positive control failed")
    expect_route_failure("preexisting report", lambda: route_only.exclusive_report(report_path, report))
    failed_report = reports / "failed.json"

    def fail_link(*args, **kwargs):
        del args, kwargs
        raise OSError("injected link failure")

    route_only.os.link = fail_link
    try:
        expect_route_failure("report link", lambda: route_only.exclusive_report(failed_report, report))
    finally:
        route_only.os.link = original_link
    if failed_report.exists() or list(reports.glob(".failed.json.tmp-*")):
        raise SystemExit("route-only failed publication left output")
    expect_route_failure(
        "execution-error log",
        lambda: route_only.verify_gateway_logs(
            "diagnostic POLYASM_WORK_EXECUTION_ERROR fatal", "module", "artifact"
        ),
    )
    expect_route_failure(
        "missing receipts",
        lambda: route_only.verify_gateway_logs("ordinary diagnostic", "module", "artifact"),
    )

    def idle_samples(syscr=0, main=0, process=0):
        return [{
            "clock_ticks": 100, "main_ticks": main if index else 0,
            "nonvoluntary": 0, "process_ticks": process if index else 0,
            "syscr": syscr if index else 0, "timestamp_ns": index * 5_000_000_000,
            "voluntary": 0,
        } for index in range(4)]

    original_sleep, original_metric = route_only.time.sleep, route_only.metric_sample
    route_only.time.sleep = lambda _seconds: None

    def sample_idle(samples):
        iterator = iter(samples)
        route_only.metric_sample = lambda *args, **kwargs: next(iterator)
        return route_only.idle_authority((), 1, 1, fixture, 1)

    try:
        if len(sample_idle(idle_samples())["intervals"]) != 3:
            raise SystemExit("route-only idle positive control changed")
        for label, samples in (
            ("idle syscr", idle_samples(syscr=1)),
            ("idle main", idle_samples(main=2)),
            ("idle CPU", idle_samples(process=5)),
        ):
            expect_route_failure(label, lambda values=samples: sample_idle(values))
    finally:
        route_only.metric_sample = original_metric
        route_only.time.sleep = original_sleep

# The build driver owns the current compiler-epoch path, so it—not this
# validator—must bind the just-built artifacts and their exact top-level Cargo
# dep-info to one focused route invocation. The report check runs before the
# general campaign and any failure is terminal under `set -euo pipefail`.
replacement_bench_path = repository / "hack/polyasm/bench-module-replacement.sh"
replacement_bench_source = replacement_bench_path.read_text(encoding="utf-8")
bench_route_start = (
    "# A focused route check fails fast before the long paired campaign. It binds\n"
)
bench_campaign_start = (
    "python3 hack/polyasm/wasm_replacement_campaign.py \\\n"
    "    --hello-polyasm "
)


def validate_bench_route_source(text):
    if text.count(bench_route_start) != 1 or text.count(bench_campaign_start) != 1:
        raise SystemExit("replacement bench route/campaign boundary changed")
    route_begin = text.index(bench_route_start)
    campaign_begin = text.index(bench_campaign_start, route_begin)
    section = text[route_begin:campaign_begin]
    exact = {
        "python3 -B hack/polyasm/wasm_replacement_route_only.py source-digest": 1,
        "dependency-authority \\\n": 1,
        "python3 -B hack/polyasm/wasm_replacement_route_only.py run \\\n": 1,
        '--gateway-dep-info "${ROUTE_ONLY_GATEWAY_DEP_INFO}"': 2,
        '--client-dep-info "${ROUTE_ONLY_CLIENT_DEP_INFO}"': 2,
        '--log-poly-dep-info "${ROUTE_ONLY_MODULE_DEP_INFO}"': 2,
        '--expected-source-digest "${ROUTE_ONLY_SOURCE_DIGEST}"': 1,
        '--expected-dependency-digest "${ROUTE_ONLY_DEPENDENCY_DIGEST}"': 1,
        '--fresh-after-ns "${ROUTE_ONLY_FRESH_AFTER_NS}"': 1,
        'report.get("schema") != "wasm-replacement-route-only-v1"': 1,
        'report.get("response_bytes") != 20': 1,
        "len(receipts) != 2": 1,
        "len(intervals) != 3": 1,
        'report.get("members_after") != []': 1,
        'interval.get("syscr") != 0': 1,
        'separators=(",", ":")': 1,
    }
    for fragment, expected in exact.items():
        if section.count(fragment) != expected:
            raise SystemExit(
                f"replacement bench route authority changed: {fragment!r}"
            )
    whole_exact = {
        "set -euo pipefail": 1,
        "ROUTE_ONLY_FRESH_AFTER_NS=\"$(python3 -B -c \'import time; print(time.time_ns())\')\"": 1,
        '"${GUEST_TARGET}/polyasm-unknown-unknown/${PROFILE_DIRECTORY}/wasm_direct_scenario_log_filter_http_server.poly"': 1,
        '"${GUEST_TARGET}/polyasm-unknown-unknown/${PROFILE_DIRECTORY}/wasm_direct_scenario_log_filter_http_server.d"': 1,
        'ROUTE_ONLY_GATEWAY="${POLYASM_GATEWAY_TARGET}/${PROFILE_DIRECTORY}/wasm-direct"': 1,
        'ROUTE_ONLY_GATEWAY_DEP_INFO="${POLYASM_GATEWAY_TARGET}/${PROFILE_DIRECTORY}/wasm-direct.d"': 1,
        'ROUTE_ONLY_CLIENT="${CLIENT_TARGET}/${PROFILE_DIRECTORY}/wasm-direct"': 1,
        'ROUTE_ONLY_CLIENT_DEP_INFO="${CLIENT_TARGET}/${PROFILE_DIRECTORY}/wasm-direct.d"': 1,
        'ROUTE_ONLY_MODULE="${POLYASM_MODULES}/wasm_direct_scenario_log_filter_http_server.poly"': 1,
        'ROUTE_ONLY_MODULE_DEP_INFO="${POLYASM_MODULES}/wasm_direct_scenario_log_filter_http_server.d"': 1,
    }
    for fragment, expected in whole_exact.items():
        if text.count(fragment) != expected:
            raise SystemExit(
                f"replacement bench exact artifact boundary changed: {fragment!r}"
            )
    ordered = (
        "ROUTE_ONLY_FRESH_AFTER_NS=",
        "rm -f -- \\\n",
        "cargo +polyasm-stage1 build --locked",
        "--no-default-features --features polyasm-engine",
        "--no-default-features --features bench-http",
        bench_route_start,
        "wasm_replacement_route_only.py source-digest",
        "dependency-authority \\\n",
        "mktemp -d",
        "wasm_replacement_route_only.py run \\\n",
        'report.get("response_bytes") != 20',
        'report.get("members_after") != []',
        'print(f"Wasm replacement route-only report verified: {path}")',
        bench_campaign_start,
    )
    offset = 0
    for fragment in ordered:
        offset = text.find(fragment, offset)
        if offset < 0:
            raise SystemExit(
                f"replacement bench route lifecycle lost/reordered {fragment!r}"
            )
        offset += len(fragment)


validate_bench_route_source(replacement_bench_source)
bench_route_mutations = (
    ('--fresh-after-ns "${ROUTE_ONLY_FRESH_AFTER_NS}"',
     '--fresh-after-ns "0"', "fresh artifacts"),
    ("wasm_replacement_route_only.py run \\\n",
     "wasm_replacement_route_only.py source-digest \\\n", "route execution"),
    ('report.get("response_bytes") != 20',
     'report.get("response_bytes") != 0', "response bytes"),
    ("len(receipts) != 2", "len(receipts) < 2", "receipt count"),
    ("len(intervals) != 3", "len(intervals) < 3", "idle interval count"),
    ('report.get("members_after") != []',
     'report.get("members_after") is None', "orphan inventory"),
    ('interval.get("syscr") != 0',
     'interval.get("syscr") < 0', "idle syscall reads"),
)
for old, new, label in bench_route_mutations:
    if replacement_bench_source.count(old) != 1:
        raise SystemExit(f"replacement bench mutation premise changed: {label}")
    try:
        validate_bench_route_source(replacement_bench_source.replace(old, new, 1))
    except SystemExit:
        pass
    else:
        raise SystemExit(f"replacement bench mutation escaped: {label}")

compiler_owned_source_tests = {
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/domain/link.rs": (
        "absent_final_entry_belongs_only_to_a_work_module",
        "materialized_semantic_callee_type_demotes_ambiguous_callers",
    ),
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/proof.rs": (
        "manifests_are_canonical_before_public_work_encoding",
    ),
}
for relative, names in compiler_owned_source_tests.items():
    source = (repository / relative).read_text(encoding="utf-8")
    for name in names:
        declaration = re.compile(rf"#\[test\]\s*fn {re.escape(name)}\s*\(")
        if len(declaration.findall(source)) != 1:
            raise SystemExit(f"compiler-owned exact test changed: {relative}: {name}")


def verify_responsibility_split(facade_name, module_directory, modules, owners):
    facade_path = repository / facade_name
    module_root = repository / module_directory
    facade = facade_path.read_text(encoding="utf-8")
    observed = {
        path.name for path in module_root.glob("*.rs") if path != facade_path
    }
    expected = {f"{module}.rs" for module in modules}
    if observed != expected:
        raise SystemExit(
            f"{facade_name} responsibility inventory changed: {sorted(observed)}"
        )
    sources = {
        path.name: path.read_text(encoding="utf-8")
        for path in module_root.glob("*.rs")
        if path != facade_path
    }
    for module in modules:
        declaration = f"mod {module};"
        if facade.count(declaration) != 1:
            raise SystemExit(f"{facade_name} lost exact module {module}")
    for marker, owner in owners.items():
        matches = [name for name, source in sources.items() if marker in source]
        if matches != [owner] or marker in facade:
            raise SystemExit(
                f"{facade_name} responsibility {marker!r} is not isolated: "
                f"{matches!r}"
            )


verify_responsibility_split(
    "contrib/polyasm-compiler/src/bridge.rs",
    "contrib/polyasm-compiler/src/bridge",
    ("eligibility", "lowering", "source", "tests", "value"),
    {
        "pub(crate) fn validate_llvm_eligibility": "eligibility.rs",
        "pub(crate) enum GuestMemory": "lowering.rs",
        "pub(crate) enum AotSourceKind": "source.rs",
        "fn portable_clif_has_hidden_memory_and_is_deterministic": "tests.rs",
        "pub(super) fn load": "value.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-compiler/src/partition.rs",
    "contrib/polyasm-compiler/src/partition",
    (
        "closing",
        "demand",
        "liveness",
        "measured",
        "model",
        "partitioner",
        "tests",
    ),
    {
        "pub(super) fn close_region": "closing.rs",
        "pub(super) fn conservative_visits": "demand.rs",
        "pub(super) struct Liveness": "liveness.rs",
        "pub fn apply_measured_region_counters": "measured.rs",
        "pub struct GraphPlan": "model.rs",
        "pub struct GraphPartitioner": "partitioner.rs",
        "fn independently_places_float_and_integer_subgraphs": "tests.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-compiler/src/emit/canonical.rs",
    "contrib/polyasm-compiler/src/emit/canonical",
    ("effect", "orchestration", "scalar", "tests", "value"),
    {
        "pub(super) fn decode_effect": "effect.rs",
        "pub(super) fn reconstruct": "orchestration.rs",
        "pub(super) fn decode_const": "scalar.rs",
        "fn canonical_artifact_is_independent_of_later_source_mutation": "tests.rs",
        "pub(super) fn decode_operand_as": "value.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-compiler/src/emit/ebpf.rs",
    "contrib/polyasm-compiler/src/emit/ebpf",
    ("encoding", "lowering", "tests", "validation"),
    {
        "pub struct EbpfInstruction": "encoding.rs",
        "pub(super) fn lower_program": "lowering.rs",
        "fn emits_raw_exit_stream": "tests.rs",
        "pub(crate) fn validate_program": "validation.rs",
    },
)
ebpf_emit_facade = (
    repository / "contrib/polyasm-compiler/src/emit/ebpf.rs"
).read_text(encoding="utf-8")
ebpf_emit_abi = (
    repository / "contrib/polyasm-compiler/src/emit/ebpf_abi.rs"
).read_text(encoding="utf-8")
ebpf_emit_elf = (
    repository / "contrib/polyasm-compiler/src/emit/ebpf_elf.rs"
).read_text(encoding="utf-8")
for declaration in (
    "use super::ebpf_elf as elf;",
    "pub use super::ebpf_abi::{",
):
    if ebpf_emit_facade.count(declaration) != 1:
        raise SystemExit(f"eBPF natural sibling binding changed: {declaration}")
if (
    ebpf_emit_abi.count("pub struct UserEbpfAbi") != 1
    or "pub struct UserEbpfAbi" in ebpf_emit_facade
    or ebpf_emit_elf.count(
        "pub(super) fn object(kind: EbpfProgramKind, code: &[u8])"
    )
    != 1
    or "pub(super) fn object(kind: EbpfProgramKind" in ebpf_emit_facade
):
    raise SystemExit("eBPF ABI/ELF responsibility owner changed")
canonical_rust_module = """define_canonical_module! {
    visibility = pub(super);
    debug = remove;
}"""
verify_responsibility_split(
    "contrib/polyasm-compiler/src/emit/rust.rs",
    "contrib/polyasm-compiler/src/emit/rust",
    ("instruction", "names", "orchestration", "tests", "validation", "value"),
    {
        "pub(super) fn emit_instruction": "instruction.rs",
        "pub(super) struct RegisterNames": "names.rs",
        "pub(super) fn emit_structural": "orchestration.rs",
        "fn exact_mode_uses_typed_bindings_not_embedded_source": "tests.rs",
        canonical_rust_module: "validation.rs",
        "pub(super) fn rust_binary": "value.rs",
    },
)
if (
    repository
    / "contrib/polyasm-compiler/src/emit/rust/validation.rs"
).read_text(encoding="utf-8").count(canonical_rust_module) != 1:
    raise SystemExit("Rust canonical-module macro authority is not singular")
verify_responsibility_split(
    "contrib/polyasm-compiler/src/emit/wasm.rs",
    "contrib/polyasm-compiler/src/emit/wasm",
    (
        "function",
        "instruction",
        "memory",
        "model",
        "sections",
        "tests",
        "validation",
        "value",
    ),
    {
        "pub(super) fn emit_function(": "function.rs",
        "pub(super) fn emit_instruction(": "instruction.rs",
        "pub(super) fn emit_big_load(": "memory.rs",
        "pub const ATOMIC_SECTION": "model.rs",
        "pub(super) fn emit_type_section(": "sections.rs",
        "fn emits_import_free_fixed_memory_module": "tests.rs",
        "pub(super) fn validate_module(": "validation.rs",
        "pub(super) fn wasm_binary(": "value.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-compiler/src/cost.rs",
    "contrib/polyasm-compiler/src/cost",
    ("additive", "evaluation", "paper", "test_support"),
    {
        "impl SharedActivationCost": "additive.rs",
        "pub fn candidates_with_environment_and_cost": "evaluation.rs",
        "impl PaperCrossover": "paper.rs",
        "pub(super) fn empty_report": "test_support.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-compiler/src/placement.rs",
    "contrib/polyasm-compiler/src/placement",
    ("demand", "evidence", "fixed_charge", "test_support", "tests"),
    {
        "pub fn validate_measured_root_counters": "demand.rs",
        "pub(super) fn plan_fingerprint": "evidence.rs",
        "pub(super) fn exact_fixed_charge": "fixed_charge.rs",
        "pub(super) fn mixed_guest": "test_support.rs",
        "fn places_one_bytecode_guest_across_every_required_runtime_lane": "tests.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-runtime/src/portable/machine.rs",
    "contrib/polyasm-runtime/src/portable/machine",
    (
        "abi",
        "arithmetic",
        "control",
        "convert",
        "float",
        "host",
        "memory",
        "stack",
        "state",
        "tests",
    ),
    {
        "pub(super) fn initialize_arguments": "abi.rs",
        "fn checked_div_i64": "arithmetic.rs",
        "fn compare_unsigned": "control.rs",
        "pub(super) fn convert": "convert.rs",
        "pub(super) fn float(": "float.rs",
        "pub(super) fn host_call": "host.rs",
        "fn checked_bound": "memory.rs",
        "pub(super) fn push_frame": "stack.rs",
        "pub(super) struct Machine": "state.rs",
        "fn mixed_arguments_use_independent_integer_and_float_banks": "tests.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-runtime/src/auto.rs",
    "contrib/polyasm-runtime/src/auto",
    ("defaults", "executor", "tests"),
    {
        "impl AutoPlacement": "defaults.rs",
        "impl Tier1RegionExecutor": "executor.rs",
        "fn one_guest_selects_wasm_and_retains_every_auto_lane": "tests.rs",
        "preparation.activation.lane == ExecutionLane::Wasm": "tests.rs",
        "preparation.target == Target::Wasm": "tests.rs",
        "GlobalPlacementProof::PortableBootstrap": "tests.rs",
        '"missing retained {lane:?} candidate"': "tests.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/mod.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine",
    (
        "api",
        "arithmetic",
        "control",
        "execution",
        "guest",
        "host",
        "memory",
        "model",
        "state",
        "tests",
        "validation",
    ),
    {
        "pub(in crate::ebpf) fn region(": "api.rs",
        "pub(super) fn alu(": "arithmetic.rs",
        "pub(super) fn jump(": "control.rs",
        "pub(super) fn run_inner(": "execution.rs",
        "pub(super) fn guest_load(": "guest.rs",
        "pub(super) fn helper(": "host.rs",
        "pub(super) fn load(": "memory.rs",
        "pub(in crate::ebpf) struct Machine": "model.rs",
        "pub(super) fn read(": "state.rs",
        "fn exposes_only_the_exact_fixed_input_length": "tests.rs",
        "pub(in crate::ebpf) fn validate_code": "validation.rs",
    },
)
ebpf_machine_facade = (
    repository / "contrib/polyasm-runtime/src/ebpf/ebpf_machine/mod.rs"
).read_text(encoding="utf-8")
for module in (
    "api",
    "arithmetic",
    "control",
    "execution",
    "guest",
    "host",
    "memory",
    "model",
    "state",
    "tests",
    "validation",
):
    binding = f"mod {module};"
    if ebpf_machine_facade.count(binding) != 1:
        raise SystemExit(f"eBPF machine module ownership changed: {module}")
if "#[path" in ebpf_machine_facade:
    raise SystemExit("eBPF machine must use natural module ownership")
if ebpf_machine_facade.count(
    "#[cfg(test)]\nmod tests;"
) != 1:
    raise SystemExit("eBPF machine test cfg ownership changed")
ebpf_facade = (
    repository / "contrib/polyasm-runtime/src/ebpf.rs"
).read_text(encoding="utf-8")
conformance_root = (
    repository / "contrib/polyasm-runtime/src/ebpf/conformance"
)
conformance_facade = conformance_root.with_suffix(".rs").read_text(
    encoding="utf-8"
)
if ebpf_facade.count("#[cfg(test)]\nmod conformance;") != 1:
    raise SystemExit("eBPF conformance parent ownership changed")
if "#[path" in ebpf_facade or "#[path" in conformance_facade:
    raise SystemExit("eBPF conformance must use natural module ownership")
expected_conformance = (
    "corpus.rs",
    "negative_corpus.rs",
    "negative_source.rs",
)
observed_conformance = tuple(
    sorted(path.name for path in conformance_root.glob("*.rs"))
)
if observed_conformance != expected_conformance:
    raise SystemExit("eBPF conformance child inventory changed")
for source in expected_conformance:
    module = source.removesuffix(".rs")
    if conformance_facade.count(f"mod {module};") != 1:
        raise SystemExit(f"eBPF conformance child ownership changed: {module}")
verify_responsibility_split(
    "contrib/polyasm-runtime/src/feedback.rs",
    "contrib/polyasm-runtime/src/feedback",
    ("measured", "optimizer", "refresh", "replacement", "tests", "types"),
    {
        "pub fn replan_measured": "measured.rs",
        "pub struct RuntimeOptimizer": "optimizer.rs",
        "pub fn refresh": "refresh.rs",
        "pub(super) fn measured_replacements": "replacement.rs",
        "fn measured_replan_binds_digest_epoch_complete_counters_and_plan": "tests.rs",
        "pub enum AdaptiveError": "types.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-runtime/src/hybrid.rs",
    "contrib/polyasm-runtime/src/hybrid",
    (
        "execution",
        "lane_measurement",
        "measured",
        "plan_transaction",
        "test_support",
    ),
    {
        "pub fn invoke_entry": "execution.rs",
        "pub(super) struct LaneMeasurementPass": "lane_measurement.rs",
        "pub fn measured_demand_snapshot": "measured.rs",
        "pub(crate) fn replace_runtime_plans": "plan_transaction.rs",
        "pub(super) struct RecordingExecutor": "test_support.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-runtime/src/wasm.rs",
    "contrib/polyasm-runtime/src/wasm",
    (
        "artifact",
        "decode",
        "execute",
        "model",
        "protection",
        "static_memory",
        "tests",
    ),
    {
        "pub struct WasmArtifact": "artifact.rs",
        "pub fn decode(bytes: &[u8])": "decode.rs",
        "pub fn invoke<H: Host + ?Sized>(": "execute.rs",
        "pub struct Module": "model.rs",
        "pub struct WasmProtectionPlan": "protection.rs",
        "pub(super) fn derive_static_memory": "static_memory.rs",
        "fn static_memory_proof_elides_guards_and_reduces_runtime_ticks": "tests.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-runtime/src/verilog.rs",
    "contrib/polyasm-runtime/src/verilog",
    ("elaborate", "execution", "lexer", "model", "parser", "syntax", "tests"),
    {
        "pub(super) fn parse(\n    source: &str,\n    board: &FpgaBoard,\n    contract: &Function,": "elaborate.rs",
        "pub(super) fn execute<M>(": "execution.rs",
        "pub(super) struct Lexer<'input>": "lexer.rs",
        "pub(super) struct EmittedDesign": "model.rs",
        "pub(super) fn parse_design": "parser.rs",
        "pub(super) struct Design": "syntax.rs",
        "fn executes_the_complete_combinational_subset_with_static_cycles": "tests.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-runtime/src/verilog/elaborate.rs",
    "contrib/polyasm-runtime/src/verilog/elaborate",
    ("atomic", "contract", "instruction", "support", "validation"),
    {
        "pub(super) fn validate_module": "atomic.rs",
        "pub(super) fn verify_design": "contract.rs",
        "pub(super) fn assignments": "instruction.rs",
        "pub(super) fn atomic_module_ports": "support.rs",
        "pub(super) fn validate_combinational_main": "validation.rs",
    },
)
verify_responsibility_split(
    "contrib/polyasm-format/src/pulley.rs",
    "contrib/polyasm-format/src/pulley",
    ("codec", "model", "tests", "validation"),
    {
        "pub(super) const HEADER_SIZE": "codec.rs",
        "pub struct Image": "model.rs",
        "fn canonical_image_round_trips_exactly": "tests.rs",
        "pub fn verify(image: &Image)": "validation.rs",
    },
)

verify_responsibility_split(
    "contrib/polyasm-format/src/pulley/codec.rs",
    "contrib/polyasm-format/src/pulley/codec",
    ("reader", "writer"),
    {
        "pub fn decode(section: &Section)": "reader.rs",
        "pub fn encode(image: &Image)": "writer.rs",
    },
)

verify_responsibility_split(
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/object.rs",
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/object",
    ("codec", "executable_translation", "link", "model", "tests"),
    {
        "impl Object": "codec.rs",
        "pub(super) fn translate": "executable_translation.rs",
        "pub(crate) fn link": "link.rs",
        "pub(crate) const MAGIC": "model.rs",
        "fn compiler_instance_provenance_round_trips": "tests.rs",
    },
)

verify_responsibility_split(
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/object/codec.rs",
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/object/codec",
    ("domain", "io", "work"),
    {
        "pub(super) fn encode_domain": "domain.rs",
        "pub(super) struct Writer": "io.rs",
        "pub(super) fn encode_work": "work.rs",
    },
)
verify_responsibility_split(
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/domain.rs",
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/domain",
    (
        "capability",
        "contract",
        "encoding",
        "function",
        "link",
        "model",
        "module_lowering",
        "source",
    ),
    {
        "pub(super) fn derive_always_scopes": "capability.rs",
        "pub(super) fn domain_signature": "contract.rs",
        "pub(super) struct Module": "encoding.rs",
        "pub(super) struct FunctionEmitter": "function.rs",
        "pub(crate) fn finish": "link.rs",
        "pub(crate) struct Fragment": "model.rs",
        "pub(crate) fn collect": "module_lowering.rs",
        "pub(super) fn original_source_bytes": "source.rs",
    },
)
verify_responsibility_split(
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/domain/function.rs",
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/domain/function",
    ("control", "expression", "place"),
    {
        "pub(super) fn emit_terminator": "control.rs",
        "pub(super) fn emit_assignment": "expression.rs",
        "pub(super) fn place_register": "place.rs",
    },
)
verify_responsibility_split(
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley.rs",
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley",
    ("atomic", "compile", "image", "memory", "model", "module", "tests"),
    {
        "pub(super) fn closed_atomic_name": "atomic.rs",
        "pub(crate) fn compile": "compile.rs",
        "impl PortableImage": "image.rs",
        "pub(super) fn closed_libcall_name": "memory.rs",
        "pub(crate) struct CompiledImages": "model.rs",
        "pub(super) use state::PulleyModule": "module.rs",
        "fn only_compiler_memory_helpers_occupy_the_reserved_namespace": "tests.rs",
    },
)
verify_responsibility_split(
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley/image.rs",
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley/image",
    ("abi", "relocation"),
    {
        "pub(crate) fn function_abi": "abi.rs",
        "pub(crate) fn relocatable": "relocation.rs",
    },
)
verify_responsibility_split(
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley/module.rs",
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley/module",
    ("backend", "instruction", "state"),
    {
        "impl Module for PulleyModule": "backend.rs",
        "pub(super) fn normalize_wide_instructions": "instruction.rs",
        "struct PulleyModule": "state.rs",
    },
)
verify_responsibility_split(
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley/atomic.rs",
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley/atomic",
    ("lowering",),
    {
        "pub(in crate::driver::polyasm::pulley) fn build_closed_atomic_helper": "lowering.rs",
    },
)
verify_responsibility_split(
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley/memory.rs",
    "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley/memory",
    ("lowering",),
    {
        "pub(in crate::driver::polyasm::pulley) fn build_closed_memory_libcall": "lowering.rs",
    },
)

root_lock = tomllib.loads((repository / "Cargo.lock").read_text(encoding="utf-8"))
for name, checksum in lalrpop_checksums.items():
    packages = [package for package in root_lock.get("package", []) if package.get("name") == name]
    if len(packages) != 1 or packages[0].get("version") != lalrpop_version or \
            packages[0].get("checksum") != checksum or \
            packages[0].get("source") != "registry+https://github.com/rust-lang/crates.io-index":
        raise SystemExit(f"Cargo.lock {name} pin is not the trusted {lalrpop_version} release")
q6_lock = tomllib.loads(
    (repository / "contrib/indis26-lakehouse-q6/Cargo.lock").read_text(
        encoding="utf-8"
    )
)
for name, checksum in lalrpop_checksums.items():
    packages = [
        package
        for package in q6_lock.get("package", [])
        if package.get("name") == name
    ]
    if (
        len(packages) != 1
        or packages[0].get("version") != lalrpop_version
        or packages[0].get("checksum") != checksum
        or packages[0].get("source")
        != "registry+https://github.com/rust-lang/crates.io-index"
    ):
        raise SystemExit(
            f"Q6 Cargo.lock {name} pin is not the trusted {lalrpop_version} release"
        )
runtime_packages = [
    package
    for package in q6_lock.get("package", [])
    if package.get("name") == "polyasm-runtime"
]
compiler_packages = [
    package
    for package in q6_lock.get("package", [])
    if package.get("name") == "polyasm-compiler"
]
core_packages = [
    package
    for package in q6_lock.get("package", [])
    if package.get("name") == "wasm-direct-core"
]
if (
    len(runtime_packages) != 1
    or len(compiler_packages) != 1
    or len(core_packages) != 1
):
    raise SystemExit("Q6 Cargo.lock lacks the PolyASM compiler closure")
if "polyasm-compiler" not in set(runtime_packages[0].get("dependencies", [])):
    raise SystemExit("Q6 Cargo.lock lacks the runtime compiler edge")
# The ePipe parser is `wasm-direct-core`'s alone: the Verilog emulator and the
# source frontend are self-authored, so no `contrib` manifest names LALRPOP at
# all and Cargo resolves it only beneath this core.
if not {
    "lalrpop",
    "lalrpop-util",
} <= set(core_packages[0].get("dependencies", [])):
    raise SystemExit("Q6 Cargo.lock lacks the ePipe parser edges")
PY

function require_text() {
    local FILE="$1"
    local PATTERN="$2"
    local DESCRIPTION="$3"
    if ! rg -q -- "${PATTERN}" "${FILE}"; then
        echo "Error: ${DESCRIPTION}: ${FILE}" >&2
        exit 1
    fi
}

# A name filter that selects nothing still exits 0, so a filtered `cargo test`
# proves only what its measured count says. Every filtered invocation runs
# through this, which fails on any count other than the one named.
function require_test_count() {
    local EXPECTED="$1"
    local DESCRIPTION="$2"
    shift 2
    local REPORT="${TEMPORARY_DIRECTORY}/filtered-test-count"
    local OBSERVED
    cargo test "$@" | tee "${REPORT}"
    if rg -q '^test .+ \.\.\. ignored(?:, .*)?$' "${REPORT}"; then
        echo "Error: ${DESCRIPTION}: ignored tests escaped exact execution" >&2
        exit 1
    fi
    OBSERVED="$(rg -o -r '$1' '^test result: ok\. ([0-9]+) passed' "${REPORT}" || true)"
    if [ "${OBSERVED}" != "${EXPECTED}" ]; then
        echo "Error: ${DESCRIPTION}: ${EXPECTED} tests expected, ${OBSERVED:-none} ran" >&2
        exit 1
    fi
}

function require_test_identities() {
    local DESCRIPTION="$1"
    shift
    local REPORT="${TEMPORARY_DIRECTORY}/filtered-test-count"
    local OBSERVED
    local EXPECTED
    OBSERVED="$(rg -o -r '$1' '^test ([^ ]+)(?: - should panic)? \.\.\. ok$' "${REPORT}" | sort)"
    EXPECTED="$(printf '%s\n' "$@" | sort)"
    if [ "${OBSERVED}" != "${EXPECTED}" ]; then
        echo "Error: ${DESCRIPTION}: test identities differ" >&2
        printf 'Expected:\n%s\nObserved:\n%s\n' "${EXPECTED}" "${OBSERVED}" >&2
        exit 1
    fi
}

function validate_pulley32_filetests() {
    local WORKSPACE="${REPOSITORY_ROOT}/3rd/contrib/wasmtime"
    local RUN_ROOT="${TEMPORARY_DIRECTORY}/pulley32-filetests"
    local TARGET="${RUN_ROOT}/target"
    local SNAPSHOT="${RUN_ROOT}/input"
    local LOAD="${WORKSPACE}/cranelift/filetests/filetests/isa/pulley32/load.clif"
    local STORE="${WORKSPACE}/cranelift/filetests/filetests/isa/pulley32/store.clif"
    local WAT_RELATIVE='tests/disas/pulley/pulley32_memory32.wat'
    local WAT="${WORKSPACE}/${WAT_RELATIVE}"
    local CLIF_REPORT="${TEMPORARY_DIRECTORY}/pulley32-filetests.clif"
    local CLIF_OBSERVED
    local CLIF_EXPECTED

    mkdir -p "${SNAPSHOT}"
    cp -- "${LOAD}" "${SNAPSHOT}/load.clif"
    cp -- "${STORE}" "${SNAPSHOT}/store.clif"
    cp -- "${WAT}" "${SNAPSHOT}/pulley32_memory32.wat"

    (
        # Cargo resolves configuration from its physical working directory,
        # not the absolute manifest's ancestors. This avoids the repository
        # configuration's optional WASI SDK paths while the test child still
        # enters the package root and discovers the authoritative WAT corpus.
        cd "${RUN_ROOT}"
        unset WASI_SDK_PATH WASI_SYSROOT WASMTIME_TEST_NO_HOG_MEMORY
        export CARGO_TARGET_DIR="${TARGET}"
        export CRANELIFT_FILETESTS_THREADS=1
        export CRANELIFT_TEST_BLESS=0
        export RUSTUP_TOOLCHAIN=nightly
        export WASMTIME_TEST_BLESS=0

        if ! cargo run --locked \
            --manifest-path "${WORKSPACE}/cranelift/Cargo.toml" \
            --bin clif-util --no-default-features --features pulley -- \
            test -v "${LOAD}" "${STORE}" \
            2>&1 | tee "${CLIF_REPORT}"; then
            echo 'Error: the Pulley32 CLIF filetests failed.' >&2
            exit 1
        fi
        CLIF_OBSERVED="$(sed -n \
            's/^[0-9][0-9]*\.[0-9][0-9][0-9] //p' \
            "${CLIF_REPORT}" | sort)"
        CLIF_EXPECTED="$(printf '%s\n' "${LOAD}" "${STORE}" | sort)"
        if [ "${CLIF_OBSERVED}" != "${CLIF_EXPECTED}" ] || \
            [ "$(sed -n '$p' "${CLIF_REPORT}")" != '2 tests' ]; then
            echo 'Error: the Pulley32 CLIF filetest identities differ.' >&2
            printf 'Expected:\n%s\nObserved:\n%s\n' \
                "${CLIF_EXPECTED}" "${CLIF_OBSERVED}" >&2
            exit 1
        fi

        require_test_count 1 'the Pulley32 memory32 disassembly fixture' \
            --locked --manifest-path "${WORKSPACE}/Cargo.toml" \
            -p wasmtime-cli --test disas -- \
            --exact --format pretty --test-threads=1 \
            "./${WAT_RELATIVE}"
        require_test_identities \
            'the Pulley32 memory32 disassembly fixture' \
            "./${WAT_RELATIVE}"
        require_text "${TEMPORARY_DIRECTORY}/filtered-test-count" \
            '^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; 2220 filtered out; finished in [0-9]+\.[0-9][0-9]s$' \
            'the Pulley32 memory32 disassembly fixture count'
    )

    cmp -- "${LOAD}" "${SNAPSHOT}/load.clif"
    cmp -- "${STORE}" "${SNAPSHOT}/store.clif"
    cmp -- "${WAT}" "${SNAPSHOT}/pulley32_memory32.wat"
    remove_validation_directory "${RUN_ROOT}"
}

function wasm_memory_limits() {
    local MODULE="$1"
    local LABEL="$2"
    local MODE="$3"

    python3 - "${MODULE}" "${LABEL}" "${MODE}" <<'PY'
from pathlib import Path
import sys


module = Path(sys.argv[1])
label = sys.argv[2]
mode = sys.argv[3]
data = module.read_bytes()
offset = 0
memories = []


def fail(message):
    raise SystemExit(f"{label}: {message}: {module}")


def byte(limit):
    global offset
    if offset >= limit:
        fail("truncated Wasm binary")
    value = data[offset]
    offset += 1
    return value


def unsigned(limit, bits=32):
    global offset
    value = 0
    shift = 0
    for _ in range((bits + 6) // 7):
        current = byte(limit)
        value |= (current & 0x7f) << shift
        if current & 0x80 == 0:
            if value >= 1 << bits:
                fail(f"unsigned LEB exceeds u{bits}")
            return value
        shift += 7
    fail(f"unterminated unsigned u{bits} LEB")


def skip_signed(limit, bits=64):
    for _ in range((bits + 6) // 7):
        if byte(limit) & 0x80 == 0:
            return
    fail(f"unterminated signed s{bits} LEB")


def skip_name(limit):
    global offset
    length = unsigned(limit)
    if length > limit - offset:
        fail("truncated Wasm name")
    offset += length


def skip_reference_type(limit):
    first = byte(limit)
    if first in (0x63, 0x64):
        skip_signed(limit, 33)


def limits(limit, source):
    flags = unsigned(limit)
    if flags & ~0x0f:
        fail(f"{source} uses unsupported memory limit flags {flags:#x}")
    bits = 64 if flags & 0x04 else 32
    minimum = unsigned(limit, bits)
    maximum = unsigned(limit, bits) if flags & 0x01 else None
    if flags & 0x08:
        unsigned(limit)
    if flags & 0x02 and maximum is None:
        fail(f"{source} shared memory omits its required maximum")
    memories.append((source, minimum, maximum))


def imports(limit):
    count = unsigned(limit)
    for index in range(count):
        skip_name(limit)
        skip_name(limit)
        kind = byte(limit)
        if kind == 0x00:
            unsigned(limit)
        elif kind == 0x01:
            skip_reference_type(limit)
            flags = unsigned(limit)
            unsigned(limit)
            if flags & 0x01:
                unsigned(limit)
        elif kind == 0x02:
            limits(limit, f"imported memory {index}")
        elif kind == 0x03:
            skip_reference_type(limit)
            byte(limit)
        elif kind == 0x04:
            byte(limit)
            unsigned(limit)
        else:
            fail(f"import {index} has unknown descriptor {kind:#x}")


if len(data) < 8 or data[:8] != b"\x00asm\x01\x00\x00\x00":
    fail("invalid core Wasm header")
offset = 8
while offset < len(data):
    section = byte(len(data))
    size = unsigned(len(data))
    end = offset + size
    if end > len(data):
        fail(f"section {section} extends past end of file")
    if section == 2:
        imports(end)
    elif section == 5:
        count = unsigned(end)
        for index in range(count):
            limits(end, f"defined memory {index}")
    if section in (2, 5) and offset != end:
        fail(f"section {section} has trailing or malformed memory metadata")
    offset = end

if not memories:
    fail("module has no linear memory to pin")
if mode == "minimum-bytes":
    if len(memories) != 1:
        fail(f"expected exactly one linear memory, found {len(memories)}")
    print(memories[0][1] * 65536)
elif mode == "require-fixed":
    for source, minimum, maximum in memories:
        if maximum is None:
            fail(f"{source} is growable because it has no maximum")
        if minimum != maximum:
            fail(
                f"{source} is growable because min={minimum} and max={maximum}"
            )
else:
    fail(f"unknown memory audit mode {mode!r}")
PY
}

function require_fixed_wasm_memory() {
    wasm_memory_limits "$1" "$2" require-fixed
}

function wasm_initial_memory_bytes() {
    wasm_memory_limits "$1" "$2" minimum-bytes
}

# The Wasmtime comparison engine reserves 64 MiB for guest linear memory.
# Probe the unchanged guest first so a larger static image raises this floor
# instead of being linked against an arbitrary, undersized maximum.
FIXED_WASM_RUNTIME_BYTES=$((64 * 1024 * 1024))
WASM32_ADDRESS_SPACE_BYTES=$((4 * 1024 * 1024 * 1024))

function build_fixed_wasm_package() {
    local LABEL="$1"
    local TARGET_DIRECTORY="$2"
    local PROFILE_DIRECTORY="$3"
    local ARTIFACT="$4"
    shift 4

    local PROBE_TARGET_DIRECTORY="${TARGET_DIRECTORY}.memory-probe"
    local PROBE_MODULE="${PROBE_TARGET_DIRECTORY}/wasm32-unknown-unknown/${PROFILE_DIRECTORY}/${ARTIFACT}"
    local REQUIRED_BYTES
    local FIXED_BYTES

    cargo build "$@" \
        --target wasm32-unknown-unknown \
        --target-dir "${PROBE_TARGET_DIRECTORY}"
    if [ ! -s "${PROBE_MODULE}" ]; then
        echo "Error: ${LABEL} memory probe is missing: ${PROBE_MODULE}" >&2
        exit 1
    fi
    wasm-tools validate "${PROBE_MODULE}"
    REQUIRED_BYTES="$(wasm_initial_memory_bytes \
        "${PROBE_MODULE}" \
        "${LABEL} memory probe")"
    if ! [[ "${REQUIRED_BYTES}" =~ ^[1-9][0-9]*$ ]]; then
        echo "Error: ${LABEL} has an invalid initial memory size: ${REQUIRED_BYTES}" >&2
        exit 1
    fi

    FIXED_BYTES="${FIXED_WASM_RUNTIME_BYTES}"
    if [ "${REQUIRED_BYTES}" -gt "${FIXED_BYTES}" ]; then
        FIXED_BYTES="${REQUIRED_BYTES}"
    fi
    if [ "${FIXED_BYTES}" -gt "${WASM32_ADDRESS_SPACE_BYTES}" ]; then
        echo "Error: ${LABEL} requires ${FIXED_BYTES} bytes, beyond wasm32." >&2
        exit 1
    fi
    echo "Fixed Wasm memory: ${LABEL}: static=${REQUIRED_BYTES}, linked=${FIXED_BYTES} bytes"

    cargo rustc "$@" \
        --target wasm32-unknown-unknown \
        --target-dir "${TARGET_DIRECTORY}" \
        -- \
        -C "link-arg=--initial-memory=${FIXED_BYTES}" \
        -C "link-arg=--max-memory=${FIXED_BYTES}"
}

FIXED_WASM_CONTROL="${TEMPORARY_DIRECTORY}/fixed-memory-control.wasm"
GROWABLE_WASM_CONTROL="${TEMPORARY_DIRECTORY}/growable-memory-control.wasm"
BOUNDED_GROWABLE_WASM_CONTROL="${TEMPORARY_DIRECTORY}/bounded-growable-memory-control.wasm"
printf '%b' \
    '\x00asm\x01\x00\x00\x00\x05\x04\x01\x01\x01\x01' \
    >"${FIXED_WASM_CONTROL}"
printf '%b' \
    '\x00asm\x01\x00\x00\x00\x05\x03\x01\x00\x01' \
    >"${GROWABLE_WASM_CONTROL}"
printf '%b' \
    '\x00asm\x01\x00\x00\x00\x05\x04\x01\x01\x01\x02' \
    >"${BOUNDED_GROWABLE_WASM_CONTROL}"
wasm-tools validate "${FIXED_WASM_CONTROL}"
wasm-tools validate "${GROWABLE_WASM_CONTROL}"
wasm-tools validate "${BOUNDED_GROWABLE_WASM_CONTROL}"
require_fixed_wasm_memory "${FIXED_WASM_CONTROL}" 'fixed-memory positive control'
if require_fixed_wasm_memory \
    "${GROWABLE_WASM_CONTROL}" \
    'growable-memory negative control' \
    >/dev/null 2>&1; then
    echo 'Error: fixed Wasm memory audit accepted a growable memory.' >&2
    exit 1
fi
if require_fixed_wasm_memory \
    "${BOUNDED_GROWABLE_WASM_CONTROL}" \
    'bounded-growable-memory negative control' \
    >/dev/null 2>&1; then
    echo 'Error: fixed Wasm memory audit accepted bounded growable memory.' >&2
    exit 1
fi

function audit_work_module_plan() {
    local LABEL="$1"
    local MODULE="$2"
    local REPORT_PREFIX="$3"
    local INSPECTION="${TEMPORARY_DIRECTORY}/${REPORT_PREFIX}.inspect"
    local PLAN="${TEMPORARY_DIRECTORY}/${REPORT_PREFIX}.plan"

    "${POLYTIME}" inspect "${MODULE}" >"${INSPECTION}"
    "${POLYTIME}" plan "${MODULE}" >"${PLAN}"
python3 - "${LABEL}" "${INSPECTION}" "${PLAN}" <<'PY'
from pathlib import Path
import re
import sys


label = sys.argv[1]
inspection = Path(sys.argv[2]).read_text(encoding="utf-8")
plan = Path(sys.argv[3]).read_text(encoding="utf-8")


def function_count(text, report):
    matches = re.findall(r"^functions: ([0-9]+)$", text, flags=re.MULTILINE)
    if len(matches) != 1:
        raise SystemExit(f"{label}: invalid {report} function count")
    count = int(matches[0])
    if count == 0:
        raise SystemExit(f"{label}: {report} contains no functions")
    return count


inspected = function_count(inspection, "inspection")
planned = function_count(plan, "plan")
if inspected != planned:
    raise SystemExit(
        f"{label}: inspect/plan function count differs: "
        f"inspect={inspected} plan={planned}"
    )

memory_pages = re.findall(
    r"^memory-pages: ([0-9]+)$", inspection, flags=re.MULTILINE
)
if len(memory_pages) != 1 or int(memory_pages[0]) == 0:
    raise SystemExit(
        f"{label}: inspection lacks one positive fixed memory-page count"
    )

starts = list(
    re.finditer(r"^function: index=([0-9]+) name=(.*)$", plan, re.MULTILINE)
)
if len(starts) != planned:
    raise SystemExit(
        f"{label}: expected {planned} planned function records, got {len(starts)}"
    )
if [int(match.group(1)) for match in starts] != list(range(planned)):
    raise SystemExit(f"{label}: planned function indexes are not canonical")

fallbacks = 0
for position, match in enumerate(starts):
    end = starts[position + 1].start() if position + 1 < len(starts) else len(plan)
    block = plan[match.start():end]
    function = match.group(2)
    if not re.search(r"^  proofs:", block, re.MULTILINE):
        raise SystemExit(f"{label}: {function} lacks its function proof set")
    if not re.search(r"^    kind=(Function|Closure)\b", block, re.MULTILINE):
        raise SystemExit(f"{label}: {function} lacks its callable Always scope")
    if not re.search(r"^    kind=Statement\b", block, re.MULTILINE):
        raise SystemExit(f"{label}: {function} lacks statement Always scopes")
    regions = re.findall(
        r"^    function=[0-9]+ block=[0-9]+ lane=([^ ]+) target=([^ ]+) .*"
        r"wasm-fallback=(true|false)$",
        block,
        flags=re.MULTILINE,
    )
    if not regions:
        raise SystemExit(f"{label}: {function} has no complete region assignment")
    fallbacks += sum(fallback == "true" for _, _, fallback in regions)

print(
    f"{label} graph placement passed: functions={planned} "
    f"wasm_fallback_regions={fallbacks}"
)
PY
}

function require_work_execution_evidence() {
    local LABEL="$1"
    local REPORT="$2"
    local EXPECTED_COUNT="$3"
    local WORKLOAD="$4"
    local UNIQUE_ARTIFACTS="${5:-0}"
    local EXPECTED_ARTIFACTS="${6:-}"
    local MODULE_DIRECTORY="${7:-}"
    local OUTPUT_AUTHORITY="${8:-}"

    python3 - \
        "${LABEL}" \
        "${REPORT}" \
        "${EXPECTED_COUNT}" \
        "${WORKLOAD}" \
        "${UNIQUE_ARTIFACTS}" \
        "${EXPECTED_ARTIFACTS}" \
        "${MODULE_DIRECTORY}" \
        "${OUTPUT_AUTHORITY}" <<'PY'
from pathlib import Path
import re
import sys


label = sys.argv[1]
report = Path(sys.argv[2])
expected_count = int(sys.argv[3])
workload = sys.argv[4]
unique_artifacts = int(sys.argv[5])
expected_artifacts = {value for value in sys.argv[6].split(",") if value}
module_directory = Path(sys.argv[7]) if sys.argv[7] else None
output_authority = sys.argv[8]
if unique_artifacts <= 0 or len(expected_artifacts) != unique_artifacts:
    raise SystemExit(
        f"{label}: exact artifact inventory is required for lane evidence"
    )
if not report.is_file():
    raise SystemExit(f"{label}: work execution evidence is missing")
text = report.read_text(encoding="utf-8", errors="strict")
if "POLYASM_WORK_EXECUTION_ERROR" in text:
    raise SystemExit(
        f"{label}: a work invocation failed selected-plan integrity verification"
    )
legacy_pattern = re.compile(
    r"^POLYASM_WORK_EXECUTION workload=([^ ]+)"
    r" artifact=([^ ]+)(?: work_id=([0-9]+))? "
    r"schema=selected-plan-v1 integrity=verified plan_optimal=true "
    r"selected_ebpf_kernel_completed=([0-9]+) "
    r"selected_ebpf_user_completed=([0-9]+) "
    r"selected_verilog_emulator_completed=([0-9]+) "
    r"selected_wasm_completed=([0-9]+) "
    r"candidate_ebpf_kernel_retained=([1-9][0-9]*) "
    r"candidate_ebpf_user_retained=([1-9][0-9]*) "
    r"candidate_verilog_emulator_retained=([1-9][0-9]*) "
    r"candidate_wasm_retained=([1-9][0-9]*)$",
    re.MULTILINE,
)
receipt_v2_pattern = re.compile(
    r"^POLYASM_WORK_EXECUTION workload=([^ ]+) module=([^ ]+) "
    r"artifact=([0-9a-f]{64}) work_id=([0-9]+) receipts=([^ ]+) "
    r"schema=selected-plan-v2 integrity=verified plan_optimal=true "
    r"selected_ebpf_kernel_completed=([0-9]+) "
    r"selected_ebpf_user_completed=([0-9]+) "
    r"selected_verilog_emulator_completed=([0-9]+) "
    r"selected_wasm_completed=([0-9]+) "
    r"candidate_ebpf_kernel_retained=([1-9][0-9]*) "
    r"candidate_ebpf_user_retained=([1-9][0-9]*) "
    r"candidate_verilog_emulator_retained=([1-9][0-9]*) "
    r"candidate_wasm_retained=([1-9][0-9]*)$",
    re.MULTILINE,
)
receipt_v7_pattern = re.compile(
    r"^POLYASM_WORK_EXECUTION workload=(?P<workload>[^ ]+) "
    r"module=(?P<module>[^ ]+) artifact=(?P<artifact>[0-9a-f]{64}) "
    r"work_id=(?P<work_id>[0-9]+) receipts=(?P<receipts>[^ ]+) "
    r"schema=selected-plan-v7 integrity=verified "
    r"cell=(?P<cell>-|[a-z0-9-]{1,96}) method=(?P<method>[A-Z]+) "
    r"target=(?P<target>[^ ]+) status=(?P<status>[1-5][0-9]{2}) "
    r"response_bytes=(?P<response_bytes>0|[1-9][0-9]*) "
    r"response_sha256=(?P<response_sha256>[0-9a-f]{64}) "
    r"plan_optimal=true "
    r"selected_lane_ebpf_kernel_completed=(?P<lane_kernel>[0-9]+) "
    r"selected_lane_ebpf_user_completed=(?P<lane_user>[0-9]+) "
    r"selected_lane_verilog_emulator_completed=(?P<lane_verilog>[0-9]+) "
    r"selected_lane_wasm_completed=(?P<lane_wasm>[0-9]+) "
    r"selected_lane_native_completed=(?P<lane_native>[0-9]+) "
    r"actual_engine_kernel_ebpf_completed=(?P<engine_kernel_ebpf>[0-9]+) "
    r"actual_engine_kernel_xdp_completed=(?P<engine_kernel_xdp>[0-9]+) "
    r"actual_engine_user_ebpf_completed=(?P<engine_user>[0-9]+) "
    r"actual_engine_verilog_emulator_completed=(?P<engine_verilog>[0-9]+) "
    r"actual_engine_internal_wasm_completed=(?P<engine_wasm>[0-9]+) "
    r"actual_engine_polyasm_machine_completed=(?P<engine_polyasm>[0-9]+) "
    r"actual_engine_native_completed=(?P<engine_native>[0-9]+) "
    r"candidate_ebpf_kernel_retained=(?P<retained_kernel>[1-9][0-9]*) "
    r"candidate_ebpf_user_retained=(?P<retained_user>[1-9][0-9]*) "
    r"candidate_verilog_emulator_retained=(?P<retained_verilog>[1-9][0-9]*) "
    r"candidate_wasm_retained=(?P<retained_wasm>[1-9][0-9]*) "
    r"output_identity=(?P<output>bytes:[0-9a-f]{64}) "
    r"oracle_identity=(?P<oracle>bytes:[0-9a-f]{64})$",
    re.MULTILINE,
)
receipt_v4_pattern = re.compile(
    r"^POLYASM_WORK_EXECUTION workload=([^ ]+) module=([^ ]+) "
    r"artifact=([0-9a-f]{64}) work_id=([0-9]+) receipts=([^ ]+) "
    r"schema=selected-plan-v4 integrity=verified plan_optimal=true "
    r"selected_ebpf_kernel_completed=([0-9]+) "
    r"selected_ebpf_user_completed=([0-9]+) "
    r"selected_verilog_emulator_completed=([0-9]+) "
    r"selected_wasm_completed=([0-9]+) "
    r"output_identity=(i64:[0-9a-f]{64}) "
    r"oracle_identity=(i64:[0-9a-f]{64})$",
    re.MULTILINE,
)
receipt_v5_pattern = re.compile(
    r"^POLYASM_WORK_EXECUTION workload=([^ ]+) module=([^ ]+) "
    r"artifact=([0-9a-f]{64}) work_id=([0-9]+) receipts=([^ ]+) "
    r"schema=selected-plan-v5 integrity=verified plan_optimal=true "
    r"selected_ebpf_kernel_completed=([0-9]+) "
    r"selected_ebpf_user_completed=([0-9]+) "
    r"selected_verilog_emulator_completed=([0-9]+) "
    r"selected_wasm_completed=([0-9]+) "
    r"candidate_ebpf_kernel_retained=([1-9][0-9]*) "
    r"candidate_ebpf_user_retained=([1-9][0-9]*) "
    r"candidate_verilog_emulator_retained=([1-9][0-9]*) "
    r"candidate_wasm_retained=([1-9][0-9]*) "
    r"output_identity=(bytes:[0-9a-f]{64}) "
    r"oracle_identity=(bytes:[0-9a-f]{64})$",
    re.MULTILINE,
)
execution_tag = re.compile(
    r"(?<![A-Za-z0-9_])POLYASM_WORK_EXECUTION(?![A-Za-z0-9_])"
)


def execution_lines(value):
    return [
        line for line in value.splitlines() if execution_tag.search(line)
    ]


receipt_patterns = (
    legacy_pattern,
    receipt_v2_pattern,
    receipt_v7_pattern,
    receipt_v4_pattern,
    receipt_v5_pattern,
)
control_identity = "0" * 64
q6_v4_control = (
    "POLYASM_WORK_EXECUTION workload=q6 "
    "module=indis26_lakehouse_q6_guest.poly "
    f"artifact={control_identity} work_id=1 "
    "receipts=0:1:1:0,1:1:1:1,2:1:1:2,3:1:1:3 "
    "schema=selected-plan-v4 integrity=verified plan_optimal=true "
    "selected_ebpf_kernel_completed=1 selected_ebpf_user_completed=1 "
    "selected_verilog_emulator_completed=1 selected_wasm_completed=1 "
    f"output_identity=i64:{control_identity} "
    f"oracle_identity=i64:{control_identity}"
)
control_counts = [
    len(pattern.findall(q6_v4_control)) for pattern in receipt_patterns
]
if control_counts != [0, 0, 0, 1, 0] or len(execution_lines(q6_v4_control)) != 1:
    raise SystemExit("Q6 v4 positive schema control failed")
q6_v4_negative_controls = {
    "malformed-prefix": "junk " + q6_v4_control,
    "extra": q6_v4_control.replace(
        " oracle_identity=", " extra=true oracle_identity=", 1
    ),
    "missing": q6_v4_control.replace(
        f" output_identity=i64:{control_identity}", "", 1
    ),
    "duplicate": q6_v4_control.replace(
        " output_identity=",
        f" output_identity=i64:{control_identity} output_identity=",
        1,
    ),
}
for control_name, control in q6_v4_negative_controls.items():
    if (
        sum(len(pattern.findall(control)) for pattern in receipt_patterns) != 0
        or len(execution_lines(control)) != 1
    ):
        raise SystemExit(f"Q6 v4 {control_name} negative control failed")

v7_lane_fields = {
    "ebpf-kernel": "lane_kernel",
    "ebpf-user": "lane_user",
    "verilog-emulator": "lane_verilog",
    "wasm": "lane_wasm",
    "native": "lane_native",
}
v7_engine_fields = {
    "kernel-ebpf": "engine_kernel_ebpf",
    "kernel-xdp": "engine_kernel_xdp",
    "user-ebpf": "engine_user",
    "verilog-emulator": "engine_verilog",
    "internal-wasm": "engine_wasm",
    "polyasm-machine": "engine_polyasm",
    "native": "engine_native",
}
v7_direct_engines = {
    "kernel-ebpf": ("ebpf-kernel", "ebpf"),
    "kernel-xdp": ("ebpf-kernel", "xdp"),
    "user-ebpf": ("ebpf-user", "ebpf"),
    "verilog-emulator": (
        "verilog-emulator", "verilog-xilinx-zynq-7000-100mhz"
    ),
}
v7_fallback_engines = {"internal-wasm", "polyasm-machine"}
v7_native_targets = {"native-aarch64", "native-riscv64", "native-x86_64"}


def verify_v7_receipt(record):
    entries = record["receipts"].split(",")
    lane_counts = {lane: 0 for lane in v7_lane_fields}
    engine_counts = {engine: 0 for engine in v7_engine_fields}
    epochs = set()
    for completion, entry in enumerate(entries):
        fields = entry.split(":")
        if len(fields) != 7:
            raise ValueError("selected receipt field count differs")
        lane, target, engine, invocation, epoch, region, occurrence = fields
        lane_target = (
            lane == "ebpf-kernel" and target in {"ebpf", "xdp"}
            or lane == "ebpf-user" and target == "ebpf"
            or lane == "verilog-emulator"
            and target == "verilog-xilinx-zynq-7000-100mhz"
            or lane == "wasm" and target == "wasm"
            or lane == "native" and target in v7_native_targets
        )
        if not lane_target or engine not in v7_engine_fields:
            raise ValueError("selected lane/target/engine is unknown")
        if engine in v7_direct_engines and (lane, target) != v7_direct_engines[engine]:
            raise ValueError("direct selected engine pairing differs")
        if engine == "native" and (
            lane != "native" or target not in v7_native_targets
        ):
            raise ValueError("native selected engine pairing differs")
        if engine not in set(v7_direct_engines) | v7_fallback_engines | {"native"}:
            raise ValueError("selected engine is unsupported")
        numeric = (invocation, epoch, region, occurrence)
        if any(not value.isdecimal() or value != str(int(value)) for value in numeric):
            raise ValueError("selected receipt number is noncanonical")
        if int(invocation) == 0 or int(epoch) == 0:
            raise ValueError("selected invocation or epoch is zero")
        if int(occurrence) != completion:
            raise ValueError("selected completion order is not contiguous")
        epochs.add(int(epoch))
        lane_counts[lane] += 1
        engine_counts[engine] += 1
    if not entries or entries == [""] or len(epochs) != 1:
        raise ValueError("selected receipts do not share one epoch")
    declared_lanes = {
        lane: record[field] for lane, field in v7_lane_fields.items()
    }
    declared_engines = {
        engine: record[field] for engine, field in v7_engine_fields.items()
    }
    if any(
        not value.isdecimal() or value != str(int(value))
        for value in (*declared_lanes.values(), *declared_engines.values())
    ):
        raise ValueError("selected count is noncanonical")
    if (
        lane_counts != {lane: int(value) for lane, value in declared_lanes.items()}
        or engine_counts
        != {engine: int(value) for engine, value in declared_engines.items()}
        or sum(lane_counts.values()) != len(entries)
        or sum(engine_counts.values()) != len(entries)
        or record["output"] != record["oracle"]
    ):
        raise ValueError("selected receipt count or oracle differs")


v7_control_receipts = (
    "ebpf-kernel:ebpf:kernel-ebpf:1:1:0:0,"
    "ebpf-user:ebpf:user-ebpf:2:1:0:1,"
    "verilog-emulator:verilog-xilinx-zynq-7000-100mhz:"
    "verilog-emulator:3:1:0:2,"
    "wasm:wasm:polyasm-machine:4:1:0:3"
)
v7_control = (
    "POLYASM_WORK_EXECUTION workload=s3 module=control.poly "
    f"artifact={'0' * 64} work_id=3036732459 receipts={v7_control_receipts} "
    "schema=selected-plan-v7 integrity=verified cell=- method=GET target=/control "
    f"status=200 response_bytes=0 response_sha256={'0' * 64} plan_optimal=true "
    "selected_lane_ebpf_kernel_completed=1 selected_lane_ebpf_user_completed=1 "
    "selected_lane_verilog_emulator_completed=1 selected_lane_wasm_completed=1 "
    "selected_lane_native_completed=0 actual_engine_kernel_ebpf_completed=1 "
    "actual_engine_kernel_xdp_completed=0 actual_engine_user_ebpf_completed=1 "
    "actual_engine_verilog_emulator_completed=1 "
    "actual_engine_internal_wasm_completed=0 "
    "actual_engine_polyasm_machine_completed=1 actual_engine_native_completed=0 "
    "candidate_ebpf_kernel_retained=1 candidate_ebpf_user_retained=1 "
    "candidate_verilog_emulator_retained=1 candidate_wasm_retained=1 "
    f"output_identity=bytes:{'0' * 64} oracle_identity=bytes:{'0' * 64}"
)


def v7_control_record(value):
    match = receipt_v7_pattern.fullmatch(value)
    if match is None:
        raise ValueError("v7 schema differs")
    record = match.groupdict()
    verify_v7_receipt(record)
    return record


v7_control_record(v7_control)
v7_repeated = v7_control.replace(
    v7_control_receipts,
    v7_control_receipts + ",wasm:wasm:polyasm-machine:4:1:0:4",
).replace(
    "selected_lane_wasm_completed=1", "selected_lane_wasm_completed=2"
).replace(
    "actual_engine_polyasm_machine_completed=1",
    "actual_engine_polyasm_machine_completed=2",
)
v7_control_record(v7_repeated)
v7_negative_controls = {
    "old-schema": v7_control.replace("selected-plan-v7", "selected-plan-v6"),
    "garbage": "junk " + v7_control,
    "unknown-tag": v7_control.replace("wasm:wasm:", "unknown:wasm:"),
    "unknown-engine": v7_control.replace(
        "polyasm-machine:4:1:0:3", "unknown-engine:4:1:0:3"
    ),
    "bad-pairing": v7_control.replace(
        "ebpf-kernel:ebpf:kernel-ebpf", "ebpf-user:ebpf:kernel-ebpf"
    ),
    "zero-selected": v7_control.replace(v7_control_receipts, "-"),
    "zero-retained": v7_control.replace(
        "candidate_wasm_retained=1", "candidate_wasm_retained=0"
    ),
    "count": v7_control.replace(
        "selected_lane_ebpf_kernel_completed=1",
        "selected_lane_ebpf_kernel_completed=2",
    ),
    "occurrence": v7_control.replace(
        "polyasm-machine:4:1:0:3", "polyasm-machine:4:1:0:9"
    ),
    "wrong-type": v7_control.replace("bytes:", "u64:"),
}
for control_name, control in v7_negative_controls.items():
    try:
        v7_control_record(control)
    except ValueError:
        pass
    else:
        raise SystemExit(f"S3 v7 {control_name} negative control failed")
legacy = legacy_pattern.findall(text)
receipted_v2 = receipt_v2_pattern.findall(text)
receipted_v7 = [match.groupdict() for match in receipt_v7_pattern.finditer(text)]
for record in receipted_v7:
    try:
        verify_v7_receipt(record)
    except ValueError as error:
        raise SystemExit(f"{label}: malformed S3 v7 selected receipt: {error}")
receipted_v4 = receipt_v4_pattern.findall(text)
receipted_v5 = receipt_v5_pattern.findall(text)
lines = execution_lines(text)
if len(legacy) + len(receipted_v2) + len(receipted_v7) + len(receipted_v4) + len(receipted_v5) != len(lines):
    raise SystemExit(f"{label}: malformed work execution evidence")
if sum(bool(records) for records in (legacy, receipted_v2, receipted_v7, receipted_v4, receipted_v5)) != 1:
    raise SystemExit(f"{label}: mixed execution receipt schemas")
records = [
    {
        "workload": record[0],
        "module": record[1],
        "artifact": record[1],
        "work_id": record[2],
        "receipts": None,
        "cell": None,
        "completed": record[3:7],
    }
    for record in legacy
] + [
    {
        "workload": record[0],
        "module": record[1],
        "artifact": record[2],
        "work_id": record[3],
        "receipts": record[4],
        "cell": None,
        "completed": record[5:9],
    }
    for record in receipted_v2
] + [
    {
        **record,
        "schema": "v7",
        "completed": tuple(
            record[name]
            for name in (
                "lane_kernel", "lane_user", "lane_verilog", "lane_wasm",
                "lane_native",
            )
        ),
        "engines": tuple(
            record[name]
            for name in (
                "engine_kernel_ebpf", "engine_kernel_xdp", "engine_user",
                "engine_verilog", "engine_wasm", "engine_polyasm",
                "engine_native",
            )
        ),
        "retained": tuple(
            record[name]
            for name in (
                "retained_kernel", "retained_user", "retained_verilog",
                "retained_wasm",
            )
        ),
    }
    for record in receipted_v7
] + [
    {
        "workload": record[0],
        "module": record[1],
        "artifact": record[2],
        "work_id": record[3],
        "receipts": record[4],
        "cell": None,
        "completed": record[5:9],
        "output": record[9],
        "oracle": record[10],
    }
    for record in receipted_v4
] + [
    {
        "workload": record[0],
        "module": record[1],
        "artifact": record[2],
        "work_id": record[3],
        "receipts": record[4],
        "cell": None,
        "completed": record[5:9],
        "output": record[13],
        "oracle": record[14],
    }
    for record in receipted_v5
]
unexpected = sorted({record["workload"] for record in records if record["workload"] != workload})
if unexpected:
    raise SystemExit(
        f"{label}: expected workload={workload}, got {', '.join(unexpected)}"
    )


def compiler_work_id(namespace, name):
    value = 2_166_136_261
    material = b"polyasm-work-v1\xff" + namespace.encode() + b"\xff" + name.encode()
    for byte in material:
        value = ((value ^ byte) * 16_777_619) & 0xffff_ffff
    return (1 << 31) | (value & 0x7fff_ffff)


expected_work_id = {
    "q6": compiler_work_id("lakehouse", "q6"),
    "q6-production": compiler_work_id("rpc", "http"),
    "log-filter": compiler_work_id("scenario", "log-filter"),
    "s3": 3_036_732_459,
}.get(workload)
if expected_work_id is None or any(
    record["work_id"] != str(expected_work_id) for record in records
):
    raise SystemExit(f"{label}: noncanonical work identity")
if workload == "s3":
    if legacy or receipted_v2 or receipted_v4 or receipted_v5 or module_directory is None:
        raise SystemExit(f"{label}: S3 evidence requires typed-status v7 receipts")
    if any(record["output"] != record["oracle"] for record in records):
        raise SystemExit(f"{label}: S3 typed status differs from its oracle")
    records = [record for record in records if record["cell"] == "-"]
elif workload in {"q6", "q6-production"}:
    if legacy or receipted_v2 or receipted_v7 or receipted_v5 or module_directory is None:
        raise SystemExit(f"{label}: Q6 evidence requires typed-output v4 receipts")
    expected_authority = "i64-sequence:" if workload == "q6" else "i64:"
    if not output_authority.startswith(expected_authority):
        raise SystemExit(f"{label}: Q6 output-oracle authority is missing")
    if any(record["output"] != record["oracle"] for record in records):
        raise SystemExit(f"{label}: Q6 typed output differs from its oracle")
elif workload == "log-filter":
    if legacy or receipted_v2 or receipted_v7 or receipted_v4 or module_directory is None:
        raise SystemExit(f"{label}: log-filter evidence requires typed-output v5 receipts")
    if not output_authority.startswith("bytes-file:"):
        raise SystemExit(f"{label}: log-filter output-oracle authority is missing")
    if any(record["output"] != record["oracle"] for record in records):
        raise SystemExit(f"{label}: log-filter typed output differs from its oracle")
elif receipted_v4 or receipted_v5:
    raise SystemExit(f"{label}: typed-output v4 receipts are exclusive to Q6")
if len(records) != expected_count:
    raise SystemExit(
        f"{label}: expected exactly {expected_count} verified invocations, "
        f"got {len(records)}"
    )
def module_digest(data):
    mask = (1 << 64) - 1
    lanes = [
        0xcbf29ce484222325,
        0x84222325cbf29ce4,
        0x9e3779b97f4a7c15,
        0x517cc1b727220a95,
    ]
    for index, byte in enumerate(data):
        for lane in range(4):
            lanes[lane] ^= byte | (((index + lane) & mask) << 8)
            lanes[lane] &= mask
            lanes[lane] = (lanes[lane] * ((0x100000001b3 + (lane << 1)) & mask)) & mask
            shift = 17 + lane
            rotated = ((lanes[lane] >> shift) | (lanes[lane] << (64 - shift))) & mask
            lanes[lane] ^= rotated
    for lane in range(4):
        shift = 11 + lane
        length = len(data) & mask
        lanes[lane] ^= ((length << shift) | (length >> (64 - shift))) & mask
    return "".join(f"{value:016x}" for value in lanes)


def signed_i64(value):
    parsed = int(value)
    if not -(1 << 63) <= parsed < (1 << 63):
        raise SystemExit(f"{label}: output oracle is outside signed i64")
    return parsed.to_bytes(8, "little", signed=True)


if output_authority.startswith("bytes-file:"):
    output_path = Path(output_authority.removeprefix("bytes-file:"))
    if not output_path.is_file() or output_path.is_symlink():
        raise SystemExit(f"{label}: byte-output oracle is not a regular file")
    expected_outputs = [
        "bytes:"
        + module_digest(b"polyasm-output-v1:bytes" + output_path.read_bytes())
    ] * len(records)
elif output_authority.startswith("i64:"):
    expected_outputs = [
        "i64:"
        + module_digest(
            b"polyasm-output-v1:i64"
            + signed_i64(output_authority.removeprefix("i64:"))
        )
    ] * len(records)
elif output_authority.startswith("i64-sequence:"):
    sequence = output_authority.removeprefix("i64-sequence:").split(",")
    if len(sequence) != 2 or not records:
        raise SystemExit(f"{label}: invalid signed output-oracle sequence")
    values = [sequence[0]] + [sequence[1]] * (len(records) - 1)
    expected_outputs = [
        "i64:"
        + module_digest(b"polyasm-output-v1:i64" + signed_i64(value))
        for value in values
    ]
elif output_authority:
    raise SystemExit(f"{label}: unknown output-oracle authority")
else:
    expected_outputs = []
if expected_outputs and any(
    record.get("output") != expected
    or record.get("oracle") != expected
    for record, expected in zip(records, expected_outputs, strict=True)
):
    raise SystemExit(f"{label}: typed output/oracle differs from its authority")

receipt_entry = re.compile(r"([0-3]):([1-9][0-9]*):([1-9][0-9]*):(0|[1-9][0-9]*)")
lane_names = ("eBPF-kernel", "eBPF-user", "Verilog-emulator", "Wasm")
for invocation, record in enumerate(records, 1):
    if record.get("schema") == "v7":
        if sum(int(value) for value in record["completed"]) == 0:
            raise SystemExit(f"{label}: invocation {invocation} has no selected completion")
        path = module_directory / record["module"]
        if (
            not path.is_file()
            or path.is_symlink()
            or module_digest(path.read_bytes()) != record["artifact"]
        ):
            raise SystemExit(f"{label}: loaded artifact digest differs from module bytes")
        continue
    missing = [
        lane for lane, completed in zip(lane_names, record["completed"], strict=True)
        if int(completed) == 0
    ]
    if missing:
        raise SystemExit(
            f"{label}: invocation {invocation} lacks actual completion on "
            + ", ".join(missing)
        )
    if record["receipts"] is not None:
        entries = record["receipts"].split(",")
        parsed = [receipt_entry.fullmatch(entry) for entry in entries]
        if any(entry is None for entry in parsed) or len(entries) != len(set(entries)):
            raise SystemExit(f"{label}: malformed or duplicate lane receipt")
        receipt_counts = [0, 0, 0, 0]
        identities = set()
        for entry in parsed:
            lane, invocation_id, epoch, sequence = map(int, entry.groups())
            identity = (invocation_id, epoch, sequence)
            if identity in identities:
                raise SystemExit(f"{label}: one execution identity was reused")
            identities.add(identity)
            receipt_counts[lane] += 1
        if len({int(entry.group(3)) for entry in parsed}) != 1:
            raise SystemExit(f"{label}: lane receipts span multiple plan epochs")
        if receipt_counts != [int(value) for value in record["completed"]]:
            raise SystemExit(f"{label}: lane receipt counts differ from completions")
        path = module_directory / record["module"]
        if not path.is_file() or path.is_symlink() or module_digest(path.read_bytes()) != record["artifact"]:
            raise SystemExit(f"{label}: loaded artifact digest differs from module bytes")
lane_width = 5 if receipted_v7 else 4
completion_totals = [
    sum(int(record["completed"][index]) for record in records)
    for index in range(lane_width)
]
if not receipted_v7:
    actual_by_artifact = {}
    for record in records:
        artifact = record["module"] or workload
        totals = actual_by_artifact.setdefault(artifact, [0, 0, 0, 0])
        for index, completed in enumerate(record["completed"]):
            totals[index] += int(completed)
    for artifact, totals in actual_by_artifact.items():
        actual_lane_groups = {
            "eBPF-kernel": totals[0],
            "eBPF-user": totals[1],
            "Verilog-emulator": totals[2],
            "Wasm": totals[3],
        }
        missing_actual_lanes = [
            lane for lane, completed in actual_lane_groups.items() if completed == 0
        ]
        if missing_actual_lanes:
            raise SystemExit(
                f"{label}: artifact {artifact} lacks actual completion on "
                + ", ".join(missing_actual_lanes)
            )
artifacts = {record["module"] for record in records if record["module"]}
if len(artifacts) != unique_artifacts:
    raise SystemExit(
        f"{label}: expected {unique_artifacts} unique verified artifacts, "
        f"got {len(artifacts)}"
    )
if artifacts != expected_artifacts:
    raise SystemExit(
        f"{label}: expected verified artifacts {sorted(expected_artifacts)!r}, "
        f"got {sorted(artifacts)!r}"
    )
if receipted_v7:
    engine_totals = [
        sum(int(record["engines"][index]) for record in records)
        for index in range(7)
    ]
    print(
        f"{label} selected-plan v7 integrity passed: invocations={len(records)} "
        f"selected-ebpf-kernel={completion_totals[0]} "
        f"selected-ebpf-user={completion_totals[1]} "
        f"selected-verilog-emulator={completion_totals[2]} "
        f"selected-wasm={completion_totals[3]} "
        f"selected-native={completion_totals[4]} actual-engines={sum(engine_totals)}"
    )
else:
    print(
        f"{label} selected-plan execution integrity passed: "
        f"invocations={len(records)} "
        f"actual-ebpf-kernel={completion_totals[0]} "
        f"actual-ebpf-user={completion_totals[1]} "
        f"actual-verilog-emulator={completion_totals[2]} "
        f"actual-wasm={completion_totals[3]}"
    )
PY
}

function require_workload_placement_evidence() {
    local LABEL="$1"
    local REPORT="$2"
    local WORKLOAD="$3"
    local EXPECTED_COUNT="$4"
    local EXPECTED_INPUT="$5"
    local EXPECTED_OUTPUT="$6"

    python3 - \
        "${LABEL}" \
        "${REPORT}" \
        "${WORKLOAD}" \
        "${EXPECTED_COUNT}" \
        "${EXPECTED_INPUT}" \
        "${EXPECTED_OUTPUT}" <<'PY'
from pathlib import Path
import re
import sys


label, report_path, workload = sys.argv[1:4]
expected_count, expected_input, expected_output = map(int, sys.argv[4:7])
text = Path(report_path).read_text(encoding="utf-8", errors="replace")
pattern = re.compile(
    rf"^POLYASM_WORK_PLACEMENT workload={re.escape(workload)} queries=1 "
    r"input_bytes_per_query=(\d+) output_bytes_per_query=(\d+) "
    r"epoch=(\d+) fingerprint=(\d+) objective_ns=(\d+)$",
    re.MULTILINE,
)
records = pattern.findall(text)
lines = [
    line
    for line in text.splitlines()
    if line.startswith(f"POLYASM_WORK_PLACEMENT workload={workload} ")
]
if len(records) != len(lines) or len(records) != expected_count:
    raise SystemExit(
        f"{label}: placement evidence count is {len(records)}/{len(lines)}, "
        f"expected exactly {expected_count}"
    )
# Every captured field is `(\d+)`, so a nonnegative test on one of them
# holds for every record the pattern can match at all. `objective_ns` is the
# selected plan's own cost, so zero is the value that measures: no emitter can
# publish an optimal placement whose objective costs nothing.
for input_bytes, output_bytes, epoch, fingerprint, objective_ns in records:
    if (
        int(input_bytes) != expected_input
        or int(output_bytes) != expected_output
        or int(epoch) <= 0
        or int(fingerprint) <= 0
        or int(objective_ns) <= 0
    ):
        raise SystemExit(
            f"{label}: placement workload/evidence differs: "
            f"{(input_bytes, output_bytes, epoch, fingerprint, objective_ns)!r}"
        )
print(
    f"{label} exact workload placement passed: invocations={len(records)} "
    f"input={expected_input} output={expected_output}"
)
PY
}

POLYASM_CLI_CARGO_ARGS=(
    --locked
    -p polyasm-cli
    --no-default-features
    --features "hosted,jit,pinned-memory"
)

###########################################################
#   Design and style before programming                   #
###########################################################

POLYASM_DESIGN_LIMITS=(
    'DESIGN-POLY-COMPILER.md:200:16384'
    'DESIGN-POLY-RUNTIME.md:200:16384'
    'DESIGN-POLY-CI.md:200:16384'
    'DESIGN-POLY-OTHERS.md:200:16384'
    'DESIGN-POLYTIME.md:100:8192'
    'BLAME.md:100:8192'
)
POLYASM_EXPECTED_DESIGN_LIMITS=$'DESIGN-POLY-COMPILER.md:200:16384\nDESIGN-POLY-RUNTIME.md:200:16384\nDESIGN-POLY-CI.md:200:16384\nDESIGN-POLY-OTHERS.md:200:16384\nDESIGN-POLYTIME.md:100:8192\nBLAME.md:100:8192'
if [ "${#POLYASM_DESIGN_LIMITS[@]}" -ne 6 ] || \
    [ "$(printf '%s\n' "${POLYASM_DESIGN_LIMITS[@]}")" != \
        "${POLYASM_EXPECTED_DESIGN_LIMITS}" ]; then
    echo 'Error: the exact design/BLAME limit inventory changed.' >&2
    exit 1
fi

function polyasm_document_limit_exceeded() {
    [ "$1" -gt "$3" ] || [ "$2" -gt "$4" ]
}

if polyasm_document_limit_exceeded 100 8192 100 8192 || \
    ! polyasm_document_limit_exceeded 101 8192 100 8192 || \
    ! polyasm_document_limit_exceeded 100 8193 100 8192; then
    echo 'Error: the design/BLAME limit boundary controls failed.' >&2
    exit 1
fi
for POLYASM_DESIGN_LIMIT in "${POLYASM_DESIGN_LIMITS[@]}"; do
    IFS=: read -r DESIGN_FILE MAXIMUM_LINES MAXIMUM_BYTES \
        <<<"${POLYASM_DESIGN_LIMIT}"
    if [ -L "${DESIGN_FILE}" ] || [ ! -f "${DESIGN_FILE}" ]; then
        echo "Error: design/BLAME authority is not a regular file: ${DESIGN_FILE}." >&2
        exit 1
    fi
    DESIGN_LINES="$(wc -l <"${DESIGN_FILE}")"
    DESIGN_BYTES="$(wc -c <"${DESIGN_FILE}")"
    if polyasm_document_limit_exceeded \
        "${DESIGN_LINES}" "${DESIGN_BYTES}" \
        "${MAXIMUM_LINES}" "${MAXIMUM_BYTES}"; then
        echo "Error: ${DESIGN_FILE} exceeds ${MAXIMUM_LINES} lines or ${MAXIMUM_BYTES} bytes." >&2
        exit 1
    fi
done

cargo fmt --check \
    -p wasm-direct \
    -p wasm-direct-core \
    -p polyasm \
    -p polyasm-cargo-example \
    -p polyasm-cli \
    -p polyasm-compiler \
    -p polyasm-format \
    -p polyasm-frontend \
    -p polyasm-host \
    -p polyasm-runtime \
    -p wasm-direct-scenario-log-filter-local
cargo fmt --check \
    --manifest-path contrib/indis26-lakehouse-q6/Cargo.toml \
    --package indis26-lakehouse-q6-runner \
    --package indis26-lakehouse-q6-server

###########################################################
#   Source and dependency boundaries                      #
###########################################################

mapfile -t POLYASM_MANIFESTS < <(find contrib \
    \( -type d -name target -prune \) \
    -o \( -path 'contrib/polyasm*/Cargo.toml' -type f -print \) | sort)
if [ "${#POLYASM_MANIFESTS[@]}" -eq 0 ]; then
    echo 'Error: no PolyASM manifests were discovered dynamically.' >&2
    exit 1
fi
POLYASM_PACKAGE_INVENTORY="${TEMPORARY_DIRECTORY}/polyasm-packages.tsv"
python3 - "${POLYASM_MANIFESTS[@]}" >"${POLYASM_PACKAGE_INVENTORY}" <<'PY'
from pathlib import Path
import re
import sys
import tomllib


# Every group of a PolyASM manifest table stays sorted, so a new entry has one
# lawful home.
SORTED_TABLES = (
    "build-dependencies",
    "dependencies",
    "dev-dependencies",
    "features",
)
packages = set()
workspace = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))
workspace_dependencies = workspace.get("workspace", {}).get("dependencies", {})
for value in sys.argv[1:]:
    manifest = Path(value)
    try:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise SystemExit(f"cannot audit PolyASM manifest {manifest}: {error}")
    package = data.get("package", {})
    name = package.get("name")
    if not isinstance(name, str) or not name.startswith("polyasm"):
        raise SystemExit(f"invalid PolyASM package identity: {manifest}")
    if name in packages:
        raise SystemExit(f"duplicate PolyASM package identity: {name}")
    packages.add(name)
    if name == "polyasm-cli" and "lib" in data:
        raise SystemExit(
            "polyasm-cli must remain binary-only; an explicit library target "
            f"is forbidden: {manifest}"
        )
    features = data.get("features")
    if not isinstance(features, dict):
        raise SystemExit(f"PolyASM package has no feature table: {manifest}")
    if features.get("default") != []:
        raise SystemExit(
            f"PolyASM package must declare exactly default = []: {manifest}"
        )
    if not isinstance(features.get("std"), list):
        raise SystemExit(
            f"PolyASM package must expose an optional std feature: {manifest}"
        )
    if features["std"]:
        raise SystemExit(
            "PolyASM std must stay exactly [], enabling no feature of any "
            f"crate and gating no item: {manifest}: {sorted(features['std'])}"
        )
    maximal_features = []
    for feature, activations in features.items():
        if not isinstance(activations, list) or not all(
            isinstance(activation, str) for activation in activations
        ):
            raise SystemExit(
                f"invalid PolyASM feature activation: {manifest}: {feature}"
            )
        if feature not in {"default", "std"}:
            maximal_features.append(feature)
        std_activations = [
            activation
            for activation in activations
            if activation == "std" or activation.endswith("/std")
        ]
        if std_activations:
            raise SystemExit(
                f"PolyASM feature enables a std suite: {manifest}: "
                f"{feature}: {std_activations}"
            )
    dependency_table = data.get("dependencies", {})
    dependencies = sorted(dependency_table)
    renamed = []
    for dependency, specification in dependency_table.items():
        if isinstance(specification, str):
            declared = dependency
        elif isinstance(specification, dict):
            declared = specification.get("package", dependency)
        else:
            raise SystemExit(
                f"invalid PolyASM production dependency: "
                f"{manifest}: {dependency}"
            )
        if not isinstance(declared, str):
            raise SystemExit(
                f"invalid PolyASM production package identity: "
                f"{manifest}: {dependency}"
            )
        resolved = specification
        if isinstance(specification, dict) and specification.get("workspace"):
            resolved = workspace_dependencies.get(declared)
        if not isinstance(resolved, dict) or resolved.get("default-features") is not False:
            raise SystemExit(
                f"PolyASM production dependency must disable default features: "
                f"{manifest}: {dependency}"
            )
        if declared == "wasm-direct-core":
            core_features = specification.get("features", [])
            if not core_features or not all(
                isinstance(feature, str) for feature in core_features
            ):
                raise SystemExit(
                    "wasm-direct-core must be enabled through named, "
                    f"function-level features: {manifest}"
                )
            if any(feature == "std" or feature.endswith("/std") for feature in core_features):
                raise SystemExit(
                    f"wasm-direct-core std suite is forbidden: {manifest}: "
                    f"{core_features}"
                )
        if declared != dependency:
            renamed.append((dependency, declared))
    if renamed:
        raise SystemExit(
            f"PolyASM production dependencies may not hide behind renames: "
            f"{manifest}: {renamed}"
        )
    unexpected = [
        dependency
        for dependency in dependencies
        if dependency not in {"cranelift-codegen", "wasm-direct-core"}
        and not dependency.startswith("polyasm")
    ]
    if unexpected:
        raise SystemExit(
            f"PolyASM production dependency escaped the core boundary: "
            f"{manifest}: {unexpected}"
        )
    table, group = None, []
    for line in manifest.read_text(encoding="utf-8").splitlines() + [""]:
        stripped = line.strip()
        header = None
        if stripped.startswith("[") and stripped.endswith("]"):
            header = stripped[1:-1]
        if header is not None or not stripped:
            expected = sorted(group)
            if table == "features" and "default" in group:
                expected = ["default"] + sorted(
                    key for key in group if key != "default"
                )
            if group != expected:
                raise SystemExit(
                    f"PolyASM manifest group is unsorted: {manifest}: "
                    f"[{table}]: {group}"
                )
            group = []
            if header is not None:
                table = header if header in SORTED_TABLES else None
            continue
        if (
            table is None
            or stripped.startswith("#")
            or line[:1].isspace()
            or "=" not in stripped
        ):
            continue
        key = stripped.split("=", 1)[0].strip()
        if key and all(letter.isalnum() or letter in "_-." for letter in key):
            group.append(key)
    library = data.get("lib", {})
    library_path = manifest.parent / library.get("path", "src/lib.rs")
    host_no_std = False
    if library_path.is_file():
        source = library_path.read_text(encoding="utf-8")
        if "#![no_std]" not in source:
            raise SystemExit(
                f"PolyASM library must declare #![no_std]: {library_path}"
            )
        crate_types = library.get("crate-type", [])
        host_no_std = "cdylib" not in crate_types
    else:
        binaries = data.get("bin", [])
        binary_paths = [
            manifest.parent / binary.get("path", f"src/bin/{binary.get('name')}.rs")
            for binary in binaries
            if isinstance(binary, dict)
        ]
        if not binary_paths or any(not path.is_file() for path in binary_paths):
            raise SystemExit(f"PolyASM package has no auditable crate root: {manifest}")
        for binary_path in binary_paths:
            source = binary_path.read_text(encoding="utf-8")
            if "#![no_std]" not in source and "no_std)]" not in source:
                raise SystemExit(
                    f"PolyASM binary must declare #![no_std]: {binary_path}"
                )
        host_no_std = True
    print(
        f"{name}\t{manifest.as_posix()}\t"
        f"{'host-no-std' if host_no_std else 'separately-covered'}\t"
        f"{','.join(dependencies) or 'none'}\t"
        f"{','.join(sorted(maximal_features)) or 'none'}"
    )
PY
POLYASM_PACKAGES=()
POLYASM_HOST_NO_STD_PACKAGES=()
POLYASM_HOST_NO_STD_FEATURES=()
POLYASM_CUSTOM_TARGET_PACKAGE=false
while IFS=$'\t' read -r \
    POLYASM_PACKAGE \
    POLYASM_MANIFEST \
    POLYASM_NO_STD_MODE \
    POLYASM_PRODUCTION_DEPENDENCIES \
    POLYASM_MAXIMAL_FEATURES
do
    if [ -z "${POLYASM_PACKAGE}" ] || [ ! -f "${POLYASM_MANIFEST}" ]; then
        echo 'Error: dynamic PolyASM package inventory is malformed.' >&2
        exit 1
    fi
    echo "PolyASM production dependencies: ${POLYASM_PACKAGE}: ${POLYASM_PRODUCTION_DEPENDENCIES}"
    POLYASM_PACKAGES+=("${POLYASM_PACKAGE}")
    case "${POLYASM_NO_STD_MODE}" in
        host-no-std)
            POLYASM_HOST_NO_STD_PACKAGES+=("${POLYASM_PACKAGE}")
            POLYASM_HOST_NO_STD_FEATURES+=("${POLYASM_MAXIMAL_FEATURES}")
            ;;
        separately-covered)
            if [ "${POLYASM_PACKAGE}" != polyasm-cargo-example ] || \
                [ "${POLYASM_CUSTOM_TARGET_PACKAGE}" = true ]; then
                echo "Error: unaudited compiler-target no_std package: ${POLYASM_PACKAGE}." >&2
                exit 1
            fi
            POLYASM_CUSTOM_TARGET_PACKAGE=true
            ;;
        *)
            echo "Error: invalid no_std coverage mode for ${POLYASM_PACKAGE}." >&2
            exit 1
            ;;
    esac
done <"${POLYASM_PACKAGE_INVENTORY}"
if [ "${#POLYASM_PACKAGES[@]}" -ne "${#POLYASM_MANIFESTS[@]}" ]; then
    echo 'Error: dynamic PolyASM package inventory is incomplete.' >&2
    exit 1
fi
if [ "${POLYASM_CUSTOM_TARGET_PACKAGE}" != true ] || \
    [ "$(( ${#POLYASM_HOST_NO_STD_PACKAGES[@]} + 1 ))" \
        -ne "${#POLYASM_PACKAGES[@]}" ]; then
    echo 'Error: every PolyASM package must have exactly one no_std compile axis.' >&2
    exit 1
fi

if ! rg -q '^default-members = \["crates/wasm-direct"\]$' Cargo.toml; then
    echo 'Error: the workspace default members changed.' >&2
    exit 1
fi
if python3 -c \
    'import sys, tomllib; data = tomllib.load(open(sys.argv[1], "rb")); sys.exit(0 if "lib" in data else 1)' \
    contrib/polyasm-cli/Cargo.toml; then
    echo 'Error: polyasm-cli must not declare a custom library target.' >&2
    exit 1
fi
if [ -e contrib/polyasm-cli/src/lib.rs ] || \
    [ -L contrib/polyasm-cli/src/lib.rs ]; then
    echo 'Error: polyasm-cli must remain a binary-only package.' >&2
    exit 1
fi
for OBSOLETE_CLI_SOURCE in \
    contrib/polyasm-cli/src/rust_mir.rs \
    contrib/polyasm-cli/src/rust_mir \
    contrib/polyasm-cli/src/target.rs
do
    if [ -e "${OBSOLETE_CLI_SOURCE}" ]; then
        echo "Error: the CLI still contains a substitute rustc path: ${OBSOLETE_CLI_SOURCE}" >&2
        exit 1
    fi
done
for POLYASM_DIRECTORY in contrib/polyasm contrib/polyasm-*; do
    UNWANTED_LAYOUT="$(find "${POLYASM_DIRECTORY}" \
        \( -iname 'fixture' -o -iname 'fixtures' -o -iname 'scenario' \
        -o -iname 'scenarios' -o -iname 'fixture.rs' -o -iname 'fixtures.rs' \
        -o -iname 'scenario.rs' -o -iname 'scenarios.rs' \) -print -quit)"
    if [ -n "${UNWANTED_LAYOUT}" ]; then
        echo "Error: test workload data cannot live in production layout: ${UNWANTED_LAYOUT}" >&2
        exit 1
    fi
done
UNWANTED_MODULE_STATUS=0
UNWANTED_MODULE="$(rg -n -i -U --hidden --no-ignore --follow --glob '*.rs' \
    '^[[:space:]]*(pub([[:space:]]*\([^)]*\))?(?:[[:space:]]|//[^\n]*\n|/\*(?s:.*?)\*/)+)?mod(?:[[:space:]]|//[^\n]*\n|/\*(?s:.*?)\*/)+(r#)?(fixture|fixtures|scenario|scenarios)(?:[[:space:]]|//[^\n]*\n|/\*(?s:.*?)\*/)*[;{]' \
    contrib/polyasm contrib/polyasm-*)" || UNWANTED_MODULE_STATUS="$?"
if [ "${UNWANTED_MODULE_STATUS}" -gt 1 ]; then
    echo 'Error: failed to audit fixture/scenario Rust modules.' >&2
    exit 1
fi
if [ -n "${UNWANTED_MODULE}" ]; then
    echo "Error: fixture/scenario Rust modules are forbidden: ${UNWANTED_MODULE}" >&2
    exit 1
fi
UNWANTED_RUNTIME_TOKEN_STATUS=0
UNWANTED_RUNTIME_TOKEN="$(rg -n -i --hidden --no-ignore --follow \
    --glob '*.rs' --glob Cargo.toml \
    '\b(fixtures?|scenarios?)\b' contrib/polyasm-runtime)" || \
    UNWANTED_RUNTIME_TOKEN_STATUS="$?"
if [ "${UNWANTED_RUNTIME_TOKEN_STATUS}" -gt 1 ]; then
    echo 'Error: failed to audit runtime fixture/scenario tokens.' >&2
    exit 1
fi
if [ -n "${UNWANTED_RUNTIME_TOKEN}" ]; then
    echo "Error: fixture/scenario tokens are forbidden in the runtime: ${UNWANTED_RUNTIME_TOKEN}" >&2
    exit 1
fi

SHELL_SOURCE_STATUS=0
SHELL_SOURCE="$(find contrib \( -type f -o -type l \) \
    \( -iname sh -o -iname bash -o -iname dash -o -iname ash \
    -o -iname zsh -o -iname fish -o -iname ksh -o -iname ksh88 \
    -o -iname ksh93 -o -iname mksh -o -iname pdksh -o -iname yash \
    -o -iname csh -o -iname tcsh -o -iname xonsh -o -iname posh \
    -o -iname osh -o -iname elvish -o -iname sash -o -iname hush \
    -o -iname pwsh -o -iname powershell -o -iname nu -o -iname rc \
    -o -iname es -o -iname ion -o -iname oil -o -iname busybox \
    -o -iname '*.sh' -o -iname '*.bash' -o -iname '*.zsh' \
    -o -iname '*.fish' -o -iname '*.ksh' -o -iname '*.dash' \
    -o -iname '*.ash' -o -iname '*.csh' -o -iname '*.tcsh' \
    -o -iname '*.xonsh' -o -iname '*.bats' -o -iname '*.command' \
    -o -iname '*.nu' -o -iname '*.ps1' -o -iname '*.psm1' \
    -o -iname '*.psd1' -o -iname '*.cmd' -o -iname '*.bat' \) \
    -print -quit)" || SHELL_SOURCE_STATUS="$?"
if [ "${SHELL_SOURCE_STATUS}" -ne 0 ]; then
    echo 'Error: failed to audit contrib shell filenames.' >&2
    exit 1
fi
if [ -n "${SHELL_SOURCE}" ]; then
    echo "Error: contrib may not contain shell programs: ${SHELL_SOURCE}" >&2
    exit 1
fi
SHELL_INTERPRETER_STATUS=0
SHELL_INTERPRETER_PATTERN='^(?:\x{feff})?#![[:space:]]*((/([^[:space:]]*/)?env[^\n]*([[:alnum:]_.+-]*sh|powershell|nu|rc|es|ion|oil)|/[^[:space:]]*/([[:alnum:]_.+-]*sh|powershell|nu|rc|es|ion|oil)|/[^[:space:]]*/busybox[[:space:]]+([[:alnum:]_.+-]*sh|powershell|nu|rc|es|ion|oil))([[:space:]\x22\x27]|$))'
SHELL_INTERPRETER_SOURCE="$(find -L contrib -path '*/target' -prune -o \
    -type f -exec bash -c '
        if rg -l --ignore-case --hidden --no-ignore -- \
            "$1" "${@:2}"; then
            :
        else
            test "$?" -eq 1
        fi
    ' bash "${SHELL_INTERPRETER_PATTERN}" {} +)" || \
    SHELL_INTERPRETER_STATUS="$?"
if [ "${SHELL_INTERPRETER_STATUS}" -ne 0 ]; then
    echo 'Error: failed to audit contrib shell interpreters.' >&2
    exit 1
fi
if [ -n "${SHELL_INTERPRETER_SOURCE}" ]; then
    echo "Error: contrib may not contain shell programs: ${SHELL_INTERPRETER_SOURCE}" >&2
    exit 1
fi

OBSOLETE_ARCHITECTURE_HOOK='require_polyasm_''architecture'
OBSOLETE_INSTALL_COMMAND='polyasm-toolchain-''install'
OBSOLETE_COMPILER_KEY='rustc-''wrapper'
OBSOLETE_TARGET_EXECUTOR='polyasm-unknown-unknown.*run''ner'
OBSOLETE_MANUAL_STATUS=0
OBSOLETE_MANUAL_PATH="$(rg -n -- \
    "${OBSOLETE_ARCHITECTURE_HOOK}|${OBSOLETE_INSTALL_COMMAND}" \
    README.md contrib/polyasm contrib/polyasm-* \
    3rd/contrib/rust/compiler 3rd/contrib/rust/library \
    3rd/contrib/rust/tests)" || OBSOLETE_MANUAL_STATUS="$?"
if [ "${OBSOLETE_MANUAL_STATUS}" -gt 1 ]; then
    echo 'Error: failed to audit obsolete manual proof paths.' >&2
    exit 1
fi
if [ -n "${OBSOLETE_MANUAL_PATH}" ]; then
    echo "Error: an obsolete manual proof or installation path remains: ${OBSOLETE_MANUAL_PATH}" >&2
    exit 1
fi
if rg -n "${OBSOLETE_COMPILER_KEY}|\[target\.polyasm-unknown-unknown\]|${OBSOLETE_TARGET_EXECUTOR}" \
    .cargo Cargo.toml; then
    echo 'Error: Cargo must select the built-in target without an adapter.' >&2
    exit 1
fi
if rg -n 'env\("RUSTC"|stage0/bin/cargo' \
    contrib/polyasm-cli/tests/cargo_recovery/mod.rs \
    contrib/polyasm-cli/tests/cargo_recovery; then
    echo 'Error: target integration tests must select the linked Rust toolchain directly.' >&2
    exit 1
fi

# `require_always`, `require_not_always`, and `require_statement` are ordinary
# compiler-erased proof functions, like a generic `Send` bound. They remain
# legal. A cfg or macro invocation could instead select a device before the
# compiler proves the individual function or statement, so every such source
# construct is rejected from this one mixed artifact.
if rg -n '#\[cfg|cfg!|macro_rules!|[[:alnum:]_]+!' \
    contrib/polyasm-cargo-example/src/lib.rs; then
    echo 'Error: the mixed Cargo source may not contain cfg or macro-based device selection.' >&2
    exit 1
fi
for REQUIRED_FUNCTION in \
    ebpf_only \
    ebpf_compatible \
    ebpf_user_only \
    verilog_only \
    universal \
    wasm_only \
    fixed_pointer_filter \
    fixed_chunk_sum \
    generic_registered \
    polyasm_entry
do
    require_text contrib/polyasm-cargo-example/src/lib.rs \
        "fn ${REQUIRED_FUNCTION}" \
        "the mixed Cargo source is missing ${REQUIRED_FUNCTION}"
done
require_text contrib/polyasm-cargo-example/src/lib.rs \
    'require_always' \
    'the actual Cargo source lacks a positive architecture proof'
require_text contrib/polyasm-cargo-example/src/lib.rs \
    'require_not_always' \
    'the actual Cargo source lacks a negative architecture proof'
for STATIC_CLOCK_ARCHITECTURE in \
    XilinxZynq7000At100Mhz \
    IntelAgilexAt300Mhz
do
    require_text contrib/polyasm-cargo-example/src/lib.rs \
        "bind_static_clock::<arch::${STATIC_CLOCK_ARCHITECTURE}" \
        "the actual Cargo source lacks a ${STATIC_CLOCK_ARCHITECTURE} clock proof"
done
require_text contrib/polyasm-cargo-example/src/lib.rs \
    '^        arch::XilinxAlveoU250At250Mhz,$' \
    'the actual Cargo source lacks a XilinxAlveoU250At250Mhz clock proof'
for MIXED_WASM_FUNCTION in \
    ebpf_only \
    ebpf_compatible \
    ebpf_user_only \
    verilog_only \
    universal \
    wasm_only \
    fixed_pointer_filter \
    fixed_chunk_sum
do
    if ! rg -q "require_(always|not_always)::<Wasm, arch::Wasm32, _>\\(${MIXED_WASM_FUNCTION}\\)" \
        contrib/polyasm-cargo-example/src/lib.rs; then
        echo "Error: ${MIXED_WASM_FUNCTION} lacks an explicit Wasm proof." >&2
        exit 1
    fi
done

function audit_external_runtime_dependencies() {
    local LABEL="$1"
    local MODE="$2"
    local PACKAGE="$3"
    local REPORT="$4"
    shift 4

    cargo tree --locked \
        --edges normal \
        --format 'POLYASM_PACKAGE {p}' \
        --no-dedupe \
        --prefix depth \
        --target all \
        --package "${PACKAGE}" \
        "$@" \
        >"${REPORT}"
    python3 hack/polyasm/audit_runtime_dependencies.py \
        --repository-root "${REPOSITORY_ROOT}" \
        --label "${LABEL}" \
        --mode "${MODE}" \
        --root "${PACKAGE}" \
        --report "${REPORT}"
}

function audit_wasmtime_comparison_dependencies() {
    local LABEL="$1"
    local PACKAGE="$2"
    local REPORT="$3"
    shift 3

    audit_external_runtime_dependencies \
        "${LABEL}" \
        wasmtime-comparison \
        "${PACKAGE}" \
        "${REPORT}" \
        "$@"
}

function audit_engine_binary_dependencies() {
    local LABEL="$1"
    local MODE="$2"
    local BINARY="$3"
    local REPORT="$4"

    # `ldd` reports a missing or unreadable path on its own output and exits
    # nonzero, so a swallowed failure would leave both name guards below with
    # nothing to reject. The audit answers only for a real loader map.
    if [ ! -f "${BINARY}" ] || [ ! -x "${BINARY}" ]; then
        echo "Error: ${LABEL} has no executable to audit: ${BINARY}" >&2
        exit 1
    fi
    ldd "${BINARY}" >"${REPORT}" 2>&1 || true
    if ! rg -q '(=>|linux-vdso|statically linked|not a dynamic executable)' \
        "${REPORT}"; then
        echo "Error: ${LABEL} has no loader map to audit: ${BINARY}" >&2
        exit 1
    fi
    case "${MODE}" in
        polyasm)
            if rg -i \
                '(wasmtime|wasmer|wasmi|wamr|iwasm|wasm3|wasmedge|bpftime|libbpf|redbpf|solana[-_]rbpf|rbpf|ubpf|iverilog|verilator|vvp|ghdl|yosys)' \
                "${REPORT}"; then
                echo "Error: ${LABEL} dynamically links an external execution runtime." >&2
                exit 1
            fi
            ;;
        wasmtime)
            if rg -i \
                '(wasmer|wasmi|wamr|iwasm|wasm3|wasmedge|bpftime|libbpf|redbpf|solana[-_]rbpf|rbpf|ubpf|iverilog|verilator|vvp|ghdl|yosys|polyasm)' \
                "${REPORT}"; then
                echo "Error: ${LABEL} dynamically links the wrong execution runtime." >&2
                exit 1
            fi
            ;;
        *)
            echo "Error: unknown binary dependency-audit mode: ${MODE}" >&2
            exit 1
            ;;
    esac
}

function audit_runtime_dependencies() {
    local LABEL="$1"
    local REPORT="${TEMPORARY_DIRECTORY}/runtime-dependencies.${LABEL}"
    shift

    audit_external_runtime_dependencies \
        "PolyASM runtime ${LABEL} feature closure" \
        tier-one \
        polyasm-runtime \
        "${REPORT}" \
        "$@"
}

RUNTIME_DEPENDENCY_AUDIT_POSITIVE="${TEMPORARY_DIRECTORY}/runtime-dependency-audit-positive"
RUNTIME_DEPENDENCY_AUDIT_NEGATIVE="${TEMPORARY_DIRECTORY}/runtime-dependency-audit-negative"
printf '%s\n' \
    '0POLYASM_PACKAGE audit-root v0.0.0' \
    '1POLYASM_PACKAGE polyasm-runtime v0.0.0' \
    '2POLYASM_PACKAGE polyasm-compiler v0.0.0' \
    '3POLYASM_PACKAGE cranelift-codegen v0.132.2' \
    '4POLYASM_PACKAGE wasmtime-internal-core v45.0.2' \
    >"${RUNTIME_DEPENDENCY_AUDIT_POSITIVE}"
python3 hack/polyasm/audit_runtime_dependencies.py \
    --repository-root "${REPOSITORY_ROOT}" \
    --label 'the dependency-audit positive regression' \
    --mode tier-one \
    --root audit-root \
    --report "${RUNTIME_DEPENDENCY_AUDIT_POSITIVE}"
printf '%s\n' \
    '0POLYASM_PACKAGE audit-root v0.0.0 forged-extra-field' \
    >"${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}"
if python3 hack/polyasm/audit_runtime_dependencies.py \
    --repository-root "${REPOSITORY_ROOT}" \
    --label 'the dependency-audit extra-field regression' \
    --mode tier-one \
    --root audit-root \
    --report "${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}" \
    >"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-extra.stdout" \
    2>"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-extra.stderr"; then
    echo 'Error: the dependency auditor accepted an extra receipt field.' >&2
    exit 1
fi
printf '%s\n' \
    '0POLYASM_PACKAGE audit-root v0.0.0 (/tmp)' \
    >"${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}"
if python3 hack/polyasm/audit_runtime_dependencies.py \
    --repository-root "${REPOSITORY_ROOT}" \
    --label 'the dependency-audit external-source regression' \
    --mode tier-one \
    --root audit-root \
    --report "${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}" \
    >"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-external.stdout" \
    2>"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-external.stderr"; then
    echo 'Error: the dependency auditor accepted an external source path.' >&2
    exit 1
fi
printf '%s\n' \
    '0POLYASM_PACKAGE audit-root v0.0.0' \
    '1POLYASM_PACKAGE wasmtime-internal-runtime v45.0.2' \
    >"${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}"
if python3 hack/polyasm/audit_runtime_dependencies.py \
    --repository-root "${REPOSITORY_ROOT}" \
    --label 'the dependency-audit negative regression' \
    --mode tier-one \
    --root audit-root \
    --report "${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}" \
    >"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-negative.stdout" \
    2>"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-negative.stderr"; then
    echo 'Error: the dependency auditor accepted a broad Wasmtime runtime package.' >&2
    exit 1
fi
printf '%s\n' \
    '0POLYASM_PACKAGE audit-root v0.0.0' \
    '1POLYASM_PACKAGE polyasm-compiler v0.0.0' \
    '2POLYASM_PACKAGE wasmtime-internal-core v45.0.2' \
    >"${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}"
if python3 hack/polyasm/audit_runtime_dependencies.py \
    --repository-root "${REPOSITORY_ROOT}" \
    --label 'the dependency-audit reverse-path regression' \
    --mode tier-one \
    --root audit-root \
    --report "${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}" \
    >"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-path.stdout" \
    2>"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-path.stderr"; then
    echo 'Error: the dependency auditor accepted core outside the exact Cranelift path.' >&2
    exit 1
fi
printf '%s\n' \
    '0POLYASM_PACKAGE audit-root v9.9.9' \
    >"${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}"
if python3 hack/polyasm/audit_runtime_dependencies.py \
    --repository-root "${REPOSITORY_ROOT}" \
    --label 'the dependency-audit root-version regression' \
    --mode tier-one \
    --root audit-root \
    --report "${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}" \
    >"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-root-version.stdout" \
    2>"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-root-version.stderr"; then
    echo 'Error: the dependency auditor accepted a nonlocal root version.' >&2
    exit 1
fi
printf '%s\n' \
    '0POLYASM_PACKAGE audit-root v0.0.0' \
    '1POLYASM_PACKAGE polyasm-runtime v0.0.0' \
    '0POLYASM_PACKAGE audit-root v0.0.0' \
    >"${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}"
if python3 hack/polyasm/audit_runtime_dependencies.py \
    --repository-root "${REPOSITORY_ROOT}" \
    --label 'the dependency-audit multiple-root regression' \
    --mode tier-one \
    --root audit-root \
    --report "${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}" \
    >"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-multiple-root.stdout" \
    2>"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-multiple-root.stderr"; then
    echo 'Error: the dependency auditor accepted a second depth-zero root.' >&2
    exit 1
fi
for TIER_ONE_NEGATIVE_PACKAGE in \
    ghdl-backend \
    iverilog-sys \
    rbpf-sys \
    ubpf-sys \
    verilator-sys \
    vvp \
    yosys-plugin; do
    printf '%s\n' \
        '0POLYASM_PACKAGE audit-root v0.0.0' \
        "1POLYASM_PACKAGE ${TIER_ONE_NEGATIVE_PACKAGE} v0.0.1" \
        >"${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}"
    if python3 hack/polyasm/audit_runtime_dependencies.py \
        --repository-root "${REPOSITORY_ROOT}" \
        --label "the ${TIER_ONE_NEGATIVE_PACKAGE} prefix regression" \
        --mode tier-one \
        --root audit-root \
        --report "${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}" \
        >"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-${TIER_ONE_NEGATIVE_PACKAGE}.stdout" \
        2>"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-${TIER_ONE_NEGATIVE_PACKAGE}.stderr"; then
        echo "Error: the dependency auditor accepted external runtime package ${TIER_ONE_NEGATIVE_PACKAGE}." >&2
        exit 1
    fi
done
printf '%s\n' \
    '0POLYASM_PACKAGE comparison-root v0.0.0' \
    '1POLYASM_PACKAGE wasmtime v45.0.2' \
    '2POLYASM_PACKAGE bpftime-runtime v0.9.9' \
    >"${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}"
if python3 hack/polyasm/audit_runtime_dependencies.py \
    --repository-root "${REPOSITORY_ROOT}" \
    --label 'the comparison dependency-audit regression' \
    --mode wasmtime-comparison \
    --root comparison-root \
    --report "${RUNTIME_DEPENDENCY_AUDIT_NEGATIVE}" \
    >"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-comparison.stdout" \
    2>"${TEMPORARY_DIRECTORY}/runtime-dependency-audit-comparison.stderr"; then
    echo 'Error: the Wasmtime comparison auditor accepted another execution runtime.' >&2
    exit 1
fi

POLYASM_RUNTIME_FEATURE_INVENTORY="${TEMPORARY_DIRECTORY}/polyasm-runtime-features"
python3 - \
    contrib/polyasm-runtime/Cargo.toml \
    >"${POLYASM_RUNTIME_FEATURE_INVENTORY}" <<'PY'
from pathlib import Path
import sys
import tomllib


manifest = Path(sys.argv[1])
data = tomllib.loads(manifest.read_text(encoding="utf-8"))
features = sorted(data.get("features", {}))
expected = [
    "compiler",
    "default",
    "jit",
    "linux-kernel",
    "pinned-memory",
    "portable",
    "std",
]
if features != expected:
    raise SystemExit(
        f"polyasm-runtime feature inventory changed: {features!r}"
    )
for feature in features:
    if feature != "default":
        print(feature)
PY
mapfile -t POLYASM_RUNTIME_FEATURES <"${POLYASM_RUNTIME_FEATURE_INVENTORY}"
audit_runtime_dependencies no-default --no-default-features
for POLYASM_RUNTIME_FEATURE in "${POLYASM_RUNTIME_FEATURES[@]}"; do
    audit_runtime_dependencies \
        "feature-${POLYASM_RUNTIME_FEATURE}" \
        --no-default-features \
        --features "${POLYASM_RUNTIME_FEATURE}"
done
# Cargo features are monotonic. The all-features graph is the dependency
# closure of every multi-feature subset, including combinations not named by
# an individual feature.
audit_runtime_dependencies all-features --all-features

# Unlike the self-authored Verilog parser below, ePipe's parser is LALRPOP
# generated by this script's own requirement above, and `grammar.lalrpop`'s
# `match {}` block needs lalrpop-util's `lexer`, which is regex-automata. The
# regex runtime is therefore barred from `epipe-runtime`, the feature that
# ships, where it must never appear and did not previously get checked at all.
WASM_DIRECT_EPIPE_RUNTIME_DEPENDENCIES="${TEMPORARY_DIRECTORY}/wasm-direct-epipe-runtime-dependencies"
cargo tree --locked \
    --edges normal \
    --prefix none \
    -p wasm-direct-core \
    --no-default-features \
    --features epipe-runtime \
    >"${WASM_DIRECT_EPIPE_RUNTIME_DEPENDENCIES}"
if rg -i \
    '^(lalrpop[^[:space:]]*|regex[^[:space:]]*)[[:space:]]' \
    "${WASM_DIRECT_EPIPE_RUNTIME_DEPENDENCIES}"; then
    echo 'Error: the shipping ePipe runtime links a parser generator, its runtime, or a regex runtime.' >&2
    exit 1
fi
WASM_DIRECT_EPIPE_PARSER_DEPENDENCIES="${TEMPORARY_DIRECTORY}/wasm-direct-epipe-parser-dependencies"
cargo tree --locked \
    --edges normal \
    --prefix none \
    -p wasm-direct-core \
    --no-default-features \
    --features epipe-parser \
    >"${WASM_DIRECT_EPIPE_PARSER_DEPENDENCIES}"
# The generator stays a build dependency of the parser feature and must never
# become a normal edge of it; only `lalrpop-util` may.
if rg -i '^lalrpop[[:space:]]' "${WASM_DIRECT_EPIPE_PARSER_DEPENDENCIES}"; then
    echo 'Error: the ePipe parser target links its build generator as a normal dependency.' >&2
    exit 1
fi
# `memchr` reaches both closures through serde_json, and the parser closure
# through regex-automata as well, so it cannot be barred outright. What is
# checkable is that no copy other than the vendored one is ever linked.
if rg -i '^memchr[[:space:]]' \
    "${WASM_DIRECT_EPIPE_PARSER_DEPENDENCIES}" \
    "${WASM_DIRECT_EPIPE_RUNTIME_DEPENDENCIES}" \
    | rg -qv '3rd/contrib/memchr'; then
    echo 'Error: an ePipe closure links a memchr other than the vendored one.' >&2
    exit 1
fi
python3 - \
    "${WASM_DIRECT_EPIPE_PARSER_DEPENDENCIES}" \
    crates/wasm-direct-bindgen/src/trait_fn.rs \
    crates/wasm-direct-core/src/builtins/tests.rs \
    crates/wasm-direct-core/src/edma/blocking/io.rs \
    crates/wasm-direct-core/src/edma/blocking/asyncify.rs \
    crates/wasm-direct-core/src/edma/blocking/pipe.rs \
    crates/wasm-direct-core/src/edma/blocking/socket.rs \
    crates/wasm-direct-core/src/edma/blocking/socket_stream.rs \
    crates/wasm-direct-core/src/runtime/waker.rs \
    crates/wasm-direct-core/src/runtime/work_tree.rs \
    crates/wasm-direct-core/src/runtime/local_runtime.rs \
    crates/wasm-direct-core/tests/pipe.rs \
    crates/wasm-direct-core/tests/tcp.rs \
    crates/wasm-direct-core/src/epipe/handle.rs \
    crates/wasm-direct-core/src/edma/io_uring/io.rs \
    DESIGN-POLY-OTHERS.md <<'PY'
from pathlib import Path
import re
import sys


def read_regular(path_value):
    path = Path(path_value)
    current = Path()
    for component in path.parts:
        current /= component
        if current.is_symlink():
            raise SystemExit(f"an async core authority is symbolic: {path}")
    if not current.is_file():
        raise SystemExit(f"an async core authority is not regular: {path}")
    return current.read_text(encoding="utf-8")


def section(text, start, end, label):
    if text.count(start) != 1:
        raise SystemExit(f"{label} start is missing or duplicated")
    begin = text.index(start)
    finish = text.find(end, begin + len(start))
    if finish < 0:
        raise SystemExit(f"{label} end is missing")
    return text[begin:finish]


def require_once(text, fragment, label):
    if text.count(fragment) != 1:
        raise SystemExit(f"async core authority lost exact {label}")


def require_ordered(text, fragments, label):
    offset = 0
    for fragment in fragments:
        if text.count(fragment) != 1:
            raise SystemExit(f"{label} lost exact ordered fragment: {fragment}")
        offset = text.find(fragment, offset)
        if offset < 0:
            raise SystemExit(f"{label} reordered fragment: {fragment}")
        offset += len(fragment)


def require_test_inventory(text, expected, label):
    observed = re.findall(
        r"(?m)^\s*#\[test\]\n(?:\s*#\[[^\n]+\]\n)*\s*fn ([a-z0-9_]+)\(",
        text,
    )
    if observed != list(expected):
        raise SystemExit(
            f"{label} test inventory changed: {observed!r}"
        )


def require_mutation_rejected(validator, text, old, new, label):
    if text.count(old) != 1:
        raise SystemExit(
            f"{label} mutation premise is missing or duplicated"
        )
    mutated = text.replace(old, new, 1)
    try:
        validator(mutated)
    except SystemExit:
        return
    raise SystemExit(f"async core authority accepted mutation: {label}")


dependencies = read_regular(sys.argv[1]).splitlines()
official_runtime = [
    line
    for line in dependencies
    if re.fullmatch(r"lalrpop-util v0\.23\.1(?: \(\*\))?", line)
]
if len(official_runtime) != 1:
    raise SystemExit(
        "ePipe parser must link exactly one featureless lalrpop-util v0.23.1 runtime"
    )

(
    trait_fn,
    builtins_tests,
    blocking_io,
    blocking_asyncify,
    blocking_pipe,
    blocking_socket,
    blocking_socket_stream,
    runtime_waker,
    runtime_work_tree,
    local_runtime,
    pipe_tests,
    tcp,
    epipe_handle,
    io_uring_io,
    design,
) = [
    read_regular(value) for value in sys.argv[2:]
]

# A POLL_ONCE future may be !Unpin. Its allocation is therefore final before
# the first poll, and the same pinned owner crosses into the spawned task.
poll_once_branch = section(
    trait_fn,
    "                if options.poll_once() {",
    "                }\n\n                // Get the current ID\n                let work_id =",
    "generated POLL_ONCE branch",
)
require_ordered(
    poll_once_branch,
    (
        "let mut future = __alloc::boxed::Box::pin(future);",
        "let poll = #crate_path::future::poll_once(future.as_mut());",
        "if let #crate_path::edma::link::core::task::Poll::Ready(result) = poll",
        "return #crate_path::runtime::spawn_local(#asyncness move {",
        "let result = future.await;",
    ),
    "generated POLL_ONCE pin lifetime",
)
for forbidden in ("Pin::new_unchecked", "poll_once(&mut future)"):
    if forbidden in poll_once_branch:
        raise SystemExit(
            f"generated POLL_ONCE branch restored movable pinning: {forbidden}"
        )

for fragment, label in (
    (
        "struct PendingAddressFuture {\n"
        "        first_address: *const Self,\n"
        "        _pin: PhantomPinned,\n"
        "    }",
        "!Unpin regression future",
    ),
    ("this.first_address = current_address;\n                Poll::Pending", "first pending address capture"),
    ("Poll::Ready(this.first_address == current_address)", "stable address comparison"),
    ("LinkOptions::POLL_ONCE;", "POLL_ONCE regression link option"),
    ("Ok(PendingAddressFuture::default().await)", "pending future execution"),
    ("fn poll_once_keeps_pending_future_pinned()", "pin regression test identity"),
    ("assert!(stable);", "pin regression oracle"),
):
    require_once(builtins_tests, fragment, label)

# Every blocking EAGAIN path waits on a bounded helper over leased OFDs. The
# helper's permit spans its callback, cancellation is eventfd-driven, terminal
# readiness retries the syscall, and the only backend self-wake follows
# positive bounded progress.
io_test_names = (
    "eagain_waits_for_readiness_without_self_waking",
    "async_pipe_ebadf_fails_closed_before_progress",
    "async_pipe_ebadf_after_partial_progress_fails_closed",
    "readiness_lease_survives_original_close_and_number_reuse",
    "splice_readiness_requires_both_live_endpoints",
    "terminal_event_retries_without_waiting_for_other_splice_endpoint",
    "dropping_waiter_cancels_without_stale_wake",
    "readiness_permit_cap_fails_closed_and_returns_capacity",
    "empty_readiness_fails_closed_and_returns_permit",
    "helper_join_detaches_instead_of_joining_itself",
    "readiness_wait_is_send_and_unpin",
)


def validate_blocking_io(text):
    production = section(
        text, "const MAX_READINESS_WAITERS", "\n#[cfg(test)]", "blocking I/O production"
    )
    for fragment, label in (
        ("const MAX_READINESS_WAITERS: usize = 64;", "readiness helper cap"),
        ("(current < limit).then_some(current + 1)", "bounded permit acquisition"),
        ("std::io::Error::from_raw_os_error(::libc::EBUSY)", "permit exhaustion error"),
        ("let previous = self.active.fetch_sub(1, Ordering::AcqRel);", "permit return"),
        ("return Err(std::io::Error::from_raw_os_error(::libc::EINVAL));", "empty readiness rejection"),
        ("let read = readiness.read.map(lease_fd).transpose()?;", "read OFD lease"),
        ("let write = readiness.write.map(lease_fd).transpose()?;", "write OFD lease"),
        ("let cancel_for_thread = lease_fd(cancel.as_raw_fd())?;", "cancel OFD lease"),
        ("let _permit = permit;", "callback-lifetime permit"),
        ("let result = wait_until_ready(read, write, cancel_for_thread);", "kernel readiness wait"),
        ("state.cancelled = true;\n            state.waker = None;", "cancel-before-signal ordering"),
        ("join_or_detach(thread);", "waiter join path"),
        ("if thread.thread().id() == std::thread::current().id()", "self-join guard"),
        ("::libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, -1)", "blocking poll"),
        ("let terminal = ::libc::POLLERR | ::libc::POLLHUP;", "terminal event set"),
        ("::libc::fcntl(fd, ::libc::F_DUPFD_CLOEXEC, 0)", "OFD duplication"),
    ):
        require_once(production, fragment, label)
    require_ordered(
        production,
        (
            "if readiness.is_empty() {",
            "let read = readiness.read.map(lease_fd).transpose()?;",
            "let cancel = create_eventfd()?;",
            ".spawn(move || {",
            "let _permit = permit;",
            "let result = wait_until_ready(read, write, cancel_for_thread);",
            "if let Some(waker) = waker {",
            "waker.wake();",
        ),
        "readiness helper lifetime",
    )
    wait_loop = section(
        production,
        "fn wait_until_ready(",
        "\nfn create_eventfd()",
        "readiness poll loop",
    )
    require_ordered(
        wait_loop,
        (
            "let cancel_index = descriptors.len();",
            "fd: cancel.as_raw_fd(),",
            "if descriptors[cancel_index].revents != 0 {",
            "if revents & ::libc::POLLNVAL != 0 {",
            "if revents & terminal != 0 {",
            "registration.satisfied = true;",
            ".all(|registration| registration.satisfied)",
        ),
        "cancel, terminal, and splice readiness",
    )
    async_pipe = section(
        production,
        "impl<F, FR> Future for AsyncPipe<F, FR>",
        "\n}",
        "AsyncPipe future",
    )
    require_ordered(
        async_pipe,
        (
            "if let Some(waiting) = self.waiting.as_mut() {",
            "match waiting.poll(cx) {",
            "let progress = (self.handle)(&self.state);",
            "::libc::EAGAIN | ::libc::EINPROGRESS => {",
            "if self.readiness.is_empty() {",
            "let waiting = match ReadinessWait::spawn(",
            "self.waiting = Some(waiting);",
            "return Poll::Pending;",
            "if progress == FR::ZERO {",
            "self.state.done = self.state.done.saturating_add(progress.to_usize());",
            "cx.waker().wake_by_ref();",
        ),
        "AsyncPipe readiness and bounded progress",
    )
    if production.count("cx.waker().wake_by_ref();") != 1:
        raise SystemExit("blocking backend self-wake inventory is not exactly one")
    require_once(
        async_pipe,
        "_ => return Poll::Ready(Err(Error::last_os_error())),",
        "AsyncPipe unknown-error fail-close",
    )
    if "::libc::EBADF =>" in async_pipe:
        raise SystemExit("AsyncPipe restored an EBADF success arm")
    require_test_inventory(
        text[text.index("#[cfg(test)]"):], io_test_names, "blocking I/O"
    )


validate_blocking_io(blocking_io)

asyncify_test_names = (
    "undeclared_eagain_fails_closed_without_self_waking",
    "return_fd_never_maps_ebadf_to_fd_zero",
    "multishot_stream_rearms_read_readiness_without_spinning",
    "readiness_lease_survives_original_close_and_number_reuse",
    "dropping_pending_asyncify_cancels_without_stale_wake",
)


def validate_asyncify(text):
    production = section(
        text, "struct AsyncifyOptions", "\n#[cfg(test)]", "Asyncify production"
    )
    poll_next = section(
        production,
        "impl<F, FR> Stream for Asyncify<F, FR>",
        "\npub(super) struct AsyncifyAnd",
        "Asyncify stream",
    )
    require_ordered(
        poll_next,
        (
            "let readiness = self.options.readiness;",
            "if let Some(waiting) = self.waiting.as_mut() {",
            "match waiting.poll(cx) {",
            "let poll = (self.handle)();",
            "11 | 115 => {",
            "if readiness.is_empty() {",
            "return Poll::Ready(Some(Err(Error::last_os_error())));",
            "let waiting = match super::io::ReadinessWait::spawn(",
            "self.waiting = Some(waiting);\n                    Poll::Pending",
        ),
        "Asyncify declared readiness",
    )
    if "wake_by_ref" in production:
        raise SystemExit("Asyncify restored an EAGAIN self-wake")
    require_once(
        poll_next,
        "_ => Poll::Ready(Some(Err(Error::last_os_error()))),",
        "Asyncify unknown-error fail-close",
    )
    if "::libc::EBADF =>" in poll_next:
        raise SystemExit("Asyncify restored an EBADF success arm")
    for fragment, label in (
        ("pub(super) const fn read_fd(mut self, fd: fd::RawFd) -> Self", "Asyncify read API"),
        ("pub(super) const fn write_fd(mut self, fd: fd::RawFd) -> Self", "Asyncify write API"),
    ):
        require_once(production, fragment, label)
    require_test_inventory(
        text[text.index("#[cfg(test)]"):], asyncify_test_names, "Asyncify"
    )


validate_asyncify(blocking_asyncify)

io_uring_completion = section(
    io_uring_io,
    "fn classify_completion(ret: i32) -> Result<Completion> {",
    "\nimpl<F> AsyncPipe<F>",
    "io_uring completion classifier",
)


def validate_io_uring_completion(text):
    require_ordered(
        text,
        (
            "ret if ret == -::libc::EAGAIN => Ok(Completion::Again)",
            "..=-1 => Err(Error::from_raw_os_error(-ret))",
            "ret => Ok(Completion::Progress(ret))",
        ),
        "io_uring EAGAIN-only retry classifier",
    )
    if "EBADF" in text:
        raise SystemExit("io_uring restored an EBADF success arm")


validate_io_uring_completion(io_uring_completion)
require_test_inventory(
    io_uring_io[io_uring_io.index("#[cfg(test)]"):],
    ("only_eagain_retries_and_ebadf_fails_closed",),
    "io_uring completion",
)


def function_section(text, start, end, label):
    return section(text, start, end, label)


def validate_single_fd_callsite(body, syscall, readiness_method, label):
    require_ordered(
        body,
        (
            "let fd = super::io::lease_fd(crate::fd::validate(",
            "let readiness_fd = std::os::fd::AsRawFd::as_raw_fd(&fd);",
            "let handle = move |state: &super::io::AsyncPipeState| {",
            "let fd = std::os::fd::AsRawFd::as_raw_fd(&fd);",
            f"::libc::{syscall}(fd,",
            "super::io::AsyncPipeBuilder::default()",
            f".{readiness_method}(readiness_fd)",
            ".repeat(handle)",
        ),
        label,
    )


pipe_production = blocking_pipe[:blocking_pipe.find("\n#[cfg(test)]")]
pipe_calls = (
    ("async unsafe fn pread_raw(", "async unsafe fn pwrite_raw(", "pread", "read_fd", "pipe pread"),
    ("async unsafe fn pwrite_raw(", "async unsafe fn read_raw(", "pwrite", "write_fd", "pipe pwrite"),
    ("async unsafe fn read_raw(", "async fn splice(", "read", "read_fd", "pipe read"),
    ("async unsafe fn write_raw(", "\n}", "write", "write_fd", "pipe write"),
)
for start, end, syscall, readiness_method, label in pipe_calls:
    validate_single_fd_callsite(
        function_section(pipe_production, start, end, label),
        syscall,
        readiness_method,
        label,
    )
splice = function_section(
    pipe_production, "async fn splice(", "async unsafe fn write_raw(", "pipe splice"
)
require_ordered(
    splice,
    (
        "let fd_in = super::io::lease_fd(crate::fd::validate(src)?)?;",
        "let readiness_in = std::os::fd::AsRawFd::as_raw_fd(&fd_in);",
        "let fd_out = super::io::lease_fd(crate::fd::validate(dst)?)?;",
        "let readiness_out = std::os::fd::AsRawFd::as_raw_fd(&fd_out);",
        "let fd_in = std::os::fd::AsRawFd::as_raw_fd(&fd_in);",
        "let fd_out = std::os::fd::AsRawFd::as_raw_fd(&fd_out);",
        "::libc::splice(fd_in, off_in, fd_out, off_out, len, flags)",
        "super::io::AsyncPipeBuilder::default()",
        ".read_fd(readiness_in)",
        ".write_fd(readiness_out)",
        ".repeat(handle)",
    ),
    "leased two-ended splice",
)
if pipe_production.count("super::io::AsyncPipeBuilder::default()") != 5:
    raise SystemExit("blocking pipe AsyncPipe callsite inventory is not five")
if pipe_production.count("super::io::lease_fd(") != 6:
    raise SystemExit("blocking pipe OFD lease inventory is not six")

recv = function_section(
    blocking_socket, "async unsafe fn recv_raw(", "async unsafe fn send_raw(", "socket recv"
)
send = function_section(
    blocking_socket, "async unsafe fn send_raw(", "\n}\n\n#[cfg(test)]", "socket send"
)
validate_single_fd_callsite(recv, "recv", "read_fd", "socket recv")
validate_single_fd_callsite(send, "send", "write_fd", "socket send")
if sum(
    source.count("super::io::AsyncPipeBuilder::default()")
    for source in (pipe_production, recv, send)
) != 7:
    raise SystemExit("pipe/socket AsyncPipe callsite inventory is not seven")

# Both accept variants keep the leased descriptor in their syscall closure and
# bind the same lease to readable readiness, including multishot rearming.
accept_raw = function_section(
    blocking_socket, "async fn accept_raw(", "async fn bind_tcp_raw(", "blocking accept"
)
for body, label in (
    (accept_raw, "blocking accept"),
    (blocking_socket_stream, "multishot accept"),
):
    require_ordered(
        body,
        (
            "super::io::lease_fd(",
            "let readiness_fd = std::os::fd::AsRawFd::as_raw_fd(&fd);",
            "let fd = std::os::fd::AsRawFd::as_raw_fd(&fd);",
            "::libc::accept(fd, address, address_len)",
            "super::asyncify::AsyncifyBuilder::default()",
            ".read_fd(readiness_fd)",
            ".repeat(handle)",
        ),
        f"{label} leased readiness",
    )
require_once(
    blocking_socket_stream,
    ".into_work(ret);\n    crate::runtime::spawn_local_work(future)",
    "multishot accept work publication",
)

# Nonblocking connect calls connect exactly once, then gates nonblocking
# poll+SO_ERROR probes behind a cancellable writable-readiness waiter.
connect_poll = section(
    blocking_socket,
    "fn poll_connect_with<C, R, S>(",
    "\nfn poll_connect_with_readiness<C, R, S>(",
    "blocking connect state machine",
)
require_ordered(
    connect_poll,
    (
        "if *state == ConnectState::Start {",
        "match connect() {",
        "has_errno(&error, ::libc::EINPROGRESS)",
        "*state = ConnectState::Waiting;",
        "match ready() {",
        "match socket_error() {",
        "Ok(0) => Poll::Ready(Ok(()))",
        "Ok(error) => Poll::Ready(Err(Error::from_raw_os_error(error)))",
    ),
    "blocking connect completion",
)
for call in ("connect()", "ready()", "socket_error()"):
    require_once(connect_poll, call, f"single {call} state-machine call site")
for errno in ("EALREADY", "EAGAIN", "EWOULDBLOCK", "EISCONN"):
    require_once(connect_poll, f"::libc::{errno}", f"connect {errno} handling")
if connect_poll.count("::libc::EINTR") != 2:
    raise SystemExit("connect readiness and SO_ERROR probes must both retry EINTR")

connect_wait = section(
    blocking_socket,
    "fn poll_connect_with_readiness<C, R, S>(",
    "\n#[inline]\nfn connect_once(",
    "connect readiness wrapper",
)
require_ordered(
    connect_wait,
    (
        "if let Some(waiter) = waiting.as_mut() {",
        "match waiter.poll(cx) {",
        "let result = poll_connect_with(state, connect, ready, socket_error);",
        "if result.is_pending() {",
        "let readiness = super::io::Readiness::default().write_fd(socket);",
        "match super::io::ReadinessWait::spawn(readiness, cx.waker()) {",
        "Ok(waiter) => *waiting = Some(waiter),",
    ),
    "connect wait-before-probe lifecycle",
)
connect_once = section(
    blocking_socket,
    "fn connect_once(",
    "\n#[inline]\nfn connect_ready(",
    "synchronous connect call",
)
require_ordered(
    connect_once,
    (
        "let address = (address as *const SocketAddr).cast();",
        "::libc::connect(socket, address, addrlen)",
    ),
    "synchronous connect address lifetime",
)
connect_ready = section(
    blocking_socket,
    "fn connect_ready(",
    "\n#[inline]\nfn take_socket_error(",
    "connect readiness probe",
)
for fragment, label in (
    ("events: ::libc::POLLOUT", "POLLOUT readiness interest"),
    ("::libc::poll(ptr::from_mut(&mut descriptor), 1, 0)", "nonblocking poll probe"),
    ("::libc::POLLOUT | ::libc::POLLERR | ::libc::POLLHUP", "completion event set"),
):
    require_once(connect_ready, fragment, label)
socket_error = section(
    blocking_socket,
    "fn take_socket_error(",
    "\n#[::wasm_direct_bindgen::attribute_blocking]",
    "connect SO_ERROR probe",
)
for fragment, label in (
    ("::libc::SOL_SOCKET", "socket error level"),
    ("::libc::SO_ERROR", "socket error option"),
    ("if error_len as usize != expected_len", "socket error length validation"),
):
    require_once(socket_error, fragment, label)

connect_tcp = section(
    blocking_socket,
    "    async fn connect_tcp_raw(",
    "    async fn listen(",
    "blocking TCP connect implementation",
)
require_ordered(
    connect_tcp,
    (
        "let (address, addrlen) = SocketAddr::new(addr.into(), family);",
        "<fd::OwnedFd as fd::FromRawFd>::from_raw_fd(socket)?",
        "let raw_socket = fd::AsRawFd::as_raw_fd(&socket);",
        "let mut state = ConnectState::Start;",
        "let mut waiting = None;",
        "core::future::poll_fn(move |cx| {",
        "poll_connect_with_readiness(",
        "                raw_socket,\n                cx,",
        "|| connect_once(raw_socket, &address, addrlen),",
        "|| connect_ready(raw_socket),",
        "|| take_socket_error(raw_socket),",
        ".await?;",
        "Ok(fd::IntoRawFd::into_raw_fd(socket))",
    ),
    "owned blocking TCP connect lifetime",
)
if "*const SocketAddr" in connect_tcp or "repeat(connect" in connect_tcp:
    raise SystemExit("blocking TCP connect retains a raw address or repeated connect")

socket_test_names = (
    "pending_connect_waits_for_readiness_without_reconnecting",
    "pending_connect_returns_the_socket_error",
    "interrupted_readiness_probe_is_retried",
    "pending_connect_uses_write_readiness_and_drop_cancels",
)
socket_tests = blocking_socket[blocking_socket.index("#[cfg(test)]"):]
require_test_inventory(socket_tests, socket_test_names, "blocking socket")
if socket_tests.count('|| panic!("connect must not be repeated")') != 4:
    raise SystemExit("blocking connect tests lost the no-reconnect mutation oracle")

# Raw Waker ownership is counted once per raw copy. Clone retains, consuming
# wake releases through an unwind-safe guard, wake_by_ref retains its copy, and
# drop releases. Inbox enqueue/close/wait share one lock and every transition
# that can end a wait unparks the registered owner.
waker_test_names = (
    "external_raw_waker_count_is_exact",
    "external_wake_before_wait_is_not_lost",
    "external_wake_after_wait_registration_is_not_lost",
    "last_external_drop_unparks_and_fails_closed",
    "external_release_guard_runs_during_unwind",
    "close_drains_early_enqueue_and_rejects_late_enqueue",
)


def validate_runtime_waker(text):
    for fragment, label in (
        ("struct ExternalRawRegistration(WakeTokenRef);", "external registration guard"),
        ("self.0.release_external()", "registration guard release"),
        ("#[cfg(all(test, feature = \"edma-blocking\"))]\n    fn has_owner", "test owner cfg"),
    ):
        require_once(text, fragment, label)
    token_impl = section(
        text,
        "impl WakeTokenRef {",
        "\n}\n\n#[cfg(all(feature = \"runtime\", target_has_atomic = \"ptr\"))]\nstruct WakeInboxLock",
        "wake token implementation",
    )
    into_raw = section(token_impl, "fn into_raw(self)", "\n    #[cfg(all(feature = \"edma-blocking\"", "raw Waker creation")
    require_once(into_raw, "self.retain_external();", "raw Waker retain")
    retain = section(token_impl, "fn retain_external(&self)", "\n    #[cfg(all(feature = \"edma-blocking\"", "token retain")
    release = section(token_impl, "fn release_external(&self)", "\n    #[cfg(all(feature = \"edma-blocking\"", "token release")
    require_once(retain, "external.checked_add(1)", "token checked increment")
    require_once(release, "external.checked_sub(1)", "token checked decrement")
    inbox_impl = section(
        text,
        "impl WakeInbox {",
        "\n}\n\n#[cfg(all(feature = \"runtime\", target_has_atomic = \"ptr\"))]\npub(super) struct WakeInboxOwner",
        "wake inbox implementation",
    )
    enqueue = section(inbox_impl, "fn enqueue(&self, token: WakeTokenRef)", "\n    fn take(&self, close: bool)", "inbox enqueue")
    require_ordered(
        enqueue,
        (
            "let _guard = self.lock();",
            "if self.closed.load(Ordering::Acquire) {",
            "self.queue.as_mut_unchecked().push(token)",
            "if let Some(owner) = owner {",
            "owner.unpark()",
        ),
        "inbox enqueue linearization",
    )
    take = section(inbox_impl, "fn take(&self, close: bool)", "\n    #[cfg(feature = \"edma-blocking\")]\n    fn retain_external", "inbox take")
    require_ordered(
        take,
        (
            "let _guard = self.lock();",
            "self.closed.store(true, Ordering::Release)",
            "mem::take(self.queue.as_mut_unchecked())",
            "if close && let Some(owner) = owner {",
            "owner.unpark()",
        ),
        "inbox close linearization",
    )
    inbox_retain = section(inbox_impl, "    fn retain_external(&self)", "\n    #[cfg(feature = \"edma-blocking\")]\n    fn release_external", "inbox retain")
    inbox_release = section(inbox_impl, "    fn release_external(&self)", "\n    #[cfg(feature = \"edma-blocking\")]\n    fn wait", "inbox release")
    require_once(inbox_retain, ".checked_add(1)", "inbox checked increment")
    require_ordered(
        inbox_release,
        (".checked_sub(1)", "owner = unsafe", "if let Some(owner) = owner", "owner.unpark()"),
        "inbox release and unpark",
    )
    wait = section(inbox_impl, "    fn wait(&self) -> bool", "\n    #[cfg(all(test, feature = \"edma-blocking\"))]", "inbox wait")
    require_ordered(
        wait,
        (
            "let _guard = self.lock();",
            "*self.owner.as_mut_unchecked() = Some(std::thread::current());",
            "if self.closed.load(Ordering::Acquire)",
            "|| !self.queue.as_ref_unchecked().is_empty()",
            "if *self.external.as_ref_unchecked() == 0 {",
            "std::thread::park();",
        ),
        "inbox registered wait recheck",
    )
    vtable = section(text, "static GLOBAL_TASK_VTABLE", "\n/// Returns the current task", "global RawWaker vtable")
    clone = section(vtable, "unsafe fn clone(data", "\n    unsafe fn wake(data", "raw clone")
    wake = section(vtable, "unsafe fn wake(data", "\n    unsafe fn wake_by_ref(data", "raw consuming wake")
    wake_by_ref = section(vtable, "unsafe fn wake_by_ref(data", "\n    unsafe fn drop(data", "raw borrowed wake")
    drop_raw = section(vtable, "unsafe fn drop(data", "\n    RawWakerVTable::new", "raw drop")
    require_once(clone, "token.into_raw()", "clone retain path")
    require_ordered(
        wake,
        ("WakeTokenRef::from_raw(data)", "ExternalRawRegistration(token.clone())", "dispatch(token)"),
        "consuming wake release guard",
    )
    if "release_external" in wake_by_ref:
        raise SystemExit("wake_by_ref consumes external authority")
    require_once(drop_raw, "token.release_external();", "raw drop release")
    tests = text[text.index(
        '#[cfg(all(test, feature = "edma-blocking", target_has_atomic = "ptr"))]'
    ):]
    require_test_inventory(tests, waker_test_names, "runtime waker")


validate_runtime_waker(runtime_waker)

external_target = section(
    runtime_work_tree,
    "pub(super) fn has_external_wake_target(&self)",
    "\n    pub(super) fn renew_wake_token",
    "external wake target",
)
require_once(
    external_target,
    ".any(|token| token.has_external() && self.handles_wake_token(token))",
    "target-valid external wake authority",
)
renew_token = section(
    runtime_work_tree,
    "pub(super) fn renew_wake_token(&mut self, id: WorkId) -> Option<()> {",
    "\n    pub(super) fn handles_wake_token",
    "wake-token renewal",
)
require_ordered(
    renew_token,
    (
        "let generation = self.next_generation?;",
        "self.next_generation = generation.checked_add(1);",
        "self.generations[index] = generation;",
        "if let Some(token) = self.wake_tokens.get_mut(index) {",
        "*token = None",
    ),
    "wake-token renewal and cache invalidation",
)

local_test_names = (
    "retained_init_waker_loses_wait_authority_after_renewal",
    "inbox_wake_after_poll_requeues_last_current_init",
    "one_step_poll_still_fails_closed_without_work",
    "block_on_without_wake_authority_fails_closed",
    "cancelled_lease_drops_descendants_before_memory",
    "unfinished_lease_drop_is_synchronous_raii_cancellation",
    "rejected_reentrant_spawn_drops_future_before_memory",
    "lease_rejects_a_work_after_scheduler_handoff",
    "lease_requires_no_children_or_published_waker",
    "natural_finish_pending_is_retryable_and_preserves_unrelated_fifo",
    "termination_pending_retains_completed_descendant_slot",
    "mismatch_errors_do_not_touch_either_runtime",
    "ancestor_cancellation_composes_nested_pending_lease",
    "terminate_panic_finalizes_tombstones_and_allows_reentry",
    "multi_node_single_drop_panic_finishes_leases_and_restores_tls",
    "wake_inbox_delivers_and_rejects_late_aba",
    "natural_scheduler_completion_drops_future_and_retains_tombstone",
    "natural_drop_unwind_still_retains_finishable_tombstone",
    "completed_negative_slot_is_quarantined_until_root_finish",
    "nested_natural_completion_is_released_by_ancestor_finish",
    "ordinary_natural_completion_still_reuses_the_slot_immediately",
    "shutdown_is_postorder_and_finishes_live_tokens",
    "shutdown_drops_unleased_never_terminate_without_waiting",
    "no_lease_shutdown_keeps_auxiliary_storage_unallocated",
    "shutdown_restores_another_active_runtime_on_success_and_unwind",
    "typed_runtime_context_supports_custom_and_dyn_queues",
    "leased_graph_keeps_custom_queue_tokens_internal",
    "init_work_survives_repeated_block_on",
)


def validate_local_runtime(text):
    test_marker = '#[cfg(all(test, feature = "std"))]'
    production = text[:text.index(test_marker)]
    init = section(production, "fn spawn_local_work_init(", "\n    unsafe fn block_on_inner", "blocking init")
    require_ordered(
        init,
        (
            "tree.renew_wake_token(id)",
            ".expect(\"runtime wake-token identity exhausted\");",
            ".expect(\"missing `init` work\") }.reset()",
            "self.queue_enqueue(id)",
        ),
        "INIT wake identity renewal",
    )
    dispatch = section(production, "fn dispatch_wake(", "\n    fn drain_wake_inbox", "wake dispatch")
    require_once(dispatch, "if inline && self.current_work_id() == target", "same-stack shortcut guard")
    drain = section(production, "fn drain_wake_inbox(", "\n    #[cfg(all(feature = \"edma-blocking\"", "inbox drain")
    require_once(drain, "self.dispatch_wake(&token, false)", "external dispatch path")
    direct = section(production, "pub(super) fn wake_token(token", "\nmod abi", "direct wake")
    require_once(direct, "context.dispatch_wake(token, true);", "same-stack direct dispatch")
    wait = section(production, "fn wait_for_external_wake(", "\n    #[cfg_attr(feature = \"tracing-debug\"", "external wake wait")
    require_ordered(
        wait,
        (
            "loop {\n            self.drain_wake_inbox();\n            if !self.queue_is_empty() {",
            "if !self.with_work_tree(WorkTree::has_external_wake_target) {",
            "let notified = self.with_work_tree(WorkTree::wait_wake_inbox);\n            self.drain_wake_inbox();\n            if !self.queue_is_empty() {",
            "if !notified {",
        ),
        "external wake pre/post-wait checks",
    )
    for start, end, label in (
        ("unsafe fn poll_unchecked(self)", "\n    fn shutdown", "generic scheduler poll"),
        ("unsafe fn poll_unchecked_default(", "\n    #[track_caller]\n    pub fn block_on", "default scheduler poll"),
    ):
        poll = section(production, start, end, label)
        if poll.count("drain_wake_inbox();") != 2:
            raise SystemExit(f"{label} lost head/tail inbox drains")
        if poll.count("polled = true;") != 2:
            raise SystemExit(f"{label} poll accounting changed")
        require_ordered(
            poll,
            ("let mut polled = false;", "drain_wake_inbox();\n        polled"),
            f"{label} one-step result",
        )
    block_on = section(production, "unsafe fn block_on_inner", "\n    fn finish_child_lease", "blocking runtime")
    require_ordered(
        block_on,
        (
            "let polled = unsafe { self.poll_unchecked() };",
            "if !polled {",
            "if self.wait_for_external_wake() {",
            "continue;",
            'panic!("no active works")',
        ),
        "profile-independent blocking fail-close",
    )
    panic_offset = block_on.index('panic!("no active works")')
    if "#[cfg(debug_assertions)]" in block_on[max(0, panic_offset - 120):panic_offset]:
        raise SystemExit("blocking no-authority failure became debug-only")
    public_poll = section(production, "pub fn poll(&self)", "\n    #[inline]\n    pub unsafe fn poll_over_guard", "public poll")
    public_over = section(production, "pub unsafe fn poll_over_guard()", "\n    #[inline]\n    pub fn spawn_local", "public guarded poll")
    for poll, label in ((public_poll, "public poll"), (public_over, "guarded poll")):
        require_ordered(
            poll,
            ("let polled =", "#[cfg(debug_assertions)]", "if !polled {", 'panic!("no active works")'),
            f"{label} compatibility",
        )
    require_test_inventory(text[text.index(test_marker):], local_test_names, "local runtime")


validate_local_runtime(local_runtime)

require_test_inventory(
    pipe_tests,
    ("test_builtins_pipe_simple", "test_builtins_pipe_double"),
    "pipe integration",
)
tcp_test_names = (
    "test_builtins_tcp_pending_connect_preserves_its_address",
    "test_builtins_tcp_pingpong_small",
    "test_builtins_tcp_pingpong_10mb",
    "test_builtins_tcp_pingpong_multishot",
)
require_test_inventory(tcp, tcp_test_names, "TCP integration")
tcp_pending = section(
    tcp,
    "fn test_builtins_tcp_pending_connect_preserves_its_address()",
    "fn test_builtins_tcp_pingpong_small()",
    "pending-connect integration test",
)
require_ordered(
    tcp_pending,
    (
        'net::SocketAddr::from_str("127.0.0.1:9090")',
        "listen(serverfd, 1).await.unwrap();",
        "join!(connect_tcp(addr), accept(serverfd)).await;",
        "send(message, clientfd.as_raw_fd(), message.len() as u64, false)",
        "recv(",
        "assert_eq!(received, message);",
        "join!(close_client, close_accepted, close_server).await;",
    ),
    "pending-connect integration lifecycle",
)

# Negative controls prove that the structural gate is sensitive to each
# concurrency boundary instead of merely accepting the frozen positive text.
require_mutation_rejected(
    validate_blocking_io,
    blocking_io,
    "const MAX_READINESS_WAITERS: usize = 64;",
    "const MAX_READINESS_WAITERS: usize = 65;",
    "readiness cap",
)
require_mutation_rejected(
    validate_blocking_io,
    blocking_io,
    "::libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, -1)",
    "::libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, 0)",
    "nonblocking helper spin",
)
require_mutation_rejected(
    validate_blocking_io,
    blocking_io,
    "let terminal = ::libc::POLLERR | ::libc::POLLHUP;",
    "let terminal = ::libc::POLLERR;",
    "terminal HUP loss",
)
require_mutation_rejected(
    validate_blocking_io,
    blocking_io,
    "if self.readiness.is_empty() {",
    "if false {",
    "undeclared AsyncPipe readiness",
)
require_mutation_rejected(
    validate_asyncify,
    blocking_asyncify,
    "if readiness.is_empty() {",
    "if false {",
    "undeclared Asyncify readiness",
)
require_mutation_rejected(
    validate_blocking_io,
    blocking_io,
    "_ => return Poll::Ready(Err(Error::last_os_error())),",
    "::libc::EBADF => return Poll::Ready(Ok(self.state.done.to_u64())),\n"
    "                _ => return Poll::Ready(Err(Error::last_os_error())),",
    "AsyncPipe EBADF success arm",
)
require_mutation_rejected(
    validate_asyncify,
    blocking_asyncify,
    "_ => Poll::Ready(Some(Err(Error::last_os_error()))),",
    "::libc::EBADF => Poll::Ready(Some(Ok(FR::ZERO))),\n"
    "                _ => Poll::Ready(Some(Err(Error::last_os_error()))),",
    "Asyncify EBADF fd-zero arm",
)
require_mutation_rejected(
    validate_io_uring_completion,
    io_uring_completion,
    "..=-1 => Err(Error::from_raw_os_error(-ret))",
    "ret if ret == -::libc::EBADF => Ok(Completion::Progress(0)),\n"
    "        ..=-1 => Err(Error::from_raw_os_error(-ret))",
    "io_uring EBADF success arm",
)
pread_call = function_section(
    pipe_production, "async unsafe fn pread_raw(", "async unsafe fn pwrite_raw(", "pipe pread mutation"
)
require_mutation_rejected(
    lambda body: validate_single_fd_callsite(body, "pread", "read_fd", "pipe pread mutation"),
    pread_call,
    ".read_fd(readiness_fd)",
    ".write_fd(readiness_fd)",
    "pipe pread readiness direction",
)
require_mutation_rejected(
    lambda body: validate_single_fd_callsite(body, "recv", "read_fd", "socket recv mutation"),
    recv,
    ".read_fd(readiness_fd)",
    ".write_fd(readiness_fd)",
    "socket recv readiness direction",
)
require_mutation_rejected(
    lambda body: require_once(
        body,
        ".any(|token| token.has_external() && self.handles_wake_token(token))",
        "target-valid external wake authority mutation",
    ),
    external_target,
    ".any(|token| token.has_external() && self.handles_wake_token(token))",
    ".any(WakeTokenRef::has_external)",
    "stale external wake authority",
)
require_mutation_rejected(
    lambda body: require_once(
        body,
        "if let Some(token) = self.wake_tokens.get_mut(index) {\n            *token = None",
        "renewal cache invalidation mutation",
    ),
    renew_token,
    "if let Some(token) = self.wake_tokens.get_mut(index) {\n            *token = None",
    "if let Some(_token) = self.wake_tokens.get_mut(index) {",
    "retained INIT token cache",
)
require_mutation_rejected(
    validate_runtime_waker,
    runtime_waker,
    "external.checked_add(1)",
    "external.wrapping_add(1)",
    "raw Waker counter overflow",
)
require_mutation_rejected(
    validate_runtime_waker,
    runtime_waker,
    "let _registration = ExternalRawRegistration(token.clone());",
    "let _registration = token.clone();",
    "consuming wake unwind release",
)
require_mutation_rejected(
    validate_local_runtime,
    local_runtime,
    "self.dispatch_wake(&token, false)",
    "self.dispatch_wake(&token, true)",
    "external current-target shortcut",
)
require_mutation_rejected(
    validate_local_runtime,
    local_runtime,
    'tree.renew_wake_token(id)\n                .expect("runtime wake-token identity exhausted");',
    'Some(())\n                .expect("runtime wake-token identity exhausted");',
    "INIT generation renewal",
)
require_mutation_rejected(
    validate_local_runtime,
    local_runtime,
    "let polled = unsafe { self.poll_unchecked_default(context) };\n        #[cfg(debug_assertions)]",
    "let polled = unsafe { self.poll_unchecked_default(context) };",
    "one-step release compatibility",
)
require_mutation_rejected(
    validate_local_runtime,
    local_runtime,
    "fn inbox_wake_after_poll_requeues_last_current_init()",
    "fn inbox_wake_after_poll_drops_last_current_init()",
    "lost-wake regression identity",
)
require_mutation_rejected(
    validate_local_runtime,
    local_runtime,
    '                    continue;\n                }\n                panic!("no active works")',
    '                    continue;\n                }\n                #[cfg(debug_assertions)]\n                panic!("no active works")',
    "release block_on busy-loop",
)

epipe_eval = section(
    epipe_handle,
    "    pub async fn eval(self, command: &str) -> Result<()> {",
    "    /// Submits a guest-materialized command to the linked host interpreter.",
    "ePipe eval implementation",
)
require_once(
    epipe_eval,
    "use alloc::{boxed::Box, vec::Vec};",
    "ePipe eval no-std Vec import",
)
require_once(epipe_eval, "let mut bufs_guest = Vec::new();", "ePipe guest buffer vector")

design_clause = (
    "Futures pin pre-poll. Connect owns address, awaits POLLOUT, checks SO_ERROR."
)
require_once(design, design_clause, "async lifetime design clause")
blocking_clause = (
    "Blocking dev/test eDMA: no EAGAIN self-wake; EBADF Err. I/O/accept leases "
    "one OFD; splice two. Syscalls use leases; poll(-1) dups. Cancel clears "
    "waker→eventfd→join. RAII permits=64; overflow EBUSY; exits return it. "
    "Connect owns OFD, waits. Runtime parks only for valid-target raw wakers; "
    "inbox lock+unpark closes pre/post-park/last-drop; else block_on fails. "
    "io_uring retries -EAGAIN; other negative CQEs Err."
)
require_once(design, blocking_clause, "blocking readiness and wake design clause")
mutated_design = design.replace(
    "else block_on fails.",
    "else block_on spins.",
    1,
)
if blocking_clause in mutated_design:
    raise SystemExit("blocking design fail-close mutation escaped")
PY
# Both of these once named a module that did not exist and so passed
# vacuously; `epipe::parser` now selects the parser's own tests, and there is
# no separate lexer module because LALRPOP generates the tokenizer into the
# grammar.
require_test_count 4 'the ePipe parser suite' --locked \
    -p wasm-direct-core \
    --no-default-features \
    --features epipe-parser \
    --lib \
    epipe::parser \
    -- --nocapture
require_test_identities 'the ePipe parser suite' \
    epipe::parser::tests::a_pipeline_becomes_one_plan_per_stage_in_order \
    epipe::parser::tests::a_quoted_argument_keeps_a_stage_separator_as_data \
    epipe::parser::tests::a_reference_plan_is_marked_and_carries_no_arguments \
    epipe::parser::tests::arguments_parse_on_their_own_and_reject_a_malformed_key
require_test_count 1 'the generated POLL_ONCE pin-lifetime regression' --locked \
    -p wasm-direct-core \
    --no-default-features \
    --features builtins-tests,runtime \
    --lib \
    builtins::tests::regression::poll_once_keeps_pending_future_pinned \
    -- --exact --nocapture
require_test_identities 'the generated POLL_ONCE pin-lifetime regression' \
    builtins::tests::regression::poll_once_keeps_pending_future_pinned
require_test_count 23 'the complete blocking readiness backend suite' --locked \
    -p wasm-direct-core \
    --no-default-features \
    --features builtins-full,edma-blocking \
    --lib \
    edma::blocking:: \
    -- --test-threads=1
require_test_identities 'the complete blocking readiness backend suite' \
    edma::blocking::asyncify::tests::dropping_pending_asyncify_cancels_without_stale_wake \
    edma::blocking::asyncify::tests::multishot_stream_rearms_read_readiness_without_spinning \
    edma::blocking::asyncify::tests::readiness_lease_survives_original_close_and_number_reuse \
    edma::blocking::asyncify::tests::return_fd_never_maps_ebadf_to_fd_zero \
    edma::blocking::asyncify::tests::undeclared_eagain_fails_closed_without_self_waking \
    edma::blocking::clock::tests::random_fill_is_bounded_and_retries_interrupts \
    edma::blocking::clock::tests::random_fill_propagates_errors \
    edma::blocking::clock::tests::zero_length_raw_fill_skips_pointer_validation \
    edma::blocking::io::tests::dropping_waiter_cancels_without_stale_wake \
    edma::blocking::io::tests::eagain_waits_for_readiness_without_self_waking \
    edma::blocking::io::tests::async_pipe_ebadf_after_partial_progress_fails_closed \
    edma::blocking::io::tests::async_pipe_ebadf_fails_closed_before_progress \
    edma::blocking::io::tests::empty_readiness_fails_closed_and_returns_permit \
    edma::blocking::io::tests::helper_join_detaches_instead_of_joining_itself \
    edma::blocking::io::tests::readiness_lease_survives_original_close_and_number_reuse \
    edma::blocking::io::tests::readiness_permit_cap_fails_closed_and_returns_capacity \
    edma::blocking::io::tests::readiness_wait_is_send_and_unpin \
    edma::blocking::io::tests::splice_readiness_requires_both_live_endpoints \
    edma::blocking::io::tests::terminal_event_retries_without_waiting_for_other_splice_endpoint \
    edma::blocking::socket::tests::interrupted_readiness_probe_is_retried \
    edma::blocking::socket::tests::pending_connect_returns_the_socket_error \
    edma::blocking::socket::tests::pending_connect_uses_write_readiness_and_drop_cancels \
    edma::blocking::socket::tests::pending_connect_waits_for_readiness_without_reconnecting
require_test_count 1 'the io_uring negative-completion fail-close suite' --locked \
    -p wasm-direct-core \
    --no-default-features \
    --features edma-io-uring \
    --lib \
    edma::io_uring::io::tests::only_eagain_retries_and_ebadf_fails_closed \
    -- --exact --test-threads=1
require_test_identities 'the io_uring negative-completion fail-close suite' \
    edma::io_uring::io::tests::only_eagain_retries_and_ebadf_fails_closed
require_test_count 6 'the external raw-waker authority suite' --locked \
    -p wasm-direct-core \
    --no-default-features \
    --features builtins-full,edma-blocking \
    --lib \
    runtime::waker::tests:: \
    -- --test-threads=1
require_test_identities 'the external raw-waker authority suite' \
    runtime::waker::tests::close_drains_early_enqueue_and_rejects_late_enqueue \
    runtime::waker::tests::external_raw_waker_count_is_exact \
    runtime::waker::tests::external_release_guard_runs_during_unwind \
    runtime::waker::tests::external_wake_after_wait_registration_is_not_lost \
    runtime::waker::tests::external_wake_before_wait_is_not_lost \
    runtime::waker::tests::last_external_drop_unparks_and_fails_closed
require_test_count 28 'the complete local-runtime suite' --locked \
    -p wasm-direct-core \
    --no-default-features \
    --features builtins-full,edma-blocking \
    --lib \
    runtime::local_runtime::tests:: \
    -- --test-threads=1
require_test_identities 'the complete local-runtime suite' \
    runtime::local_runtime::tests::ancestor_cancellation_composes_nested_pending_lease \
    runtime::local_runtime::tests::block_on_without_wake_authority_fails_closed \
    runtime::local_runtime::tests::cancelled_lease_drops_descendants_before_memory \
    runtime::local_runtime::tests::completed_negative_slot_is_quarantined_until_root_finish \
    runtime::local_runtime::tests::inbox_wake_after_poll_requeues_last_current_init \
    runtime::local_runtime::tests::init_work_survives_repeated_block_on \
    runtime::local_runtime::tests::lease_rejects_a_work_after_scheduler_handoff \
    runtime::local_runtime::tests::lease_requires_no_children_or_published_waker \
    runtime::local_runtime::tests::leased_graph_keeps_custom_queue_tokens_internal \
    runtime::local_runtime::tests::mismatch_errors_do_not_touch_either_runtime \
    runtime::local_runtime::tests::multi_node_single_drop_panic_finishes_leases_and_restores_tls \
    runtime::local_runtime::tests::natural_drop_unwind_still_retains_finishable_tombstone \
    runtime::local_runtime::tests::natural_finish_pending_is_retryable_and_preserves_unrelated_fifo \
    runtime::local_runtime::tests::natural_scheduler_completion_drops_future_and_retains_tombstone \
    runtime::local_runtime::tests::nested_natural_completion_is_released_by_ancestor_finish \
    runtime::local_runtime::tests::no_lease_shutdown_keeps_auxiliary_storage_unallocated \
    runtime::local_runtime::tests::one_step_poll_still_fails_closed_without_work \
    runtime::local_runtime::tests::ordinary_natural_completion_still_reuses_the_slot_immediately \
    runtime::local_runtime::tests::rejected_reentrant_spawn_drops_future_before_memory \
    runtime::local_runtime::tests::retained_init_waker_loses_wait_authority_after_renewal \
    runtime::local_runtime::tests::shutdown_drops_unleased_never_terminate_without_waiting \
    runtime::local_runtime::tests::shutdown_is_postorder_and_finishes_live_tokens \
    runtime::local_runtime::tests::shutdown_restores_another_active_runtime_on_success_and_unwind \
    runtime::local_runtime::tests::terminate_panic_finalizes_tombstones_and_allows_reentry \
    runtime::local_runtime::tests::termination_pending_retains_completed_descendant_slot \
    runtime::local_runtime::tests::typed_runtime_context_supports_custom_and_dyn_queues \
    runtime::local_runtime::tests::unfinished_lease_drop_is_synchronous_raii_cancellation \
    runtime::local_runtime::tests::wake_inbox_delivers_and_rejects_late_aba
require_test_count 4 'the complete blocking-connect state-machine suite' --locked \
    -p wasm-direct-core \
    --no-default-features \
    --features builtins-socket,edma-blocking,std \
    --lib \
    edma::blocking::socket::tests \
    -- --nocapture
require_test_identities 'the complete blocking-connect state-machine suite' \
    edma::blocking::socket::tests::interrupted_readiness_probe_is_retried \
    edma::blocking::socket::tests::pending_connect_returns_the_socket_error \
    edma::blocking::socket::tests::pending_connect_uses_write_readiness_and_drop_cancels \
    edma::blocking::socket::tests::pending_connect_waits_for_readiness_without_reconnecting
require_test_count 4 'the complete blocking TCP integration suite' --locked \
    -p wasm-direct-core \
    --test tcp \
    --no-default-features \
    --features edma-blocking,builtins-socket \
    -- --test-threads=1
require_test_identities 'the complete blocking TCP integration suite' \
    test_builtins_tcp_pending_connect_preserves_its_address \
    test_builtins_tcp_pingpong_10mb \
    test_builtins_tcp_pingpong_multishot \
    test_builtins_tcp_pingpong_small
require_test_count 2 'the complete blocking pipe integration suite' --locked \
    -p wasm-direct-core \
    --no-default-features \
    --features builtins-full,edma-blocking \
    --test pipe \
    -- --test-threads=1
require_test_identities 'the complete blocking pipe integration suite' \
    test_builtins_pipe_double \
    test_builtins_pipe_simple
require_test_count 1 'the runtime-only descriptor ownership paths' --locked \
    -p wasm-direct-core \
    --no-default-features \
    --features builtins-pipe,runtime \
    --lib \
    fd::tests::runtime_fd_ownership_closes_exactly_once \
    -- --exact --nocapture --test-threads=1
POLYASM_VERILOG_PARSER_DEPENDENCIES="${TEMPORARY_DIRECTORY}/polyasm-verilog-parser-dependencies"
cargo tree --locked \
    --edges normal \
    --prefix none \
    -p polyasm-runtime \
    --no-default-features \
    --features compiler \
    >"${POLYASM_VERILOG_PARSER_DEPENDENCIES}"
if rg -i \
    '^(lalrpop[^[:space:]]*|memchr|regex[^[:space:]]*)[[:space:]]' \
    "${POLYASM_VERILOG_PARSER_DEPENDENCIES}"; then
    echo 'Error: the self-authored Verilog parser links a parser generator, its runtime, or a regex runtime.' >&2
    exit 1
fi
cargo check --locked \
    -p polyasm-runtime \
    --no-default-features \
    --features compiler
# The strict kernel adapter is allowed to cross the bpftool process boundary.
# The user-space eBPF machine and the production Verilog emulator are not: they
# must remain Rust implementations with no dynamically selected executor, FFI,
# or external-runtime process path. Dependency closure is checked separately
# for every feature above.
POLYASM_INTERNAL_TIER_ONE_SOURCES=(
    contrib/polyasm-runtime/src/ebpf.rs
    contrib/polyasm-runtime/src/ebpf/isa.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/mod.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/api.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/arithmetic.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/control.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/execution.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/guest.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/host.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/memory.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/model.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/state.rs
    contrib/polyasm-runtime/src/ebpf/ebpf_machine/validation.rs
    contrib/polyasm-runtime/src/ebpf/region_abi.rs
    contrib/polyasm-runtime/src/verilog.rs
    contrib/polyasm-runtime/src/verilog/elaborate.rs
    contrib/polyasm-runtime/src/verilog/elaborate/atomic.rs
    contrib/polyasm-runtime/src/verilog/elaborate/contract.rs
    contrib/polyasm-runtime/src/verilog/elaborate/instruction.rs
    contrib/polyasm-runtime/src/verilog/elaborate/support.rs
    contrib/polyasm-runtime/src/verilog/elaborate/validation.rs
    contrib/polyasm-runtime/src/verilog/execution.rs
    contrib/polyasm-runtime/src/verilog/lexer.rs
    contrib/polyasm-runtime/src/verilog/model.rs
    contrib/polyasm-runtime/src/verilog/parser.rs
    contrib/polyasm-runtime/src/verilog/syntax.rs
)
python3 - "${POLYASM_INTERNAL_TIER_ONE_SOURCES[@]}" <<'PY'
from pathlib import Path
import sys


expected = (
    "contrib/polyasm-runtime/src/ebpf.rs",
    "contrib/polyasm-runtime/src/ebpf/isa.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/mod.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/api.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/arithmetic.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/control.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/execution.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/guest.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/host.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/memory.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/model.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/state.rs",
    "contrib/polyasm-runtime/src/ebpf/ebpf_machine/validation.rs",
    "contrib/polyasm-runtime/src/ebpf/region_abi.rs",
    "contrib/polyasm-runtime/src/verilog.rs",
    "contrib/polyasm-runtime/src/verilog/elaborate.rs",
    "contrib/polyasm-runtime/src/verilog/elaborate/atomic.rs",
    "contrib/polyasm-runtime/src/verilog/elaborate/contract.rs",
    "contrib/polyasm-runtime/src/verilog/elaborate/instruction.rs",
    "contrib/polyasm-runtime/src/verilog/elaborate/support.rs",
    "contrib/polyasm-runtime/src/verilog/elaborate/validation.rs",
    "contrib/polyasm-runtime/src/verilog/execution.rs",
    "contrib/polyasm-runtime/src/verilog/lexer.rs",
    "contrib/polyasm-runtime/src/verilog/model.rs",
    "contrib/polyasm-runtime/src/verilog/parser.rs",
    "contrib/polyasm-runtime/src/verilog/syntax.rs",
)
observed = tuple(sys.argv[1:])
if observed != expected:
    raise SystemExit("internal tier-one source inventory changed")
ebpf_machine = tuple(
    sorted(
        str(path)
        for path in Path("contrib/polyasm-runtime/src/ebpf/ebpf_machine").rglob("*.rs")
        if path.name != "tests.rs"
    )
)
if ebpf_machine != tuple(sorted(expected[2:13])):
    raise SystemExit("internal user-space eBPF production source closure changed")
verilog = tuple(
    sorted(
        str(path)
        for path in Path("contrib/polyasm-runtime/src/verilog").rglob("*.rs")
        if path.name != "tests.rs"
    )
)
if verilog != expected[15:]:
    raise SystemExit("internal Verilog production source closure changed")
if any(not Path(path).is_file() for path in expected):
    raise SystemExit("internal tier-one source inventory contains a missing file")
PY
if rg -ni \
    'std::process|process::Command|Command::new|(^|[^[:alnum:]_])(::)?libc::|#\[[[:space:]]*(link|link_name)|(unsafe[[:space:]]+)?extern[[:space:]]+"(C|system)"[[:space:]]*\{' \
    "${POLYASM_INTERNAL_TIER_ONE_SOURCES[@]}"; then
    echo 'Error: internal user-space eBPF or Verilog execution crossed an external runtime boundary.' >&2
    exit 1
fi
POLYASM_EPIPE_HOST_DEPENDENCIES="${TEMPORARY_DIRECTORY}/polyasm-epipe-host-dependencies"
audit_external_runtime_dependencies \
    'the PolyASM ePipe host path' \
    tier-one \
    polyasm-host \
    "${POLYASM_EPIPE_HOST_DEPENDENCIES}" \
    --no-default-features \
    --features runtime
cargo check --locked \
    --package polyasm-host \
    --no-default-features \
    --features runtime \
    --lib
POLYASM_HOST_RUNTIME_CORE_FEATURE_TREE="${TEMPORARY_DIRECTORY}/polyasm-host-runtime-core-feature-tree"
POLYASM_HOST_RUNTIME_CORE_FEATURES_EXPECTED="${TEMPORARY_DIRECTORY}/polyasm-host-runtime-core-features.expected"
POLYASM_HOST_RUNTIME_CORE_FEATURES_OBSERVED="${TEMPORARY_DIRECTORY}/polyasm-host-runtime-core-features.observed"
cargo tree --locked \
    --edges normal,features \
    --no-dedupe \
    --prefix depth \
    --target all \
    --package polyasm-host \
    --no-default-features \
    --features runtime \
    --invert wasm-direct-core \
    >"${POLYASM_HOST_RUNTIME_CORE_FEATURE_TREE}"
printf '%s\n' \
    alloc \
    builtins-clock \
    builtins-fs \
    builtins-pipe \
    builtins-socket \
    foreign-lang-items \
    itertools \
    runtime \
    >"${POLYASM_HOST_RUNTIME_CORE_FEATURES_EXPECTED}"
sed -n \
    's/^[[:space:]]*[0-9][0-9]*wasm-direct-core feature "\([^"]*\)".*$/\1/p' \
    "${POLYASM_HOST_RUNTIME_CORE_FEATURE_TREE}" \
    | sort -u >"${POLYASM_HOST_RUNTIME_CORE_FEATURES_OBSERVED}"
if ! diff -u -- \
    "${POLYASM_HOST_RUNTIME_CORE_FEATURES_EXPECTED}" \
    "${POLYASM_HOST_RUNTIME_CORE_FEATURES_OBSERVED}"; then
    echo 'Error: the PolyASM host runtime normal wasm-direct-core feature set changed.' >&2
    exit 1
fi
if rg -ni \
    '(^|[^[:alnum:]_])(wasmtime|wasmer|wasmi|wamr|iwasm|wasm3|wasmedge|bpftime|libbpf|redbpf|solana[-_]rbpf|rbpf|ubpf|iverilog|verilator|vvp|ghdl|yosys)([^[:alnum:]_]|$)' \
    contrib/polyasm-host/tests/epipe_guest_replacement.rs \
    contrib/polyasm-host/tests/epipe_exact_adapter.rs \
    contrib/polyasm-host/tests/support/epipe_adapter.rs \
    contrib/polyasm-host/tests/support/epipe_adapter/clock.rs \
    contrib/polyasm-host/tests/support/epipe_adapter/diagnostic.rs \
    contrib/polyasm-host/tests/support/epipe_adapter/futex.rs \
    contrib/polyasm-host/tests/support/epipe_adapter/guest.rs \
    contrib/polyasm-host/tests/support/epipe_adapter/profile.rs \
    contrib/polyasm-host/tests/support/epipe_adapter/qualification.rs; then
    echo 'Error: the PolyASM ePipe process path invokes an external runtime process.' >&2
    exit 1
fi
if [ -e contrib/polyasm-runtime/tests/epipe_wasmtime_performance.rs ] || \
    [ -L contrib/polyasm-runtime/tests/epipe_wasmtime_performance.rs ] || \
    rg -n 'epipe_wasmtime_performance|wasmtime-oracle' \
    contrib/polyasm-runtime/Cargo.toml; then
    echo 'Error: the synthetic runtime ePipe/Wasmtime benchmark remains.' >&2
    exit 1
fi
if rg -n '(^|[[:space:]])libc([[:space:]]|=|$)|package[[:space:]]*=[[:space:]]*"libc"' \
    contrib/polyasm*/Cargo.toml \
    contrib/indis26-lakehouse-q6/server/Cargo.toml; then
    echo 'Error: PolyASM production packages and Q6 server may not depend directly on libc.' >&2
    exit 1
fi
if rg -n '(^|[^[:alnum:]_])(::)?libc::' \
    contrib/polyasm*/src \
    contrib/indis26-lakehouse-q6/server/src; then
    echo 'Error: PolyASM production source and Q6 server must use typed core APIs instead of libc.' >&2
    exit 1
fi
if rg -n -U '#\[[[:space:]]*(link|link_name)|(unsafe[[:space:]]+)?extern[[:space:]]+"(C|system)"[[:space:]]*\{' \
    contrib/polyasm*/src \
    contrib/indis26-lakehouse-q6/server/src; then
    echo 'Error: PolyASM production source and Q6 server may not import an external ABI.' >&2
    exit 1
fi

require_text README.md \
    '\]\(contrib/polyasm/docs/ebpf-eligibility\.md\)' \
    'README must link the eBPF eligibility tutorial'
require_text README.md \
    'fixed-memory fallback' \
    'README must document the fixed-memory execution fallback'
require_text README.md \
    'unspecified conversion during compilation with the dedicated endian error' \
    'README must document rejection of unspecified endian conversion'
ENDIAN_BYPASS_UI='3rd/contrib/rust/tests/ui/polyasm/endian-bypasses-rejected.rs'
if [ "$(rg -c 'ERROR PolyASM byte conversion requires explicit little or big endian' \
    "${ENDIAN_BYPASS_UI}")" -ne 46 ]; then
    echo 'Error: the endian-bypass UI suite does not retain all 46 dedicated diagnostics.' >&2
    exit 1
fi
require_text "${ENDIAN_BYPASS_UI}" \
    'fn opaque_wide_to_bytes\(value: u32, convert: fn\(u32\) -> \[u8; 4\]\)' \
    'the endian UI suite must reject opaque wide-to-byte function pointers'
require_text "${ENDIAN_BYPASS_UI}" \
    'fn opaque_bytes_to_wide\(bytes: \[u8; 4\], convert: fn\(\[u8; 4\]\) -> u32\)' \
    'the endian UI suite must reject opaque byte-to-wide function pointers'
require_text "${ENDIAN_BYPASS_UI}" \
    'let convert: fn\(u32\) -> \[u8; 4\] = u32::to_ne_bytes;' \
    'the endian UI suite must reject erased native-endian conversions'
require_text "${ENDIAN_BYPASS_UI}" \
    'fn wide_array_bytes\(values: \[u32; 4\]\) -> \[u8; 16\]' \
    'the endian UI suite must reject a byte cast of a wide-scalar aggregate'
require_text "${ENDIAN_BYPASS_UI}" \
    'fn uninitialized_wide_view\(value: &MaybeUninit<u32>\) -> &\[MaybeUninit<u8>\]' \
    'the endian UI suite must reject a borrowed byte view of a wide value'
require_text 3rd/contrib/rust/tests/ui/polyasm/endian-external-nonobserving.rs \
    'fn opaque_address_callback\(' \
    'the endian UI suite must retain the ordinary opaque address-call regression'
require_text 3rd/contrib/rust/tests/ui/polyasm/endian-external-nonobserving.rs \
    'fn opaque_nonzero_value\(' \
    'the endian UI suite must reject empty wrappers as byte-value evidence'
require_text 3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley/module/instruction.rs \
    'let low = cursor\.ins\(\)\.popcnt\(low\);' \
    'the Pulley normalization must count the low half of an i128 value'
require_text 3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/pulley/module/instruction.rs \
    'let high = cursor\.ins\(\)\.popcnt\(high\);' \
    'the Pulley normalization must count the high half of an i128 value'
require_text 3rd/contrib/rust/tests/ui/polyasm/u128-checked-pow.rs \
    'u128::from\(base\)\.checked_pow\(exponent\)' \
    'the PolyASM UI suite must close the runtime u128 checked-pow body'
require_text README.md \
    'contrib/polyasm-cargo-example/src/lib\.rs' \
    'README must use the actual mixed Cargo source'
require_text README.md \
    'rustup override set polyasm-stage1' \
    'README must select the linked compiler as a standard directory toolchain'
require_text README.md \
    'cargo build --locked' \
    'README must exercise ordinary Cargo with the selected toolchain'
require_text README.md \
    './x build src/tools/cargo' \
    'README must build stage1 Cargo before reconstructing the sysroot'
require_text README.md \
    './x test tests/ui/polyasm' \
    'README must make the complete PolyASM UI suite the final x invocation'
require_text README.md \
    '--src "\$PWD"' \
    'README must give every x invocation an explicit Rust source root'
require_text README.md \
    'build\.submodules=false' \
    'README must disable bootstrap submodule management'
require_text README.md \
    'rust\.omit-git-hash=true' \
    'README must disable bootstrap repository hash discovery'
require_text README.md \
    'contains no target `std` or `proc_macro`' \
    'README must document the PolyASM no_std sysroot boundary'
require_text README.md \
    'target\.polyasm-unknown-unknown\.optimized-compiler-builtins=false' \
    'README must disable unsupported optimized compiler-builtins for PolyASM'
require_text 3rd/contrib/rust/compiler/rustc_target/src/spec/targets/polyasm_unknown_unknown.rs \
    'std: Some\(false\)' \
    'PolyASM target metadata must declare no std support'
require_text 3rd/contrib/rust/compiler/rustc_target/src/spec/targets/polyasm_unknown_unknown.rs \
    'options\.has_thread_local = false' \
    'PolyASM target must disable inherited Wasm thread-local storage'
python3 - "${REPOSITORY_ROOT}" <<'PY'
from pathlib import Path
import re
import sys
import tomllib


repository = Path(sys.argv[1])
compiler_manifest = tomllib.loads(
    (repository / "contrib/polyasm-compiler/Cargo.toml").read_text(
        encoding="utf-8"
    )
)
expected_codegen_features = {
    "cranelift-codegen/arm64",
    "cranelift-codegen/riscv64",
    "cranelift-codegen/x86",
}
actual_codegen_features = set(compiler_manifest["features"]["cranelift"])
if actual_codegen_features != expected_codegen_features:
    raise SystemExit(
        "PolyASM native compilation must enable exactly the AArch64, "
        "RISC-V 64, and x86-64 Cranelift backends"
    )

target_source = (
    repository / "contrib/polyasm-compiler/src/target.rs"
).read_text(encoding="utf-8")
architecture_match = re.search(
    r"native_architectures!\s*\{(?P<body>.*?)\}",
    target_source,
    re.DOTALL,
)
if architecture_match is None:
    raise SystemExit("PolyASM native architecture table is missing")
actual_architectures = re.findall(
    r'^\s*([A-Za-z0-9_]+)\s*=\s*"([^"]+)"\s*,?\s*$',
    architecture_match.group("body"),
    re.MULTILINE,
)
expected_architectures = [
    ("Aarch64", "aarch64"),
    ("Riscv64", "riscv64"),
    ("X86_64", "x86_64"),
]
if actual_architectures != expected_architectures:
    raise SystemExit(
        "PolyASM native architecture names must map exactly to the three "
        "supported Cranelift ISA names"
    )
if '#[cfg(target_arch = $name)]' not in target_source:
    raise SystemExit(
        "PolyASM current-host selection must derive from the native "
        "architecture table"
    )

backend_manifest = tomllib.loads(
    (
        repository
        / "3rd/contrib/rust/compiler/rustc_codegen_cranelift/Cargo.toml"
    ).read_text(encoding="utf-8")
)
backend_codegen = backend_manifest["dependencies"]["cranelift-codegen"]
if backend_codegen.get("default-features", True):
    raise SystemExit("the vendored Cranelift backend must disable default features")
backend_features = set(backend_codegen.get("features", []))
if not {"all-native-arch", "pulley"}.issubset(backend_features):
    raise SystemExit(
        "the vendored Cranelift backend must contain every native ISA and Pulley"
    )

backend_source = (
    repository / "3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/lib.rs"
).read_text(encoding="utf-8")
if not re.search(
    r'if\s+driver::polyasm::is_target\(sess\)\s*\{\s*'
    r'return\s+"pulley32-unknown-unknown"',
    backend_source,
    re.DOTALL,
):
    raise SystemExit(
        "the vendored Cranelift backend must lower the PolyASM target to Pulley32"
    )

target_spec = (
    repository
    / "3rd/contrib/rust/compiler/rustc_target/src/spec/targets/polyasm_unknown_unknown.rs"
).read_text(encoding="utf-8")
for invariant in (
    'options.default_codegen_backend = Some("cranelift".into());',
    "options.dynamic_linking = false;",
):
    if invariant not in target_spec:
        raise SystemExit(
            "the built-in PolyASM target must select static Cranelift code generation"
        )

session_source = (
    repository / "3rd/contrib/rust/compiler/rustc_session/src/session.rs"
).read_text(encoding="utf-8")
explicit_backend_guard = (
    '.is_some_and(|backend| backend != "cranelift")'
)
backend_diagnostic = (
    "the PolyASM target requires the Cranelift codegen backend; "
    "non-Cranelift backends cannot emit `.poly` bytecode"
)
if session_source.count(explicit_backend_guard) != 1:
    raise SystemExit(
        "the PolyASM target must reject every explicitly selected "
        "non-Cranelift backend"
    )
if session_source.count(backend_diagnostic) != 1:
    raise SystemExit(
        "the generic non-Cranelift PolyASM diagnostic changed"
    )
validation = re.search(
    r"fn validate_commandline_args_with_session_available\(sess: &Session\) "
    r"\{(?P<body>.*?)^\}",
    session_source,
    re.DOTALL | re.MULTILINE,
)
if validation is None or not all(
    fragment in validation.group("body")
    for fragment in (
        "if sess.is_polyasm_target()",
        explicit_backend_guard,
        backend_diagnostic,
    )
):
    raise SystemExit(
        "the PolyASM explicit-backend allowlist must remain in session "
        "command-line validation"
    )
PY

###########################################################
#   Native Cranelift host compile checks                  #
###########################################################

POLYASM_CROSS_MATRIX=hack/polyasm/cross_isa_matrix.py
if [ -L "${POLYASM_CROSS_MATRIX}" ] || [ ! -f "${POLYASM_CROSS_MATRIX}" ]; then
    echo 'Error: the cross-ISA matrix driver is not a regular source file.' >&2
    exit 1
fi
POLYASM_CROSS_TOOLCHAIN=nightly
if ! POLYASM_CROSS_RUSTC_VERSION="$(
    rustup run "${POLYASM_CROSS_TOOLCHAIN}" rustc -vV
)" || ! rg -q '^release: .*nightly' <<<"${POLYASM_CROSS_RUSTC_VERSION}"; then
    echo "Error: ${POLYASM_CROSS_TOOLCHAIN} must select an installed nightly rustc." >&2
    exit 77
fi
POLYASM_CROSS_SYSROOT="$(
    rustup run "${POLYASM_CROSS_TOOLCHAIN}" rustc --print sysroot
)"
POLYASM_CROSS_RUST_SOURCE="${POLYASM_CROSS_SYSROOT}/lib/rustlib/src/rust/library"
for REQUIRED_RUST_SOURCE in \
    Cargo.toml \
    alloc/Cargo.toml \
    compiler-builtins/Cargo.toml \
    core/Cargo.toml
do
    if [ ! -f "${POLYASM_CROSS_RUST_SOURCE}/${REQUIRED_RUST_SOURCE}" ]; then
        echo "Error: ${POLYASM_CROSS_TOOLCHAIN} rust-src is missing ${REQUIRED_RUST_SOURCE}." >&2
        exit 77
    fi
done
if ! rustup run "${POLYASM_CROSS_TOOLCHAIN}" cargo -Zhelp | \
    rg -q '^[[:space:]]*-Z[[:space:]]+build-std[[:space:]]'; then
    echo "Error: ${POLYASM_CROSS_TOOLCHAIN} Cargo does not support -Zbuild-std." >&2
    exit 77
fi

# One directory shares host build dependencies while explicit triples retain
# separate linked CLIs. Their machine identities are checked here; the same
# module is executed after the native CLI creates it below.
POLYASM_CROSS_TARGET_DIRECTORY="${TEMPORARY_DIRECTORY}/cross-host-target"
POLYASM_CROSS_TARGETS=(
    aarch64-unknown-linux-gnu
    riscv64gc-unknown-linux-gnu
)
POLYASM_CROSS_LINKERS=(
    aarch64-linux-gnu-gcc
    riscv64-linux-gnu-gcc
)
POLYASM_CROSS_QEMUS=(
    qemu-aarch64
    qemu-riscv64
)
POLYASM_CROSS_SYSROOTS=(
    /usr/aarch64-linux-gnu
    /usr/riscv64-linux-gnu
)
POLYASM_CROSS_MACHINES=(
    AArch64
    RISC-V
)
POLYASM_CROSS_ISAS=(
    aarch64
    riscv64
)
if [ "${#POLYASM_CROSS_TARGETS[@]}" -ne 2 ] || \
    [ "${#POLYASM_CROSS_LINKERS[@]}" -ne 2 ] || \
    [ "${#POLYASM_CROSS_QEMUS[@]}" -ne 2 ] || \
    [ "${#POLYASM_CROSS_SYSROOTS[@]}" -ne 2 ] || \
    [ "${#POLYASM_CROSS_MACHINES[@]}" -ne 2 ] || \
    [ "${#POLYASM_CROSS_ISAS[@]}" -ne 2 ]; then
    echo 'Error: exact AArch64/RISC-V64 execution inventory changed.' >&2
    exit 1
fi
for INDEX in "${!POLYASM_CROSS_TARGETS[@]}"; do
    POLYASM_CROSS_TARGET="${POLYASM_CROSS_TARGETS[${INDEX}]}"
    POLYASM_CROSS_LINKER="${POLYASM_CROSS_LINKERS[${INDEX}]}"
    POLYASM_CROSS_BINARY="${POLYASM_CROSS_TARGET_DIRECTORY}/${POLYASM_CROSS_TARGET}/debug/polytime"
    POLYASM_CROSS_HEADER="${POLYASM_CROSS_TARGET_DIRECTORY}/${POLYASM_CROSS_TARGET}.elf-header"
    if [ -L "${POLYASM_CROSS_SYSROOTS[${INDEX}]}" ] || \
        [ ! -d "${POLYASM_CROSS_SYSROOTS[${INDEX}]}" ]; then
        echo "Error: cross execution sysroot is not a real directory: ${POLYASM_CROSS_SYSROOTS[${INDEX}]}" >&2
        exit 1
    fi
    rustup run "${POLYASM_CROSS_TOOLCHAIN}" cargo rustc \
        --offline \
        --locked \
        -j 1 \
        -p polyasm-cli \
        --target "${POLYASM_CROSS_TARGET}" \
        --target-dir "${POLYASM_CROSS_TARGET_DIRECTORY}" \
        --no-default-features \
        --features hosted,jit,pinned-memory \
        --bin polytime \
        -Zbuild-std=core,alloc \
        -- \
        -C "linker=${POLYASM_CROSS_LINKER}" \
        -C panic=abort
    if [ -L "${POLYASM_CROSS_BINARY}" ] || \
        [ ! -f "${POLYASM_CROSS_BINARY}" ] || \
        [ ! -x "${POLYASM_CROSS_BINARY}" ]; then
        echo "Error: cross-linked polytime is not a regular executable: ${POLYASM_CROSS_BINARY}" >&2
        exit 1
    fi
    llvm-readelf --file-header "${POLYASM_CROSS_BINARY}" \
        >"${POLYASM_CROSS_HEADER}"
    require_text "${POLYASM_CROSS_HEADER}" \
        "Machine:[[:space:]]+${POLYASM_CROSS_MACHINES[${INDEX}]}$" \
        "cross-linked polytime has the wrong ELF machine"
done
if [ -s "${GIT_ATTEMPT_LOG}" ]; then
    echo 'Error: cross-linked Cranelift CLIs attempted to execute Git:' >&2
    sed -n '1,80p' "${GIT_ATTEMPT_LOG}" >&2
    exit 1
fi

require_text 3rd/contrib/rust/src/build_helper/src/targets.rs \
    'target_tuple != "polyasm-unknown-unknown"' \
    'bootstrap and compiletest must classify the exact PolyASM target as no_std'
# Anchored on the invocation's own indentation: the unanchored spelling also
# matched this argument and the README pattern above it, so it held whether or
# not the gate still ran the suite.
require_text hack/polyasm/validate.sh \
    '^    \./x test tests/ui/polyasm \\$' \
    'the single gate must run the complete PolyASM compiler UI suite'
require_text hack/polyasm/validate.sh \
    '^        --force-rerun \\$' \
    'the complete PolyASM compiler UI suite must execute even when outputs are up to date'
require_text hack/polyasm/validate.sh \
    '^export CARGO_NET_OFFLINE=true$' \
    'the single no-Git gate must force every nested Cargo process offline'
require_text hack/polyasm/validate.sh \
    '^python3 hack/polyasm/audit_python_heredocs\.py \\$' \
    'the single gate must invoke the exact Python-heredoc auditor'
require_text hack/polyasm/validate.sh \
    '^    --file hack/polyasm/validate\.sh \\$' \
    'the Python-heredoc auditor must own the exact complete gate'
require_text hack/polyasm/validate.sh \
    '^    --expected 47$' \
    'the Python-heredoc auditor must reject an added or removed block'
require_text hack/polyasm/validate.sh \
    'python3 hack/polyasm/audit_runtime_dependencies\.py' \
    'the single gate must use the common broad runtime-dependency auditor'
require_text hack/polyasm/s3-paper-campaign.sh \
    'audit_runtime_dependencies\.py' \
    'the S3 paper adapter must use the common broad runtime-dependency auditor'
for PAPER_SHELL in \
    hack/polyasm/s3-paper-campaign.sh \
    hack/polyasm/s3-paper-paired-campaign.sh \
    hack/polyasm/s3-paper-numactl.sh \
    hack/polyasm/s3-paper-seq.sh \
    hack/polyasm/s3-paper-date.sh \
    hack/polyasm/s3-paper-sleep.sh; do
    bash -n "${PAPER_SHELL}"
done
python3 hack/polyasm/s3-paper-cpu-map.py --self-test
python3 hack/polyasm/s3-paper-bpf-probe.py --self-test
python3 hack/polyasm/s3-paper-seccomp.py --self-test
python3 hack/polyasm/s3-paper-compare.py --self-test
require_text hack/polyasm/s3-paper-paired-campaign.sh \
    'timeout .*--kill-after=60s 7200s' \
    'the paired S3 paper adapter must bound the campaign and NFS cleanup'
require_text hack/polyasm/s3-paper-paired-campaign.sh \
    'wait -n -p FINISHED_CHILD' \
    'the paired S3 paper adapter must fail fast when either engine exits'
require_text hack/polyasm/s3-paper-paired-campaign.sh \
    '--write .*--workers 56' \
    'the paired S3 paper adapter must bind 56 workers to symmetric engine pools'
require_text hack/polyasm/s3-paper-campaign.sh \
    'cpu_allocation=paired-node0-smt-pools-v1' \
    'the paired S3 paper adapter must record disjoint node0 SMT pools'
require_text hack/polyasm/s3-paper-runtime.Containerfile \
    '^FROM .*@sha256:[0-9a-f]{64}$' \
    'the S3 paper runtime must derive from one immutable image'
for PAPER_RUNTIME_TOOL in numactl psmisc s3cmd sysstat; do
    require_text hack/polyasm/s3-paper-runtime.Containerfile \
        "^        ${PAPER_RUNTIME_TOOL} " \
        "the S3 paper runtime must install ${PAPER_RUNTIME_TOOL}"
done
require_text hack/polyasm/s3-paper-compare.py \
    'len\(completed\) != 2800' \
    'the paired S3 paper comparator must consume every exact raw pair'
require_text hack/polyasm/s3-paper-compare.py \
    'polyasm_median < wasmtime_median' \
    'the paired S3 paper comparator must reject slower PolyASM throughput'
require_text hack/polyasm/s3-paper-compare.py \
    'sha256\(path\) != WARP_SHA256' \
    'the paired S3 paper comparator must recheck the pinned Warp binary'
require_text hack/polyasm/s3-paper-compare.py \
    '"worker_offset": "28" if expected_engine == "polyasm" else "0"' \
    'the paired S3 paper comparator must bind disjoint engine worker ranges'
require_text hack/polyasm/audit_runtime_dependencies.py \
    '"wasmtime-internal-core", "45\.0\.2"' \
    'the common runtime auditor must pin the exact permitted Cranelift utility'
require_text hack/polyasm/audit_runtime_dependencies.py \
    '"cranelift-codegen"' \
    'the common runtime auditor must name the exact Cranelift reverse path'
require_text contrib/polyasm-cli/tests/cargo_recovery/entry_linking.rs \
    'host_proc_macro_expands_for_a_polyasm_no_std_consumer' \
    'Cargo recovery must prove host proc_macro expansion for a no_std target consumer'
require_text contrib/polyasm-runtime/src/portable/link.rs \
    'params: function\.params\(\)\.to_vec\(\)' \
    'the portable linker must retain the encoded function parameter signature'
require_text contrib/polyasm-runtime/src/portable/link.rs \
    'fn link_preserves_the_encoded_parameter_signature' \
    'the portable linker must independently regress parameter-signature preservation'
require_text contrib/polyasm-runtime/src/portable/decode.rs \
    'params: function\.params\.clone\(\)' \
    'the portable decoder must preserve the linked parameter signature'
require_text contrib/polyasm-runtime/src/portable/decode.rs \
    'fn decode_preserves_parameter_types_and_banks' \
    'the portable decoder must regress mixed integer and floating parameter banks'
require_text contrib/polyasm-runtime/src/portable/machine/abi.rs \
    'fn initialize_arguments\(' \
    'the portable machine must initialize arguments from the decoded ABI signature'
for PORTABLE_SIGNATURE_TEST in \
    mixed_arguments_use_independent_integer_and_float_banks \
    entry_signature_rejects_arity_and_unrepresentable_types \
    entry_signature_enforces_each_register_bank_limit
do
    require_text contrib/polyasm-runtime/src/portable/machine/tests.rs \
        "fn ${PORTABLE_SIGNATURE_TEST}" \
        'the portable machine must retain its independent ABI-signature regression'
done
require_text contrib/polyasm-runtime/src/portable/mod.rs \
    'fn domain_fallback_executes_a_mixed_float_integer_signature' \
    'the portable domain fallback must execute an independently mixed ABI signature'
require_text contrib/polyasm-cli/tests/cargo_recovery/actual_target.rs \
    'fn actual_release_fallback_recovers_and_executes_the_exact_poly_artifact' \
    'Cargo recovery must execute the exact release fallback artifact'
for CALLABLE_PROPERTY_IDENTITY in \
    ordinary_no_fragment \
    register_zero_no_fragment \
    register_capturing_no_fragment \
    supported_statement
do
    require_text contrib/polyasm-cli/tests/cargo_recovery/actual_target.rs \
        "${CALLABLE_PROPERTY_IDENTITY}" \
        'Cargo recovery must retain explicit callable/property identities'
done
require_text README.md \
    'getrandom_backend="custom"' \
    'README must document the target-owned getrandom cfg'
require_text README.md \
    '--target polyasm-unknown-unknown' \
    'README must build the built-in PolyASM Rust target'
require_text README.md \
    'target/polyasm-unknown-unknown/debug/polyasm_cargo_example\.poly' \
    'README must name the canonical unhashed Cargo PolyASM artifact'
require_text README.md \
    'polytime run .*POLYASM_MODULE.*--show-placement' \
    'README must run the Cargo-produced PolyASM module'
require_text README.md \
    'polytime disassemble .*POLYASM_MODULE' \
    'README must disassemble the Cargo-produced PolyASM module'
require_text README.md \
    'polytime inspect .*POLYASM_MODULE' \
    'README must inspect the Cargo-produced PolyASM module as debugger input'
require_text README.md \
    '--queries <positive-u64>' \
    'README must document the positive automatic-placement query count'
require_text README.md \
    '--input-bytes-per-query <u64>' \
    'README must document automatic-placement input bytes'
require_text README.md \
    '--output-bytes-per-query <u64>' \
    'README must document automatic-placement output bytes'
require_text contrib/polyasm-cli/src/command.rs \
    '--queries <count>' \
    'polytime help must expose the automatic-placement query count'
require_text contrib/polyasm-cli/src/command.rs \
    '--input-bytes-per-query <bytes>' \
    'polytime help must expose automatic-placement input bytes'
require_text contrib/polyasm-cli/src/command.rs \
    '--output-bytes-per-query <bytes>' \
    'polytime help must expose automatic-placement output bytes'
require_text contrib/polyasm-cli/src/args.rs \
    'pub queries: u64' \
    'polytime placement sources must retain the positive query count'
require_text contrib/polyasm-cli/src/args.rs \
    'pub input_bytes_per_query: u64' \
    'polytime placement sources must retain input bytes'
require_text contrib/polyasm-cli/src/args.rs \
    'pub output_bytes_per_query: u64' \
    'polytime placement sources must retain output bytes'
require_text contrib/polyasm-cli/src/cloud.rs \
    'queries: sources\.queries' \
    'polytime cloud placement must pass the exact query count into Workload'
require_text contrib/polyasm-cli/src/cloud.rs \
    'input_bytes_per_query: sources\.input_bytes_per_query' \
    'polytime cloud placement must pass input bytes into Workload'
require_text contrib/polyasm-cli/src/cloud.rs \
    'output_bytes_per_query: sources\.output_bytes_per_query' \
    'polytime cloud placement must pass output bytes into Workload'
require_text contrib/polyasm-cli/src/report.rs \
    'placement\.workload\(\)\.queries' \
    'polytime plan must report the selected query count'
require_text contrib/polyasm-cli/src/report.rs \
    'placement\.workload\(\)\.input_bytes_per_query' \
    'polytime plan must report the selected input-byte workload'
require_text contrib/polyasm-cli/src/report.rs \
    'placement\.workload\(\)\.output_bytes_per_query' \
    'polytime plan must report the selected output-byte workload'
require_text contrib/polyasm-cli/src/command.rs \
    'placement\.is_specified\(\)' \
    'non-auto engines must test whether any placement option was specified'
require_text contrib/polyasm-cli/src/command.rs \
    'workload, work, Prometheus, and DRA placement options require --engine auto' \
    'non-auto engines must reject automatic-placement inputs'
require_text contrib/indis26-lakehouse-q6/runner/src/main.rs \
    '&geometry\.dimensions' \
    'the Q6 scalar runner must bind its first query to measured geometry'
require_text contrib/indis26-lakehouse-q6/runner/src/main.rs \
    'instantiate_with_measured_snapshot\(&snapshot\)' \
    'the Q6 scalar runner must execute timed work from complete measured demand'
require_text contrib/indis26-lakehouse-q6/runner/src/main.rs \
    'complete_measured_execution\(\)' \
    'the Q6 scalar runner must verify timed demand against the bootstrap profile'
require_text contrib/indis26-lakehouse-q6/runner/src/main.rs \
    'snapshot\.geometry\(\) != geometry' \
    'the Q6 scalar runner must reject measured snapshots from another exact geometry'
require_text contrib/indis26-lakehouse-q6/runner/src/main.rs \
    'fs::symlink_metadata\(path\)' \
    'the Q6 scalar geometry must reject symlinked Parquet inputs'
require_text contrib/indis26-lakehouse-q6/runner/src/main.rs \
    'checked_add\(metadata\.len\(\)\)' \
    'the Q6 scalar workload and geometry must share every opened input file byte'
require_text contrib/indis26-lakehouse-q6/runner/src/main.rs \
    'q6_workload\(geometry\.workload_input_bytes\)' \
    'the Q6 scalar planner must consume the byte count from its exact geometry read'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'instantiate_for_measured_bootstrap\(' \
    'the Q6 production server must bootstrap every unseen request geometry'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'instantiate_with_measured_snapshot\(&snapshot\)' \
    'the Q6 production server must reuse only equal complete request geometry'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'request_input_bytes\(&handle\)' \
    'the Q6 production server must derive workload bytes from the actual request'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'handle\.buffer_body\(\)\.await' \
    'the Q6 production server must prefetch the exact request body without consuming it'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'polyasm-q6-http-geometry-v3' \
    'the Q6 measured geometry must use the body-and-file-bound schema'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'append_dimension\(&mut dimensions, body\)' \
    'the Q6 measured geometry must bind every exact body byte'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'workload_input_bytes = workload_input_bytes' \
    'the Q6 server workload must add every actual Parquet file byte'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'request\.verify_sources\(\)\?' \
    'the Q6 server must reject Parquet content changed during execution'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'Q6 cached Parquet input content changed' \
    'the Q6 server must revalidate every file before profile reuse'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'std::fs::symlink_metadata\(path\)' \
    'the Q6 server geometry must reject symlinked Parquet inputs'
require_text contrib/indis26-lakehouse-q6/server/src/main.rs \
    'fn measured_geometry_binds_body_and_parquet_content' \
    'the Q6 server must regress equal-length body and file content changes'
python3 - \
    contrib/polyasm-runtime/src/portable/work.rs \
    contrib/polyasm-runtime/src/portable/work <<'PY'
from pathlib import Path
import sys


facade = Path(sys.argv[1]).read_text(encoding="utf-8")
module_root = Path(sys.argv[2])
expected = (
    "demand.rs",
    "engine.rs",
    "evidence.rs",
    "lifecycle.rs",
    "tests.rs",
)
observed = tuple(sorted(path.name for path in module_root.glob("*.rs")))
if observed != expected:
    raise SystemExit(f"numeric Work module inventory changed: {observed!r}")
for declaration in (
    "mod demand;",
    "mod engine;",
    "mod evidence;",
    "mod lifecycle;",
    "mod tests;",
):
    if facade.count(declaration) != 1:
        raise SystemExit(f"numeric Work facade lost {declaration!r}")
owners = {
    "pub struct WorkDemand": "demand.rs",
    "enum WorkEngine": "engine.rs",
    "pub struct WorkExecutionEvidence": "evidence.rs",
    "pub struct PolyasmWork<H>": "lifecycle.rs",
    "fn measured_bootstrap_covers_real_lifecycle": "tests.rs",
}
sources = {
    path.name: path.read_text(encoding="utf-8")
    for path in module_root.glob("*.rs")
}
for marker, owner in owners.items():
    matches = [name for name, source in sources.items() if marker in source]
    if matches != [owner] or marker in facade:
        raise SystemExit(
            f"numeric Work responsibility {marker!r} is not isolated: {matches!r}"
        )
PY
require_text contrib/polyasm-runtime/src/portable/work/tests.rs \
    'fn measured_bootstrap_covers_real_lifecycle_and_reuses_only_exact_profile' \
    'the measured Work bootstrap must independently regress the complete real lifecycle'
require_text contrib/polyasm-runtime/src/portable/work/engine.rs \
    'observed\.plan_epoch\(\) != state\.executor\.plan_epoch\(\)' \
    'optimized Work evidence must remain bound to the current committed epoch'
require_text contrib/polyasm-runtime/src/portable/work/tests.rs \
    'assert_eq!\(work\.start\(\), GuestPoll::Pending\);' \
    'the measured Work bootstrap must execute its actual Start path'
require_text contrib/polyasm-runtime/src/portable/work/tests.rs \
    'assert_eq!\(work\.poll\(\), GuestPoll::Ready\);' \
    'the measured Work bootstrap must execute its actual Poll path'
for WORK_ROOT in \
    'template\.heap_alloc' \
    'template\.heap_dealloc' \
    'work\.role_function\(Role::Alloc\)' \
    'work\.role_function\(Role::Start\)' \
    'work\.role_function\(Role::Poll\)' \
    'work\.role_function\(Role::Dealloc\)'; do
    require_text contrib/polyasm-runtime/src/portable/work/tests.rs \
        "${WORK_ROOT}" \
        'the measured Work bootstrap oracle must include construction, actual roles, and deallocation'
done
require_text contrib/polyasm-runtime/src/portable/work/tests.rs \
    'root\.function != work\.role_function\(Role::Drop\)' \
    'the successful measured Work bootstrap must reject a fabricated Drop root'
require_text contrib/polyasm-runtime/src/portable/work/tests.rs \
    'fn successful_conservative_lifecycle_excludes_drop_root' \
    'the successful conservative Work lifecycle must not price a synthetic Drop call'
require_text contrib/polyasm-runtime/src/portable/work/tests.rs \
    'fn conservative_pending_cancellation_runs_drop_without_success_evidence' \
    'a cancelled conservative request must run guest Drop without forging successful-plan evidence'
require_text contrib/polyasm-runtime/src/portable/work/engine.rs \
    'fn invoke_cancellation_record\(' \
    'cancelled Work cleanup must use its separately bounded retained portable record'
require_text contrib/polyasm-runtime/src/portable/work/demand.rs \
    'pub const fn service_budget\(' \
    'the S3 service envelope must retain its versioned fixed-budget constructor'
require_text contrib/polyasm-runtime/src/portable/work/tests.rs \
    'fn fixed_service_budget_provenance_and_runtime_charges_fail_closed' \
    'the fixed service budget must regress provenance and pre-dispatch enforcement'
require_text contrib/polyasm-runtime/src/portable/work/tests.rs \
    'fn conservative_completion_consumes_dealloc_once_and_rejects_unready_work' \
    'the conservative service lifecycle must regress plan-stable request reuse'
require_text contrib/polyasm-runtime/src/portable/work/lifecycle.rs \
    'pub fn complete_execution\(&mut self\) -> Result<WorkExecutionSummary>' \
    'the service gateway must finalize real Dealloc before publishing evidence'
require_text contrib/polyasm-host/src/budgeted_core_host.rs \
    'fn core_inventory_and_budget_classification_are_exactly_equal' \
    'the bounded core host must close its classifier over the exact production ABI inventory'
require_text contrib/polyasm-host/src/budgeted_core_host.rs \
    'fn every_variable_length_core_id_charges_its_authoritative_count' \
    'the bounded core host must regress every variable-length count position and direction'
require_text contrib/polyasm-host/src/budgeted_core_host.rs \
    'fn unbounded_epipe_calls_are_unsupported_before_dispatch' \
    'unbounded nested ePipe work must be rejected before host dispatch'
require_text contrib/polyasm-host/src/budgeted_core_host.rs \
    'fn copy_charge_is_atomic_across_both_directions' \
    'pipe copy must atomically charge both request directions'
require_text contrib/polyasm-host/src/budgeted_core_host.rs \
    'fn short_and_failed_transfers_are_not_refunded' \
    'short and failed host I/O must retain its conservative precharge'
require_text contrib/polyasm-host/src/budgeted_core_host.rs \
    'fn every_transport_operation_charges_its_validated_buffer_length' \
    'the all-Wasm transport ABI must share the request-local byte authority'
require_text contrib/polyasm-host/src/budgeted_core_host.rs \
    'fn transport_direction_length_and_cap_fail_before_the_host_call' \
    'transport requests must validate direction, length, and cap before dispatch'
for SERVICE_BOUNDARY in \
    POLYASM_MAX_HEAP_ALLOC_CALLS_PER_REQUEST \
    POLYASM_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST \
    POLYASM_MAX_INPUT_BYTES_PER_REQUEST \
    POLYASM_MAX_OUTPUT_BYTES_PER_REQUEST \
    POLYASM_MAX_POLL_CALLS_PER_REQUEST; do
    require_text hack/polyasm/s3-paper-campaign.sh \
        "--env ${SERVICE_BOUNDARY}=" \
        'the protected S3 campaign must pass every enforced service boundary'
done
for SERVICE_FLAG in \
    polyasm-max-heap-alloc-calls-per-request \
    polyasm-max-heap-dealloc-calls-per-request \
    polyasm-max-input-bytes-per-request \
    polyasm-max-output-bytes-per-request \
    polyasm-max-poll-calls-per-request; do
    require_text hack/polyasm/validate.sh \
        "--${SERVICE_FLAG}" \
        'the direct S3 validation must pass every enforced service boundary'
done
require_text hack/polyasm/s3-paper-campaign.sh \
    'expected_exercised_artifacts = expected_artifacts - \{multipart_artifact\}' \
    'the unchanged non-multipart paper campaign must validate only reachable routes'
require_text hack/polyasm/s3-paper-campaign.sh \
    'len\(records\) != len\(artifacts\)' \
    'each paper-campaign log must reject duplicate artifact evidence'
require_text hack/polyasm/s3-paper-campaign.sh \
    'records\.update\(\(epoch, artifact\) for artifact in artifacts\)' \
    'independent paper-campaign logs must union repeated epoch artifacts'
require_text hack/benchmark.sh \
    "'--disable-multipart'" \
    'the protected paper source must retain its non-multipart route boundary'
require_text hack/polyasm/validate.sh \
    "--method POST --path '/polyasmtest/second\.txt\?uploads'" \
    'direct validation must execute the multipart-only object-post route'
python3 - \
    hack/polyasm/s3-paper-campaign.sh \
    hack/polyasm/validate.sh \
    hack/polyasm/s3-paper-compare.py \
    hack/polyasm/s3-paper-paired-campaign.sh <<'PY'
from pathlib import Path
import re
import sys


campaign = Path(sys.argv[1]).read_text(encoding="utf-8")
validator = Path(sys.argv[2]).read_text(encoding="utf-8")
comparator = Path(sys.argv[3]).read_text(encoding="utf-8")
paired = Path(sys.argv[4]).read_text(encoding="utf-8")
required_evidence_controls = (
    "schema=selected-plan-v7",
    "def execution_records(text):",
    "S3 completion occurrence is not contiguous",
    "the S3 repeated base-identity positive control failed",
    '"old-schema": utf8_control.replace',
    '"bad-pairing": utf8_control.replace',
    '"zero-selected": utf8_control.replace',
    '"zero-retained": utf8_control.replace',
    '"count-mismatch": utf8_control.replace',
    '"occurrence-gap": utf8_control.replace',
    '"wrong-type": utf8_control.replace',
    "def unique_log_artifacts(records):",
    "the S3 per-log duplicate negative control did not fail closed",
    "def merge_epoch_artifacts(records, epoch, artifacts):",
    "records.update((epoch, artifact) for artifact in artifacts)",
    "the S3 cross-log union positive control is not exact",
    "len(expected_epoch_artifact_records) != 1000",
    "the S3 epoch artifact negative control did not fail closed",
    "verified_cell_records != 1400",
    "100 * len(expected_exercised_artifacts)",
)
missing_evidence_controls = [
    value for value in required_evidence_controls if value not in campaign
]
if missing_evidence_controls:
    raise SystemExit(
        "the protected S3 evidence controls changed: "
        + ", ".join(missing_evidence_controls)
    )
if "duplicate cross-log PolyASM artifact evidence" in campaign:
    raise SystemExit("the protected S3 campaign rejects independent gateway evidence")
security_block = re.search(
    r"^WORKER_SECURITY=\(\n(?P<body>.*?)^\)$",
    campaign,
    re.MULTILINE | re.DOTALL,
)
if security_block is None:
    raise SystemExit("the protected S3 campaign lost its worker sandbox")
security_lines = tuple(
    line.strip() for line in security_block["body"].splitlines() if line.strip()
)
expected_security_lines = (
    "--userns=host",
    '--user "${HOST_UID}:${HOST_GID}"',
    "--cap-drop=all",
    "--cap-add=BPF",
    "--cap-add=NET_ADMIN",
    "--security-opt=no-new-privileges",
    '--security-opt="seccomp=${SECCOMP_PROFILE}"',
)
if security_lines != expected_security_lines:
    raise SystemExit(f"the protected S3 worker sandbox changed: {security_lines!r}")
required_sandbox_controls = (
    "ROOTLESS_PODMAN=(podman)",
    "ROOTFUL_PODMAN=(sudo -n podman)",
    'python3 "${SECCOMP_TOOL}"',
    '--source "${SYSTEM_SECCOMP}"',
    '--output "${SECCOMP_PROFILE}"',
    'python3 /polyasm-tools/s3-paper-bpf-probe.py',
    '--run --uid \'"${HOST_UID}"\' --gid \'"${HOST_GID}"\'',
    "runtime_container_authority=rootful-podman-host-userns-v1",
    "runtime_capabilities=CAP_BPF,CAP_NET_ADMIN",
    "runtime_no_new_privileges=true",
    "runtime_bpf_probe=prog-load-and-test-run-pass",
)
missing_sandbox_controls = [
    value for value in required_sandbox_controls if value not in campaign
]
if missing_sandbox_controls:
    raise SystemExit(
        "the protected S3 worker sandbox controls changed: "
        + ", ".join(missing_sandbox_controls)
    )
if campaign.count('"${ROOTFUL_PODMAN[@]}" run') != 2:
    raise SystemExit("S3 preflight and workers do not share rootful Podman")
if campaign.count('"${WORKER_SECURITY[@]}"') != 2:
    raise SystemExit("S3 preflight and workers do not share one sandbox")
if '"${ROOTLESS_PODMAN[@]}" run' in campaign:
    raise SystemExit("the protected S3 campaign runs a rootless worker")
forbidden_sandbox_patterns = (
    r"(?:^|\s)--privileged(?:\s|$)",
    r"--cap-add(?:=|\s+)(?:CAP_)?SYS_ADMIN(?:\s|$)",
    r"--security-opt(?:=|\s+)seccomp=unconfined(?:\s|$)",
    r"--userns(?:=|\s+)keep-id(?:[:\s]|$)",
)
if any(re.search(pattern, campaign) for pattern in forbidden_sandbox_patterns):
    raise SystemExit("the protected S3 campaign widened its worker sandbox")
required_comparator_authority = (
    '"runtime_container_authority": "rootful-podman-host-userns-v1"',
    '"runtime_capabilities": "CAP_BPF,CAP_NET_ADMIN"',
    '"runtime_no_new_privileges": "true"',
    '"runtime_bpf_probe": "prog-load-and-test-run-pass"',
    '"runtime_seccomp_source_sha256"',
    '"runtime_seccomp_profile_sha256"',
    '"runtime_bpf_probe_sha256"',
    "def staged_output_directory(output: Path):",
    'pending = final.with_name(final.name + ".pending")',
    "pending.rename(final)",
    "retained or promoted a partial S3 comparison",
)
if any(value not in comparator for value in required_comparator_authority):
    raise SystemExit("the paired S3 comparator lost sandbox authority")
if "--foreground" in paired:
    raise SystemExit("the paired S3 deadline excludes descendant processes")
if (
    paired.count("timeout --signal=TERM --kill-after=60s 7200s") != 1
    or paired.count("timeout --signal=TERM --kill-after=10s 7000s") != 2
    or 'COMPARISON_PENDING="${PAIR_ROOT}/comparison.pending"' not in paired
    or 'rm -rf -- "${COMPARISON_PENDING}" || status=1' not in paired
):
    raise SystemExit("the paired S3 process-group cleanup changed")
completion_controls = (
    (
        campaign,
        'echo "Completed unchanged ${ENGINE} S3 paper campaign: ${CAMPAIGN_ROOT}"',
        "CAMPAIGN_COMPLETE=true",
    ),
    (
        paired,
        'echo "Completed paired S3 paper campaign: ${PAIR_ROOT}"',
        "PAIR_COMPLETE=true",
    ),
)
for source, terminal, armed in completion_controls:
    if source.count(terminal) != 1 or source.count(armed) != 1:
        raise SystemExit("an S3 completion terminal is not uniquely gated")
    if source.index(terminal) >= source.rindex(armed):
        raise SystemExit("an S3 completion terminal precedes no final success gate")
module_block = re.search(
    r"^EXPECTED_MODULES=\(\n(?P<body>.*?)^\)$",
    campaign,
    re.MULTILINE | re.DOTALL,
)
if module_block is None:
    raise SystemExit("the protected S3 campaign lost its module inventory")
campaign_modules = re.findall(
    r"^    ([a-z0-9_]+)$", module_block["body"], re.MULTILINE
)
expected_modules = [
    "wasm_direct_service_s3_bucket_delete",
    "wasm_direct_service_s3_bucket_get",
    "wasm_direct_service_s3_bucket_head",
    "wasm_direct_service_s3_bucket_put",
    "wasm_direct_service_s3_object_delete",
    "wasm_direct_service_s3_object_get",
    "wasm_direct_service_s3_object_head",
    "wasm_direct_service_s3_object_post",
    "wasm_direct_service_s3_object_put",
    "wasm_direct_service_s3_root_get",
    "wasm_direct_service_s3_root_post",
]
if campaign_modules != expected_modules:
    raise SystemExit("the protected S3 campaign module inventory changed")
boundaries = {
    "S3_MAX_HEAP_ALLOC_CALLS_PER_REQUEST": (
        "polyasm_max_heap_alloc_calls_per_request",
        "polyasm-max-heap-alloc-calls-per-request",
        "POLYASM_MAX_HEAP_ALLOC_CALLS_PER_REQUEST",
    ),
    "S3_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST": (
        "polyasm_max_heap_dealloc_calls_per_request",
        "polyasm-max-heap-dealloc-calls-per-request",
        "POLYASM_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST",
    ),
    "S3_MAX_INPUT_BYTES_PER_REQUEST": (
        "polyasm_max_input_bytes_per_request",
        "polyasm-max-input-bytes-per-request",
        "POLYASM_MAX_INPUT_BYTES_PER_REQUEST",
    ),
    "S3_MAX_OUTPUT_BYTES_PER_REQUEST": (
        "polyasm_max_output_bytes_per_request",
        "polyasm-max-output-bytes-per-request",
        "POLYASM_MAX_OUTPUT_BYTES_PER_REQUEST",
    ),
    "S3_MAX_POLL_CALLS_PER_REQUEST": (
        "polyasm_max_poll_calls_per_request",
        "polyasm-max-poll-calls-per-request",
        "POLYASM_MAX_POLL_CALLS_PER_REQUEST",
    ),
}
for name, (manifest_name, flag, environment_name) in boundaries.items():
    values = []
    for label, script in (("campaign", campaign), ("validator", validator)):
        matches = re.findall(rf"^{name}=([0-9]+)$", script, re.MULTILINE)
        if len(matches) != 1 or int(matches[0]) <= 0:
            raise SystemExit(f"S3 {label} has no unique positive {name}")
        values.append(int(matches[0]))
    if values[0] != values[1]:
        raise SystemExit(f"S3 campaign and validator disagree on {name}")
    if f"{manifest_name}=${{{name}}}" not in campaign:
        raise SystemExit(f"S3 campaign manifest does not bind {name}")
    if f'--env {environment_name}="${{{name}}}"' not in campaign:
        raise SystemExit(f"S3 campaign container does not bind {name}")
    flag_pattern = rf"--{re.escape(flag)}\s+\"\$\{{{name}\}}\""
    if re.search(flag_pattern, validator) is None:
        raise SystemExit(f"direct S3 validation does not bind {name}")
if "protected_multipart=false" not in campaign:
    raise SystemExit("the protected S3 manifest lost its multipart boundary")
if "expected_exercised_module_count=$((${#EXPECTED_MODULES[@]} - 1))" not in campaign:
    raise SystemExit("the protected S3 manifest lost its reachable module count")
PY
require_text contrib/polyasm-runtime/src/portable/work/lifecycle.rs \
    'self\.invoke\(Role::Dealloc\)\?;' \
    'the measured Work bootstrap must deallocate the consumed state before replanning'
require_text contrib/polyasm-runtime/src/portable/work/lifecycle.rs \
    'self\.instance\.complete_measured_bootstrap\(' \
    'the measured Work bootstrap must commit the merged profile'
require_text contrib/polyasm-runtime/src/portable/work/lifecycle.rs \
    'self\.reinitialize\(\)\?;' \
    'the measured Work bootstrap must construct a fresh state after replanning'
require_text contrib/polyasm-runtime/src/portable/work/evidence.rs \
    'if let Some\(paper\) = placement\.paper\.as_ref\(\)' \
    'Work evidence must validate paper evidence only when the whole demanded path is comparable'
require_text contrib/polyasm-runtime/src/portable/work/evidence.rs \
    'DemandRootProvenance::EntryOnce => false' \
    'numeric Work lifecycle evidence must reject the ordinary-entry demand shortcut'
require_text contrib/polyasm-compiler/src/placement/demand.rs \
    '^pub fn root_multiset_digest\(' \
    'the compiler must publish the one demand-root digest authority'
require_text contrib/polyasm-runtime/src/portable/work/evidence.rs \
    'polyasm_compiler::root_multiset_digest\(roots\)' \
    'Work evidence must call the compiler demand-root digest authority'
require_text contrib/polyasm-compiler/src/placement.rs \
    'derivation: "rooted-cfg-natural-loop-path-bound"' \
    'global placement must expose the exact rooted natural-loop demand derivation'
require_text contrib/polyasm-compiler/src/placement.rs \
    'version: 3' \
    'global placement must retain demand-derivation version 3'
require_text contrib/polyasm-runtime/src/portable/work/evidence.rs \
    'derivation == "rooted-cfg-natural-loop-path-bound"' \
    'Work evidence must accept only the authoritative conservative demand derivation'
require_text contrib/polyasm-runtime/src/portable/work/evidence.rs \
    'version == 3' \
    'Work evidence must accept only demand-derivation version 3'
require_text contrib/polyasm-runtime/src/portable/work/evidence.rs \
    'source_plan_epoch < plan_epoch' \
    'measured Work evidence must bind its source snapshot to an older committed epoch'
require_text README.md \
    '--test cargo_recovery' \
    'README must expose the actual-target integration tests'
require_text README.md \
    './hack/polyasm/validate\.sh' \
    'README must expose the argument-free gate'
require_text README.md \
    'qemu wall-clock time is not native performance' \
    'README must bound cross-ISA execution without claiming qemu performance'
require_text README.md \
    'five raw monotonic pairs in each order' \
    'README must expose the paired cross-ISA matrix'
require_text README.md \
    '`emulated-comparative-only`' \
    'README must label qemu timing as emulated-only'
require_text README.md \
    '^python3 hack/polyasm/cross_isa_matrix\.py verify \\' \
    'README must run the exact aggregate ModuleDigest and paired-receipt verifier'
require_text README.md \
    '^rustup component add --toolchain nightly rust-src$' \
    'README must install the source used by cross-ISA build-std'
require_text contrib/polyasm/README.md \
    'qemu wall-clock time is not native performance' \
    'PolyASM guide must bound cross-ISA execution without claiming qemu performance'
require_text contrib/polyasm/README.md \
    'Five raw monotonic pairs in each' \
    'PolyASM guide must expose the paired cross-ISA matrix'
require_text contrib/polyasm/README.md \
    '`emulated-comparative-only`' \
    'PolyASM guide must label qemu timing as emulated-only'
require_text contrib/polyasm/README.md \
    '^rustup component add --toolchain nightly rust-src$' \
    'PolyASM guide must install the source used by cross-ISA build-std'
require_text hack/polyasm/cross_isa_matrix.py \
    '^SCHEMA = "polyasm-cross-isa-matrix-v2"$' \
    'cross-ISA matrix must retain its ModuleDigest receipt schema'
require_text hack/polyasm/cross_isa_matrix.py \
    '^def module_digest\(data: bytes\) -> str:$' \
    'cross-ISA matrix must compute the stable digest of the exact shared artifact'
require_text hack/polyasm/cross_isa_matrix.py \
    '^SAMPLES_PER_ORDER = 5$' \
    'cross-ISA matrix must retain five samples per order'
require_text hack/polyasm/cross_isa_matrix.py \
    'start = time\.monotonic_ns\(\)' \
    'cross-ISA matrix must time with a monotonic clock'
require_text hack/polyasm/cross_isa_matrix.py \
    '"emulated-comparative-only"' \
    'cross-ISA matrix must refuse native claims for qemu'
require_text hack/polyasm/cross_isa_matrix.py \
    'negative_controls\(report\)' \
    'cross-ISA matrix must execute its forged-report controls'
require_text contrib/polyasm-cli/src/args.rs \
    '^        "ebpf" => Engine::Ebpf,$' \
    'cross-ISA high-performance selector must retain its exact CLI identity'
require_text contrib/polyasm-cli/src/args.rs \
    '^        "interpreter" => Engine::Interpreter,$' \
    'cross-ISA portable selector must retain its exact CLI identity'
require_text contrib/polyasm-cli/src/runner.rs \
    'HybridExecutor::new_user_ebpf_with_cost\(' \
    'cross-ISA high-performance identity must enter the user-eBPF executor'
require_text contrib/polyasm-cli/src/runner.rs \
    '^        Interpreter::with_parts\(module, memory\(module\)\?, host\(\)\?\)\?;$' \
    'cross-ISA portable identity must enter the interpreter'
require_text README.md \
    '\]\(contrib/polyasm/docs/ebpf-eligible\.md\)' \
    'README must link the eligible-function eBPF tutorial'
require_text README.md \
    '\]\(contrib/polyasm/docs/ebpf-ineligible\.md\)' \
    'README must link the ineligible-function eBPF tutorial'
require_text README.md \
    'log-filter-sha256' \
    'README must describe the second ePipe export'
require_text README.md \
    'eight-scalar `epipe/consume` guest' \
    'README must describe the unchanged scalar ePipe guest replacement gate'
require_text contrib/polyasm/README.md \
    'exact eight-scalar `epipe/consume` guest' \
    'PolyASM README must describe the scalar ePipe guest parity terminal'
require_text README.md \
    '1 GiB' \
    'README must describe the full ePipe paper input size'
require_text README.md \
    '/opt/datasets/Thunderbird\.log' \
    'README must name the registered ePipe paper input'
require_text README.md \
    '12-size chunk sweep' \
    'README must describe the complete ePipe chunk sweep'
require_text README.md \
    'io_uring depth 1024' \
    'README must describe the registered ePipe ring depth'
require_text README.md \
    '300 measured samples' \
    'README must describe the ePipe paper sample count'
require_text README.md \
    'Wasmtime-then-PolyASM campaign' \
    'README must describe the forward ePipe engine order'
require_text README.md \
    'PolyASM-then-Wasmtime reverse' \
    'README must describe the reverse ePipe engine order'
require_text contrib/polyasm/README.md \
    'Wasmtime-first campaign' \
    'PolyASM README must describe the forward performance campaign'
require_text contrib/polyasm/README.md \
    'PolyASM-first reverse campaign' \
    'PolyASM README must describe the reverse performance campaign'
require_text README.md \
    '4 KiB.*16 KiB.*64 KiB.*256 KiB.*1 MiB.*4 MiB.*16 MiB' \
    'README must describe the complete S3 paper size matrix'
require_text contrib/polyasm/docs/ebpf-eligible.md \
    'target/polyasm-unknown-unknown/debug/polyasm_cargo_example\.poly' \
    'the eligible tutorial must run the canonical Cargo artifact'
require_text contrib/polyasm/docs/ebpf-ineligible.md \
    'PolyASM cannot prove `Always<EBPF, Ebpf>`' \
    'the ineligible tutorial must show the actual target diagnostic'
require_text contrib/polyasm/docs/ebpf-eligible.md \
    '^# Tutorial: prove a function eBPF-eligible$' \
    'the positive eBPF tutorial must remain independently identifiable'
require_text contrib/polyasm/docs/ebpf-eligible.md \
    '^## 1\. Your first proof$' \
    'the positive eBPF tutorial must retain its independent walkthrough'
require_text contrib/polyasm/docs/ebpf-ineligible.md \
    '^# Tutorial: read an eBPF rejection and fix it$' \
    'the negative eBPF tutorial must remain independently identifiable'
require_text contrib/polyasm/docs/ebpf-ineligible.md \
    '^## 7\. Four repairs, before and after$' \
    'the negative eBPF tutorial must retain its independent repair walkthrough'
require_text contrib/polyasm/docs/ebpf-eligible.md \
    '\]\(ebpf-ineligible\.md\)' \
    'the positive eBPF tutorial must link the rejection tutorial'
require_text contrib/polyasm/docs/ebpf-ineligible.md \
    '\]\(ebpf-eligible\.md\)' \
    'the rejection tutorial must link the positive eBPF tutorial'
require_text contrib/polyasm/docs/ebpf-eligibility.md \
    '\]\(ebpf-eligible\.md\)' \
    'the eBPF eligibility index must link the positive tutorial'
require_text contrib/polyasm/docs/ebpf-eligibility.md \
    '\]\(ebpf-ineligible\.md\)' \
    'the eBPF eligibility index must link the rejection tutorial'
require_text contrib/polyasm/docs/ebpf-eligible.md \
    'rustc_codegen_cranelift/src/driver/polyasm/domain/function/control\.rs' \
    'the positive eBPF tutorial must name the current marker-lowering source'
if rg -n 'rustc_codegen_cranelift/src/abi/mod\.rs' \
    contrib/polyasm/docs/ebpf-eligible.md \
    contrib/polyasm/docs/ebpf-ineligible.md \
    contrib/polyasm/docs/ebpf-eligibility.md; then
    echo 'Error: an eBPF tutorial still names the obsolete marker-lowering source.' >&2
    exit 1
fi
require_text contrib/polyasm/README.md \
    '\]\(docs/ebpf-eligible\.md\)' \
    'the PolyASM README must link the eligible eBPF tutorial'
require_text contrib/polyasm/README.md \
    '\]\(docs/ebpf-ineligible\.md\)' \
    'the PolyASM README must link the ineligible eBPF tutorial'
if rg -n 'polyasm_cargo_example-\*\.poly|polyasm_cargo_example-\[\^' \
    README.md contrib/polyasm/README.md contrib/polyasm/docs; then
    echo 'Error: documentation still assumes a hashed Cargo PolyASM artifact.' >&2
    exit 1
fi
require_text contrib/indis26-lakehouse-q6/Containerfile.tpchgen \
    'tpchgen-cli==3\.0\.0' \
    'the exact registered Q6 generator version changed'
for Q6_GENERATOR_ARGUMENT in \
    '--scale-factor 100' \
    '--tables lineitem' \
    '--parts 50' \
    '--num-threads 8' \
    '--compression SNAPPY' \
    '--row-group-bytes 134217728' \
    '--output-dir /data/indis26/data'
do
    require_text \
        hack/indis26-lakehouse-q6/deployment/generate-lineitem.sh \
        "${Q6_GENERATOR_ARGUMENT}" \
        'the exact registered Q6 generator arguments changed'
done
for TARGET_RECIPE in polyasm-target-build polyasm-target-run polyasm-target-test; do
    require_text Justfile \
        "^${TARGET_RECIPE}:" \
        "Justfile does not expose ${TARGET_RECIPE}"
done
require_text Justfile \
    'target/polyasm-unknown-unknown/debug/polyasm_cargo_example\.poly' \
    'Justfile target run must use the canonical Cargo PolyASM artifact'
require_text README.md \
    'paired-delta medians are re-derived from nine raw pairs' \
    'the scalar ePipe performance policy must reject equality'
require_text README.md \
    '44 exact trial pairs' \
    'the scalar ePipe performance policy must document exact pair identity'
require_text README.md \
    'single-link source-derived artifacts' \
    'the scalar ePipe performance policy must reject hardlink aliases'
require_text README.md \
    'Wasmtime-minus-PolyASM delta and exact PolyASM/Wasmtime ratio' \
    'the scalar ePipe performance policy must document raw pair metrics'
require_text README.md \
    'PolyASM must be strictly faster in both orderings' \
    'the Thunderbird ePipe performance policy must reject equality'
require_text contrib/polyasm/README.md \
    'PolyASM to be strictly faster in all four pattern/order' \
    'the scalar PolyASM README policy must reject equality'
require_text contrib/polyasm/README.md \
    'require a strictly faster PolyASM' \
    'the Thunderbird PolyASM README policy must reject equality'
if rg -ni \
    'each PolyASM median must be no slower|PolyASM must have a no-slower|show a no-slower' \
    README.md contrib/polyasm/README.md; then
    echo 'Error: ePipe documentation still permits a median equality.' >&2
    exit 1
fi

python3 - \
    hack/polyasm/validate.sh \
    Justfile \
    README.md \
    contrib/polyasm/README.md <<'PY'
from pathlib import Path
import fnmatch
import re
import subprocess
import sys


text = Path(sys.argv[1]).read_text(encoding="utf-8")
justfile = Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()
readme = Path(sys.argv[3]).read_text(encoding="utf-8")
guide = Path(sys.argv[4]).read_text(encoding="utf-8")
tier23_source = Path("contrib/polyasm-cli/tests/tier2.rs").read_text(
    encoding="utf-8"
)
tier1_test_source = Path("contrib/polyasm-cli/tests/tier1.rs").read_text(
    encoding="utf-8"
)
tier1_source_match = re.search(
    r'^const TIER1_C_SOURCE: &str = "([^"\\]*(?:\\.[^"\\]*)*)";$',
    tier1_test_source,
    re.MULTILINE,
)
if tier1_source_match is None:
    raise SystemExit("Tier-1 test source authority is missing or ambiguous")
tier1_source = bytes(tier1_source_match.group(1), "utf-8").decode("unicode_escape")
if tier1_source != "uint32_t tier1(void) { return 2; }\n":
    raise SystemExit("Tier-1 test source authority changed")
tier1_create_block = "\n".join((
    "mkdir -p target/polyasm-tier1",
    "cat > target/polyasm-tier1/tier1.c <<'POLYASM_TIER1_C'",
    tier1_source.removesuffix("\n"),
    "POLYASM_TIER1_C",
))
tier1_route_block = "\n".join((
    "./target/debug/polytime compile-c \\",
    "    target/polyasm-tier1/tier1.c \\",
    "    --release \\",
    "    -o target/polyasm-tier1/tier1.poly",
    "",
    "./target/debug/polytime validate target/polyasm-tier1/tier1.poly",
    "./target/debug/polytime run target/polyasm-tier1/tier1.poly --interpreter",
))
for label, document in (("README", readme), ("PolyASM guide", guide)):
    for block_name, block in (("source", tier1_create_block), ("route", tier1_route_block)):
        fenced = f"```bash\n{block}\n```"
        if document.count(fenced) != 1:
            raise SystemExit(
                f"{label} Tier-1 {block_name} block differs from the test authority"
            )
expected_tier23_table = (
    ("Cuda", "cuda", "ll"),
    ("Dpa", "dpa", "c"),
    ("P4", "p4", "p4"),
    ("Ptx", "ptx", "ptx"),
)
tier23_table_pattern = re.compile(
    r"^const ACCELERATOR_TARGETS: \[\(Accelerator, &str, &str\); 4\] = \[\n"
    r"(?P<body>(?:    \(Accelerator::[A-Za-z0-9]+, \"[a-z0-9]+\", \"[a-z0-9]+\"\),\n)+)"
    r"\];$",
    re.MULTILINE,
)
tier23_entry_pattern = re.compile(
    r'^    \(Accelerator::([A-Za-z0-9]+), "([a-z0-9]+)", "([a-z0-9]+)"\),$',
    re.MULTILINE,
)


def exact_tier23_table(source):
    tables = list(tier23_table_pattern.finditer(source))
    if len(tables) != 1:
        return False
    return tuple(tier23_entry_pattern.findall(tables[0].group("body"))) == expected_tier23_table


tier23_control = (
    "const ACCELERATOR_TARGETS: [(Accelerator, &str, &str); 4] = [\n"
    + "".join(
        f'    (Accelerator::{kind}, "{target}", "{extension}"),\n'
        for kind, target, extension in expected_tier23_table
    )
    + "];"
)
tier23_negative_controls = (
    tier23_control.replace(
        '    (Accelerator::Cuda, "cuda", "ll"),\n'
        '    (Accelerator::Dpa, "dpa", "c"),\n',
        '    (Accelerator::Dpa, "dpa", "c"),\n'
        '    (Accelerator::Cuda, "cuda", "ll"),\n',
    ),
    tier23_control.replace('    (Accelerator::P4, "p4", "p4"),\n', ""),
    tier23_control.replace(
        "];", '    (Accelerator::Other, "other", "other"),\n];'
    ),
)
if (
    not exact_tier23_table(tier23_control)
    or any(exact_tier23_table(control) for control in tier23_negative_controls)
    or not exact_tier23_table(tier23_source)
    or tier23_source.count("in ACCELERATOR_TARGETS") != 2
    or "TARGET_EXTENSIONS" in tier23_source
):
    raise SystemExit("Tier-2/3 target and extension identities changed")
tier1_heading = "### Reproduce every Tier 1 route"
readme_lines = readme.splitlines()
tier1_starts = [
    index for index, line in enumerate(readme_lines)
    if line == tier1_heading
]
if len(tier1_starts) != 1:
    raise SystemExit("README must have exactly one Tier-1 reproduction heading")
tier1_start = tier1_starts[0] + 1
tier1_end = next(
    (
        index for index in range(tier1_start, len(readme_lines))
        if re.fullmatch(r"#{1,3}\s+.*", readme_lines[index])
    ),
    len(readme_lines),
)
tier1_section = "\n".join(readme_lines[tier1_start:tier1_end]) + "\n"
tier1_fences = re.findall(
    r"^```bash[ \t]*\n(.*?)^```[ \t]*$",
    tier1_section,
    re.MULTILINE | re.DOTALL,
)
if len(tier1_fences) != 5:
    raise SystemExit("README Tier-1 section must have exactly five executable bash fences")
tier1_oracle_heredocs = (
    "\n".join((
        "cat > target/polyasm-tier1/harness.rs <<'POLYASM_TIER1_RS'",
        "extern crate polyasm_tier1;",
        "",
        "fn main() {",
        "    let mut memory = vec![0_u8; 65536];",
        '    println!("{}", polyasm_tier1::polyasm_fn_0(&mut memory));',
        "}",
        "POLYASM_TIER1_RS",
    )),
    "\n".join((
        '    cat > "target/polyasm-tier1/$POLYASM_BOARD.tb.v" <<POLYASM_TIER1_TB',
        "module testbench;",
        "  wire [31:0] result;",
        "  $POLYASM_RTL dut (.clk(1'b0), .reset_n(1'b1), .out_0(result));",
        "  initial begin",
        '    #1 \\$display("%0d", result);',
        "    \\$finish(0);",
        "  end",
        "endmodule",
        "POLYASM_TIER1_TB",
    )),
)
for label, heredoc_body in zip(("Rust harness", "Verilog testbench"), tier1_oracle_heredocs):
    if tier1_section.count(heredoc_body) != 1:
        raise SystemExit(f"README Tier-1 {label} heredoc is missing, duplicated, or changed")
for index, fence in enumerate(tier1_fences, 1):
    syntax = subprocess.run(
        ["bash", "-n"], input=fence, text=True, capture_output=True
    )
    if syntax.returncode != 0:
        raise SystemExit(
            f"README Tier-1 bash fence {index} is not executable: "
            f"{syntax.stderr.strip()}"
        )

tier1_shell_lines = []
heredoc_end = None
heredoc = re.compile(
    r"<<-?[ \t]*(?:'([^']+)'|\"([^\"]+)\"|([A-Za-z_][A-Za-z0-9_]*))"
)
for fence in tier1_fences:
    for line in fence.splitlines():
        if heredoc_end is not None:
            if line.strip() == heredoc_end:
                heredoc_end = None
            continue
        if line.lstrip().startswith("#"):
            continue
        tier1_shell_lines.append(line)
        marker = heredoc.search(line)
        if marker is not None:
            heredoc_end = next(group for group in marker.groups() if group)
    if heredoc_end is not None:
        raise SystemExit("README Tier-1 bash fence has an unclosed heredoc")
tier1_shell = re.sub(
    r"\\\n[ \t]*", " ", "\n".join(tier1_shell_lines)
)
tier1_commands = [
    " ".join(line.split()) for line in tier1_shell.splitlines() if line.strip()
]
tier1_required_commands = (
    r'^\./target/debug/polytime compile-c target/polyasm-tier1/tier1\.c --release -o target/polyasm-tier1/tier1\.poly$',
    r'^\./target/debug/polytime emit target/polyasm-tier1/tier1\.poly --target ebpf -o target/polyasm-tier1/tier1\.ebpf\.o$',
    r'^\./target/debug/polytime emit target/polyasm-tier1/tier1\.poly --target xdp -o target/polyasm-tier1/tier1\.xdp\.o$',
    r'^llvm-readelf --all target/polyasm-tier1/tier1\.ebpf\.o$',
    r'^llvm-objdump --disassemble target/polyasm-tier1/tier1\.xdp\.o$',
    r'^\./target/debug/polytime emit target/polyasm-tier1/tier1\.poly --target wasm -o target/polyasm-tier1/tier1\.wasm$',
    r'^\./target/debug/polytime emit target/polyasm-tier1/tier1\.poly --target rust -o target/polyasm-tier1/tier1\.generated\.rs$',
    r'^\./target/debug/polytime emit target/polyasm-tier1/tier1\.poly --target "verilog:\$POLYASM_BOARD" -o "target/polyasm-tier1/\$POLYASM_BOARD\.v"$',
    r'^\./target/debug/polytime validate target/polyasm-tier1/tier1\.poly$',
    r'^\./target/debug/polytime run target/polyasm-tier1/tier1\.poly --interpreter$',
    r'^wasm-tools validate target/polyasm-tier1/tier1\.wasm$',
    r'^rustc --crate-name polyasm_tier1 --crate-type rlib target/polyasm-tier1/tier1\.generated\.rs -o target/polyasm-tier1/libpolyasm_tier1\.rlib$',
    r'^rustc target/polyasm-tier1/harness\.rs --extern polyasm_tier1=target/polyasm-tier1/libpolyasm_tier1\.rlib -o target/polyasm-tier1/harness$',
    r'^\./target/polyasm-tier1/harness$',
    r'^for POLYASM_BOARD in xilinx-zynq-7000-100mhz xilinx-alveo-u250-250mhz intel-agilex-300mhz$',
    r'^iverilog -g2012 -s testbench -o "target/polyasm-tier1/\$POLYASM_BOARD\.vvp" "target/polyasm-tier1/\$POLYASM_BOARD\.v" "target/polyasm-tier1/\$POLYASM_BOARD\.tb\.v"$',
    r'^vvp "target/polyasm-tier1/\$POLYASM_BOARD\.vvp"$',
    r'^head -c 64 /dev/zero > target/polyasm-tier1/packet\.bin$',
    r'^sudo -n bpftool prog load target/polyasm-tier1/tier1\.ebpf\.o /sys/fs/bpf/polyasm_tier1_ebpf type socket$',
    r'^sudo -n bpftool prog load target/polyasm-tier1/tier1\.xdp\.o /sys/fs/bpf/polyasm_tier1_xdp type xdp$',
    r'^sudo -n bpftool prog run pinned /sys/fs/bpf/polyasm_tier1_ebpf data_in target/polyasm-tier1/packet\.bin repeat 1$',
    r'^sudo -n bpftool prog run pinned /sys/fs/bpf/polyasm_tier1_xdp data_in target/polyasm-tier1/packet\.bin repeat 1$',
    r'^sudo -n rm -f /sys/fs/bpf/polyasm_tier1_ebpf /sys/fs/bpf/polyasm_tier1_xdp$',
    r'^cargo test --locked -p polyasm-cli --no-default-features --features hosted,jit,pinned-memory --test tier1 -- --nocapture$',
)
tier1_scaffolding_commands = (
    "mkdir -p target/polyasm-tier1",
    "cat > target/polyasm-tier1/tier1.c <<'POLYASM_TIER1_C'",
    "cat > target/polyasm-tier1/harness.rs <<'POLYASM_TIER1_RS'",
    "do",
    "POLYASM_RTL=\"polyasm_$(printf '%s' \"$POLYASM_BOARD\" | tr - _)_tier1\"",
    'cat > "target/polyasm-tier1/$POLYASM_BOARD.tb.v" <<POLYASM_TIER1_TB',
    "done",
)
tier1_command_patterns = tier1_required_commands + tuple(
    rf"^{re.escape(command)}$" for command in tier1_scaffolding_commands
)
for pattern in tier1_command_patterns:
    if sum(re.fullmatch(pattern, command) is not None for command in tier1_commands) != 1:
        raise SystemExit(
            f"README Tier-1 executable command is missing or duplicated: {pattern}"
        )
for command in tier1_commands:
    if sum(re.fullmatch(pattern, command) is not None for pattern in tier1_command_patterns) != 1:
        raise SystemExit(f"README Tier-1 executable command is unexpected: {command}")
    sudo_invocations = re.finditer(
        r"(?:^|[\s;&|()])sudo(?:\s+(\S+))?", command
    )
    if any(invocation.group(1) != "-n" for invocation in sudo_invocations):
        raise SystemExit(
            f"README Tier-1 command may not invoke interactive sudo: {command}"
        )
forbidden_export_patterns = (
    "BPF_CONFORMANCE_*", "POLYASM_*", "VALIDATE_POLYASM_*",
    "VALIDATION_*", "INSTA_*", "IO_URING_*", "WASM_DIRECT_*",
    "WASMTIME_MEMORY_SIZE", "WATCHER_FS_DIR", "CARGO_*", "GIT_CONFIG_*",
    "GIT_DIR", "GIT_EXEC_PATH", "GIT_SSH*", "GIT_WORK_TREE", "BASH_ENV",
    "RUSTC*", "RUSTDOC*", "RUSTFLAGS", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN",
    "CC", "CFLAGS", "CPPFLAGS", "CXX", "CXXFLAGS", "CUDA_*", "CUDACXX",
    "AR", "LD", "LDFLAGS",
)
for line in justfile:
    exported = re.fullmatch(
        r"export\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=).*", line
    )
    if exported is not None and any(
        fnmatch.fnmatchcase(exported.group(1), pattern)
        for pattern in forbidden_export_patterns
    ):
        raise SystemExit(
            f"Justfile exports forbidden gate environment: {exported.group(1)}"
        )
    if re.search(r"(^|[;&|()]\s*)sudo\s+(?!-n(?:\s|$))", line):
        raise SystemExit(f"Justfile invokes interactive sudo: {line!r}")
capacity_declaration = "IO_URING_CAPACITY := env('IO_URING_CAPACITY', '128')"
if justfile.count(capacity_declaration) != 1:
    raise SystemExit("Justfile io-uring capacity must be one ordinary value")
for declaration in (
    "CUDA_HOME := env('CUDA_HOME', '/usr/local/cuda')",
    "CUDACXX := env('CUDACXX', CUDA_HOME / 'bin/nvcc')",
):
    if justfile.count(declaration) != 1:
        raise SystemExit("Justfile CUDA controls must be ordinary values")
cargo_headers = [
    index for index, line in enumerate(justfile)
    if line == "_cargo COMMAND *ARGS:"
]
expected_cargo_recipe = [
    "_cargo COMMAND *ARGS:",
    "    @# just _service_etcd",
    "    @# just _service_valkey",
    '    @CUDACXX="{{ CUDACXX }}" CUDA_HOME="{{ CUDA_HOME }}" IO_URING_CAPACITY="{{ IO_URING_CAPACITY }}" cargo {{ COMMAND }} {{ ARGS }}',
]
if (
    len(cargo_headers) != 1
    or justfile[cargo_headers[0]:cargo_headers[0] + 4]
    != expected_cargo_recipe
):
    raise SystemExit("Justfile must scope io-uring capacity to _cargo")
recipe_headers = [
    index for index, line in enumerate(justfile)
    if line == "validate-polyasm:"
]
if len(recipe_headers) != 1:
    raise SystemExit("Justfile must define exactly one validate-polyasm recipe")
recipe_body = []
for line in justfile[recipe_headers[0] + 1:]:
    if line and not line[0].isspace():
        break
    recipe_body.append(line)
while recipe_body and not recipe_body[-1]:
    recipe_body.pop()
if recipe_body != [
    "    @./hack/polyasm/validate.sh"
]:
    raise SystemExit(
        "Justfile validate-polyasm must contain only the argument-free gate"
    )
scalar_engine_gate = 'medians["polyasm"] ' + '>= medians["wasmtime"]'
scalar_pair_gate = 'or paired_delta_median ' + '<= 0'
thunderbird_gate = "if polyasm_median " + ">= wasmtime_median:"
if text.count(scalar_engine_gate) != 1 or text.count(scalar_pair_gate) != 1:
    raise SystemExit("scalar ePipe must contain exact engine and paired strict gates")
if text.count(thunderbird_gate) != 1:
    raise SystemExit("Thunderbird ePipe must contain one strict median gate")

group_start = text.find("\n    POLYASM_X_NO_GIT_ARGS=(\n")
if group_start < 0:
    raise SystemExit("cannot locate the vendored x invocation group")
group_end = text.find("\n)\n\nPOLYASM_STAGE1=", group_start)
if group_end < 0:
    raise SystemExit("cannot locate the end of the vendored x invocation group")
x_body = text[group_start:group_end]
x_invocations = re.findall(r'^\s*\./x\s+([^\n]+)', x_body, re.MULTILINE)
if len(x_invocations) != 3:
    raise SystemExit(f"expected exactly three x invocations, got {len(x_invocations)}")
if not x_invocations[-1].startswith("test tests/ui/polyasm"):
    raise SystemExit("the PolyASM UI suite must be the final x invocation")
source_argument = '--src "${REPOSITORY_ROOT}/3rd/contrib/rust"'
if x_body.count(source_argument) != len(x_invocations):
    raise SystemExit("every x invocation must declare the immutable Rust source root")
for bootstrap_argument in (
    "--set build.submodules=false",
    "--set build.locked-deps=true",
    "--set build.vendor=true",
    "--set rust.omit-git-hash=true",
):
    if x_body.count(bootstrap_argument) != 1:
        raise SystemExit(
            f"the vendored x invocation group must define {bootstrap_argument} once"
        )

for readme_name in sys.argv[3:]:
    readme = Path(readme_name).read_text(encoding="utf-8")
    interactive_sudo = [
        line for line in readme.splitlines()
        if line.lstrip().startswith("sudo ")
        and not line.lstrip().startswith("sudo -n ")
    ]
    if interactive_sudo:
        raise SystemExit(
            f"{readme_name} documents interactive sudo: {interactive_sudo!r}"
        )
    documented = re.search(
        r'```bash\nPOLYASM_HOST_TRIPLE=.*?\n(?P<body>cd 3rd/contrib/rust\n.*?)'
        r'\ncd \.\./\.\./\.\.\n```',
        readme,
        re.DOTALL,
    )
    if documented is None:
        raise SystemExit(f"cannot locate the stage1 procedure in {readme_name}")
    documented_body = documented.group("body")
    documented_x = re.findall(
        r'^\./x\s+([^\n]+)', documented_body, re.MULTILINE
    )
    if documented_x != [
        "build src/tools/cargo \\",
        "build \\",
        "test tests/ui/polyasm \\",
    ]:
        raise SystemExit(
            f"{readme_name} has an unsafe x invocation order: {documented_x}"
        )
    if documented_body.count("--force-rerun") != 1:
        raise SystemExit(
            f"{readme_name} must force the complete UI suite to rerun"
        )
    for argument in (
        '--src "$PWD"',
        "--set build.submodules=false",
        "--set build.locked-deps=true",
        "--set build.vendor=true",
        "--set rust.omit-git-hash=true",
    ):
        if documented_body.count(argument) != len(documented_x):
            raise SystemExit(
                f"{readme_name} must apply {argument} to all x invocations"
            )
    combined = documented_body.split("./x build \\\n", 1)[1].split(
        "./x test tests/ui/polyasm", 1
    )[0]
    for library in (
        "library/std",
        "library/proc_macro",
        "library/core",
        "library/alloc",
        "library/compiler-builtins",
    ):
        if combined.count(library) != 1:
            raise SystemExit(
                f"{readme_name} combined sysroot build omitted {library}"
            )
    if '--target "$POLYASM_HOST_TRIPLE,polyasm-unknown-unknown"' not in combined:
        raise SystemExit(f"{readme_name} combined build must use both targets")
    if "stage1-tools-bin/cargo" in documented_body:
        raise SystemExit(
            f"{readme_name} must use compiler-owned Cargo installation"
        )
PY

###########################################################
#   Hosted CLI and eDMA/ePipe engine parity               #
###########################################################

cargo build "${POLYASM_CLI_CARGO_ARGS[@]}" \
    --bin polytime

POLYTIME_BUILD='./target/debug/polytime'
POLYTIME="${TEMPORARY_DIRECTORY}/polytime"
if [ -L "${POLYTIME_BUILD}" ] || [ ! -f "${POLYTIME_BUILD}" ] || \
    [ ! -x "${POLYTIME_BUILD}" ]; then
    echo 'Error: Cargo polytime is not a regular executable.' >&2
    exit 1
fi
cp -- "${POLYTIME_BUILD}" "${POLYTIME}"
if [ -L "${POLYTIME}" ] || [ ! -f "${POLYTIME}" ] || \
    [ ! -x "${POLYTIME}" ] || ! cmp -- "${POLYTIME_BUILD}" "${POLYTIME}"; then
    echo 'Error: the private polytime snapshot differs from the Cargo binary.' >&2
    exit 1
fi
POLYTIME_HEADER="${TEMPORARY_DIRECTORY}/polytime.x86_64.elf-header"
llvm-readelf --file-header "${POLYTIME}" >"${POLYTIME_HEADER}"
require_text "${POLYTIME_HEADER}" \
    'Machine:[[:space:]]+Advanced Micro Devices X86-64$' \
    'native polytime has the wrong ELF machine'
HELLO_MODULE="${TEMPORARY_DIRECTORY}/hello.poly"
"${POLYTIME}" hello -o "${HELLO_MODULE}"
if [ -L "${HELLO_MODULE}" ] || [ ! -s "${HELLO_MODULE}" ]; then
    echo 'Error: the shared 3-ISA .poly is not a nonempty regular file.' >&2
    exit 1
fi
HELLO_MODULE_SNAPSHOT="${TEMPORARY_DIRECTORY}/hello.snapshot.poly"
cp -- "${HELLO_MODULE}" "${HELLO_MODULE_SNAPSHOT}"
for ENGINE in ebpf interpreter wasm; do
    HELLO_OUTPUT="$("${POLYTIME}" run "${HELLO_MODULE}" --engine "${ENGINE}")"
    if [ "${HELLO_OUTPUT}" != 'Hello, PolyASM!' ]; then
        echo "Error: ${ENGINE} did not execute the same eDMA/ePipe Hello module." >&2
        exit 1
    fi
done
POLYASM_NATIVE_MATRIX_REPORT="${TEMPORARY_DIRECTORY}/cross-isa-x86_64.json"
python3 "${POLYASM_CROSS_MATRIX}" run \
    --artifact "${HELLO_MODULE}" \
    --environment native \
    --isa x86_64 \
    --report "${POLYASM_NATIVE_MATRIX_REPORT}" \
    --runner "${POLYTIME}"
POLYASM_CROSS_MATRIX_REPORTS=("${POLYASM_NATIVE_MATRIX_REPORT}")
for INDEX in "${!POLYASM_CROSS_TARGETS[@]}"; do
    POLYASM_CROSS_TARGET="${POLYASM_CROSS_TARGETS[${INDEX}]}"
    POLYASM_CROSS_BINARY="${POLYASM_CROSS_TARGET_DIRECTORY}/${POLYASM_CROSS_TARGET}/debug/polytime"
    POLYASM_CROSS_QEMU="$(realpath "$(command -v "${POLYASM_CROSS_QEMUS[${INDEX}]}")")"
    POLYASM_CROSS_MATRIX_REPORT="${TEMPORARY_DIRECTORY}/cross-isa-${POLYASM_CROSS_ISAS[${INDEX}]}.json"
    python3 "${POLYASM_CROSS_MATRIX}" run \
        --artifact "${HELLO_MODULE}" \
        --environment qemu-user \
        --isa "${POLYASM_CROSS_ISAS[${INDEX}]}" \
        --qemu "${POLYASM_CROSS_QEMU}" \
        --report "${POLYASM_CROSS_MATRIX_REPORT}" \
        --runner "${POLYASM_CROSS_BINARY}" \
        --sysroot "${POLYASM_CROSS_SYSROOTS[${INDEX}]}"
    POLYASM_CROSS_MATRIX_REPORTS+=("${POLYASM_CROSS_MATRIX_REPORT}")
    cmp -- "${HELLO_MODULE_SNAPSHOT}" "${HELLO_MODULE}"
done
POLYASM_CROSS_MATRIX_VERIFY_ARGS=()
for POLYASM_CROSS_MATRIX_REPORT in "${POLYASM_CROSS_MATRIX_REPORTS[@]}"; do
    POLYASM_CROSS_MATRIX_VERIFY_ARGS+=(--report "${POLYASM_CROSS_MATRIX_REPORT}")
done
python3 "${POLYASM_CROSS_MATRIX}" verify \
    --artifact "${HELLO_MODULE}" \
    --negative-controls \
    "${POLYASM_CROSS_MATRIX_VERIFY_ARGS[@]}"
remove_validation_directory "${POLYASM_CROSS_TARGET_DIRECTORY}"

###########################################################
#   Built-in Rust target and one mixed Cargo module       #
###########################################################

RUST_BOOTSTRAP_TEST_TARGET="${TEMPORARY_DIRECTORY}/rust-bootstrap-tests-target"
RUST_BOOTSTRAP_TEST_RUSTC="$(command -v rustc)"
RUST_BOOTSTRAP_TEST_CARGO="$(command -v cargo)"
(
    cd 3rd/contrib/rust
    export CARGO_TARGET_DIR="${RUST_BOOTSTRAP_TEST_TARGET}"
    export INSTA_FORCE_PASS=0
    export INSTA_UPDATE=no
    export RUSTC="${RUST_BOOTSTRAP_TEST_RUSTC}"
    export CARGO="${RUST_BOOTSTRAP_TEST_CARGO}"
    unset INSTA_FORCE_UPDATE INSTA_FORCE_UPDATE_SNAPSHOTS INSTA_WORKSPACE_ROOT
    cargo test --locked \
        --package build_helper \
        --lib
    cargo test --locked \
        --manifest-path src/bootstrap/Cargo.toml \
        --lib
)
PENDING_BOOTSTRAP_SNAPSHOT="$(find 3rd/contrib/rust/src/bootstrap -type f \
    \( -name '*.pending-snap' -o -name '*.snap.new' -o -name '*.snap.new.new' \) \
    -print -quit)"
if [ -n "${PENDING_BOOTSTRAP_SNAPSHOT}" ]; then
    echo "Error: bootstrap snapshot residue remains: ${PENDING_BOOTSTRAP_SNAPSHOT}" >&2
    exit 1
fi
remove_validation_directory "${RUST_BOOTSTRAP_TEST_TARGET}"

POLYASM_HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
(
    cd 3rd/contrib/rust
    POLYASM_X_NO_GIT_ARGS=(
        --set build.submodules=false
        --set build.locked-deps=true
        --set build.vendor=true
        --set rust.omit-git-hash=true
    )
    # Build Cargo before the final target-producing invocation. Upstream x may
    # replace stage1 between invocations, so no x command is allowed after the
    # PolyASM UI suite reconstructs and tests the final sysroot.
    ./x build src/tools/cargo \
        --src "${REPOSITORY_ROOT}/3rd/contrib/rust" \
        --stage 1 \
        --target "${POLYASM_HOST_TRIPLE}" \
        --set 'rust.codegen-backends=["cranelift"]' \
        --set "target.${POLYASM_HOST_TRIPLE}.codegen-backends=[\"cranelift\"]" \
        --set rust.lld=false \
        --set rust.llvm-tools=false \
        --set rust.llvm-bitcode-linker=false \
        --set llvm.download-ci-llvm=false \
        "${POLYASM_X_NO_GIT_ARGS[@]}"
    ./x build \
        library/std \
        library/proc_macro \
        library/core \
        library/alloc \
        library/compiler-builtins \
        --src "${REPOSITORY_ROOT}/3rd/contrib/rust" \
        --stage 1 \
        --target "${POLYASM_HOST_TRIPLE},polyasm-unknown-unknown" \
        --set 'rust.codegen-backends=["cranelift"]' \
        --set "target.${POLYASM_HOST_TRIPLE}.codegen-backends=[\"cranelift\"]" \
        --set target.polyasm-unknown-unknown.optimized-compiler-builtins=false \
        --set rust.lld=false \
        --set rust.llvm-tools=false \
        --set rust.llvm-bitcode-linker=false \
        --set llvm.download-ci-llvm=false \
        "${POLYASM_X_NO_GIT_ARGS[@]}"
    ./x test tests/ui/polyasm \
        --force-rerun \
        --src "${REPOSITORY_ROOT}/3rd/contrib/rust" \
        --stage 1 \
        --target polyasm-unknown-unknown \
        --set 'rust.codegen-backends=["cranelift"]' \
        --set "target.${POLYASM_HOST_TRIPLE}.codegen-backends=[\"cranelift\"]" \
        --set target.polyasm-unknown-unknown.optimized-compiler-builtins=false \
        --set rust.lld=false \
        --set rust.llvm-tools=false \
        --set rust.llvm-bitcode-linker=false \
        --set llvm.download-ci-llvm=false \
        "${POLYASM_X_NO_GIT_ARGS[@]}"
)

POLYASM_STAGE1="${REPOSITORY_ROOT}/3rd/contrib/rust/build/${POLYASM_HOST_TRIPLE}/stage1"
if [ ! -x "${POLYASM_STAGE1}/bin/rustc" ]; then
    echo "Error: vendored stage1 rustc is missing: ${POLYASM_STAGE1}/bin/rustc" >&2
    exit 1
fi
if [ ! -f "${POLYASM_STAGE1}/bin/cargo" ] || \
   [ -L "${POLYASM_STAGE1}/bin/cargo" ] || \
   [ ! -x "${POLYASM_STAGE1}/bin/cargo" ]; then
    echo "Error: vendored stage1 cargo is missing: ${POLYASM_STAGE1}/bin/cargo" >&2
    exit 1
fi
if ! "${POLYASM_STAGE1}/bin/rustc" --print target-list | \
    rg -q '^polyasm-unknown-unknown$'; then
    echo 'Error: vendored rustc does not expose the built-in PolyASM target.' >&2
    exit 1
fi
mapfile -t POLYASM_HOST_STD < <(find \
    "${POLYASM_STAGE1}/lib/rustlib/${POLYASM_HOST_TRIPLE}/lib" \
    -maxdepth 1 -type f -name 'libstd-*.rlib' -print)
mapfile -t POLYASM_HOST_PROC_MACRO < <(find \
    "${POLYASM_STAGE1}/lib/rustlib/${POLYASM_HOST_TRIPLE}/lib" \
    -maxdepth 1 -type f -name 'libproc_macro-*.rlib' -print)
mapfile -t POLYASM_TARGET_CORE < <(find \
    "${POLYASM_STAGE1}/lib/rustlib/polyasm-unknown-unknown/lib" \
    -maxdepth 1 -type f -name 'libcore-*.rlib' -print)
mapfile -t POLYASM_TARGET_ALLOC < <(find \
    "${POLYASM_STAGE1}/lib/rustlib/polyasm-unknown-unknown/lib" \
    -maxdepth 1 -type f -name 'liballoc-*.rlib' -print)
mapfile -t POLYASM_TARGET_COMPILER_BUILTINS < <(find \
    "${POLYASM_STAGE1}/lib/rustlib/polyasm-unknown-unknown/lib" \
    -maxdepth 1 -type f -name 'libcompiler_builtins-*.rlib' -print)
mapfile -t POLYASM_TARGET_STD < <(find \
    "${POLYASM_STAGE1}/lib/rustlib/polyasm-unknown-unknown/lib" \
    -maxdepth 1 -type f -name 'libstd-*.rlib' -print)
mapfile -t POLYASM_TARGET_PROC_MACRO < <(find \
    "${POLYASM_STAGE1}/lib/rustlib/polyasm-unknown-unknown/lib" \
    -maxdepth 1 -type f -name 'libproc_macro-*.rlib' -print)
if [ "${#POLYASM_HOST_STD[@]}" -eq 0 ] || \
    [ "${#POLYASM_HOST_PROC_MACRO[@]}" -eq 0 ] || \
    [ "${#POLYASM_TARGET_CORE[@]}" -eq 0 ] || \
    [ "${#POLYASM_TARGET_ALLOC[@]}" -eq 0 ] || \
    [ "${#POLYASM_TARGET_COMPILER_BUILTINS[@]}" -eq 0 ]; then
    echo 'Error: stage1 must retain host std/proc_macro and PolyASM core/alloc/compiler_builtins.' >&2
    exit 1
fi
if [ "${#POLYASM_TARGET_STD[@]}" -ne 0 ] || \
    [ "${#POLYASM_TARGET_PROC_MACRO[@]}" -ne 0 ]; then
    echo 'Error: the no_std PolyASM sysroot must not contain target std or proc_macro.' >&2
    exit 1
fi
for LINK_ATTEMPT in 1 2; do
    rustup toolchain link polyasm-stage1 "${POLYASM_STAGE1}"
    LINKED_POLYASM_SYSROOT="$(rustc +polyasm-stage1 --print sysroot)"
    if [ "$(realpath "${LINKED_POLYASM_SYSROOT}")" != \
        "$(realpath "${POLYASM_STAGE1}")" ]; then
        echo "Error: PolyASM toolchain link attempt ${LINK_ATTEMPT} selected the wrong sysroot." >&2
        exit 1
    fi
done
POLYASM_TARGET_CFG="$(rustc +polyasm-stage1 \
    --target polyasm-unknown-unknown --print cfg)"
if ! rg -q '^getrandom_backend="custom"$' <<<"${POLYASM_TARGET_CFG}"; then
    echo 'Error: PolyASM target must provide the implicit custom getrandom cfg.' >&2
    exit 1
fi
if rg -q '^target_endian=' <<<"${POLYASM_TARGET_CFG}"; then
    echo 'Error: endian-unspecified PolyASM target must not expose target_endian.' >&2
    exit 1
fi
rustc +polyasm-stage1 -Vv
cargo +polyasm-stage1 -V

# The protected guest enables the allocation-only parser on the actual custom
# target. This exact-target resolver check must use stage1: the host rustc does
# not know the compiler-owned `polyasm-unknown-unknown` target.
DEMO_EPIPE_GUEST_DEPENDENCIES="${TEMPORARY_DIRECTORY}/demo-epipe-guest-dependencies"
cargo +polyasm-stage1 tree --locked \
    --edges normal \
    --prefix none \
    --target polyasm-unknown-unknown \
    -p demo-epipe-guest \
    --no-default-features \
    >"${DEMO_EPIPE_GUEST_DEPENDENCIES}"
# The generator itself is a build dependency and must never reach a normal
# edge. Its official runtime's `lexer` feature, which this file requires above,
# names `regex-automata`, and `wasm-direct-core`'s ePipe element model
# deserializes every argument with Serde, so no build of the protected
# `crates/wasm-direct-core` path can keep those two out of this closure.
if rg -i '^lalrpop[[:space:]]' "${DEMO_EPIPE_GUEST_DEPENDENCIES}"; then
    echo 'Error: the protected ePipe guest links a parser generator.' >&2
    exit 1
fi
python3 - "${DEMO_EPIPE_GUEST_DEPENDENCIES}" <<'PY'
from pathlib import Path
import re
import sys


dependencies = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
official_runtime = [
    line
    for line in dependencies
    if re.fullmatch(r"lalrpop-util v0\.23\.1(?: \(\*\))?", line)
]
if len(official_runtime) != 1:
    raise SystemExit(
        "protected ePipe guest must link exactly one featureless "
        "lalrpop-util v0.23.1 runtime"
    )
PY

ACTUAL_TARGET_DIRECTORY="${TEMPORARY_DIRECTORY}/actual-target"
ACTIVE_TOOLCHAIN="$(rustup show active-toolchain)"
if [[ "${ACTIVE_TOOLCHAIN}" == *"(directory override for '"*"')" ]]; then
    ACTIVE_OVERRIDE_PATH="${ACTIVE_TOOLCHAIN#*directory override for \'}"
    ACTIVE_OVERRIDE_PATH="${ACTIVE_OVERRIDE_PATH%\')}"
    if [ "$(realpath "${ACTIVE_OVERRIDE_PATH}")" = "${REPOSITORY_ROOT}" ]; then
        ORIGINAL_RUSTUP_OVERRIDE="${ACTIVE_TOOLCHAIN%% *}"
    fi
fi
rustup override set \
    --path "${REPOSITORY_ROOT}" \
    polyasm-stage1 >/dev/null
RUSTUP_OVERRIDE_CHANGED=true
if [ "$(realpath "$(rustc --print sysroot)")" != \
    "$(realpath "${POLYASM_STAGE1}")" ]; then
    echo 'Error: the standard directory toolchain did not select PolyASM stage1.' >&2
    exit 1
fi
cargo build --locked \
    --package polyasm-cargo-example \
    --no-default-features \
    --target polyasm-unknown-unknown \
    --target-dir "${ACTUAL_TARGET_DIRECTORY}"
if [ -n "${ORIGINAL_RUSTUP_OVERRIDE}" ]; then
    rustup override set \
        --path "${REPOSITORY_ROOT}" \
        "${ORIGINAL_RUSTUP_OVERRIDE}" >/dev/null
else
    rustup override unset --path "${REPOSITORY_ROOT}" >/dev/null
fi
if [ "$(rustup show active-toolchain)" != "${ACTIVE_TOOLCHAIN}" ]; then
    echo 'Error: validation failed to restore the original Rustup override.' >&2
    exit 1
fi
RUSTUP_OVERRIDE_CHANGED=false
ACTUAL_PROFILE_DIRECTORY="${ACTUAL_TARGET_DIRECTORY}/polyasm-unknown-unknown/debug"
ACTUAL_MODULE="${ACTUAL_PROFILE_DIRECTORY}/polyasm_cargo_example.poly"
ACTUAL_DEPENDENCY_MODULE="${ACTUAL_PROFILE_DIRECTORY}/deps/polyasm_cargo_example.poly"
for REQUIRED_MODULE in "${ACTUAL_MODULE}" "${ACTUAL_DEPENDENCY_MODULE}"; do
    if [ -L "${REQUIRED_MODULE}" ] || \
        [ ! -f "${REQUIRED_MODULE}" ] || \
        [ ! -s "${REQUIRED_MODULE}" ]; then
        echo "Error: required Cargo .poly module is not a nonempty regular file: ${REQUIRED_MODULE}" >&2
        exit 1
    fi
done
mapfile -t ACTUAL_DEPENDENCY_MODULES < <(find \
    "${ACTUAL_PROFILE_DIRECTORY}/deps" \
    -maxdepth 1 -type f -name 'polyasm_cargo_example*.poly' -print)
if [ "${#ACTUAL_DEPENDENCY_MODULES[@]}" -ne 1 ] || \
    [ "${ACTUAL_DEPENDENCY_MODULES[0]}" != "${ACTUAL_DEPENDENCY_MODULE}" ]; then
    echo "Error: Cargo did not publish exactly one unhashed dependency .poly module." >&2
    exit 1
fi
cmp "${ACTUAL_MODULE}" "${ACTUAL_DEPENDENCY_MODULE}"
MIXED_ARTIFACT_SNAPSHOT="${TEMPORARY_DIRECTORY}/mixed-artifact.poly"
cp -- "${ACTUAL_MODULE}" "${MIXED_ARTIFACT_SNAPSHOT}"
"${POLYTIME}" validate "${MIXED_ARTIFACT_SNAPSHOT}"
ACTUAL_DISASSEMBLY="${TEMPORARY_DIRECTORY}/actual-target.disassembly"
ACTUAL_DEBUG_INSPECTION="${TEMPORARY_DIRECTORY}/actual-target.debug-inspection"
"${POLYTIME}" disassemble "${MIXED_ARTIFACT_SNAPSHOT}" >"${ACTUAL_DISASSEMBLY}"
"${POLYTIME}" inspect "${MIXED_ARTIFACT_SNAPSHOT}" >"${ACTUAL_DEBUG_INSPECTION}"
require_text "${ACTUAL_DISASSEMBLY}" \
    '^poly\.module memory=[1-9][0-9]* entry=[0-9]+ functions=[1-9][0-9]* sources=[1-9][0-9]*$' \
    'the real Cargo module disassembly lacks its nonempty module header'
require_text "${ACTUAL_DISASSEMBLY}" \
    '^  \.loc source=[0-9]+ line=[1-9][0-9]* column=[1-9][0-9]*$' \
    'the real Cargo module disassembly lacks source-located instructions'
require_text "${ACTUAL_DEBUG_INSPECTION}" \
    '^functions: [1-9][0-9]*$' \
    'the real Cargo module debugger inspection contains no functions'
require_text "${ACTUAL_DEBUG_INSPECTION}" \
    '^sources: [1-9][0-9]*$' \
    'the real Cargo module debugger inspection contains no debug sources'
echo 'PolyASM disassembler output:'
sed -n '1,80p' "${ACTUAL_DISASSEMBLY}"
echo 'PolyASM debugger inspection output:'
sed -n '1,80p' "${ACTUAL_DEBUG_INSPECTION}"
ACTUAL_PLACEMENT="$("${POLYTIME}" run "${MIXED_ARTIFACT_SNAPSHOT}" --show-placement)"
cmp "${MIXED_ARTIFACT_SNAPSHOT}" "${ACTUAL_MODULE}"
MIXED_PLACEMENT_REPORT="${TEMPORARY_DIRECTORY}/mixed-placement.txt"
printf '%s\n' "${ACTUAL_PLACEMENT}" >"${MIXED_PLACEMENT_REPORT}"
python3 - \
    "${MIXED_PLACEMENT_REPORT}" \
    "${MIXED_ARTIFACT_SNAPSHOT}" \
    "${ACTUAL_DISASSEMBLY}" <<'PY'
from pathlib import Path
import re
import sys


report = Path(sys.argv[1]).read_text(encoding="utf-8")
artifact_bytes = Path(sys.argv[2]).read_bytes()
disassembly = Path(sys.argv[3]).read_text(encoding="utf-8")
lines = report.splitlines()


def module_digest(data):
    mask = (1 << 64) - 1
    lanes = [
        0xcbf29ce484222325,
        0x84222325cbf29ce4,
        0x9e3779b97f4a7c15,
        0x517cc1b727220a95,
    ]
    for index, byte in enumerate(data):
        for lane, value in enumerate(lanes):
            value ^= byte | (((index + lane) << 8) & mask)
            value = (value * (0x00000100000001b3 + (lane << 1))) & mask
            lanes[lane] = value ^ ((value >> (17 + lane)) | (value << (47 - lane))) & mask
    for lane, value in enumerate(lanes):
        amount = 11 + lane
        lanes[lane] = value ^ ((len(data) << amount) | (len(data) >> (64 - amount))) & mask
    return "".join(f"{value:016x}" for value in lanes)


loaded_artifact = module_digest(artifact_bytes)
artifact_function_rows = re.findall(
    r"^fn ([0-9]+) ([^ ]+)\(", disassembly, re.MULTILINE
)
artifact_functions = dict(artifact_function_rows)
function_count = re.findall(
    r"^poly\.module .* functions=([0-9]+) ", disassembly, re.MULTILINE
)
memory_pages = re.findall(
    r"^poly\.module memory=([0-9]+) ", disassembly, re.MULTILINE
)
if (
    len(function_count) != 1
    or len(memory_pages) != 1
    or not memory_pages[0].isdecimal()
    or str(int(memory_pages[0])) != memory_pages[0]
    or int(memory_pages[0]) == 0
    or int(memory_pages[0]) > (1 << 32) - 1
    or len(artifact_function_rows) != int(function_count[0])
    or len(artifact_functions) != len(artifact_function_rows)
    or set(map(int, artifact_functions)) != set(range(int(function_count[0])))
):
    raise SystemExit("mixed disassembly lacks one canonical artifact function map")
module_memory_bytes = int(memory_pages[0]) * 65_536
artifact_opcodes = {function: [] for function in artifact_functions}
current_function = None
for disassembly_line in disassembly.splitlines():
    function_header = re.match(r"^fn ([0-9]+) ", disassembly_line)
    if function_header is not None:
        current_function = function_header.group(1)
        continue
    if disassembly_line == "}":
        current_function = None
        continue
    opcode = re.match(r"^  [0-9]+: ([A-Za-z][A-Za-z0-9]*)", disassembly_line)
    if current_function is not None and opcode is not None:
        artifact_opcodes[current_function].append(opcode.group(1))
if set(artifact_opcodes) != set(artifact_functions) or any(
    not opcodes for opcodes in artifact_opcodes.values()
):
    raise SystemExit("mixed disassembly lacks function effect authority")


def rollback_policy(function):
    opcodes = artifact_opcodes.get(function)
    if opcodes is None:
        raise SystemExit(f"mixed rollback row names no artifact function: {function}")
    writes_guest_memory = any(
        opcode.startswith("Atomic")
        or opcode in {"MemoryGrow", "StoreLittle", "StoreBig"}
        for opcode in opcodes
    )
    if not writes_guest_memory:
        return False
    blocks = prepared_blocks_by_function.get(function, set())
    if len(blocks) != 1:
        raise SystemExit(
            "mixed rollback effect cannot be assigned to one prepared region: "
            f"function={function} blocks={sorted(blocks)!r}"
        )
    return not any(opcode in {"Call", "Syscall"} for opcode in opcodes)


def artifact_function(label, record):
    if artifact_functions.get(record.get("function")) != record.get("name"):
        raise SystemExit(
            f"mixed {label} row names another artifact function: {record}"
        )


def artifact_function_index(record):
    if record.get("function") not in artifact_functions:
        raise SystemExit(
            f"mixed candidate names no artifact function: {record}"
        )


execution_field_schemas = {
    "placement:": (
        "equation", "version", "proof", "optimal", "objective-scope",
        "demand", "roots", "initial-states", "available-states",
        "initial-evaluations", "available-evaluations",
        "activation-setup-ns", "activation-variable-ns", "activation-ns",
        "region-ns", "objective-ns", "fingerprint", "queries",
        "input-bytes-per-query", "output-bytes-per-query",
    ),
    "candidate:": (
        "function", "block", "available", "reason", "target", "lane",
        "device", "runtime-fingerprint", "generation", "transport",
        "configured-total-ns", "activation-setup-ns",
        "activation-variable-ns-per-query", "region-setup-ns",
        "variable-ns-per-visit", "regional-accounting",
        "abi-bytes-per-visit", "activation-execution",
        "guest-path-boundary", "reference-only", "region-artifact",
        "region-host", "region-function", "region-block", "region-queries",
        "region-input-bytes-per-query", "region-output-bytes-per-query",
        "region-telemetry-available",
    ),
    "stats:": (
        "regions", "control_dispatches", "function_dispatches",
        "offload_attempts", "offloaded_regions", "fallback_regions",
        "rollback_snapshots", "rollback_snapshot_bytes",
    ),
    "prepared:": (
        "invocation", "epoch", "sequence", "function", "name", "block",
        "visits", "ready", "target", "activation-target", "lane", "scope",
        "device", "activation-device", "runtime-fingerprint", "generation",
        "transport",
    ),
    "executed:": (
        "invocation", "epoch", "sequence", "function", "name", "block",
        "completed", "fallback-engine", "target", "activation-target", "lane",
        "scope", "device", "activation-device", "runtime-fingerprint",
        "generation", "transport", "cycles",
    ),
    "routed:": (
        "invocation", "epoch", "sequence", "function", "name", "block",
        "prepared", "offload-attempted", "offload-completed",
        "fallback-completed", "fallback-engine", "route", "outcome", "target",
        "activation-target", "lane", "scope", "device", "activation-device",
        "runtime-fingerprint", "generation", "transport",
    ),
}


def fields(line):
    parsed = {}
    for part in line.split()[1:]:
        if part.count("=") != 1:
            raise SystemExit(f"mixed report has a noncanonical field: {line}")
        key, value = part.split("=", 1)
        if not key or not value:
            raise SystemExit(f"mixed report has an empty field: {line}")
        if key in parsed:
            raise SystemExit(f"mixed report repeats field {key}: {line}")
        parsed[key] = value
    expected = execution_field_schemas.get(line.split(maxsplit=1)[0])
    if expected is not None and tuple(parsed) != expected:
        raise SystemExit(f"mixed execution row has a noncanonical schema: {line}")
    return parsed


def canonical_block(label, record):
    text = record.get("block")
    if (
        text is None
        or not text.isdecimal()
        or str(int(text)) != text
        or int(text) > (1 << 32) - 1
    ):
        raise SystemExit(
            f"mixed {label} block is not a canonical u32: {record}"
        )
    return int(text)


def canonical_visits(record):
    text = record.get("visits")
    if (
        text is None
        or not text.isdecimal()
        or str(int(text)) != text
        or int(text) > (1 << 128) - 1
    ):
        raise SystemExit(
            f"mixed preparation visits is not a canonical u128: {record}"
        )
    return int(text)


def canonical_cycles(record):
    text = record.get("cycles")
    if text == "None":
        cycles = None
    else:
        wrapped = re.fullmatch(r"Some\(([0-9]+)\)", text or "")
        if wrapped is None:
            raise SystemExit(
                f"mixed execution cycles are not canonical: {record}"
            )
        value = wrapped.group(1)
        if (
            str(int(value)) != value
            or int(value) == 0
            or int(value) > (1 << 64) - 1
        ):
            raise SystemExit(
                f"mixed execution cycles are not a positive canonical u64: {record}"
            )
        cycles = int(value)
    if record.get("lane") == "VerilogEmulator" and cycles is None:
        raise SystemExit(
            f"mixed Verilog execution lacks measured cycles: {record}"
        )
    return cycles


def canonical_uint(text, bits, label, nonzero=False):
    if (
        text is None
        or not text.isdecimal()
        or str(int(text)) != text
        or int(text) > (1 << bits) - 1
        or (nonzero and int(text) == 0)
    ):
        raise SystemExit(f"mixed {label} is not a canonical u{bits}: {text!r}")
    return int(text)


def canonical_digest(text, label):
    if re.fullmatch(r"[0-9a-f]{64}", text or "") is None:
        raise SystemExit(f"mixed {label} is not a canonical digest: {text!r}")
    return text


def canonical_hex_text(text, label):
    if re.fullmatch(r"(?:[0-9a-f]{2})+", text or "") is None:
        raise SystemExit(f"mixed {label} is not canonical UTF-8 hex: {text!r}")
    try:
        decoded = bytes.fromhex(text).decode("utf-8", errors="strict")
    except (UnicodeDecodeError, ValueError):
        raise SystemExit(
            f"mixed {label} is not canonical UTF-8 hex: {text!r}"
        ) from None
    if decoded.encode().hex() != text:
        raise SystemExit(f"mixed {label} is not canonical UTF-8 hex: {text!r}")
    return decoded


def canonical_demand(text):
    parts = (text or "").split(":")
    if parts[0] == "bootstrap" and len(parts) == 6:
        canonical_digest(parts[1], "bootstrap geometry digest")
        canonical_digest(parts[2], "bootstrap module digest")
        for index, label in enumerate(("queries", "input bytes", "output bytes"), 3):
            canonical_uint(parts[index], 64, f"bootstrap {label}")
    elif parts[0] == "conservative" and len(parts) == 4:
        canonical_hex_text(parts[1], "conservative derivation")
        canonical_digest(parts[2], "conservative root digest")
        canonical_uint(parts[3], 32, "conservative version", nonzero=True)
    elif parts[0] == "measured" and len(parts) == 6:
        for index, label in enumerate(
            ("counter", "geometry", "module", "root"), 1
        ):
            canonical_digest(parts[index], f"measured {label} digest")
        canonical_uint(parts[5], 64, "measured plan epoch")
    else:
        raise SystemExit(f"mixed demand has a noncanonical encoding: {text!r}")
    return parts


def canonical_roots(text):
    if text == "none":
        return []
    roots = []
    for encoded in (text or "").split(","):
        parts = encoded.split(":")
        if len(parts) < 3:
            raise SystemExit(f"mixed root is truncated: {encoded!r}")
        function = canonical_uint(parts[0], 32, "root function")
        invocations = canonical_uint(
            parts[1], 64, "root invocations", nonzero=True
        )
        if parts[2] == "entry" and len(parts) == 3:
            if invocations != 1:
                raise SystemExit("mixed entry root is not invoked exactly once")
        elif parts[2] == "measured" and len(parts) == 3:
            pass
        elif parts[2] == "upper" and len(parts) == 9:
            canonical_hex_text(parts[3], "root equation")
            canonical_uint(
                parts[4], 32, "root equation version", nonzero=True
            )
            canonical_uint(parts[5], 64, "root workload input bytes")
            input_units = canonical_uint(parts[6], 64, "root input units")
            calls_per_unit = canonical_uint(parts[7], 64, "root calls per unit")
            fixed_calls = canonical_uint(parts[8], 64, "root fixed calls")
            expected = fixed_calls + input_units * calls_per_unit
            if expected > (1 << 64) - 1 or expected != invocations:
                raise SystemExit("mixed upper root does not satisfy its equation")
        else:
            raise SystemExit(f"mixed root has a noncanonical encoding: {encoded!r}")
        roots.append((function, invocations, parts[2]))
    if len({function for function, _, _ in roots}) != len(roots):
        raise SystemExit("mixed roots repeat a function")
    return roots


for valid in ("0", "4294967295"):
    if canonical_block("control", {"block": valid}) != int(valid):
        raise SystemExit("mixed block canonical-u32 positive control failed")
for forged in ("00", "+1", "-1", "4294967296"):
    try:
        canonical_block("control", {"block": forged})
    except SystemExit:
        pass
    else:
        raise SystemExit(
            f"mixed block canonical-u32 negative control accepted {forged!r}"
        )

for valid in ("0", str((1 << 128) - 1)):
    if canonical_visits({"visits": valid}) != int(valid):
        raise SystemExit("mixed visits canonical-u128 positive control failed")
for forged in ("00", "+1", "-1", str(1 << 128)):
    try:
        canonical_visits({"visits": forged})
    except SystemExit:
        pass
    else:
        raise SystemExit(
            f"mixed visits canonical-u128 negative control accepted {forged!r}"
        )

if canonical_cycles({"cycles": "None", "lane": "EbpfUser"}) is not None or (
    canonical_cycles(
        {"cycles": "Some(1)", "lane": "VerilogEmulator"}
    )
    != 1
):
    raise SystemExit("mixed execution-cycle positive control failed")
for forged_cycles, forged_lane in (
    ("None", "VerilogEmulator"),
    ("Some(0)", "EbpfUser"),
    ("Some(01)", "EbpfUser"),
    (f"Some({1 << 64})", "EbpfUser"),
    ("1", "EbpfUser"),
):
    try:
        canonical_cycles({"cycles": forged_cycles, "lane": forged_lane})
    except SystemExit:
        pass
    else:
        raise SystemExit(
            "mixed execution-cycle negative control accepted "
            f"{forged_lane}/{forged_cycles}"
        )

zero_digest = "0" * 64
if canonical_demand(
    "conservative:726f6f7465642d6366672d6e61747572616c2d6c6f6f702d706174682d626f756e64:"
    + zero_digest
    + ":3"
)[0] != "conservative" or canonical_roots(
    "34:1:entry,7:9:upper:696e7075742d626f756e64:1:64:4:2:1"
) != [(34, 1, "entry"), (7, 9, "upper")]:
    raise SystemExit("mixed demand/root canonical positive control failed")
for forged in (
    "Conservative:00:" + zero_digest + ":3",
    "conservative:20:" + zero_digest + ":03",
    "conservative:ff:" + zero_digest + ":3",
):
    try:
        canonical_demand(forged)
    except SystemExit:
        pass
    else:
        raise SystemExit(f"mixed demand accepted malformed value {forged!r}")
for forged in (
    "34:2:entry",
    "7:8:upper:696e707574:1:64:4:2:1",
    "7:9:upper:INPUT:1:64:4:2:1",
    "34:1:entry,34:1:measured",
):
    try:
        canonical_roots(forged)
    except SystemExit:
        pass
    else:
        raise SystemExit(f"mixed roots accepted malformed value {forged!r}")


for prefix, schema in execution_field_schemas.items():
    control = prefix + " " + " ".join(f"{key}=value" for key in schema)
    if tuple(fields(control)) != schema:
        raise SystemExit(f"mixed {prefix} schema positive control failed")
    try:
        fields(control + " unexpected=value")
    except SystemExit:
        pass
    else:
        raise SystemExit(f"mixed {prefix} schema accepted an additional key")
    controls = [control.split() for _ in range(3)]
    controls[0].pop()
    controls[1].append(controls[1][1])
    controls[2][1], controls[2][2] = controls[2][2], controls[2][1]
    for forged in controls:
        try:
            fields(" ".join(forged))
        except SystemExit:
            pass
        else:
            raise SystemExit(f"mixed {prefix} schema accepted malformed keys")


def records(prefix):
    exact_prefix = prefix + " "
    malformed = [
        line
        for line in lines
        if line.startswith(prefix) and not line.startswith(exact_prefix)
    ]
    if malformed:
        raise SystemExit(
            f"mixed report has a noncanonical {prefix} prefix: {malformed[0]}"
        )
    return [
        (line, fields(line)) for line in lines if line.startswith(exact_prefix)
    ]


# Presence precedes every relation below, because each of them closes
# vacuously on a report that never ran: a `backend` derived from zero
# `route=Backend` rows is 0, and 0 + 0 == 0. Only one command shape emits all
# five kinds of row, so each failure names the report that was handed in
# instead. `polytime run --show-placement` reaches this python only through
# `runner::run_with_placement_report`; the `work::run` path that `command.rs`
# tries first emits candidate/prepared/executed/routed through the same
# helpers but never a `stats:` line, and `polytime plan` emits neither a
# `stats:` line nor a routed or executed row at all.
statistics = records("stats:")
placements = records("placement:")
candidates = records("candidate:")
prepared = records("prepared:")
executed = records("executed:")
routed = records("routed:")
if len(statistics) != 1:
    raise SystemExit(
        f"no stats: line ({len(statistics)} found): report came from the work "
        "path or a plan report, not an executing run"
    )
if not routed:
    raise SystemExit(
        "no routed: lines: report came from a plan, not an executing run, so "
        "every route relation below would close vacuously"
    )
if not executed:
    raise SystemExit(
        "no executed: lines: report came from a plan, not an executing run, so "
        "every backend relation below would close vacuously"
    )
if not candidates:
    raise SystemExit(
        "no candidate: lines: report carries no placement search to re-derive"
    )
for line, candidate in candidates:
    artifact_function_index(candidate)
forged_index_candidate = dict(candidates[0][1])
forged_index_candidate["function"] = str(len(artifact_functions))
try:
    artifact_function_index(forged_index_candidate)
except SystemExit:
    pass
else:
    raise SystemExit("mixed candidate accepted an out-of-map artifact function")
if len(placements) != 1 or not prepared:
    raise SystemExit(
        "mixed run omitted exact placement/preparation evidence"
    )
for label, group in (
    ("candidate", candidates),
    ("prepared", prepared),
    ("executed", executed),
    ("routed", routed),
):
    for _, record in group:
        canonical_block(label, record)
prepared_regions = [
    (record.get("function"), record.get("block"))
    for _, record in prepared
]
if any(None in region for region in prepared_regions) or len(
    prepared_regions
) != len(set(prepared_regions)):
    raise SystemExit(
        "mixed report must select exactly once per function/block region"
    )
candidate_regions = {
    (record.get("function"), record.get("block"))
    for _, record in candidates
}
if None in {field for region in candidate_regions for field in region} or not (
    candidate_regions <= set(prepared_regions)
):
    raise SystemExit(
        "mixed candidate names a function/block with no unique selection"
    )
# Every tier is bound to its own real value here, independently of the guest
# source and of the cargo_recovery tests. The entry or-s the exact per-tier
# differences, so the run answers 0 if and only if all fourteen match.
tiers = [
    ("kernel", 42),
    ("user", 30),
    ("user_space", 7),
    ("fpga", 75),
    ("portable", 19),
    ("selected", 31),
    ("closure_selected", 41),
    ("current_selected", 61),
    ("current_closure_selected", 47),
    ("safe_selected", 89),
    ("floating", 0x40700000),
    ("pointer", 0x4552524F),
    ("chunk", 512),
    ("generic", 59),
]
guest = Path("contrib/polyasm-cargo-example/src/lib.rs").read_text(
    encoding="utf-8"
)
for name, value in tiers:
    check = f"tier_difference(difference, {name}, "
    if name == "kernel":
        check = "tier_difference(0_u32, kernel, "
    literal = (
        f"0x{value >> 16:04x}_{value & 0xFFFF:04x}_u32"
        if value > 0xFFFF
        else f"{value}_u32"
    )
    if f"{check}{literal})" not in guest:
        raise SystemExit(
            f"mixed guest does not check {name} against its real value {value}"
        )
if guest.count("tier_difference(") != 15:
    raise SystemExit("mixed guest lost one exact per-tier check")
if not lines or lines[-1] != "0":
    raise SystemExit(
        f"mixed Cargo module returned {lines[-1:]!r}, expected 0: "
        "a tier produced something other than its own exact value"
    )


placement = placements[0][1]
expected_placement = {
    "equation": "paper-indis-2026",
    "version": "1",
    "proof": "ExhaustiveFixedCharge",
    "optimal": "true",
    "queries": "1",
}
if any(placement.get(key) != value for key, value in expected_placement.items()):
    raise SystemExit(f"mixed exact placement identity differs: {placement}")
demand = canonical_demand(placement.get("demand"))
roots = canonical_roots(placement.get("roots"))
root_functions = {str(function) for function, _, _ in roots}
if not root_functions:
    raise SystemExit("mixed exact placement carries no demand root")


def measured(record, field):
    text = record.get(field)
    if (
        text is None
        or not text.isdecimal()
        or str(int(text)) != text
    ):
        raise SystemExit(
            f"mixed {field} is not a canonical measurement: {record}"
        )
    return int(text)


# The paper equation's own constants are the reference this plan is measured
# against, not the plan's result. They stay exact on `paper-reference:`, while
# `placement:` must carry real telemetry that beats them: placing one module
# across devices (LANG compiler rule 23) is only proved by an objective below
# the all-Wasm activation the same equation charges for the same query.
references = records("paper-reference:")
if len(references) != 1:
    raise SystemExit("mixed run omitted its exact paper-equation reference")
reference = references[0][1]
expected_reference = {
    "equation": "paper-indis-2026",
    "version": "1",
    "S": "81570000000",
    "L": "6148000000",
    "Eoffload": "18935000000",
    "sync-total": "87718000000",
    "offload-total": "18935000000",
    "queries": "1",
}
if any(reference.get(key) != value for key, value in expected_reference.items()):
    raise SystemExit(f"mixed paper-equation reference differs: {reference}")
if measured(reference, "sync-total") != measured(reference, "S") + measured(
    reference, "L"
) or measured(reference, "offload-total") != measured(reference, "Eoffload"):
    raise SystemExit(
        f"mixed paper-equation reference is not self-consistent: {reference}"
    )
setup_ns = measured(placement, "activation-setup-ns")
variable_ns = measured(placement, "activation-variable-ns")
activation_ns = measured(placement, "activation-ns")
region_ns = measured(placement, "region-ns")
objective_ns = measured(placement, "objective-ns")
if activation_ns != setup_ns + variable_ns:
    raise SystemExit(
        f"mixed activation total is not its own two terms: {placement}"
    )
if objective_ns != activation_ns + region_ns:
    raise SystemExit(
        f"mixed objective is not activation plus region: {placement}"
    )
if setup_ns == 0 or region_ns == 0:
    raise SystemExit(
        f"mixed objective measured no activation or no region: {placement}"
    )
if objective_ns >= measured(reference, "sync-total"):
    raise SystemExit(
        "mixed measured objective does not beat the all-Wasm paper reference: "
        f"{objective_ns} against {reference['sync-total']}"
    )

candidate_lanes = {record.get("lane") for _, record in candidates}
required_candidate_lanes = {
    "EbpfKernel",
    "EbpfUser",
    "VerilogEmulator",
    "Wasm",
}
if not required_candidate_lanes.issubset(candidate_lanes):
    raise SystemExit(
        "mixed plan did not retain four distinct runtime candidates: "
        f"{sorted(candidate_lanes)!r}"
    )
# One registered identity per lane and per generation: generation 1 is the
# bootstrap transport the plan starts from, generation 2 the measured region
# transport it replans onto. A lane may not borrow another lane's target,
# device or transport, and availability must agree with its own reason.
lane_identity = {
    "EbpfKernel": (
        "Ebpf",
        "None",
        {"1": "linux-kernel-raw-bpf-v1", "2": "linux-kernel-region-v1"},
    ),
    "EbpfUser": (
        "Ebpf",
        "None",
        {"1": "internal-user-ebpf", "2": "internal-user-ebpf-region-v1"},
    ),
    "VerilogEmulator": (
        'Verilog("xilinx-zynq-7000-100mhz")',
        'Some("polyasm-verilog-emulator")',
        {"1": "internal-verilog-emulator", "2": "internal-verilog-region-v1"},
    ),
    "Wasm": (
        "Wasm",
        "None",
        {"1": "local-fixed-memory", "2": "internal-wasm-region-v1"},
    ),
}
lane_scopes = {
    "EbpfKernel": "LinuxKernel",
    "EbpfUser": "UserSpace",
    "VerilogEmulator": "Device",
    "Wasm": "UserSpace",
}
available_reasons = {"InternalWasm", "PortableBootstrap", "Ready"}
unavailable_reasons = {
    "BootstrapDeferred",
    "EnvironmentUnavailable",
    "MissingTelemetry",
}


def optional_digest(value):
    return value == "None" or (
        value is not None
        and re.fullmatch(r"[0-9a-f]{64}", value) is not None
        and int(value, 16) != 0
    )


def valid_runtime_fingerprint(record):
    value = record.get("runtime-fingerprint")
    return optional_digest(value) and not (
        record.get("lane") == "EbpfKernel"
        and record.get("generation") == "2"
        and value == "None"
    )


for line, candidate in candidates:
    reason = candidate.get("reason")
    if reason not in available_reasons | unavailable_reasons or candidate.get(
        "available"
    ) != str(reason in available_reasons).lower():
        raise SystemExit(
            f"mixed candidate availability contradicts its reason: {line}"
        )
    if not valid_runtime_fingerprint(candidate):
        raise SystemExit(
            f"mixed candidate lacks its canonical runtime fingerprint: {line}"
        )
    expected = lane_identity.get(candidate.get("lane"))
    if expected is None:
        continue
    target, device, transports = expected
    if (
        candidate.get("target") != target
        or candidate.get("device") != device
        or transports.get(candidate.get("generation"))
        != candidate.get("transport")
    ):
        raise SystemExit(f"mixed retained candidate identity is invalid: {line}")
candidate_identity_fields = (
    "function",
    "block",
    "target",
    "lane",
    "device",
    "runtime-fingerprint",
    "generation",
    "transport",
)
candidate_identities = [
    tuple(candidate.get(field) for field in candidate_identity_fields)
    for _, candidate in candidates
]
if len(candidate_identities) != len(set(candidate_identities)):
    raise SystemExit("mixed report repeats a retained candidate identity")
for lane in sorted(required_candidate_lanes):
    generations = {
        candidate.get("generation")
        for _, candidate in candidates
        if candidate.get("lane") == lane
    }
    if generations != {"1", "2"}:
        raise SystemExit(
            f"mixed lane {lane} lacks bootstrap and measured generations: "
            f"{sorted(generations)!r}"
        )
identity_fields = (
    "invocation",
    "epoch",
    "sequence",
    "function",
    "block",
    "target",
    "activation-target",
    "lane",
    "scope",
    "device",
    "activation-device",
    "runtime-fingerprint",
    "generation",
    "transport",
)


def identity(record):
    missing = [field for field in identity_fields if field not in record]
    if missing:
        raise SystemExit(f"mixed record lacks identity fields {missing}: {record}")
    sequence = record["sequence"]
    if (
        not sequence.isdecimal()
        or str(int(sequence)) != sequence
        or int(sequence) > (1 << 64) - 1
    ):
        raise SystemExit(
            f"mixed record has a non-canonical u64 sequence: {record}"
        )
    if not valid_runtime_fingerprint(record):
        raise SystemExit(
            f"mixed record lacks its canonical runtime fingerprint: {record}"
        )
    return tuple(record[field] for field in identity_fields)


def region_identity(record):
    return tuple(
        record[field]
        for field in identity_fields
        if field != "scope"
    )


deferred_preparations = []
positive_preparations = []


for label, group in (("prepared", prepared), ("executed", executed), ("routed", routed)):
    # One selection per region, but a reached region is routed and executed
    # once per real visit, so only the selection is unique here and the
    # multiplicity is checked against the visit authority below.
    identities = [identity(record) for _, record in group]
    if label == "prepared" and len(identities) != len(set(identities)):
        raise SystemExit(f"mixed {label} evidence has duplicate identities")
    for _, record in group:
        if label == "executed" and record.get("completed") not in {"false", "true"}:
            raise SystemExit(f"mixed execution has a non-canonical completion: {record}")
        if label == "executed":
            canonical_cycles(record)
        if label == "routed" and any(
            record.get(field) not in {"false", "true"}
            for field in (
                "offload-attempted",
                "offload-completed",
                "fallback-completed",
            )
        ):
            raise SystemExit(f"mixed route has non-canonical completion flags: {record}")
        artifact_function(label, record)
        if record["invocation"] != "1" or record["epoch"] != "1":
            raise SystemExit(f"mixed {label} evidence escaped invocation/epoch 1")
        target = record["target"]
        scope = record["scope"]
        if label == "prepared":
            visits = canonical_visits(record)
            if visits == 0:
                if record.get("ready") != "false" or scope != "None":
                    raise SystemExit(
                        f"mixed zero-demand preparation is not deferred: {record}"
                    )
                deferred_preparations.append(record)
                scope = lane_scopes.get(record["lane"], "")
            elif record.get("ready") != "true":
                raise SystemExit(
                    f"mixed positive-demand preparation is not ready: {record}"
                )
            else:
                positive_preparations.append(record)
                if not scope.startswith("Some(") or not scope.endswith(")"):
                    raise SystemExit(
                        f"mixed positive-demand preparation has non-canonical scope: {record}"
                    )
                scope = scope[5:-1]
        elif label == "routed":
            if not scope.startswith("Some(") or not scope.endswith(")"):
                raise SystemExit(f"mixed {label} has non-canonical scope: {record}")
            scope = scope[5:-1]
        # `lane` names the activation the plan selected and every row must
        # carry that activation exactly. `target`/`scope`/`device` name where
        # the region actually ran, which is the selected activation unless the
        # executor completed the Wasm fallback for it instead: `observe_wasm`
        # records that as the user-space Wasm target with no device while
        # keeping the selected activation, so only a backend execution row can
        # take that second shape - a selection and a route are the plan's own.
        lane = record["lane"]
        if lane not in lane_scopes:
            raise SystemExit(f"mixed {label} names an unregistered lane: {record}")
        expected_target, expected_device, transports = lane_identity[lane]
        if (
            record["activation-target"] != expected_target
            or record["activation-device"] != expected_device
            or transports.get(record["generation"]) != record["transport"]
        ):
            raise SystemExit(f"mixed {label} activation identity is invalid: {record}")
        ran_on_activation = (
            target == expected_target
            and scope == lane_scopes[lane]
            and record["device"] == expected_device
        )
        ran_on_wasm_fallback = (
            label == "executed"
            and target == "Wasm"
            and scope == "UserSpace"
            and record["device"] == "None"
        )
        if not ran_on_activation and not ran_on_wasm_fallback:
            raise SystemExit(f"mixed {label} target/lane/scope is invalid: {record}")

if not deferred_preparations or not positive_preparations:
    raise SystemExit(
        "mixed report must separate positive selected preparations from zero-demand deferred selections"
    )
# `visits` is the conservative rooted-CFG path bound the plan selected on, so
# every reached region must stay inside its own bound, and the bound must be
# reached exactly on a repeated region: a bound no execution ever attains would
# prove nothing about the loop it charges for.
routed_visits = {}
for _, record in routed:
    region = (record["function"], record["block"])
    routed_visits[region] = routed_visits.get(region, 0) + 1
attained = 0
for record in positive_preparations:
    region = (record["function"], record["block"])
    visits = measured(record, "visits")
    reached = routed_visits.get(region, 0)
    if reached > visits:
        raise SystemExit(
            f"mixed route count exceeded its own visit authority: {record}"
        )
    if reached == visits and visits > 1:
        attained += 1
if attained == 0:
    raise SystemExit("mixed run never attained a repeated region's visit bound")
# Placing one module across devices (LANG compiler rule 23) means the reached
# set is no longer one function and no longer one lane: the run enters at the
# demand root the plan names, reaches the rest only through dispatched calls,
# and its per-lane backend executions must account for the offload and the
# fallback the run's own statistics claim.
reached_functions = {record["function"] for _, record in routed}
if not root_functions or not root_functions.issubset(reached_functions):
    raise SystemExit(
        f"mixed run never reached its own demand roots: {sorted(root_functions)!r}"
    )
if len(reached_functions) <= len(root_functions) or not any(
    record.get("route") == "Call" for _, record in routed
):
    raise SystemExit("mixed run stayed inside its entry instead of dispatching calls")
if {record["function"] for record in positive_preparations} != reached_functions:
    raise SystemExit(
        "mixed visit authority does not match the actually reached functions"
    )
if reached_functions & {record["function"] for record in deferred_preparations}:
    raise SystemExit("mixed zero-demand deferral claimed a function the run reached")
if not {record["function"] for _, record in executed}.issubset(reached_functions):
    raise SystemExit("mixed backend executed a function no route reached")
counters = {
    key: measured(statistics[0][1], key)
    for key in (
        "regions",
        "control_dispatches",
        "function_dispatches",
        "offload_attempts",
        "offloaded_regions",
        "fallback_regions",
    )
}
prepared_blocks_by_function = {}
for _, record in prepared:
    prepared_blocks_by_function.setdefault(record["function"], set()).add(
        record["block"]
    )
rollback_lanes = {"EbpfKernel", "EbpfUser", "VerilogEmulator"}
expected_rollback_snapshots = sum(
    1
    for _, record in routed
    if record.get("offload-attempted") == "true"
    and record.get("lane") in rollback_lanes
    and rollback_policy(record.get("function"))
)
expected_rollback_snapshot_bytes = (
    expected_rollback_snapshots * module_memory_bytes
)
if expected_rollback_snapshots == 0 or expected_rollback_snapshot_bytes == 0:
    raise SystemExit(
        "mixed run exercised no rollback snapshot backed by an artifact effect"
    )


def validate_rollback_statistics(record):
    actual_snapshots = measured(record, "rollback_snapshots")
    actual_bytes = measured(record, "rollback_snapshot_bytes")
    if actual_snapshots > (1 << 64) - 1 or actual_bytes > (1 << 64) - 1:
        raise SystemExit("mixed rollback statistics are not canonical u64")
    if (
        actual_snapshots != expected_rollback_snapshots
        or actual_bytes != expected_rollback_snapshot_bytes
    ):
        raise SystemExit(
            "mixed rollback statistics do not match artifact effects, routes, "
            f"and fixed memory: {record}"
        )


validate_rollback_statistics(statistics[0][1])
for field in ("rollback_snapshots", "rollback_snapshot_bytes"):
    for forged_value in ("0", str(int(statistics[0][1][field]) + 1)):
        forged = dict(statistics[0][1])
        forged[field] = forged_value
        try:
            validate_rollback_statistics(forged)
        except SystemExit:
            pass
        else:
            raise SystemExit(
                f"mixed rollback statistics accepted forged {field}={forged_value}"
            )
# An offload the device refuses is first-class: `execution.rs` counts the
# attempt before the invoke and the completion only in the `Ok` arm, so the two
# counters diverge by exactly the routes that attempted an offload without
# completing one. That difference is derived from the rows themselves, so this
# holds whether or not a device failed on this run.
attempted_without_completion = sum(
    1
    for _, record in routed
    if record.get("offload-attempted") == "true"
    and record.get("offload-completed") != "true"
)
if counters["offload_attempts"] < counters["offloaded_regions"] or (
    counters["offload_attempts"] - counters["offloaded_regions"]
) != attempted_without_completion:
    raise SystemExit(
        "mixed offload attempts do not account for their own incomplete "
        f"routes ({attempted_without_completion}): {counters}"
    )
if counters["offloaded_regions"] == 0 or counters["fallback_regions"] == 0:
    raise SystemExit(
        f"mixed run did not both offload and fall back for real: {counters}"
    )
backend = sum(1 for _, record in routed if record.get("route") == "Backend")
if counters["offloaded_regions"] + counters["fallback_regions"] != backend:
    raise SystemExit(
        f"mixed backend routes are not its offloads plus its fallbacks: {counters} "
        f"backend={backend}"
    )
if counters["control_dispatches"] != sum(
    1 for _, record in routed if record.get("route") == "Control"
) or counters["function_dispatches"] != sum(
    1 for _, record in routed if record.get("route") == "Call"
):
    raise SystemExit(
        f"mixed dispatch counters do not match their actual routes: {counters}"
    )
if counters["regions"] != len(routed) or counters["regions"] != (
    counters["offloaded_regions"]
    + counters["fallback_regions"]
    + counters["control_dispatches"]
    + counters["function_dispatches"]
):
    raise SystemExit(f"mixed region accounting does not close: {counters}")
# A backend execution says where the region ran, so the fallbacks are the ones
# that completed on the Wasm target and the offloads are the ones that
# completed anywhere else. An execution that did not complete is a device
# refusing the work, and there is exactly one of those per route that attempted
# an offload without completing it - the same difference the counters above
# already had to account for - so no region is left without an answer.
completed_executions = [
    record for _, record in executed if record.get("completed") == "true"
]
incomplete_executions = [
    record for _, record in executed if record.get("completed") != "true"
]
wasm_executions = [
    record for record in completed_executions if record["target"] == "Wasm"
]
offloaded_executions = [
    record for record in completed_executions if record["target"] != "Wasm"
]
if len(wasm_executions) != counters["fallback_regions"]:
    raise SystemExit(
        "mixed Wasm fallback executions do not match its statistics: "
        f"{len(wasm_executions)} {counters}"
    )
if len(offloaded_executions) != counters["offloaded_regions"]:
    raise SystemExit(
        "mixed offloaded executions do not match its statistics: "
        f"{len(offloaded_executions)} {counters}"
    )
if len(incomplete_executions) != attempted_without_completion or any(
    record["target"] == "Wasm" for record in incomplete_executions
):
    raise SystemExit(
        "mixed backend executions that did not complete are not exactly its own "
        f"refused offloads: {len(incomplete_executions)} of "
        f"{attempted_without_completion}"
    )
offloaded_lanes = {record["lane"] for record in offloaded_executions}
if not offloaded_lanes or not offloaded_lanes.issubset(
    required_candidate_lanes - {"Wasm"}
):
    raise SystemExit(
        f"mixed offload reached an unregistered lane: {sorted(offloaded_lanes)!r}"
    )
for _, selection in prepared:
    selected_candidates = [
        candidate
        for _, candidate in candidates
        if candidate.get("function") == selection["function"]
        and candidate.get("block") == selection["block"]
        and candidate.get("target") == selection["target"]
        and candidate.get("lane") == selection["lane"]
        and candidate.get("device") == selection["device"]
        and candidate.get("runtime-fingerprint")
        == selection["runtime-fingerprint"]
        and candidate.get("generation") == selection["generation"]
        and candidate.get("transport") == selection["transport"]
    ]
    if (
        len(selected_candidates) != 1
        or selected_candidates[0].get("available") != "true"
    ):
        raise SystemExit(
            f"mixed selected preparation lacks one exact available retained candidate: {selection}"
        )

for deferred in deferred_preparations:
    deferred_identity = region_identity(deferred)
    if any(
        region_identity(record) == deferred_identity
        for _, record in executed + routed
    ):
        raise SystemExit(
            f"mixed zero-demand preparation was routed or executed: {deferred}"
        )


prepared_by_identity = {identity(record): record for _, record in prepared}
if not {identity(record) for _, record in routed}.issubset(
    {identity(record) for record in positive_preparations}
):
    raise SystemExit(
        "mixed run reached a route with no positive-demand selected preparation"
    )
consumed_executed = set()


def consume_execution(wanted, completed, engine, what, line):
    matches = [
        index
        for index, (_, event) in enumerate(executed)
        if identity(event) == wanted
        and event.get("completed") == completed
        and event.get("fallback-engine") == engine
        and index not in consumed_executed
    ]
    if not matches:
        raise SystemExit(f"backend route lacks its own {what} execution: {line}")
    consumed_executed.add(matches[0])


def backend_outcome(route):
    attempted = route.get("offload-attempted") == "true"
    completed = route.get("offload-completed") == "true"
    fell_back = route.get("fallback-completed") == "true"
    engine = route.get("fallback-engine")
    if completed and fell_back:
        raise SystemExit(f"backend route completed twice: {route}")
    if fell_back:
        if engine not in {"internal-wasm", "polyasm-machine"}:
            raise SystemExit(f"backend route lacks its exact engine: {route}")
        if engine == "polyasm-machine":
            if attempted or route.get("prepared") != "true":
                raise SystemExit(
                    f"PolyASM-machine fallback has false route flags: {route}"
                )
            return "polyasm-machine"
    elif engine != "none":
        raise SystemExit(f"non-fallback route names a fallback engine: {route}")
    if completed:
        return "offload"
    if attempted and fell_back:
        return "fallback-after-failure"
    if route.get("prepared") != "true" and fell_back:
        return "fallback-unavailable"
    if fell_back:
        return "wasm"
    raise SystemExit(f"backend route produced no answer: {route}")


def reject_polyasm_machine(records):
    if any(
        record.get("fallback-engine") == "polyasm-machine"
        for _, record in records
    ):
        raise SystemExit(
            "mixed replacement run used the disclosed PolyASM machine fallback"
        )


engine_control = {
    "prepared": "true",
    "offload-attempted": "false",
    "offload-completed": "false",
    "fallback-completed": "true",
    "fallback-engine": "internal-wasm",
}
if backend_outcome(engine_control) != "wasm" or backend_outcome(
    {**engine_control, "fallback-engine": "polyasm-machine"}
) != "polyasm-machine":
    raise SystemExit("mixed fallback-engine positive control failed")
for forged_engine in (
    {**engine_control, "fallback-engine": "linked-pulley"},
    {
        **engine_control,
        "fallback-engine": "polyasm-machine",
        "offload-attempted": "true",
    },
    {
        **engine_control,
        "fallback-completed": "false",
        "fallback-engine": "internal-wasm",
    },
):
    try:
        backend_outcome(forged_engine)
    except SystemExit:
        pass
    else:
        raise SystemExit("mixed fallback-engine negative control failed")
try:
    reject_polyasm_machine(
        [("control", {"fallback-engine": "polyasm-machine"})]
    )
except SystemExit:
    pass
else:
    raise SystemExit("mixed replacement accepted the PolyASM machine fallback")


for line, route in routed:
    route_identity = identity(route)
    preparation = prepared_by_identity.get(route_identity)
    if preparation is None:
        raise SystemExit(f"route lacks exact preparation identity: {line}")
    if preparation.get("ready") != route.get("prepared"):
        raise SystemExit(f"route/preparation readiness differs: {line}")
    kind = route.get("route")
    if kind == "Backend":
        scope = route["scope"]
        if not scope.startswith("Some(") or not scope.endswith(")"):
            raise SystemExit(f"backend route has non-canonical scope: {line}")
        device_identity = list(route_identity)
        device_identity[identity_fields.index("scope")] = scope[5:-1]
        device_identity = tuple(device_identity)
        wasm_identity = list(device_identity)
        wasm_identity[identity_fields.index("target")] = "Wasm"
        wasm_identity[identity_fields.index("scope")] = "UserSpace"
        wasm_identity[identity_fields.index("device")] = "None"
        wasm_identity = tuple(wasm_identity)
        # The executor records the offload it tried whether the device took the
        # work or refused it, and records the region a second time on the Wasm
        # fallback that produced the answer when it was refused. So a route
        # claims exactly the executions its own flags claim, and the total
        # consumption below still leaves no execution unexplained.
        if route.get("offload-attempted") == "true":
            consume_execution(
                device_identity,
                route.get("offload-completed"),
                "none",
                "offload",
                line,
            )
        if route.get("fallback-completed") == "true":
            consume_execution(
                wasm_identity,
                "true",
                route.get("fallback-engine"),
                "fallback",
                line,
            )
        # A device may refuse the work; the executor then restores the region's
        # inputs and completes the Wasm fallback, which is why
        # `placement_text.rs` can name `fallback-after-failure`, and a lane that
        # never became ready is named `fallback-unavailable`. So the outcome is
        # re-derived from the flags in that same order, and the only route that
        # may answer `wasm` is the one placed on the Wasm lane itself. What is
        # forbidden is a Backend route that completed neither an offload nor a
        # fallback, because then nothing produced this region's outputs.
        produced = backend_outcome(route)
        if route.get("outcome") != produced or (
            route.get("target") == "Wasm"
        ) != (produced in {"wasm", "polyasm-machine"}):
            raise SystemExit(f"backend route has false outcome fields: {line}")
    elif kind in {"Control", "Call"}:
        expected = {
            "prepared": "true",
            "offload-attempted": "false",
            "offload-completed": "false",
            "fallback-completed": "false",
            "fallback-engine": "none",
            "outcome": kind.lower(),
        }
        if any(route.get(key) != value for key, value in expected.items()):
            raise SystemExit(f"dispatch route has false outcome fields: {line}")
    else:
        raise SystemExit(f"unknown mixed route kind: {line}")
if consumed_executed != set(range(len(executed))):
    raise SystemExit("mixed execution evidence has missing or extra backend events")
reject_polyasm_machine(executed + routed)
# `optimal=true` is the runtime's own claim, so both objective terms and the
# fixed-charge search behind them are re-derived from the rows the same run
# printed. Every measured row must first stand behind the one host the report
# identifies and the one artifact it ran.
host_identities = [line for line in lines if line.startswith("host-identity:")]
if len(host_identities) != 1 or len(host_identities[0].split()) != 2:
    raise SystemExit("mixed run omitted its exact host identity")
host_identity = host_identities[0].split()[1]
if re.fullmatch(r"[0-9a-f]{64}", host_identity) is None or int(
    host_identity, 16
) == 0:
    raise SystemExit(
        f"mixed run host identity is not a nonzero canonical digest: {host_identity}"
    )
measured_hosts = {
    candidate["region-host"]
    for _, candidate in candidates
    if candidate["generation"] == "2"
}
measured_artifacts = {
    candidate["region-artifact"]
    for _, candidate in candidates
    if candidate["generation"] == "2"
}
if measured_hosts != {host_identity} or measured_artifacts != {
    loaded_artifact
}:
    raise SystemExit(
        "mixed measured rows do not stand behind one host and one artifact: "
        f"{sorted(measured_hosts)!r} {sorted(measured_artifacts)!r}"
    )


def activation_of(record):
    return tuple(
        record[field]
        for field in (
            "target",
            "lane",
            "device",
            "runtime-fingerprint",
            "generation",
            "transport",
        )
    )


retained_regions = {}
for _, candidate in candidates:
    retained_regions.setdefault(
        (candidate["function"], candidate["block"]), []
    ).append(candidate)
queries = measured(placement, "queries")
activation_charge = {}
region_visits = {}
selected_cost = {}
for selection in positive_preparations:
    region = (selection["function"], selection["block"])
    chosen = [
        candidate
        for candidate in retained_regions[region]
        if activation_of(candidate) == activation_of(selection)
    ]
    if len(chosen) != 1:
        raise SystemExit(
            f"mixed selected region has no single retained cost row: {selection}"
        )
    cost_row = chosen[0]
    if (
        cost_row["reference-only"] != "false"
        or cost_row["regional-accounting"] != "ExactPerVisitInclusive"
        or cost_row["region-telemetry-available"] != "true"
    ):
        raise SystemExit(
            "mixed selected region was charged configured, not measured, "
            f"telemetry: {cost_row}"
        )
    region_visits[region] = measured(selection, "visits")
    activation_charge[activation_of(cost_row)] = measured(
        cost_row, "activation-setup-ns"
    ) + measured(cost_row, "activation-variable-ns-per-query") * queries
    selected_cost[region] = measured(cost_row, "region-setup-ns") + measured(
        cost_row, "variable-ns-per-visit"
    ) * region_visits[region]
if len(activation_charge) < 2:
    raise SystemExit(
        f"mixed plan paid for one activation only: {sorted(activation_charge)!r}"
    )
if activation_ns != sum(activation_charge.values()) or region_ns != sum(
    selected_cost.values()
):
    raise SystemExit(
        f"mixed objective does not re-derive from its own retained rows: {placement}"
    )
# The proof the run names is `ExhaustiveFixedCharge`, so it is run again over
# the activations these rows offer: every subset pays its own fixed charges and
# then gives each region its cheapest candidate inside that subset. A plan the
# search can undercut is not the optimum the report claims.
offered = {}
for region in region_visits:
    for candidate in retained_regions[region]:
        if (
            candidate["available"] != "true"
            or candidate["reference-only"] != "false"
        ):
            continue
        charge = measured(candidate, "activation-setup-ns") + measured(
            candidate, "activation-variable-ns-per-query"
        ) * queries
        if offered.setdefault(activation_of(candidate), charge) != charge:
            raise SystemExit(
                f"mixed activation charges itself two ways: {candidate}"
            )
offered_activations = sorted(offered)
if not set(activation_charge).issubset(offered) or len(offered_activations) > 16:
    raise SystemExit(
        f"mixed activation search left its own bound: {sorted(offered)!r}"
    )
minimum = None
for subset in range(1 << len(offered_activations)):
    paid = {
        activation
        for index, activation in enumerate(offered_activations)
        if subset & (1 << index)
    }
    total = sum(offered[activation] for activation in paid)
    for region, visits in region_visits.items():
        costs = [
            measured(candidate, "region-setup-ns")
            + measured(candidate, "variable-ns-per-visit") * visits
            for candidate in retained_regions[region]
            if candidate["available"] == "true"
            and candidate["reference-only"] == "false"
            and activation_of(candidate) in paid
        ]
        if not costs:
            total = None
            break
        total += min(costs)
    if total is not None and (minimum is None or total < minimum):
        minimum = total
if minimum != objective_ns:
    raise SystemExit(
        f"mixed plan is not the exhaustive fixed-charge minimum {minimum}: "
        f"{placement}"
    )
# The paper equation is the reference this plan is measured against, so every
# generation-1 row must charge exactly what that equation states: the portable
# Wasm bootstrap S then L, every offload lane Eoffload, and the kernel lane
# alone splitting its charge per visit because it alone copies an ABI window
# across the kernel boundary. A generation-2 row must name its own region and
# this run's own workload, so no other region's measurement can stand in.
sync_setup_ns = measured(reference, "S")
sync_latency_ns = measured(reference, "L")
offload_total_ns = measured(reference, "offload-total")
for line, candidate in candidates:
    kernel_lane = candidate["lane"] == "EbpfKernel"
    if measured(candidate, "abi-bytes-per-visit") != (64 if kernel_lane else 0):
        raise SystemExit(
            f"mixed candidate crosses an unregistered ABI window: {line}"
        )
    if candidate["generation"] != "1":
        if (
            candidate["region-function"] != candidate["function"]
            or candidate["region-block"] != candidate["block"]
            or candidate["region-queries"] != placement["queries"]
            or candidate["region-input-bytes-per-query"]
            != placement["input-bytes-per-query"]
            or candidate["region-output-bytes-per-query"]
            != placement["output-bytes-per-query"]
        ):
            raise SystemExit(
                f"mixed measured candidate names another run's region: {line}"
            )
        continue
    per_visit_ns = measured(candidate, "variable-ns-per-visit")
    charged = (
        measured(candidate, "activation-setup-ns"),
        measured(candidate, "activation-variable-ns-per-query") + per_visit_ns,
        measured(candidate, "configured-total-ns"),
        measured(candidate, "region-setup-ns"),
    )
    equation = (
        (sync_setup_ns, sync_latency_ns, sync_setup_ns + sync_latency_ns, 0)
        if candidate["lane"] == "Wasm"
        else (0, offload_total_ns, offload_total_ns, 0)
    )
    if charged != equation or (per_visit_ns != 0) != kernel_lane:
        raise SystemExit(
            f"mixed reference candidate does not charge the equation: {line}"
        )
# A reached region may stay under its own `visits` only because the demand
# model is a conservative rooted-CFG path bound; an exact or reworded model
# would leave that inequality proving nothing. The committed plan must also
# have searched no less of the space than the first plan offered it.
if (
    demand[0] != "conservative"
    or canonical_hex_text(demand[1], "conservative derivation")
    != "rooted-cfg-natural-loop-path-bound"
    or demand[3] != "3"
):
    raise SystemExit(
        f"mixed plan did not bound its demand conservatively: {placements[0][0]}"
    )
if measured(placement, "initial-states") != measured(
    placement, "available-states"
) or measured(placement, "initial-evaluations") != measured(
    placement, "available-evaluations"
):
    raise SystemExit(
        f"mixed replan searched less than its own first plan: {placement}"
    )
PY
require_text contrib/polyasm-cargo-example/src/lib.rs \
    'fn tier_difference\(state: u32, value: u32, expected: u32\) -> u32' \
    'the mixed guest must retain its exact per-tier value check'
require_text contrib/polyasm-cli/tests/cargo_recovery/mixed_artifact/entry_evidence.rs \
    'fn assert_complete_reachable_evidence\(' \
    'cargo_recovery must retain the exact mixed identity multiset verifier'
# The mixed artifact bundles the debug source of every crate it links, so
# `recover-rust` answers one runnable Rust file carrying all of them, which the
# `cargo_recovery` suite below measures. The byte-exact guest source is what
# `recover-source` returns, from the entry function's own source record.
RECOVERED_SOURCE="${TEMPORARY_DIRECTORY}/mixed-recovered.rs"
"${POLYTIME}" recover-source "${ACTUAL_MODULE}" -o "${RECOVERED_SOURCE}"
cmp contrib/polyasm-cargo-example/src/lib.rs "${RECOVERED_SOURCE}"
remove_validation_directory "${ACTUAL_TARGET_DIRECTORY}"

require_test_count 38 'the complete Cargo artifact recovery suite' \
    "${POLYASM_CLI_CARGO_ARGS[@]}" \
    --test cargo_recovery \
    -- --nocapture --test-threads=1
require_test_identities 'the complete Cargo artifact recovery suite' \
    a_nested_polyasm_entry_cannot_replace_the_crate_root_entry \
    a_track_caller_reify_shim_cannot_replace_the_crate_root_entry \
    actual_release_fallback_recovers_and_executes_the_exact_poly_artifact \
    actual_release_mixed_entry_plans_every_lane_and_runs_once \
    actual_release_raw_pointer_executes_on_both_ebpf_lanes_without_fallback \
    actual_target_preserves_exact_bom_crlf_and_erases_release_source \
    actual_target_recovers_multiple_debug_sources_as_one_executable_rust_file \
    current_static_selection_erases_the_marker_and_unselected_edges \
    final_entry_is_owned_only_by_the_root_crate \
    host_proc_macro_expands_for_a_polyasm_no_std_consumer \
    identical_no_mangle_strong_data_are_rejected_across_crates \
    identical_no_mangle_strong_functions_are_rejected_across_crates \
    linked_rustc_preserves_vt_color_for_polyasm_target_diagnostics \
    mixed_artifact::scope_contract::compiler_marker_identity_is_fully_qualified \
    mixed_artifact::scope_contract::generic_compiler_marker_functions_are_detected \
    mixed_artifact::scope_contract::generic_compiler_marker_relocations_are_detected \
    mixed_artifact::scope_contract::rust_v0_path_identity_ignores_nested_generic_substrings \
    polyasm_build_scripts_observe_real_target_identity \
    polyasm_final_images_reject_dynamic_dependency_preference \
    polyasm_target_accepts_core_native_endian_internals \
    polyasm_target_accepts_endian_neutral_byte_storage_casts \
    polyasm_target_accepts_explicit_byte_orders \
    polyasm_target_accepts_ordinary_raw_pointers \
    polyasm_target_keeps_allocator_shim_out_of_mixed_rlib_dependencies \
    polyasm_target_rejects_every_native_or_unspecified_byte_conversion \
    polyasm_target_rejects_forged_builtin_cfgs \
    polyasm_target_rejects_native_endian_even_when_lints_are_capped \
    polyasm_target_rejects_native_endian_in_dependencies \
    polyasm_target_rejects_non_cranelift_codegen_backends \
    polyasm_target_rejects_unspecified_byte_casts_in_dependencies \
    polyasm_target_reports_dedicated_always_diagnostic \
    polyasm_target_reports_dedicated_inconclusive_always_diagnostics \
    polyasm_target_reports_unsound_negative_always_diagnostic \
    release_preserves_cross_crate_generic_evidence_call_boundary \
    release_retains_private_evidence_roots_and_prunes_unused_private_code \
    staged_api_cannot_bypass_polyasm_endian_rule \
    target_json_cannot_claim_polyasm_abi \
    vendored_rust_toolchain_builds_one_mixed_module_and_runs_it_once
require_test_count 1 'the complete built-in toolchain entry suite' \
    "${POLYASM_CLI_CARGO_ARGS[@]}" \
    --test toolchain_entry \
    -- --nocapture --test-threads=1
require_test_identities 'the complete built-in toolchain entry suite' \
    link_dead_code_keeps_one_hidden_source_entry_and_closes_dependency_symbols
require_text contrib/polyasm-cli/tests/toolchain_entry.rs \
    'reader\.u16\(\)\? != 9' \
    'the actual toolchain fixture must decode the current private POBJ version'
require_text contrib/polyasm-cli/tests/toolchain_entry.rs \
    'PrivateCallableKind::Closure' \
    'the actual toolchain fixture must observe private closure identity'
require_text contrib/polyasm-cli/tests/toolchain_entry.rs \
    'linked public image lost exact POBJ callable' \
    'the actual toolchain fixture must join private callable identity to the public image'
require_text contrib/polyasm-cli/tests/toolchain_entry.rs \
    'the compiler memcpy helper lost its bounded 64/8/1-byte shape' \
    'the actual toolchain fixture must retain the bounded memcpy helper shape'
require_text contrib/polyasm-cli/tests/toolchain_entry.rs \
    'the compiler memset helper lost its bounded 64/8/1-byte shape' \
    'the actual toolchain fixture must retain the bounded memset helper shape'

###########################################################
#   Every Wasm build has a PolyASM replacement            #
###########################################################

# LANG rule 18: `polyasm-unknown-unknown` must be able to replace every Wasm
# target triple this repository still spells. The registry below is that exact
# inventory over the whole tree, vendored, derived and symbolic paths aside,
# so no build outside the `Justfile`, `hack/**` and `contrib/**` families can
# spell the triple unseen. Every line is matched exactly, so a new, moved or
# reworded build fails here until it is registered with its counterpart.
POLYASM_REPLACEMENT_PACKAGES=(
    wasm-direct-scenario-get-http-server
    wasm-direct-scenario-log-filter-http-server
    hello-world
)
python3 - "${POLYASM_REPLACEMENT_PACKAGES[@]}" <<'PY'
from pathlib import Path
import ast
import os
import re
import subprocess
import sys
import tempfile


rebuilt_here = sys.argv[1:]
marker = "wasm32-" "unknown-unknown"
placeholder = "<triple>"
kind_names = {"declared", "documented", "paired", "rebuilt"}


def validate_nonincremental_build_contract(text):
    lines = text.splitlines()
    canonical = "export CARGO_INCREMENTAL=0"
    if lines.count(canonical) != 1:
        raise ValueError("the nonincremental export is not exact-once")
    export_index = lines.index(canonical)
    cargo_indices = [
        index for index, line in enumerate(lines) if line.startswith("cargo ")
    ]
    if not cargo_indices or export_index >= cargo_indices[0]:
        raise ValueError("the nonincremental export does not precede first Cargo")
    repository_cd = 'cd -- "${REPOSITORY_ROOT}"'
    if (
        lines.count(repository_cd) != 1
        or export_index != lines.index(repository_cd) + 1
    ):
        raise ValueError("the nonincremental export is not active after repository cd")
    if any(
        "CARGO_INCREMENTAL" in line and line != canonical for line in lines
    ):
        raise ValueError("the nonincremental export has a noncanonical mutation")


replacement_harness_path = Path("hack/polyasm/bench-module-replacement.sh")
replacement_harness = replacement_harness_path.read_text(encoding="utf-8")
try:
    validate_nonincremental_build_contract(replacement_harness)
except ValueError as error:
    raise SystemExit(f"replacement build is not interruption-safe: {error}")
canonical_incremental_export = "export CARGO_INCREMENTAL=0"
without_incremental_export = replacement_harness.replace(
    canonical_incremental_export + "\n", "", 1
)
nonincremental_negative_controls = {
    "missing": without_incremental_export,
    "duplicate": replacement_harness.replace(
        canonical_incremental_export + "\n",
        canonical_incremental_export + "\n" + canonical_incremental_export + "\n",
        1,
    ),
    "late": without_incremental_export + "\n" + canonical_incremental_export + "\n",
    "later mutation": replacement_harness.replace(
        canonical_incremental_export + "\n",
        canonical_incremental_export + "\nCARGO_INCREMENTAL=1\n",
        1,
    ),
}
for label, mutation in nonincremental_negative_controls.items():
    try:
        validate_nonincremental_build_contract(mutation)
    except ValueError:
        continue
    raise SystemExit(
        f"replacement build accepted {label} nonincremental negative control"
    )


epoch_begin = "# polyasm-compiler-epoch-python-v3-begin"
epoch_end = "# polyasm-compiler-epoch-python-v3-end"
epoch_assignment = 'POLYASM_COMPILER_EPOCH="$(polyasm_compiler_epoch)"'
epoch_target = (
    'GUEST_TARGET="${TARGET_DIRECTORY}/guest/${POLYASM_COMPILER_EPOCH}"'
)
post_epoch_assignment = 'POST_BUILD_COMPILER_EPOCH="$(polyasm_compiler_epoch)"'
first_polyasm_cargo = (
    'cargo +polyasm-stage1 build --locked --profile "${PROFILE}" \\'
)


def compiler_epoch_program(text):
    if text.count(epoch_begin) != 1 or text.count(epoch_end) != 1:
        raise ValueError("compiler epoch Python boundary is not exact-once")
    begin = text.index(epoch_begin)
    end = text.index(epoch_end, begin) + len(epoch_end)
    program = text[begin:end]
    try:
        ast.parse(program)
    except SyntaxError as error:
        raise ValueError(f"compiler epoch Python is not valid: {error}") from error
    return program


def validate_compiler_epoch_contract(text):
    lines = text.splitlines()
    exact_lines = (
        "function polyasm_compiler_epoch() {",
        '    python3 - "${POLYASM_SYSROOT}" <<\'PY\'',
        epoch_assignment,
        epoch_target,
        post_epoch_assignment,
        first_polyasm_cargo,
    )
    if any(lines.count(line) != 1 for line in exact_lines):
        raise ValueError("compiler epoch shell authority is not exact-once")
    export_index = lines.index("export CARGO_INCREMENTAL=0")
    sysroot_index = lines.index(
        'POLYASM_SYSROOT="$(rustc +polyasm-stage1 --print sysroot)"'
    )
    function_index = lines.index("function polyasm_compiler_epoch() {")
    epoch_index = lines.index(epoch_assignment)
    target_index = lines.index(epoch_target)
    cargo_index = lines.index(first_polyasm_cargo)
    post_index = lines.index(post_epoch_assignment)
    if not (
        export_index < sysroot_index < function_index < epoch_index
        < target_index < cargo_index < post_index
    ):
        raise ValueError("compiler epoch is not bound before the PolyASM build")
    if lines.count(
        'if [ "${POST_BUILD_COMPILER_EPOCH}" != "${POLYASM_COMPILER_EPOCH}" ]; then'
    ) != 1:
        raise ValueError("compiler epoch lacks its post-build stability check")
    if re.search(r"(?m)^\s*(?:command\s+)?rm(?:\s|$)", text):
        raise ValueError("replacement harness deletes an epoch directory")
    if "sha256sum" in text:
        raise ValueError("compiler epoch depends on shell sha256sum")
    program = compiler_epoch_program(text)
    required = (
        ('def checked_executable(path, label):', 1),
        ('not stat.S_ISREG(before.st_mode)', 1),
        ('or path.is_symlink()', 3),
        ('or metadata.st_nlink < 1', 1),
        ('or metadata.st_mode & 0o111 == 0', 1),
        ('or before.st_nlink < 1', 1),
        ('metadata.st_dev,', 1),
        ('metadata.st_ino,', 1),
        ('metadata.st_nlink,', 1),
        ('metadata.st_size,', 1),
        ('metadata.st_mtime_ns,', 1),
        ('nofollow = getattr(os, "O_NOFOLLOW", 0)', 1),
        ('descriptor = os.open(path, flags)', 1),
        ('digest = hashlib.sha256()', 1),
        ('digest.update(chunk)', 1),
        ('"librustc_driver-", (".so",)', 1),
        ('"librustc_codegen_cranelift-",', 1),
        ('rustc = sysroot / "bin" / "rustc"', 1),
        ('cargo = sysroot / "bin" / "cargo"', 1),
        ('checked_executable(cargo, "stage1 cargo")', 1),
        ('backend = backend_candidates[0]', 1),
        ('host_library = backend.parent.parent / "lib"', 1),
        ('host_candidates = recursive_matching_files(', 1),
        ('require_paired_libraries(host_library, host_candidates, "host sysroot")', 1),
        ('def require_host_std_so(candidates):', 1),
        ('path.name.startswith("libstd-") and path.name.endswith(".so")', 1),
        ('if len(matches) != 1:', 1),
        ('shared.with_suffix(".rlib") not in candidates', 1),
        ('shared.with_suffix(".rmeta") not in candidates', 1),
        ('require_host_std_so(host_candidates)', 1),
        ('"polyasm-unknown-unknown" / "lib"', 1),
        ('target_candidates = recursive_matching_files(', 1),
        ('require_paired_libraries(target_library, target_candidates, "PolyASM sysroot")', 1),
        ('(".rlib", ".rmeta", ".so")', 1),
        ('(".rlib", ".rmeta")', 1),
        ('if rlib_stems != rmeta_stems:', 1),
        ('[rustc, cargo]', 1),
        ('+ host_candidates', 1),
        ('epoch = hashlib.sha256(b"polyasm-stage1-compiler-epoch-v3\\0")', 1),
        ('for relative, digest in sorted(records):', 1),
        ('epoch.update(relative.encode("utf-8"))', 1),
        ('epoch.update(digest.encode("ascii"))', 1),
    )
    if any(program.count(fragment) != count for fragment, count in required):
        raise ValueError("compiler epoch path/content authority changed")
    if ".glob(" in program or ".rglob(" in program:
        raise ValueError("compiler epoch uses a glob instead of exact enumeration")
    return program


try:
    epoch_program = validate_compiler_epoch_contract(replacement_harness)
except ValueError as error:
    raise SystemExit(f"replacement compiler epoch is invalid: {error}")

without_epoch = replacement_harness.replace(epoch_assignment + "\n", "", 1)
without_target = without_epoch.replace(epoch_target + "\n", "", 1)
epoch_contract_negative_controls = {
    "missing": without_epoch,
    "duplicate": replacement_harness.replace(
        epoch_assignment + "\n", epoch_assignment + "\n" + epoch_assignment + "\n", 1
    ),
    "constant": replacement_harness.replace(
        epoch_assignment,
        'POLYASM_COMPILER_EPOCH="' + "0" * 64 + '"',
        1,
    ),
    "late": without_target + "\n" + epoch_assignment + "\n" + epoch_target + "\n",
    "non-content fingerprint": replacement_harness.replace(
        "digest.update(chunk)",
        'digest.update(str(len(chunk)).encode("ascii"))',
        1,
    ),
    "missing Cargo input": replacement_harness.replace(
        "    [rustc, cargo]\n", "    [rustc]\n", 1
    ),
    "missing host sysroot inputs": replacement_harness.replace(
        "    + host_candidates\n", "", 1
    ),
    "missing host SO enumeration": replacement_harness.replace(
        '(".rlib", ".rmeta", ".so")', '(".rlib", ".rmeta")', 1
    ),
    "missing host SO requirement": replacement_harness.replace(
        "require_host_std_so(host_candidates)\n", "", 1
    ),
}
for label, mutation in epoch_contract_negative_controls.items():
    try:
        validate_compiler_epoch_contract(mutation)
    except ValueError:
        continue
    raise SystemExit(
        f"replacement compiler epoch accepted {label} negative control"
    )


def run_epoch(program, root):
    return subprocess.run(
        [sys.executable, "-B", "-c", program, str(root)],
        check=False,
        capture_output=True,
        text=True,
    )


with tempfile.TemporaryDirectory(prefix="polyasm-compiler-epoch-") as directory:
    root = Path(directory).resolve()
    rustc = root / "bin/rustc"
    cargo = root / "bin/cargo"
    driver = root / "lib/librustc_driver-test.so"
    backend = (
        root / "lib/rustlib/host/codegen-backends/"
        "librustc_codegen_cranelift-test.so"
    )
    host = root / "lib/rustlib/host/lib"
    host_rlib = host / "libstd-test.rlib"
    host_rmeta = host / "libstd-test.rmeta"
    host_so = host / "libstd-test.so"
    target = root / "lib/rustlib/polyasm-unknown-unknown/lib"
    rlib = target / "libcore-test.rlib"
    rmeta = target / "libcore-test.rmeta"
    fixtures = (
        rustc, cargo, driver, backend, host_rlib, host_rmeta, host_so, rlib, rmeta
    )
    fixture_bytes = {}
    for index, path in enumerate(fixtures, start=1):
        path.parent.mkdir(parents=True, exist_ok=True)
        fixture_bytes[path] = bytes((index,))
        path.write_bytes(fixture_bytes[path])
    cargo.chmod(0o755)
    first = run_epoch(epoch_program, root)
    stable = run_epoch(epoch_program, root)
    if (
        first.returncode != 0
        or stable.returncode != 0
        or first.stdout != stable.stdout
        or re.fullmatch(r"[0-9a-f]{64}\n", first.stdout) is None
    ):
        raise SystemExit("compiler epoch stable-reuse positive control failed")
    cargo.chmod(0o644)
    nonexecutable_cargo = run_epoch(epoch_program, root)
    cargo.chmod(0o755)
    if (
        nonexecutable_cargo.returncode == 0
        or "executable regular nonsymlink" not in nonexecutable_cargo.stderr
    ):
        raise SystemExit("compiler epoch nonexecutable-Cargo negative control failed")
    rlib.write_bytes(fixture_bytes[rlib])
    metadata_only = run_epoch(epoch_program, root)
    if metadata_only.returncode != 0 or metadata_only.stdout != first.stdout:
        raise SystemExit("compiler epoch used metadata instead of stable content")
    cargo.write_bytes(b"changed stage1 Cargo")
    cargo_changed = run_epoch(epoch_program, root)
    cargo.write_bytes(fixture_bytes[cargo])
    cargo.chmod(0o755)
    if cargo_changed.returncode != 0 or cargo_changed.stdout == first.stdout:
        raise SystemExit("compiler epoch ignored Cargo content drift")
    host_rlib.write_bytes(b"changed host sysroot")
    host_changed = run_epoch(epoch_program, root)
    host_rlib.write_bytes(fixture_bytes[host_rlib])
    if host_changed.returncode != 0 or host_changed.stdout == first.stdout:
        raise SystemExit("compiler epoch ignored host rlib content drift")
    host_rmeta.write_bytes(b"changed host metadata")
    host_metadata_changed = run_epoch(epoch_program, root)
    host_rmeta.write_bytes(fixture_bytes[host_rmeta])
    if (
        host_metadata_changed.returncode != 0
        or host_metadata_changed.stdout == first.stdout
    ):
        raise SystemExit("compiler epoch ignored host rmeta content drift")
    host_so.write_bytes(b"changed host shared library")
    host_so_changed = run_epoch(epoch_program, root)
    host_so.write_bytes(fixture_bytes[host_so])
    if host_so_changed.returncode != 0 or host_so_changed.stdout == first.stdout:
        raise SystemExit("compiler epoch ignored host libstd SO content drift")
    cargo.unlink()
    missing_cargo = run_epoch(epoch_program, root)
    cargo.write_bytes(fixture_bytes[cargo])
    cargo.chmod(0o755)
    if missing_cargo.returncode == 0 or "stage1 cargo" not in missing_cargo.stderr:
        raise SystemExit("compiler epoch missing-Cargo negative control failed")
    cargo.unlink()
    cargo.symlink_to(rustc)
    symbolic_cargo = run_epoch(epoch_program, root)
    cargo.unlink()
    cargo.write_bytes(fixture_bytes[cargo])
    cargo.chmod(0o755)
    if symbolic_cargo.returncode == 0 or "stage1 cargo" not in symbolic_cargo.stderr:
        raise SystemExit("compiler epoch symlink-Cargo negative control failed")
    host_rmeta.unlink()
    missing_host_pair = run_epoch(epoch_program, root)
    host_rmeta.write_bytes(fixture_bytes[host_rmeta])
    if (
        missing_host_pair.returncode == 0
        or "host sysroot lacks rlib or rmeta inputs" not in missing_host_pair.stderr
    ):
        raise SystemExit("compiler epoch missing-host-rmeta negative control failed")
    host_rlib.unlink()
    missing_host_rlib = run_epoch(epoch_program, root)
    host_rlib.write_bytes(fixture_bytes[host_rlib])
    if (
        missing_host_rlib.returncode == 0
        or "host sysroot lacks rlib or rmeta inputs" not in missing_host_rlib.stderr
    ):
        raise SystemExit("compiler epoch missing-host-rlib negative control failed")
    host_so.unlink()
    missing_host_so = run_epoch(epoch_program, root)
    host_so.write_bytes(fixture_bytes[host_so])
    if (
        missing_host_so.returncode == 0
        or "expected one host libstd SO" not in missing_host_so.stderr
    ):
        raise SystemExit("compiler epoch missing-host-libstd-SO negative control failed")
    host_so.unlink()
    host_so.symlink_to(host_rlib)
    symbolic_host_so = run_epoch(epoch_program, root)
    host_so.unlink()
    host_so.write_bytes(fixture_bytes[host_so])
    if (
        symbolic_host_so.returncode == 0
        or "regular nonsymlink file" not in symbolic_host_so.stderr
    ):
        raise SystemExit("compiler epoch symlink-host-libstd-SO negative control failed")
    renamed_rlib = rlib.with_name("libcore-renamed.rlib")
    renamed_rmeta = rmeta.with_name("libcore-renamed.rmeta")
    rlib.rename(renamed_rlib)
    rmeta.rename(renamed_rmeta)
    path_changed = run_epoch(epoch_program, root)
    renamed_rlib.rename(rlib)
    renamed_rmeta.rename(rmeta)
    if path_changed.returncode != 0 or path_changed.stdout == first.stdout:
        raise SystemExit("compiler epoch ignored a changed relative path")
    rlib.write_bytes(b"changed compiler input")
    changed = run_epoch(epoch_program, root)
    if changed.returncode != 0 or changed.stdout == first.stdout:
        raise SystemExit(
            "compiler epoch build-interval content mutation negative control failed"
        )
    driver.unlink()
    missing = run_epoch(epoch_program, root)
    driver.write_bytes(fixture_bytes[driver])
    if missing.returncode == 0 or "one rustc driver SO" not in missing.stderr:
        raise SystemExit("compiler epoch missing-driver negative control failed")
    duplicate_backend = backend.with_name("librustc_codegen_cranelift-other.so")
    duplicate_backend.write_bytes(b"backend")
    duplicate = run_epoch(epoch_program, root)
    duplicate_backend.unlink()
    if duplicate.returncode == 0 or "one Cranelift backend SO" not in duplicate.stderr:
        raise SystemExit("compiler epoch duplicate-backend negative control failed")
    hardlink_base = run_epoch(epoch_program, root)
    hardlinks = (
        (root / "cargo-hardlink", cargo),
        (root / "host-rlib-hardlink", host_rlib),
        (root / "target-rlib-hardlink", rlib),
    )
    for alias, source in hardlinks:
        alias.hardlink_to(source)
    if any(source.stat().st_nlink != 2 for _, source in hardlinks):
        raise SystemExit("compiler epoch nlink2 fixture setup failed")
    hardlinked_first = run_epoch(epoch_program, root)
    hardlinked_stable = run_epoch(epoch_program, root)
    for alias, _ in hardlinks:
        alias.unlink()
    if (
        hardlink_base.returncode != 0
        or hardlinked_first.returncode != 0
        or hardlinked_stable.returncode != 0
        or hardlinked_first.stdout != hardlink_base.stdout
        or hardlinked_stable.stdout != hardlinked_first.stdout
    ):
        raise SystemExit("compiler epoch nlink2 stable positive control failed")
    rmeta.unlink()
    rmeta.symlink_to(rlib)
    symbolic = run_epoch(epoch_program, root)
    if symbolic.returncode == 0 or "nonsymlink" not in symbolic.stderr:
        raise SystemExit("compiler epoch symlink negative control failed")

# One entry per line that spells the Wasm triple, in file order: the exact
# stripped line with the triple written as `<triple>`, how PolyASM replaces
# it, and the counterpart. `rebuilt` compiles the same package for the PolyASM
# target in this phase; `paired` names the phase that already builds and runs
# the same guest, or a crate that guest carries, as `.poly`; `declared` names
# the counterpart a target list, a Cargo table or a deployment recipe points
# at; and `documented` is prose or a fixture that builds nothing.
registry = {
    ".cargo/config.toml": (
        (
            "[target.<triple>]",
            "declared",
            "no Cargo table serves the built-in PolyASM target",
        ),
    ),
    ".vscode/launch.json": (
        (
            '"<triple>",',
            "declared",
            "bench-module-polyasm builds the same guests for the PolyASM target",
        ),
    ),
    "DELEGATE.md": (
        (
            "로 결정되며, 오프로딩할 수 없는 fallback 이 `<triple>` 으로",
            "documented",
            "the immutable handoff restating the required Wasm fallback",
        ),
        (
            "수 있도록 이 레포지토리 내 모든 `<triple>` 타겟을 교체할 수 있어야",
            "documented",
            "the immutable handoff restating requirement 18",
        ),
    ),
    "Justfile": (
        (
            "--target 'x86_64-unknown-linux-gnu' --target '<triple>' \\",
            "declared",
            "bench-module-polyasm builds the same guests for the PolyASM target",
        ),
        (
            'just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --features \'std\' --manifest-path \'{}\' --target <triple> \\;',
            "paired",
            "the unchanged S3 services phase",
        ),
        (
            'just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct-scenario-get-http-server --features std --target <triple>',
            "rebuilt",
            "wasm-direct-scenario-get-http-server",
        ),
        (
            'just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct-scenario-log-filter-http-server --features std --target <triple>',
            "rebuilt",
            "wasm-direct-scenario-log-filter-http-server",
        ),
        (
            'just _cargo_build_artifact "{{ BENCHMARK_TARGET_DIR }}" --package wasm-direct-scenario-log-filter-pipe --features std --target <triple>',
            "paired",
            "the unchanged log-filter phase",
        ),
        (
            "@just build-s3-services --target '<triple>'",
            "paired",
            "the unchanged S3 services phase",
        ),
        (
            '@just _cargo_run "build --package \'hello-world\' --target \'<triple>\'"',
            "rebuilt",
            "hello-world",
        ),
        (
            "@just build-s3-services --release --target '<triple>'",
            "paired",
            "the unchanged S3 services phase",
        ),
        (
            "@just build-s3-services --profile production --target '<triple>'",
            "paired",
            "the unchanged S3 services phase",
        ),
    ),
    "LANG.md": (
        (
            "14. `polyasm` 은 그 자체로 실행할 수 있는 바이트코드이자 언어 "
            "역할도 겸한다. 즉, Rust 에겐 `polyasm-unknown-unknown` target "
            "으로 존재해야 하므로 rust 용 target 을 구현해야 한다. 그 반대 "
            "방향 트랜스컴파일도 가능하여 실행가능한 단일 Rust 소스 파일로도 "
            "작성할 수 있어야 한다. `polytime` CLI 를 만들어 마치 `wasmtime` "
            "처럼 `.poly` 를 실행할 수 있어야 한다. eBPF, DPA 등 "
            "오프로딩가능한 메소드는 Cost 계산을 기준으로 최대한 오프로딩해야 "
            "하며, 그 방정식은 `paper-indis-2026` 에서 제시되었다. 모든 "
            "JIT/AOT 는 `cranelift` 를 활용해 구현해야 하며, LLVM 이 필요한 "
            "경우 `cranelift -> LLVM` 브릿지를 구현해 번역한다. `eBPF` 의 "
            "경우 메모리 가드 없이 native 속도로 동작해야 하며, kernel-space "
            "와 userspace 중 어디에서 돌릴지는 `trait Always<LinuxSafe>` 등의 "
            "여부에 따라 결정한다. 오프로딩할 수 없는 fallback 파트는 "
            "`<triple>` 으로 컴파일해야 하며, `wasmtime` 등 외부 런타임은 "
            "절대 활용할 수 없다.",
            "documented",
            "the language rule naming the Wasm fallback this target replaces",
        ),
        (
            "27. `polyasm-unknown-unknown` 바이트코드는 Little Endian, Big "
            "Endian 인지 정의하지 않았다. 즉, byte 캐스팅은 반드시 명시적인 "
            "endian 제시를 통해서만 가능하며, 그 외의 모든 시도는 컴파일 "
            "시점에서 에러로 규정되어야 한다. Native Endian 은 지원하지 "
            "않는다. 바이트코드 자체에는 `<triple>` 과 같은 endian 으로 "
            "저장한다.",
            "documented",
            "the language rule holding the bytecode to the Wasm byte order",
        ),
    ),
    "PROMPTS.md": (
        (
            "18. Connected Data Lake, ePipe 논문에서 사용한 wasm 코드들을 "
            "모두 polyasm 타겟으로 빌드해 실행할 수 있어야 한다. 즉, wasmtime "
            "의존성이 추후에 완전히 없어질 수 있도록 이 레포지토리 내 모든 "
            "`<triple>` 타겟을 교체할 수 있어야 한다. 이때 성능은 기존 대비 "
            "동일하거나 더 우수해야만 한다.",
            "documented",
            "requirement 18 itself, the rule this registry enforces",
        ),
    ),
    "hack/polyasm/validate.sh": (
        (
            'local PROBE_MODULE="${PROBE_TARGET_DIRECTORY}/<triple>/${PROFILE_DIRECTORY}/${ARTIFACT}"',
            "paired",
            "the shared fixed-memory builder of the four unchanged guests",
        ),
        (
            '--target <triple> \\',
            "paired",
            "the shared fixed-memory builder of the four unchanged guests",
        ),
        (
            '--target <triple> \\',
            "paired",
            "the shared fixed-memory builder of the four unchanged guests",
        ),
        (
            '--target <triple> \\',
            "rebuilt",
            "wasm-direct-scenario-log-filter-http-server",
        ),
        (
            'EPIPE_GUEST_WASM_MODULE="${EPIPE_GUEST_WASM_TARGET}/<triple>/production/demo_epipe_guest.wasm"',
            "paired",
            "demo-epipe-guest, built for the PolyASM target in this phase",
        ),
        (
            'LOG_FILTER_WASM_MODULE="${LOG_FILTER_WASM_TARGET}/<triple>/release/wasm_direct_scenario_log_filter_pipe.wasm"',
            "paired",
            "log-filter-pipe, built for the PolyASM target in this phase",
        ),
        (
            'Q6_WASM_MODULE="${Q6_TARGET_DIRECTORY}/<triple>/release/indis26_lakehouse_q6_guest.wasm"',
            "paired",
            "the Q6 guest, built for the PolyASM target in this phase",
        ),
        (
            '"${S3_WASM_TARGET}/<triple>/production" \\',
            "paired",
            "each S3 service, built for the PolyASM target in this phase",
        ),
    ),
    "contrib/cxl-experiments/src/bin/epipe_auxiliary_campaign.rs": (
        (
            '"<triple>",',
            "paired",
            "demo-epipe-guest, built as `.poly` by the scalar ePipe phase",
        ),
        (
            '.join("<triple>")',
            "paired",
            "demo-epipe-guest, built as `.poly` by the scalar ePipe phase",
        ),
    ),
    "contrib/cxl-experiments/src/bin/epipe_capability_campaign.rs": (
        (
            '.join("<triple>")',
            "paired",
            "demo-epipe-guest, built as `.poly` by the scalar ePipe phase",
        ),
        (
            '.arg("<triple>")',
            "paired",
            "demo-epipe-guest, built as `.poly` by the scalar ePipe phase",
        ),
    ),
    "contrib/cxl-experiments/src/bin/epipe_primary_campaign.rs": (
        (
            '.join("<triple>")',
            "paired",
            "demo-epipe-guest, built as `.poly` by the scalar ePipe phase",
        ),
        (
            '"<triple>",',
            "paired",
            "demo-epipe-guest, built as `.poly` by the scalar ePipe phase",
        ),
        (
            '"<triple>",',
            "paired",
            "demo-epipe-guest, built as `.poly` by the scalar ePipe phase",
        ),
        (
            '.join("<triple>")',
            "paired",
            "demo-epipe-guest, built as `.poly` by the scalar ePipe phase",
        ),
    ),
    "contrib/demo-cxl-guest/Cargo.toml": (
        (
            '# (loaded by the runner via `NativeWorkModule`) or to `<triple>`.',
            "documented",
            "a manifest comment naming the two targets the guest is built for",
        ),
    ),
    "contrib/indis26-lakehouse-q6/Containerfile.storage": (
        (
            'contrib/indis26-lakehouse-q6/target/<triple>/release/indis26_lakehouse_q6_guest.wasm \\',
            "declared",
            "indis26-lakehouse-q6-server carries the polyasm feature built here",
        ),
    ),
    "contrib/indis26-lakehouse-q6/deployment/OPEN-GATES.md": (
        (
            '`nightly-2026-06-25` and `<triple>`.',
            "documented",
            "a deployment note recording the toolchain one frozen run used",
        ),
    ),
    "contrib/indis26-lakehouse-q6/rust-toolchain.toml": (
        (
            'targets = ["<triple>"]',
            "declared",
            "the PolyASM target ships in the polyasm-stage1 toolchain, not rustup",
        ),
    ),
    "contrib/polyasm/README.md": (
        (
            'endian false positive. The current nightly `<triple>` baseline',
            "documented",
            "the PolyASM README naming the endian baseline it contrasts",
        ),
        (
            '`<triple>` and to `polyasm-unknown-unknown` under the same',
            "documented",
            "the PolyASM README naming both targets of one endian comparison",
        ),
    ),
    "contrib/polyasm-cli/tests/cargo_recovery/endian_diagnostics.rs": (
        (
            '"<triple>",',
            "documented",
            "the endian diagnostic fixture contrasting the two target triples",
        ),
    ),
    "crates/wasm-direct-core/benches/dylib.rs": (
        (
            '"../../target/<triple>/release/hello_world.wasm";',
            "rebuilt",
            "hello-world",
        ),
        (
            '"../../target/<triple>/release/hello_world.wasm"',
            "rebuilt",
            "hello-world",
        ),
    ),
    "crates/wasm-direct-http/Cargo.toml": (
        (
            "[target.<triple>.dependencies]",
            "rebuilt",
            "wasm-direct-scenario-get-http-server",
        ),
    ),
    "crates/wasm-direct-s3v4/Cargo.toml": (
        (
            "[target.<triple>.dependencies]",
            "paired",
            "each S3 service, rebuilt through cdl without this table",
        ),
    ),
    "experiment.sh": (
        (
            'just _cargo_build_artifact "${workdir}" --package '
            'wasm-direct-scenario-log-filter-http-server --features std '
            '--target <triple>',
            "rebuilt",
            "wasm-direct-scenario-log-filter-http-server",
        ),
    ),
    "hack/polyasm/bench-module-replacement.sh": (
        (
            '--target <triple> --target-dir "${GUEST_TARGET}" \\',
            "rebuilt",
            "wasm-direct-scenario-get-http-server",
        ),
        (
            'WASM_MODULES="${GUEST_TARGET}/<triple>/${PROFILE_DIRECTORY}"',
            "rebuilt",
            "wasm-direct-scenario-log-filter-http-server",
        ),
    ),
    "rust-toolchain.toml": (
        (
            'targets = ["<triple>", "wasm32-wasip2"]',
            "declared",
            "the PolyASM target ships in the polyasm-stage1 toolchain, not rustup",
        ),
    ),
}

# A derived, vendored or symbolic path carries no build of this repository,
# so the walk prunes those and reads every other regular file under it.
pruned = {
    ".git", "3rd", "archive", "backups", "build", "related-works", "target"
}
observed = {}
for parent, directories, names in os.walk("."):
    directories[:] = sorted(
        name for name in directories if name not in pruned
    )
    for name in sorted(names):
        path = Path(parent, name)
        if path.is_symlink() or not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError as error:
            raise SystemExit(f"cannot read replacement inventory file {path}: {error}")
        if marker.encode() not in data:
            continue
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as error:
            raise SystemExit(
                f"replacement inventory file is not strict UTF-8: {path}: {error}"
            )
        observed[str(path)] = text
if set(observed) != set(registry):
    raise SystemExit(
        "the registered Wasm inventory differs from the spelled one: "
        + " ".join(sorted(set(observed) ^ set(registry)))
    )

kinds = []
for path, entries in registry.items():
    spelled = [
        (number, line.strip())
        for number, line in enumerate(observed[path].splitlines(), start=1)
        if marker in line
    ]
    if len(spelled) != len(entries):
        raise SystemExit(
            f"{path} spells {len(spelled)} Wasm targets, "
            f"{len(entries)} are registered"
        )
    for (number, line), (text, kind, note) in zip(spelled, entries):
        if line != text.replace(placeholder, marker):
            raise SystemExit(
                f"{path}:{number}: unregistered Wasm target: {line}"
            )
        if kind not in kind_names:
            raise SystemExit(f"{path}:{number}: unknown kind: {kind}")
        if not note:
            raise SystemExit(f"{path}:{number}: a replacement needs its note")
        kinds.append(kind)

rebuilt = {
    note
    for entries in registry.values()
    for _, kind, note in entries
    if kind == "rebuilt"
}
if len(rebuilt_here) != len(set(rebuilt_here)) or rebuilt != set(rebuilt_here):
    raise SystemExit("the rebuilt Wasm replacements differ from this gate")
print(
    f"Wasm replacement inventory passed: {len(kinds)} spellings in "
    f"{len(registry)} files, rebuilt={kinds.count('rebuilt')} "
    f"paired={kinds.count('paired')} declared={kinds.count('declared')} "
    f"documented={kinds.count('documented')}"
)
PY
require_text crates/wasm-direct/src/bench.rs \
    'the criterion driver has no PolyASM engine' \
    'the criterion driver must still name why bench-module needs a counterpart'
require_text contrib/polyasm-format/src/work.rs \
    'must dispatch the numeric ID serialized in' \
    'the bench-module counterpart must still rest on numeric-only work dispatch'
require_text Justfile \
    '^bench-module-polyasm ' \
    'Justfile does not expose the PolyASM counterpart of bench-module'
require_text hack/polyasm/bench-module-replacement.sh \
    'cargo \+polyasm-stage1 build --locked' \
    'the bench-module counterpart must build the compiler-owned target'
require_text DESIGN-POLY-OTHERS.md \
    'sorted paths\+bytes of regular nonsymlink rustc/Cargo, sole driver/backend SO, paired host/PolyASM rlib/rmeta and sole host libstd SO' \
    'the support-crate design must bind replacement builds to compiler content'
require_text DESIGN-POLY-OTHERS.md \
    'The digest names `GUEST_TARGET`: equal bytes reuse, changes select a retained directory, and the post-PolyASM hash must match' \
    'the support-crate design must retain old compiler epochs without stale reuse'
require_text hack/polyasm/bench-module-replacement.sh \
    'wasm_replacement_campaign\.py' \
    'the replacement command must execute the paired campaign'
require_text DESIGN-POLY-OTHERS.md \
    'route-client groups die at the 30s deadline' \
    'the replacement design must fail closed at route readiness deadlines'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^ROUTE_READY_TIMEOUT_SECONDS = 30\.0$' \
    'the replacement route readiness deadline must remain exact'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^HTTP_CLIENT_TIMEOUT_SECONDS = 30\.0$' \
    'every replacement HTTP client must retain an exact external deadline'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'invocation_deadline = time\.monotonic\(\) \+ HTTP_CLIENT_TIMEOUT_SECONDS' \
    'each replacement HTTP client must own a fresh deadline'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'invocation_deadline = min\(invocation_deadline, deadline\)' \
    'route readiness must constrain each client deadline'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^PROCESS_GROUP_KILL = Path\("/usr/bin/kill"\)$' \
    'the replacement timeout must retain its privileged group-kill helper'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'regular_file\(PROCESS_GROUP_KILL\)' \
    'the replacement runtime must preflight its group-kill helper'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'start_new_session=True' \
    'replacement subprocess groups must start in an independent session'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^def open_process_group\(' \
    'replacement clients and gateways must share one group opener'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'return open_process_group\(\[\*args\.runtime_prefix, \*command\], cwd\)' \
    'each replacement gateway must own an independent process group'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^def close_process_group\(' \
    'replacement clients and gateways must share one group cleanup primitive'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^PROCESS_GROUP_TERM_GRACE_SECONDS = 0\.25$' \
    'replacement gateway cleanup must retain its TERM grace'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'signal_process_group\(process_group, signal\.SIGKILL, prefix\)' \
    'timed replacement clients must kill their complete process group'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'if process_group_exists\(process\.pid\):' \
    'bounded replacement commands must close residual process groups'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'deadline=deadline' \
    'route readiness must pass its absolute deadline into the client'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^def self_test_process_group_deadline\(' \
    'the replacement campaign must retain deadline and orphan controls'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^        self_test_process_group_deadline\(\)$' \
    'the replacement campaign must execute its deadline and orphan controls'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^def self_test_privileged_gateway_cleanup\(' \
    'the replacement campaign must retain privileged gateway orphan controls'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'residual-parent-0' \
    'the replacement campaign must retain successful residual-child controls'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'residual-parent-7' \
    'the replacement campaign must retain nonzero residual-child controls'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'privileged-residual-0' \
    'the replacement campaign must retain privileged residual-child controls'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^    processes = \{\}$' \
    'the replacement HTTP campaign must protect a partially opened gateway set'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^        processes\["polyasm"\] = gateway_opener\($' \
    'the first replacement gateway must be inserted inside cleanup protection'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^        processes\["wasmtime"\] = gateway_opener\($' \
    'the second replacement gateway must be inserted inside cleanup protection'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'second gateway spawn failure left an orphan' \
    'the replacement campaign must retain its partial-spawn orphan control'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^WARMUP = 2$' \
    'the replacement campaign must own two exact warmups'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^SAMPLES = 9$' \
    'the replacement campaign must own nine exact measured pairs'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'schema.*hello-world-v2' \
    'the replacement hello parser must require its exact v2 schema'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^def verify_selected_receipts\(' \
    'the replacement campaign must verify selected receipt structure'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^def verify_polyasm_gateway_record\(' \
    'the replacement HTTP parser must require its exact v7 schema'
require_text hack/polyasm/wasm_replacement_campaign.py \
    '^def self_test_selected_receipts\(' \
    'the replacement campaign must retain parser mutation controls'
require_text hack/polyasm/wasm_replacement_campaign.py \
    'and set\(inventory\) != set\(specs\)' \
    'warmup and readiness records may repeat only within the exact workload inventory'
require_text crates/hello-world-runner/src/main.rs \
    'HELLO_WORLD_EXECUTION schema=hello-world-v2' \
    'the unchanged hello runner must publish the selected-receipt v2 schema'
require_text crates/hello-world-runner/src/main.rs \
    'verify_selected_output_oracle' \
    'the unchanged hello runner must bind its selected execution to the oracle'
require_text crates/hello-world-runner/src/main.rs \
    'selected\.completion_sequence\(\)' \
    'the unchanged hello runner must publish global completion order'
require_text crates/wasm-direct/src/gateway/polyasm.rs \
    'schema=selected-plan-v7' \
    'the PolyASM gateway must publish the selected-plan v7 schema'
require_text crates/wasm-direct/src/gateway/polyasm.rs \
    'fn retained_candidates\(' \
    'the PolyASM gateway must keep artifact-wide candidates separate'
require_text crates/wasm-direct/src/gateway/polyasm.rs \
    'verify_selected_output_oracle' \
    'the PolyASM gateway must bind selected execution to the response oracle'
require_text crates/wasm-direct/src/gateway/polyasm.rs \
    'selected\.completion_sequence\(\)' \
    'the PolyASM gateway must publish global completion order'
require_text hack/polyasm/validate.sh \
    '^v7_repeated = v7_control\.replace\(' \
    'the general v7 validator must permit completion-distinguished repeated identities'
require_text hack/polyasm/validate.sh \
    '^direct_negative_controls = \{' \
    'the direct S3 v7 validator must retain its mutation controls'
require_text hack/polyasm/validate.sh \
    'failed S3 v7 execution evidence' \
    'the direct S3 v7 validator must reject producer error records'
python3 -B hack/polyasm/wasm_replacement_campaign.py \
    --self-test-selected-receipts
python3 -B hack/polyasm/wasm_replacement_campaign.py \
    --self-test-privileged-process-group
require_text hack/polyasm/wasm_replacement_campaign.py \
    'if medians\["polyasm"\] > medians\["wasmtime"\]:' \
    'the replacement campaign must reject a slower PolyASM median'
for SOCKET_IMPORT in bind-tcp-raw connect-tcp-raw listen; do
    require_text contrib/polyasm-format/src/syscall.rs \
        "wasm-direct::interface::socket::${SOCKET_IMPORT}" \
        "the unchanged hello-world workload requires socket::${SOCKET_IMPORT}"
done
require_text contrib/polyasm-format/src/syscall.rs \
    'wasm-direct::interface::socket-stream::accept-multishot-raw' \
    'the unchanged log-filter workload requires socket-stream::accept-multishot-raw'
require_text crates/wasm-direct-http/Cargo.toml \
    'serde = ["dep:serde", "wasm-direct-core/serde"]' \
    'the unchanged get-http query requires core path serde'
for SOCKET_ID in \
    SocketAcceptMultishotRaw \
    SocketBindTcpRaw \
    SocketConnectTcpRaw \
    SocketListen
do
    require_text contrib/polyasm-host/src/linked_core_abi.rs \
        "Id::${SOCKET_ID} =>" \
        "the unchanged hello-world workload lacks ${SOCKET_ID} dispatch"
    require_text contrib/polyasm-host/src/budgeted_core_host.rs \
        "Id::${SOCKET_ID}, CoreCallBudget::Fixed" \
        "the unchanged hello-world workload lacks ${SOCKET_ID} admission"
done
python3 - \
    scenarios/log-filter-http-server/src/lib.rs \
    scenarios/log-filter-http-server/Cargo.toml \
    Cargo.toml \
    contrib/wasm-direct-pipe/Cargo.toml \
    contrib/wasm-direct-pipe-filesrc/Cargo.toml \
    contrib/wasm-direct-pipe-sha256sum/Cargo.toml \
    scenarios/log-filter-pipe/Cargo.toml <<'PY'
from pathlib import Path
import re
import sys
import tomllib


def regular_repository_file(path):
    current = Path()
    for component in path.parts:
        current /= component
        if current.is_symlink():
            raise SystemExit(f"a registered HTTP compatibility path is symbolic: {path}")
    if not current.is_file():
        raise SystemExit(f"a registered HTTP compatibility input is not regular: {path}")
    return current


paths = [regular_repository_file(Path(value)) for value in sys.argv[1:]]
source, manifest, root_manifest, pipe_manifest, filesrc_manifest, sha_manifest, log_manifest = paths
source_text = source.read_text(encoding="utf-8")
pipe_import = re.findall(
    r"(?<![A-Za-z0-9_])wasm_direct_pipe(?![A-Za-z0-9_])", source_text
)
if source_text.count("use wasm_direct_pipe::{") != 1 or len(pipe_import) != 1:
    raise SystemExit("the protected HTTP source lost its exact pipe import")
document = tomllib.loads(manifest.read_text(encoding="utf-8"))
dependencies = document.get("dependencies", {})
expected_dependencies = {
    "serde": {"workspace": True, "features": ["derive"]},
    "wasm-direct-core": {"workspace": True},
    "wasm-direct-http": {
        "workspace": True,
        "features": ["macros", "serde-urlencoded"],
    },
    "wasm-direct-pipe": {"workspace": True},
    "wasm-direct-pipe-filesrc": {"workspace": True},
    "wasm-direct-pipe-sha256sum": {"workspace": True},
    "wasm-direct-scenario-log-filter-pipe": {"path": "../log-filter-pipe"},
}
if dependencies != expected_dependencies:
    raise SystemExit("the HTTP workload dependency closure is not exact")
facades = (
    "wasm-direct-pipe",
    "wasm-direct-pipe-filesrc",
    "wasm-direct-pipe-sha256sum",
)
pipe = dependencies["wasm-direct-scenario-log-filter-pipe"]
dependency = manifest.parent / pipe["path"]
expected = Path("scenarios/log-filter-pipe")
dependency_manifest = regular_repository_file(dependency / "Cargo.toml")
if (
    dependency.is_symlink()
    or dependency.resolve(strict=True) != expected.resolve(strict=True)
    or dependency_manifest != dependency / "Cargo.toml"
):
    raise SystemExit("the HTTP pipe path dependency is not exact")

root = tomllib.loads(root_manifest.read_text(encoding="utf-8"))
members = root["workspace"]["members"]
workspace_dependencies = root["workspace"]["dependencies"]
facade_paths = {
    "wasm-direct-pipe": "contrib/wasm-direct-pipe",
    "wasm-direct-pipe-filesrc": "contrib/wasm-direct-pipe-filesrc",
    "wasm-direct-pipe-sha256sum": "contrib/wasm-direct-pipe-sha256sum",
}
for name, path in facade_paths.items():
    if members.count(path) != 1:
        raise SystemExit(f"workspace membership is not exact for {name}")
    if workspace_dependencies.get(name) != {"path": path}:
        raise SystemExit(f"workspace dependency is not exact for {name}")

expected_features = {
    "default": [],
    "std": [
        "serde/std",
        "wasm-direct-core/std",
        "wasm-direct-http/std",
        "wasm-direct-pipe/std",
        "wasm-direct-pipe-filesrc/std",
        "wasm-direct-pipe-sha256sum/std",
        "wasm-direct-scenario-log-filter-pipe/std",
    ],
    "tracing": [
        "wasm-direct-core/tracing",
        "wasm-direct-http/tracing",
        "wasm-direct-pipe/tracing",
        "wasm-direct-pipe-filesrc/tracing",
        "wasm-direct-pipe-sha256sum/tracing",
        "wasm-direct-scenario-log-filter-pipe/tracing",
    ],
    "unwind": ["wasm-direct-core/panic"],
    "debug-counter": [
        "wasm-direct-core/debug-counter",
        "wasm-direct-pipe/debug-counter",
        "wasm-direct-pipe-filesrc/debug-counter",
        "wasm-direct-pipe-sha256sum/debug-counter",
        "wasm-direct-scenario-log-filter-pipe/debug-counter",
    ],
}
if document.get("features") != expected_features:
    raise SystemExit("the HTTP workload feature closure is not exact")

facade_documents = {
    "wasm-direct-pipe": tomllib.loads(pipe_manifest.read_text(encoding="utf-8")),
    "wasm-direct-pipe-filesrc": tomllib.loads(filesrc_manifest.read_text(encoding="utf-8")),
    "wasm-direct-pipe-sha256sum": tomllib.loads(sha_manifest.read_text(encoding="utf-8")),
}
core_features = {
    "wasm-direct-pipe": ["epipe-stream"],
    "wasm-direct-pipe-filesrc": ["epipe-filesrc", "epipe-stream"],
    "wasm-direct-pipe-sha256sum": ["epipe-sha256sum", "epipe-stream"],
}
for name, facade in facade_documents.items():
    if facade["package"]["name"] != name or facade["features"]["default"] != []:
        raise SystemExit(f"{name} is not the exact no-default facade")
    if facade["dependencies"].get("wasm-direct-core") != {
        "workspace": True,
        "features": core_features[name],
    }:
        raise SystemExit(f"{name} has an incomplete core feature closure")
PY
python3 - \
    contrib/wasm-direct-pipe/src/lib.rs \
    contrib/wasm-direct-pipe-filesrc/src/lib.rs \
    contrib/wasm-direct-pipe-sha256sum/src/lib.rs \
    crates/wasm-direct-core/Cargo.toml \
    crates/wasm-direct-core/src/epipe/mod.rs \
    crates/wasm-direct-core/src/epipe/legacy.rs <<'PY'
from pathlib import Path
import sys
import tomllib


def read_regular(path):
    current = Path()
    for component in path.parts:
        current /= component
        if current.is_symlink():
            raise SystemExit(f"an HTTP facade authority is symbolic: {path}")
    if not current.is_file():
        raise SystemExit(f"an HTTP facade authority is not regular: {path}")
    return current.read_text(encoding="utf-8")


pipe, filesrc, sha, core_manifest, core_module, legacy = [
    read_regular(Path(value)) for value in sys.argv[1:]
]
required_once = {
    "pipe Node export": (pipe, "pub use wasm_direct_core::epipe::{Node, NodeInstance};"),
    "pipe Bytes export": (pipe, "pub use bytes::Bytes;"),
    "pipe Stream export": (pipe, "epipe::Node, futures::Stream"),
    "FileSrc facade": (filesrc, "pub struct FileSrc"),
    "FileSrc builder": (filesrc, "type Builder = wasm_direct_core::epipe::builtins::FileSrcBuilder;"),
    "Sha256Sum facade": (sha, "pub struct Sha256Sum {}"),
    "Sha256Sum builder": (sha, "type Builder = wasm_direct_core::epipe::builtins::Sha256SumBuilder;"),
    "legacy module": (core_module, "mod legacy;"),
    "legacy export": (core_module, "pub use self::legacy::{Node, NodeInstance};"),
    "legacy Node trait": (legacy, "pub trait Node: Serialize"),
    "legacy anonymous stream": (legacy, "pub fn anonymous<S>(stream: S) -> Self"),
    "legacy arity": (legacy, "if N > 1 || num_srcs != N"),
    "zero-source completion": (legacy, "if this.polling_eof || !this.source_required"),
}
for label, (text, fragment) in required_once.items():
    if text.count(fragment) != 1:
        raise SystemExit(f"HTTP compatibility lost exact {label}")

features = tomllib.loads(core_manifest)["features"]
expected = {
    "epipe-stream": ["bytes", "epipe-runtime"],
    "epipe-filesrc": ["builtins-fs", "epipe-stream"],
    "epipe-sha256sum": ["dep:hex", "dep:ring", "epipe-stream"],
}
for feature, closure in expected.items():
    if features.get(feature) != closure:
        raise SystemExit(f"core feature {feature} closure is not exact")
PY
LOG_FILTER_HTTP_WASM_TARGET="${TEMPORARY_DIRECTORY}/log-filter-http-wasm-target"
cargo build --locked \
    --manifest-path scenarios/log-filter-http-server/Cargo.toml \
    --package wasm-direct-scenario-log-filter-http-server \
    --lib \
    --no-default-features \
    --target wasm32-unknown-unknown \
    --target-dir "${LOG_FILTER_HTTP_WASM_TARGET}"
remove_validation_directory "${LOG_FILTER_HTTP_WASM_TARGET}"

# A rebuilt package is a protected Wasm workload source compiled unchanged for
# the compiler-owned target: no guest source is edited, only its target is.
POLYASM_REPLACEMENT_TARGET="${TEMPORARY_DIRECTORY}/polyasm-replacement-target"
for POLYASM_REPLACEMENT_PACKAGE in "${POLYASM_REPLACEMENT_PACKAGES[@]}"; do
    POLYASM_REPLACEMENT_CRATE="${POLYASM_REPLACEMENT_PACKAGE//-/_}"
    POLYASM_REPLACEMENT_MODULE="${POLYASM_REPLACEMENT_TARGET}/polyasm-unknown-unknown/debug/${POLYASM_REPLACEMENT_CRATE}.poly"
    cargo +polyasm-stage1 build --locked \
        --package "${POLYASM_REPLACEMENT_PACKAGE}" \
        --target polyasm-unknown-unknown \
        --target-dir "${POLYASM_REPLACEMENT_TARGET}"
    if [ ! -s "${POLYASM_REPLACEMENT_MODULE}" ]; then
        echo "Error: a PolyASM replacement module is missing or empty: ${POLYASM_REPLACEMENT_MODULE}" >&2
        exit 1
    fi
    "${POLYTIME}" validate "${POLYASM_REPLACEMENT_MODULE}"
    echo "PolyASM replacement build-validated: ${POLYASM_REPLACEMENT_PACKAGE}"
done
remove_validation_directory "${POLYASM_REPLACEMENT_TARGET}"

./hack/polyasm/bench-module-replacement.sh dev \
    hello-world \
    wasm-direct-scenario-get-http-server \
    wasm-direct-scenario-log-filter-http-server
python3 hack/polyasm/wasm_replacement_campaign.py --verify-report \
    target/bench-module-replacement/wasm-replacement-report.json

###########################################################
#   Independent language, proof, endian, and runtime tests #
###########################################################

require_test_count 22 'the complete polyasm core library suite' --locked \
    -p polyasm \
    --no-default-features \
    --lib
require_test_identities 'the complete polyasm core library suite' \
    decode::tests::rejects_limit_and_impossible_body_before_allocation \
    decode::tests::rejects_noncanonical_debug_projection_records \
    disassemble::tests::disassembly_correlates_program_counters_with_source_locations \
    disassemble::tests::disassembly_names_registers_and_entry \
    instruction::tests::atomic_memory_instructions_carry_explicit_byte_order \
    instruction::tests::guest_memory_instructions_carry_explicit_byte_order \
    instruction::tests::reinterpret_instructions_carry_order_and_exact_pair_authority \
    property::callable::tests::architecture_relative_selection_never_guesses_on_an_ordinary_host \
    property::callable::tests::binding_rejects_a_forged_type_level_schedule \
    property::callable::tests::compares_always_static_callables_through_const_traits \
    property::callable::tests::compares_const_and_runtime_function_ticks \
    property::callable::tests::runtime_selection_uses_observed_ticks \
    property::callable::tests::static_selection_is_exact_when_cross_products_overflow_u64 \
    property::callable::tests::static_selection_never_invokes_the_slower_closure \
    property::tests::compares_verified_schedules_during_const_evaluation \
    property::tests::compiler_proof_satisfies_only_its_exact_public_bound \
    property::tests::compiler_rejection_satisfies_only_the_negative_bound \
    property::tests::public_board_types_are_bound_to_the_shared_abi \
    property::tests::rejects_zero_frequency_and_rounds_cost_only_at_boundary \
    verify::tests::accepts_the_canonical_zero_argument_call_sentinel \
    verify::tests::absent_entry_requires_one_verified_work_lifecycle \
    verify::tests::rejects_legacy_pulley_public_execution_authority
cargo test --locked -p polyasm-format --no-default-features
require_test_count 1 'the Work module-lifecycle closure' --locked \
    -p polyasm-format \
    --no-default-features \
    --lib \
    work::tests::module_lifecycle_is_unique_and_closes_function_indexes \
    -- --exact --nocapture
require_test_identities 'the Work module-lifecycle closure' \
    work::tests::module_lifecycle_is_unique_and_closes_function_indexes
cargo test --locked \
    -p polyasm-host \
    --no-default-features \
    --features runtime \
    --lib
require_test_count 6 'the complete no-std HTTP URL and handler lifecycle suite' --locked \
    -p wasm-direct-http \
    --no-default-features \
    --lib
require_test_identities 'the complete no-std HTTP URL and handler lifecycle suite' \
    server::dynamic_handler_tests::dropping_a_pending_instance_cancels_before_pool_reuse \
    server::dynamic_handler_tests::ready_future_is_cleared_before_handler_reuse \
    server::dynamic_handler_tests::reregister_drops_a_pending_future_before_replacement \
    url::tests::excludes_fragments_without_changing_the_raw_target \
    url::tests::normalizes_special_url_dot_segments_for_signing \
    url::tests::preserves_every_request_component_without_normalization
require_test_count 4 'the Content-Length raw byte-stream regression suite' --locked \
    -p wasm-direct-http \
    --features std,runtime \
    --lib \
    body_stream_tests:: \
    -- --test-threads=1
require_test_identities 'the Content-Length raw byte-stream regression suite' \
    body_stream_tests::content_length_byte_chunks_join_cached_and_socket_body \
    body_stream_tests::content_length_byte_chunks_reject_truncated_eof \
    body_stream_tests::content_length_byte_chunks_stop_at_exact_boundary \
    body_stream_tests::content_length_byte_chunks_yield_cached_body_verbatim
cargo test --locked \
    --manifest-path contrib/indis26-lakehouse-q6/Cargo.toml \
    --package indis26-lakehouse-q6-runner \
    --no-default-features \
    --features wasmtime \
    --bin indis26-lakehouse-q6-runner
cargo test --locked \
    --manifest-path contrib/indis26-lakehouse-q6/Cargo.toml \
    --package indis26-lakehouse-q6-runner \
    --no-default-features \
    --features polyasm \
    --bin indis26-lakehouse-q6-runner
cargo test --locked \
    --manifest-path contrib/indis26-lakehouse-q6/Cargo.toml \
    --package indis26-lakehouse-q6-server \
    --no-default-features \
    --features wasmtime \
    --bin indis26-lakehouse-q6-server
cargo test --locked \
    --manifest-path contrib/indis26-lakehouse-q6/Cargo.toml \
    --package indis26-lakehouse-q6-server \
    --no-default-features \
    --features polyasm \
    --bin indis26-lakehouse-q6-server
cargo test --locked \
    --package wasm-direct-scenario-log-filter-local \
    --no-default-features \
    --features wasmtime \
    --bin wasm-direct-scenario-log-filter-local
cargo test --locked \
    --package wasm-direct-scenario-log-filter-local \
    --no-default-features \
    --features polyasm \
    --bin wasm-direct-scenario-log-filter-local
require_test_count 10 'the complete PolyASM gateway lifecycle and evidence suite' --locked \
    --package wasm-direct \
    --no-default-features \
    --features polyasm-engine \
    --bin wasm-direct
require_test_identities 'the complete PolyASM gateway lifecycle and evidence suite' \
    gateway::evidence::tests::evidence_cells_are_a_closed_canonical_alphabet \
    gateway::polyasm::tests::cancelled_measurement_is_terminal_and_routes_are_independent \
    gateway::polyasm::tests::exact_response_body_owns_the_typed_receipt \
    gateway::polyasm::tests::measurement_response_must_match_oracle_before_publication \
    gateway::polyasm::tests::one_untagged_request_owns_measurement_and_peers_wait \
    gateway::polyasm::tests::response_parser_retains_exact_body_and_status \
    gateway::polyasm::tests::response_recorder_joins_sends_and_file_splice_on_one_socket \
    gateway::polyasm::tests::retained_counts_ignore_inventory_order_and_repeated_polls \
    gateway::polyasm::tests::retained_inventory_rejects_duplicate_omission_and_drift \
    gateway::polyasm::tests::tagged_request_never_claims_lane_measurement
require_test_count 6 'the complete bench-HTTP framing suite' --locked \
    --package wasm-direct \
    --no-default-features \
    --features bench-http \
    --bin wasm-direct
require_test_identities 'the complete bench-HTTP framing suite' \
    bench_http::tests::a_declared_length_matches_the_encoded_payload \
    bench_http::tests::an_encoded_payload_decodes_back_to_its_body \
    bench_http::tests::an_incomplete_chunked_body_asks_for_more_bytes \
    bench_http::tests::every_chunk_header_names_its_own_signature \
    bench_http::tests::hexadecimal_digits_match_the_formatted_length \
    bench_http::tests::one_head_names_its_status_and_framing
cargo test --locked \
    -p polyasm-compiler \
    --no-default-features \
    --features cranelift \
    --lib
validate_pulley32_filetests
for POLYASM_WORK_COMPILER_TEST in \
    lower::tests::absent_wire_entry_lowers_to_no_graph_entry \
    placement::tests::explicit_lifecycle_roots_use_only_the_planning_sentinel
do
    require_test_count 1 "the ${POLYASM_WORK_COMPILER_TEST} Work boundary" --locked \
        -p polyasm-compiler \
        --no-default-features \
        --features cranelift \
        --lib \
        "${POLYASM_WORK_COMPILER_TEST}" \
        -- --exact --nocapture
    require_test_identities "the ${POLYASM_WORK_COMPILER_TEST} Work boundary" \
        "${POLYASM_WORK_COMPILER_TEST}"
done
cargo test --locked -p polyasm-frontend --no-default-features
CARGO_INCREMENTAL=0 require_test_count 3 \
    'the portable predecessor dispatch regression suite' --locked \
    -p polyasm-runtime \
    --lib \
    portable::decode::tests::program_instruction_ \
    -- --test-threads=1
require_test_identities 'the portable predecessor dispatch regression suite' \
    portable::decode::tests::program_instruction_finds_exact_starts_and_interior_instructions \
    portable::decode::tests::program_instruction_matches_linear_reference_for_large_inventory \
    portable::decode::tests::program_instruction_rejects_boundaries_and_alignment_gaps
cargo test --locked \
    -p polyasm-runtime \
    --no-default-features \
    --features jit,pinned-memory \
    --lib
for POLYASM_WORK_RUNTIME_TEST in \
    hybrid::plan_transaction::tests::bootstrap_candidate_cursor_preserves_availability_semantics \
    hybrid::plan_transaction::tests::bootstrap_candidate_cursor_rejects_inventory_shape_drift \
    portable::link::tests::absent_entry_requires_lifecycle_authority \
    portable::link::tests::domain_header_and_executable_entry_contracts_must_match \
    portable::work::tests::work_only_artifact_has_no_ordinary_invokable_entry \
    portable::work::tests::semantic_only_work_domain_retains_its_linked_record_engine \
    portable::work::tests::numeric_module_runs_the_complete_guest_work_lifecycle
do
    require_test_count 1 "the ${POLYASM_WORK_RUNTIME_TEST} Work boundary" --locked \
        -p polyasm-runtime \
        --no-default-features \
        --features jit,pinned-memory \
        --lib \
        "${POLYASM_WORK_RUNTIME_TEST}" \
        -- --exact --nocapture
    require_test_identities "the ${POLYASM_WORK_RUNTIME_TEST} Work boundary" \
        "${POLYASM_WORK_RUNTIME_TEST}"
done
require_test_count 1 'the public Wasm execution contract' --locked \
    -p polyasm-runtime \
    --no-default-features \
    --features compiler \
    --test wasm_public_api \
    -- --nocapture
require_test_identities 'the public Wasm execution contract' \
    public_wasm_artifact_executes_through_internal_engine
cargo test "${POLYASM_CLI_CARGO_ARGS[@]}" \
    --bin polytime

require_test_count 3 'the complete Always diagnostic suite' --locked \
    -p polyasm \
    --no-default-features \
    --test always_diagnostic \
    -- --nocapture
require_test_identities 'the complete Always diagnostic suite' \
    proof_can_only_be_assumed_at_the_explicit_unsafe_boundary \
    proof_has_no_safe_default_construction \
    reports_a_dedicated_always_proof_failure
require_test_count 2 'the complete static-clock codegen suite' --locked \
    -p polyasm \
    --no-default-features \
    --test static_clock_codegen \
    -- --nocapture
require_test_identities 'the complete static-clock codegen suite' \
    optimized_static_selection_has_no_slower_call_edge \
    safe_code_cannot_swap_a_clock_proof_onto_a_callable
require_test_count 24 'the complete bytecode roundtrip suite' --locked \
    -p polyasm \
    --no-default-features \
    --test roundtrip \
    -- --nocapture
require_test_identities 'the complete bytecode roundtrip suite' \
    truncation_and_trailing_bytes_are_rejected \
    always_scope_metadata_roundtrip_is_deterministic \
    rejects_an_invalid_magic \
    module_roundtrip_is_deterministic \
    typed_debug_shadowing_and_places_roundtrip \
    explicit_byte_order_roundtrips \
    typed_reinterpret_roundtrips_and_rejects_invalid_pairs \
    bytecode_container_is_wasm_little_endian \
    legacy_unordered_memory_bytecode_is_rejected \
    verifier_rejects_out_of_range_branch \
    verifier_rejects_noncanonical_unused_operands \
    verifier_rejects_a_duplicate_always_statement \
    verifier_rejects_an_out_of_range_always_statement \
    verifier_rejects_an_out_of_range_statement_proof \
    verifier_rejects_a_reversed_statement_proof \
    verifier_rejects_a_duplicate_statement_proof \
    verifier_rejects_an_empty_statement_proof \
    verifier_rejects_an_unknown_always_capability \
    verifier_rejects_an_unordered_always_root \
    verifier_rejects_a_second_debug_root \
    verifier_rejects_empty_and_unsorted_debug_ranges \
    verifier_rejects_out_of_range_debug_references \
    encoder_and_verifier_share_public_limits \
    syscall_abi_is_exactly_typed
require_test_count 1 'the per-statement capability derivation' --locked \
    -p polyasm-compiler \
    --no-default-features \
    --lib \
    capability::scope::tests::derives_closure_and_each_statement_automatically \
    -- --exact --nocapture
require_test_identities 'the per-statement capability derivation' \
    capability::scope::tests::derives_closure_and_each_statement_automatically
require_test_count 1 'the function, closure and statement scope proof' --locked \
    -p polyasm-compiler \
    --no-default-features \
    --lib \
    capability::tests::automatically_verifies_function_closure_and_statement_scopes \
    -- --exact --nocapture
require_test_identities 'the function, closure and statement scope proof' \
    capability::tests::automatically_verifies_function_closure_and_statement_scopes

require_test_count 1 'the explicit byte-order Cranelift roundtrip' --locked \
    -p polyasm-compiler \
    --no-default-features \
    --features cranelift \
    --lib \
    emit::canonical::tests::explicit_memory_order_survives_the_cranelift_roundtrip \
    -- --exact --nocapture
require_test_identities 'the explicit byte-order Cranelift roundtrip' \
    emit::canonical::tests::explicit_memory_order_survives_the_cranelift_roundtrip
# The byte-order tests live in `ebpf`, `wasm` and `static_transfer`, each of
# which is `#[cfg(feature = "compiler")]`; without that feature these four
# filters selected nothing and the loop measured nothing.
for RUNTIME_ENDIAN_TEST in \
    ebpf::tests::user_ebpf_preserves_big_endian_stack_load_store_and_atomic \
    wasm::tests::big_endian_load_and_store_match_the_polyasm_interpreter \
    wasm::tests::atomic_metadata_requires_a_known_explicit_byte_order \
    static_transfer::tests::preserves_both_explicit_store_orders_in_the_aot_plan
do
    require_test_count 1 "the ${RUNTIME_ENDIAN_TEST} byte-order test" --locked \
        -p polyasm-runtime \
        --no-default-features \
        --features compiler \
        --lib \
        "${RUNTIME_ENDIAN_TEST}" \
        -- --exact --nocapture
done

###########################################################
#   Tier 1, placement, kernel, FPGA, and performance      #
###########################################################

require_test_count 2 'the complete Tier 1 integration suite' \
    "${POLYASM_CLI_CARGO_ARGS[@]}" \
    --test tier1 \
    -- --nocapture
require_test_identities 'the complete Tier 1 integration suite' \
    emits_validates_and_executes_every_tier1_target \
    strict_kernel_and_user_space_ebpf_are_disjoint
require_test_count 2 'the complete Tier 2 and Tier 3 integration suite' \
    "${POLYASM_CLI_CARGO_ARGS[@]}" \
    --test tier2 \
    -- --nocapture
require_test_identities 'the complete Tier 2 and Tier 3 integration suite' \
    emits_assembles_and_executes_every_tier2_and_tier3_target \
    p4_alone_refuses_the_remainder_the_other_accelerators_accept
require_test_count 4 'the complete polytime command suite' \
    "${POLYASM_CLI_CARGO_ARGS[@]}" \
    --test polytime \
    -- --nocapture
require_test_identities 'the complete polytime command suite' \
    auto_measures_exact_regional_telemetry_before_execution \
    compiles_validates_recovers_and_executes \
    generates_and_executes_edma_epipe_hello \
    recovers_c_and_cpp_includes_from_debug_bytecode
require_test_count 1 'the privileged mixed-lane offload test' --locked \
    -p polyasm-runtime \
    --no-default-features \
    --features linux-kernel \
    --test mixed_function_offload \
    -- --ignored --nocapture
require_test_identities 'the privileged mixed-lane offload test' \
    one_run_globally_places_and_executes_every_tier_one_lane

cargo test --locked \
    -p polyasm-runtime \
    --no-default-features \
    --features linux-kernel \
    --lib
BPF_SOURCE_IMPORT_OUTPUT="$(python3 \
    hack/polyasm/verify_bpf_conformance_import.py \
    --repo "${REPOSITORY_ROOT}" \
    --cxx "$(realpath "$(command -v c++)")" \
    --work-dir "${TEMPORARY_DIRECTORY}/bpf-conformance-source-import")"
if [ "${BPF_SOURCE_IMPORT_OUTPUT}" != \
    'bpf-conformance-source-import-pass positive=313 raw-negative=45 source-negative=15' ]; then
    echo 'Error: the official bpf_conformance source import differs.' >&2
    printf '%s\n' "${BPF_SOURCE_IMPORT_OUTPUT}" >&2
    exit 1
fi
for POLYASM_CONFORMANCE_TEST in \
    pinned_upstream_inventory_matches_every_embedded_row_offline \
    authoritative_bpf_conformance_corpus_executes_all_cases \
    authoritative_raw_negative_corpus_is_rejected_before_execution \
    authoritative_complete_negative_corpus_reproduces_all_failure_boundaries \
    malformed_raw_program_shapes_are_rejected \
    accepted_corpus_covers_every_kernel_emitter_encoding
do
    require_test_count 1 "the ${POLYASM_CONFORMANCE_TEST} corpus case" --locked \
        -p polyasm-runtime \
        --no-default-features \
        --features linux-kernel \
        --lib \
        "ebpf::conformance::${POLYASM_CONFORMANCE_TEST}" \
        -- --exact --nocapture
done
for POLYASM_PRIVILEGED_CONFORMANCE_TEST in \
    emitted_tier1_objects_pass_linux_verifier_and_jit_test_run \
    authoritative_kernel_verifier_rejects_every_representable_negative_case
do
    require_test_count 1 \
        "the ${POLYASM_PRIVILEGED_CONFORMANCE_TEST} kernel oracle" --locked \
        -p polyasm-runtime \
        --no-default-features \
        --features linux-kernel \
        --lib \
        "ebpf::conformance::${POLYASM_PRIVILEGED_CONFORMANCE_TEST}" \
        -- --exact --ignored --nocapture
done
require_test_count 13 'the strict user-space eBPF boundary suite' --locked \
    -p polyasm-runtime \
    --no-default-features \
    --features compiler \
    --test ebpf_userland_strict \
    -- --nocapture
require_test_identities 'the strict user-space eBPF boundary suite' \
    closed_user_abi_executes_i64_and_all_eight_parameter_slots \
    current_stack_frame_accepts_both_exact_byte_boundaries \
    fixed_guest_helpers_preserve_both_orders_and_scalar_widths \
    fixed_input_window_is_checked_before_execution \
    instruction_and_execution_limits_fail_closed_at_exact_boundaries \
    local_call_cannot_read_or_write_a_caller_stack_frame \
    local_call_invalidates_caller_saved_values_and_requires_a_result \
    malformed_code_and_dynamic_initialization_fail_before_unsafe_use \
    raw_conformance_never_activates_private_fixed_memory_helpers \
    raw_conformance_treats_private_ids_as_opaque_standard_helpers \
    reused_call_depth_cannot_observe_a_previous_callee_stack \
    standard_calls_invalidate_caller_saved_registers_only \
    valid_nested_calls_keep_three_stack_frames_independent

require_test_count 7 'the Verilog differential suite' --locked \
    -p polyasm-runtime \
    --no-default-features \
    --features compiler \
    --test verilog_differential \
    -- --nocapture
require_test_identities 'the Verilog differential suite' \
    final_memory_boundaries_and_both_u32_halves_match_randomized_oracles \
    held_request_reset_and_back_to_back_protocol_match_the_atomic_oracle \
    internal_emulator_and_icarus_match_every_atomic_oracle \
    internal_emulator_and_icarus_match_the_complete_scalar_edge_oracle \
    load_and_store_are_rejected_by_both_admission_layers \
    misaligned_and_out_of_bounds_atomics_are_rejected_by_both_layers \
    multi_atomic_scheduler_and_icarus_match_exact_ready_cycles
for POLYASM_VERILOG_TEST in \
    verilog::parser::tests::internal_parser_owns_module_statement_and_expression_reductions \
    verilog::tests::generated_elaboration_is_independent_of_emitter_whitespace \
    verilog::tests::elaboration_executes_the_emitted_text_not_the_source_instruction \
    verilog::tests::elaboration_rejects_an_atomic_primitive_semantic_change
do
    require_test_count 1 "the ${POLYASM_VERILOG_TEST} case" --locked \
        -p polyasm-runtime \
        --no-default-features \
        --features compiler \
        --lib \
        "${POLYASM_VERILOG_TEST}" \
        -- --exact --nocapture
done
require_test_count 3 'the complete FPGA atomic integration suite' --locked \
    -p polyasm-compiler \
    --no-default-features \
    --features cranelift \
    --test fpga_atomic \
    -- --nocapture
require_test_identities 'the complete FPGA atomic integration suite' \
    dynamic_unaligned_and_out_of_range_addresses_fail_closed \
    every_atomic_operator_accepts_only_native_atomic_widths \
    every_board_executes_chained_u32_and_u64_atomics
require_test_count 1 'the FERIVer architectural advantage proof' --locked \
    -p polyasm-compiler \
    --no-default-features \
    --test feriver_architecture \
    -- --nocapture
require_test_identities 'the FERIVer architectural advantage proof' \
    dual_model_iteration_uses_only_the_fixed_shared_trace
FERIVER_BENCH_LOG="${TEMPORARY_DIRECTORY}/feriver-bench.stdout"
cargo bench --locked \
    -p polyasm-compiler \
    --no-default-features \
    --bench feriver | tee "${FERIVER_BENCH_LOG}"
python3 - "${FERIVER_BENCH_LOG}" "${BENCHMARK_CPU}" <<'PY'
from pathlib import Path
import re
import sys


text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="strict")


def u64(value):
    parsed = int(value)
    if parsed > (1 << 64) - 1:
        raise SystemExit(f"FERIVer integer exceeds u64: {value}")
    return parsed


expected_cpu = u64(sys.argv[2])
canonical_u64 = r"(0|[1-9][0-9]*)"
raw_pattern = re.compile(
    rf"^feriver-raw: cpu={canonical_u64} workload=(ssort|qsort|md5) "
    rf"error=(0|10|20|50) sample={canonical_u64} verified={canonical_u64} "
    rf"compared-state-words={canonical_u64} mismatches={canonical_u64} "
    rf"elapsed-ns={canonical_u64} throughput={canonical_u64}$",
    re.MULTILINE,
)
cell_pattern = re.compile(
    rf"^feriver-cell: cpu={canonical_u64} workload=(ssort|qsort|md5) "
    rf"error=(0|10|20|50) samples={canonical_u64} warmups={canonical_u64} "
    rf"minimum-throughput={canonical_u64} median-throughput={canonical_u64}$",
    re.MULTILINE,
)
campaign_pattern = re.compile(
    rf"^feriver-campaign: cpu={canonical_u64} cells={canonical_u64} "
    rf"samples-per-cell={canonical_u64} raw-samples={canonical_u64} "
    rf"minimum-throughput={canonical_u64} published-peak={canonical_u64}$",
    re.MULTILINE,
)
prefixed = [line for line in text.splitlines() if "feriver-" in line]
raw = raw_pattern.findall(text)
cells = cell_pattern.findall(text)
campaigns = campaign_pattern.findall(text)
recognized = [
    match.group(0)
    for pattern in (raw_pattern, cell_pattern, campaign_pattern)
    for match in pattern.finditer(text)
]
if sorted(prefixed) != sorted(recognized):
    raise SystemExit("FERIVer output contains a malformed or unexpected record")
record_order = []
for line in prefixed:
    if match := raw_pattern.fullmatch(line):
        record_order.append(
            ("raw", match[2], u64(match[3]), u64(match[4]))
        )
    elif match := cell_pattern.fullmatch(line):
        record_order.append(("cell", match[2], u64(match[3])))
    elif campaign_pattern.fullmatch(line):
        record_order.append(("campaign",))
expected_order = []
for workload in ("ssort", "qsort", "md5"):
    for error in (0, 10, 20, 50):
        expected_order.extend(
            ("raw", workload, error, sample) for sample in range(21)
        )
        expected_order.append(("cell", workload, error))
expected_order.append(("campaign",))
if record_order != expected_order:
    raise SystemExit("FERIVer record order is not canonical")
expected_cells = {
    (workload, error)
    for workload in ("ssort", "qsort", "md5")
    for error in (0, 10, 20, 50)
}
if len(raw) != 252:
    raise SystemExit(f"FERIVer raw row count changed: {len(raw)}")
if len(cells) != 12 or len(campaigns) != 1:
    raise SystemExit(
        f"FERIVer summary cardinality changed: cells={len(cells)} "
        f"campaigns={len(campaigns)}"
    )
observed = {}
observed_verified = {}
observed_mismatches = {}
cpus = set()
for row in raw:
    cpu, workload, error, sample, verified, state_words, mismatches, elapsed, throughput = row
    cpu = u64(cpu)
    error = u64(error)
    sample = u64(sample)
    verified = u64(verified)
    state_words = u64(state_words)
    mismatches = u64(mismatches)
    elapsed = u64(elapsed)
    throughput = u64(throughput)
    key = (workload, error, sample)
    if key in observed:
        raise SystemExit(f"duplicate FERIVer raw identity: {key!r}")
    if verified < 250_000:
        raise SystemExit(
            f"FERIVer raw row verifies too little real work: {key!r}: "
            f"verified={verified}"
        )
    if elapsed <= 0:
        raise SystemExit(f"nonpositive FERIVer elapsed time: {key!r}")
    if state_words != verified * 33:
        raise SystemExit(f"FERIVer state-word relation changed: {key!r}")
    interval = {0: None, 10: 10, 20: 5, 50: 2}[error]
    expected_mismatches = 0 if interval is None else verified // interval
    if mismatches != expected_mismatches:
        raise SystemExit(
            f"FERIVer mismatch/error relation changed: {key!r}: "
            f"mismatches={mismatches} expected={expected_mismatches}"
        )
    if throughput != verified * 1_000_000_000 // elapsed:
        raise SystemExit(f"FERIVer throughput is not raw-derived: {key!r}")
    if throughput <= 5_310_000:
        raise SystemExit(f"FERIVer strict peak was not exceeded: {key!r}")
    observed[key] = throughput
    observed_verified[key] = verified
    observed_mismatches[key] = mismatches
    cpus.add(cpu)
if set((workload, error) for workload, error, _ in observed) != expected_cells:
    raise SystemExit("FERIVer workload/error matrix changed")
for workload, error in expected_cells:
    if {sample for candidate, rate, sample in observed if (candidate, rate) == (workload, error)} != set(range(21)):
        raise SystemExit(f"FERIVer sample identities changed: {(workload, error)!r}")
for workload in ("ssort", "qsort", "md5"):
    verified_work = {
        value
        for (candidate, _error, _sample), value in observed_verified.items()
        if candidate == workload
    }
    if len(verified_work) != 1:
        raise SystemExit(
            f"FERIVer workload changed verified work: "
            f"{workload}: {sorted(verified_work)!r}"
        )
    for sample in range(21):
        series = [
            observed_mismatches[(workload, error, sample)]
            for error in (0, 10, 20, 50)
        ]
        if not series[0] == 0 < series[1] < series[2] < series[3]:
            raise SystemExit(
                f"FERIVer mismatch series is not strict: "
                f"{(workload, sample)!r}: {series!r}"
            )

cell_map = {}
for row in cells:
    cpu, workload, error, samples, warmups, minimum, median = row
    cpu = u64(cpu)
    error = u64(error)
    samples = u64(samples)
    warmups = u64(warmups)
    minimum = u64(minimum)
    median = u64(median)
    key = (workload, error)
    if key in cell_map or samples != 21 or warmups != 3:
        raise SystemExit(f"FERIVer cell identity changed: {key!r}")
    values = sorted(
        throughput
        for (candidate, rate, _sample), throughput in observed.items()
        if (candidate, rate) == key
    )
    if minimum != values[0] or median != values[len(values) // 2]:
        raise SystemExit(f"FERIVer cell summary is not raw-derived: {key!r}")
    cell_map[key] = (minimum, median)
    cpus.add(cpu)
if set(cell_map) != expected_cells:
    raise SystemExit("FERIVer cell summaries are incomplete")

cpu, cell_count, samples, raw_samples, minimum, peak = map(u64, campaigns[0])
cpus.add(cpu)
if cpus != {expected_cpu}:
    raise SystemExit(
        f"FERIVer CPU identity changed: expected={expected_cpu} "
        f"observed={sorted(cpus)!r}"
    )
if (cell_count, samples, raw_samples, peak) != (12, 21, 252, 5_310_000):
    raise SystemExit(f"FERIVer campaign contract changed: {campaigns[0]!r}")
if minimum != min(value for value, _median in cell_map.values()):
    raise SystemExit("FERIVer campaign minimum is not raw-derived")
PY

require_test_count 1 'the static-memory guard-elision tick test' --locked \
    -p polyasm-runtime \
    --no-default-features \
    --features compiler \
    --lib \
    wasm::tests::static_memory_proof_elides_guards_and_reduces_runtime_ticks \
    -- --exact --nocapture
WASM_GUARD_BENCH_LOG="${TEMPORARY_DIRECTORY}/wasm-guard-bench.stdout"
cargo bench --locked \
    -p polyasm-runtime \
    --no-default-features \
    --features compiler \
    --bench wasm_guard | tee "${WASM_GUARD_BENCH_LOG}"
python3 - "${WASM_GUARD_BENCH_LOG}" "${BENCHMARK_CPU}" <<'PY'
from pathlib import Path
import re
import sys


text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="strict")
expected_cpu = int(sys.argv[2])
raw_pattern = re.compile(
    r"^wasm-guard-raw: cpu=(\d+) sample=(\d+) invocations=(\d+) "
    r"automatic-ns=(\d+) guarded-ns=(\d+) saving-ppm=(-?\d+) "
    r"ratio-ppm=(\d+)$",
    re.MULTILINE,
)
campaign_pattern = re.compile(
    r"^wasm-guard-campaign: cpu=(\d+) samples=(\d+) warmups=(\d+) "
    r"invocations=(\d+) elided-accesses=(\d+) retained-accesses=(\d+) "
    r"automatic-median-ns=(\d+) guarded-median-ns=(\d+) "
    r"saving-q1-ppm=(-?\d+) saving-median-ppm=(-?\d+) "
    r"saving-q3-ppm=(-?\d+) median-ratio-ppm=(\d+) winning-pairs=(\d+)$",
    re.MULTILINE,
)
raw = raw_pattern.findall(text)
campaigns = campaign_pattern.findall(text)
if len(raw) != 21 or len(campaigns) != 1:
    raise SystemExit(
        f"Wasm guard row cardinality changed: raw={len(raw)} "
        f"campaigns={len(campaigns)}"
    )
automatic_samples = []
cpus = set()
guarded_samples = []
savings = []
winning = 0
for index, row in enumerate(raw):
    cpu, sample, invocations, automatic, guarded, saving, ratio = map(int, row)
    if sample != index:
        raise SystemExit(f"Wasm guard sample identities changed: {sample}")
    if invocations != 20_000:
        raise SystemExit(f"Wasm guard invocation count changed: {invocations}")
    if automatic <= 0 or guarded <= 0:
        raise SystemExit(f"nonpositive Wasm guard measurement: {row!r}")
    delta = guarded - automatic
    magnitude = abs(delta) * 1_000_000 // max(automatic, guarded)
    if saving != (magnitude if delta >= 0 else -magnitude):
        raise SystemExit(f"Wasm guard saving is not raw-derived: {row!r}")
    if ratio != guarded * 1_000_000 // automatic:
        raise SystemExit(f"Wasm guard ratio is not raw-derived: {row!r}")
    if guarded > automatic:
        winning += 1
    automatic_samples.append(automatic)
    guarded_samples.append(guarded)
    savings.append(saving)
    cpus.add(cpu)
(
    cpu,
    samples,
    warmups,
    invocations,
    elided,
    retained,
    automatic_median,
    guarded_median,
    saving_low,
    saving_median,
    saving_high,
    median_ratio,
    winning_pairs,
) = map(int, campaigns[0])
cpus.add(cpu)
if cpus != {expected_cpu}:
    raise SystemExit(
        f"Wasm guard CPU identity changed: expected={expected_cpu} "
        f"observed={sorted(cpus)!r}"
    )
if (samples, warmups, invocations, elided, retained) != (21, 4, 20_000, 256, 1):
    raise SystemExit(f"Wasm guard campaign contract changed: {campaigns[0]!r}")
ordered = sorted(savings)
if (
    automatic_median != sorted(automatic_samples)[10]
    or guarded_median != sorted(guarded_samples)[10]
    or (saving_low, saving_median, saving_high)
    != (ordered[5], ordered[10], ordered[15])
    or winning_pairs != winning
):
    raise SystemExit("Wasm guard campaign summary is not raw-derived")
if winning_pairs * 4 <= 21 * 3:
    raise SystemExit(f"Wasm guard elision lost too many pairs: {winning_pairs}")
if saving_low <= 0:
    raise SystemExit(f"Wasm guard saving lower quartile: {saving_low}")
if max(saving_high - saving_median, saving_median - saving_low) >= saving_median:
    raise SystemExit("Wasm guard saving did not exceed paired sample noise")
if median_ratio != guarded_median * 1_000_000 // automatic_median:
    raise SystemExit(f"Wasm guard median ratio is not raw-derived: {median_ratio}")
if median_ratio <= 1_000_000 or guarded_median <= automatic_median:
    raise SystemExit("the guarded median did not exceed the elided median")
PY

###########################################################
#   Unchanged scalar ePipe guest: runtime replacement     #
###########################################################

EPIPE_GUEST_PACKAGE='demo-epipe-guest'
EPIPE_GUEST_TARGET="${TEMPORARY_DIRECTORY}/epipe-guest-target"
EPIPE_GUEST_WASM_TARGET="${EPIPE_GUEST_TARGET}"
EPIPE_GUEST_POLYASM_TARGET="${EPIPE_GUEST_TARGET}"
EPIPE_GUEST_HOST_TARGET="${EPIPE_GUEST_TARGET}"

require_text contrib/demo-epipe-guest/src/lib.rs \
    '#\[export\(namespace = "epipe", name = "consume"\)\]' \
    'the scalar guest no longer exports epipe/consume'

EPIPE_CAMPAIGN_PATH_MAP="${TEMPORARY_DIRECTORY}/epipe-campaign-path-map.txt"
python3 - \
    contrib/cxl-experiments/src/bin/epipe_primary_campaign.rs \
    contrib/cxl-experiments/src/bin/epipe_capability_campaign.rs \
    contrib/cxl-experiments/src/bin/epipe_auxiliary_campaign.rs \
    contrib/cxl-experiments/config/epipe-primary-tpds-v4.conf \
    contrib/cxl-experiments/config/epipe-auxiliary-tpds-v15.conf \
    contrib/demo-cxl-guest-runner/src/main.rs \
    contrib/demo-cxl-guest-runner/src/epipe_cxl.rs \
    contrib/demo-epipe-guest/src/lib.rs \
    contrib/polyasm-host/tests/epipe_guest_replacement.rs \
    contrib/polyasm-host/tests/epipe_exact_adapter.rs \
    contrib/polyasm-host/tests/support/epipe_adapter.rs \
    hack/polyasm/epipe_exact_campaign.py \
    "${EPIPE_CAMPAIGN_PATH_MAP}" <<'PY'
from pathlib import Path
from types import SimpleNamespace
import importlib.util
import re
import subprocess
import sys
import tempfile


(
    primary_path,
    capability_path,
    auxiliary_path,
    primary_contract_path,
    auxiliary_contract_path,
    runner_path,
    provider_path,
    guest_path,
    replacement_path,
    exact_adapter_path,
    adapter_support_path,
    exact_campaign_path,
    output_path,
) = map(Path, sys.argv[1:])
primary = primary_path.read_text(encoding="utf-8")
capability = capability_path.read_text(encoding="utf-8")
auxiliary = auxiliary_path.read_text(encoding="utf-8")
runner = runner_path.read_text(encoding="utf-8")
provider = provider_path.read_text(encoding="utf-8")
guest = guest_path.read_text(encoding="utf-8")
replacement = replacement_path.read_text(encoding="utf-8")
exact_adapter = exact_adapter_path.read_text(encoding="utf-8")
adapter_module_root = adapter_support_path.with_suffix("")
expected_adapter_modules = (
    "clock.rs",
    "diagnostic.rs",
    "futex.rs",
    "guest.rs",
    "profile.rs",
    "qualification.rs",
)
observed_adapter_modules = tuple(
    sorted(path.name for path in adapter_module_root.glob("*.rs"))
)
if observed_adapter_modules != expected_adapter_modules:
    raise SystemExit(
        "PolyASM ePipe adapter module inventory changed: "
        f"{observed_adapter_modules!r}"
    )
adapter_sources = (
    adapter_support_path,
    *(adapter_module_root / name for name in expected_adapter_modules),
)
if any(path.is_symlink() or not path.is_file() for path in adapter_sources):
    raise SystemExit("PolyASM ePipe adapter source closure is not regular")
support_facade_path = adapter_support_path.parent / "mod.rs"
if (
    support_facade_path.is_symlink()
    or not support_facade_path.is_file()
    or support_facade_path.read_text(encoding="utf-8")
    != "pub(crate) mod epipe_adapter;\n"
):
    raise SystemExit("PolyASM ePipe adapter lost its conventional module owner")
adapter_support = "\n".join(
    path.read_text(encoding="utf-8") for path in adapter_sources
)
exact_campaign = exact_campaign_path.read_text(encoding="utf-8")


def section(source, begin, end):
    if source.count(begin) != 1:
        raise SystemExit(f"expected one live section start: {begin!r}")
    start = source.index(begin)
    finish = source.find(end, start + len(begin))
    if finish < 0:
        raise SystemExit(f"missing live section end after {begin!r}: {end!r}")
    return source[start:finish]


def require_all(source, label, values):
    missing = [value for value in values if value not in source]
    if missing:
        raise SystemExit(f"{label} mapping changed: missing={missing!r}")


def rust_semantic_tokens(source):
    tokens = []
    index = 0
    while index < len(source):
        if source[index].isspace():
            index += 1
            continue
        if source.startswith("//", index):
            newline = source.find("\n", index + 2)
            index = len(source) if newline < 0 else newline + 1
            continue
        if source.startswith("/*", index):
            depth = 1
            index += 2
            while depth:
                if index >= len(source):
                    raise SystemExit("unterminated Rust block comment")
                if source.startswith("/*", index):
                    depth += 1
                    index += 2
                elif source.startswith("*/", index):
                    depth -= 1
                    index += 2
                else:
                    index += 1
            continue
        raw = re.match(r"(?:br|cr|r)(?P<hashes>#{0,255})\"", source[index:])
        if raw is not None:
            closing = '"' + raw.group("hashes")
            end = source.find(closing, index + raw.end())
            if end < 0:
                raise SystemExit("unterminated Rust raw string")
            tokens.append("<literal>")
            index = end + len(closing)
            continue
        quote_offset = 1 if source.startswith(("b\"", "c\"", "b'"), index) else 0
        quote = source[index + quote_offset]
        if quote in "\"'":
            if quote == "'":
                lifetime = re.match(r"'[A-Za-z_][A-Za-z0-9_]*", source[index:])
                if lifetime is not None and source[index + lifetime.end():].startswith("'") is False:
                    tokens.append(lifetime.group())
                    index += lifetime.end()
                    continue
            cursor = index + quote_offset + 1
            escaped = False
            while cursor < len(source):
                current = source[cursor]
                cursor += 1
                if escaped:
                    escaped = False
                elif current == "\\":
                    escaped = True
                elif current == quote:
                    break
            else:
                raise SystemExit("unterminated Rust quoted literal")
            tokens.append("<literal>")
            index = cursor
            continue
        identifier = re.match(r"(?:r#)?[A-Za-z_][A-Za-z0-9_]*", source[index:])
        if identifier is not None:
            tokens.append(identifier.group())
            index += identifier.end()
            continue
        number = re.match(r"[0-9][A-Za-z0-9_]*", source[index:])
        if number is not None:
            tokens.append(number.group())
            index += number.end()
            continue
        operator = next(
            (
                value
                for value in ("::", "=>", "->", "..=", "..", "&&", "||")
                if source.startswith(value, index)
            ),
            source[index],
        )
        tokens.append(operator)
        index += len(operator)
    return tokens


def require_exact_rust_tokens(source, label, expected):
    tokens = rust_semantic_tokens(source)
    width = len(expected)
    count = sum(
        tokens[index:index + width] == list(expected)
        for index in range(len(tokens) - width + 1)
    )
    if count != 1:
        raise SystemExit(f"{label} semantic token count changed: {count}")


def contract(path):
    values = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        if line.count("=") != 1:
            raise SystemExit(f"{path}:{number}: malformed contract row")
        key, value = line.split("=", 1)
        if not key or key in values:
            raise SystemExit(f"{path}:{number}: duplicate/empty contract key")
        values[key] = value
    return values


primary_contract = contract(primary_contract_path)
primary_expected = {
    "contract": "epipe-primary-tpds-v4",
    "stream_bytes": "1073741824",
    "region_bytes": "16777216",
    "chunk_bytes": "65536",
    "credits": "16",
    "ring_capacity": "16",
    "pool_min_chunks": "16",
    "blocks": "12",
    "repetitions": "5",
    "warmups": "1",
    "schedule_seeds": "9127,9073613512604113425",
    "input_seeds": "11400714819323198485,460495345468891366",
    "profile": "production",
    "criterion": "transport-confirmatory",
    "capability": "23",
    "placements": "adjacent,fabric",
    "placement_adjacent": "base:10,11;producer:10;consumer:11",
    "placement_fabric": "base:10,22;producer:10;consumer:22",
}
for key, expected in primary_expected.items():
    if primary_contract.get(key) != expected:
        raise SystemExit(
            f"protected primary contract changed {key}: "
            f"{primary_contract.get(key)!r} != {expected!r}"
        )

auxiliary_contract = contract(auxiliary_contract_path)
auxiliary_expected = {
    "contract": "epipe-auxiliary-tpds-v15",
    "phases": "profile,futex,size,geometry",
    "profile_streams": "1048576,67108864,1073741824",
    "profile_folds": "fnv,crc32c",
    "profile_blocks": "2",
    "futex_stream_bytes": "268435456",
    "futex_fold": "crc32c",
    "size_streams": "1048576,16777216,67108864,268435456,1073741824",
    "size_blocks": "12",
    "geometry_stream_bytes": "268435456",
    "geometry_chunks": "16384,65536,262144",
    "geometry_capacities": "4,16,64",
    "geometry_blocks": "2",
    "primary_rotations": "5",
    "primary_warmups": "1",
    "cpus": "10,11",
    "region_bytes": "67108864",
    "chunk_bytes": "65536",
    "capacity": "16",
    "capability": "25",
    "arm_timeout_seconds": "300",
    "campaign_timeout_seconds": "1740",
    "sweep_seed": "2525",
    "payload_seed": "9495",
}
for key, expected in auxiliary_expected.items():
    if auxiliary_contract.get(key) != expected:
        raise SystemExit(
            f"protected auxiliary contract changed {key}: "
            f"{auxiliary_contract.get(key)!r} != {expected!r}"
        )

primary_positive = section(primary, "fn run_epipe_arm(", "fn run_window_arm(")
require_all(
    primary_positive,
    "protected primary positive path",
    (
        'producer.arg("produce").arg("--input").arg(input);',
        'Arm::Guest => "guest-consume"',
        'geometry_arguments(config, &mut producer, &region, fold);',
        'geometry_arguments(config, &mut consumer, &region, fold);',
        '.arg("--capability")',
        '.arg(&artifacts.wasm)',
        '.arg("--guest-aot")',
        '.arg(&artifacts.aot)',
        'terminal_oracle(&group, config, arm, None, fold, expected_fold)',
    ),
)
capability_positive = section(
    capability, "    fn run_positive(&self)", "    fn run_negative("
)
require_all(
    capability_positive,
    "protected capability positive path",
    (
        '.arg("produce")',
        '&self.payload.path',
        'let mut guest_command = self.base_guest_consume_command(&region);',
        'positive_terminal_oracle(&terminal_evidence, self.config.fold)',
    ),
)
capability_matrix = section(
    capability, "fn negative_cases(config: &Config)", "impl NegativeCase"
)
negative_names = re.findall(r'\n\s*"([a-z_]+)",\n\s*"(?:NotFound|InvalidInput|PermissionDenied)"', capability_matrix)
negative_names.extend(
    re.findall(r'NegativeCase::policy\(\n\s*"([a-z_]+)"', capability_matrix)
)
negative_names.extend(
    re.findall(r'name: "([a-z_]+)"', capability_matrix)
)
expected_negatives = {
    "unknown_capability",
    "extent_exceeded",
    "raw_filesrc_denied",
    "unknown_element",
    "malformed_command",
    "reference_syntax",
    "zero_size",
    "relative_offset_overflow",
    "wait_budget_exceeded",
    "command_byte_budget",
    "parsed_node_budget",
    "queue_entry_budget",
    "truncated_backing",
}
if len(negative_names) != 13 or set(negative_names) != expected_negatives:
    raise SystemExit(
        f"protected capability negative matrix changed: {negative_names!r}"
    )
require_all(
    auxiliary,
    "protected auxiliary execution surface",
    (
        'const FINAL_CONTRACT_RELATIVE: &str =\n    "contrib/cxl-experiments/config/epipe-auxiliary-tpds-v15.conf";',
        '"actual_guest_and_producer"',
        'producer_command.arg("produce").arg("--input").arg(input);',
        '_ => "guest-consume"',
        'config.campaign_timeout,',
        '"contrib/demo-cxl-guest-runner/src/epipe_cxl.rs"',
    ),
)
require_all(
    runner,
    "protected runner provider path",
    (
        "async fn run_guest_consume(a: &GuestConsumeArgs)",
        "run_wasm_region_consume(",
        "async fn run_produce(a: &ProduceArgs)",
        '"cxlfilesrc path=',
        "guest_epipe.register(RegionsrcBuilder::default());",
        "guest_epipe.register(NoopBuilder::default());",
    ),
)
adapter_by_name = {
    path.name: path.read_text(encoding="utf-8")
    for path in adapter_sources[1:]
}
for name, markers in {
    "clock.rs": (
        "pub(super) fn run_dynstat_clock() -> Result<(), String>",
        "dynstat::TrialTimer::start()",
    ),
    "diagnostic.rs": (
        "pub(super) fn run_diagnostic()",
        "pub(super) fn run_futex_control()",
    ),
    "futex.rs": (
        "pub(super) fn run_futex_supervisor() -> Result<(), String>",
        "spawn_inherited_child(",
    ),
    "guest.rs": (
        "pub(super) struct GuestArguments",
        "pub(super) fn run()",
        '"crc32c" => 2',
        "work.verify_execution_integrity()",
        "candidate_ebpf_kernel_retained",
        "candidate_verilog_emulator_retained",
    ),
    "profile.rs": (
        "pub(super) fn run_profile_supervisor() -> Result<(), String>",
        "pub(super) fn enable_child_subreaper() -> Result<(), String>",
        "fn restrict_profile_writes(token: &str) -> Result<i32, String>",
    ),
    "qualification.rs": (
        "pub(super) fn run_lane_qualifications()",
        "POLYASM_EPIPE_LANE_QUALIFICATION v=1",
        "environment=synthetic-isolated-optimal",
        "linux-kernel-raw-bpf-v1",
        "internal-verilog-emulator",
    ),
}.items():
    require_all(adapter_by_name[name], f"PolyASM ePipe adapter {name}", markers)
guest_adapter = adapter_by_name["guest.rs"]
require_exact_rust_tokens(
    guest_adapter,
    "PolyASM Work invocation",
    (
        "work", "(",
        "arguments", ".", "capability", ",", "0", ",",
        "arguments", ".", "region_bytes", ",",
        "arguments", ".", "chunk_bytes", ",",
        "arguments", ".", "ring_capacity", ",",
        "arguments", ".", "pool_min_chunks", ",",
        "arguments", ".", "timeout_ms", ",",
        "arguments", ".", "fold_kind", ",", ")", ".", "await", "?",
    ),
)
require_exact_rust_tokens(
    guest_adapter,
    "PolyASM terminal oracle invocation",
    (
        "take_epipe_success_terminal", "(",
        "EPipeTerminalRole", "::", "Consumer", ",", "true", ",", ")", "?",
    ),
)
facade_source = adapter_support_path.read_text(encoding="utf-8")
for implementation in (
    "fn run_dynstat_clock()",
    "fn run_diagnostic()",
    "fn run_futex_supervisor()",
    "fn run_profile_supervisor()",
    "struct GuestArguments",
):
    if implementation in facade_source:
        raise SystemExit(
            f"PolyASM ePipe adapter facade retained implementation {implementation!r}"
        )
if '#[path = "../../../demo-cxl-guest-runner/src/epipe_cxl.rs"]' in adapter_support:
    raise SystemExit("PolyASM replacement reverse-includes another crate's source")
if adapter_support.count(
    "use demo_cxl_guest_runner::epipe_cxl::{"
) != 1:
    raise SystemExit("PolyASM replacement lost the provider crate boundary")
require_all(
    adapter_support,
    "PolyASM provider adapter",
    (
        "const EPIPE_CONSUME_WORK_ID: u32 = work::compiler_id(\"epipe\", \"consume\");",
        "interpreter.register(RegionsrcBuilder::default());",
        "register_region_capability(",
        '"POLYASM_EPIPE_REGION_BYTES"',
        '"POLYASM_EPIPE_EXPECTED_FOLD_VALUE"',
        'Ok("diagnostic") => run_diagnostic()',
        'Ok("futex-control") => run_futex_control()',
        'Ok("lane-qualification") => match run_lane_qualifications()',
        "std::process::exit(2);",
    ),
)
require_all(
    replacement,
    "PolyASM scalar replacement wrapper",
    ("mod support;", "use support::epipe_adapter;", "epipe_adapter::run();"),
)
require_all(
    exact_adapter,
    "PolyASM exact campaign wrapper",
    ("mod support;", "use support::epipe_adapter;", "epipe_adapter::run_exact();"),
)
require_all(
    exact_campaign,
    "validator-owned exact campaign orchestrator",
    (
        "epipe-primary-tpds-v4",
        "epipe-auxiliary-tpds-v15",
        "def run_primary(",
        '"raw_rows": len(all_rows)',
        "def run_capability(",
        '"negative_rows": 13',
        "def run_auxiliary_profile(",
        "def run_auxiliary_futex(",
        "def run_lane_qualification(",
        "candidate_coverage_promoted_to_completion",
        "size_raw_rows",
        "geometry_raw_rows",
        "def enable_child_subreaper(",
        "PR_SET_PDEATHSIG",
        "def cleanup_adopted_descendants(",
        "def sweep_cell_deadline(",
        "right.is_relative_to(left)",
        "value = Path(getattr(values, field)).absolute().resolve(strict=False)",
        "for right in destinations[index + 1 :]",
        "any(paths_overlap(path, values.repo) for path in destinations)",
    ),
)
spec = importlib.util.spec_from_file_location(
    "polyasm_epipe_exact_campaign_contract", exact_campaign_path
)
if spec is None or spec.loader is None:
    raise SystemExit("cannot import the exact ePipe campaign contract")
orchestrator = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = orchestrator
spec.loader.exec_module(orchestrator)
repository = exact_campaign_path.resolve(strict=True).parents[2]
current_protected_pins = {
    str(orchestrator.PRIMARY_CONTRACT): "8db7010746ce13230b5e0f80f21fd50e56099b9af4bf49bcf3371a812ffe7fd4",
    str(orchestrator.AUXILIARY_CONTRACT): "822ff9195b5e88e752e7bd98c95a0cc396ba57fd63ad2a6b065ea5605f9e1ab3",
    str(orchestrator.PRIMARY_SOURCE): "26aa448377e1be9beae044f4b12d588c3c67569cfe849955f5ece45add679cf9",
    str(orchestrator.CAPABILITY_SOURCE): "5ab59c1bb335e3cc6eae8e4e34863afbb346270685dcb3bd74a6f940575447db",
    str(orchestrator.AUXILIARY_SOURCE): "ac41e9f57f1e6a8a4fd79bc5ebad7c9c49e081b5d0ca51c93ed3d0794651d452",
}
if orchestrator.PROTECTED_SHA256 != current_protected_pins:
    raise SystemExit("exact ePipe orchestrator protected pins differ")
orchestrator.validate_protected_sources(repository)
old_primary_pin = "e6d9824b434f3f593f201522228c9e82ec710b67704b33806be5697daeae55ba"
old_auxiliary_pin = "d8d989d5aa151af920b3dadaf42bc1c8088395a26ab12933af8d6d2cbe1d1b08"
protected_pin_mutations = {
    "old pair": {
        **current_protected_pins,
        str(orchestrator.PRIMARY_SOURCE): old_primary_pin,
        str(orchestrator.AUXILIARY_SOURCE): old_auxiliary_pin,
    },
    "old primary only": {
        **current_protected_pins,
        str(orchestrator.PRIMARY_SOURCE): old_primary_pin,
    },
    "old auxiliary only": {
        **current_protected_pins,
        str(orchestrator.AUXILIARY_SOURCE): old_auxiliary_pin,
    },
}
try:
    for label, mutation in protected_pin_mutations.items():
        orchestrator.PROTECTED_SHA256 = mutation
        try:
            orchestrator.validate_protected_sources(repository)
        except orchestrator.CampaignError as error:
            if "protected functional-contract byte identity drift" not in str(error):
                raise SystemExit(
                    f"exact ePipe {label} pin mutation failed for the wrong reason: {error}"
                ) from error
        else:
            raise SystemExit(f"exact ePipe {label} pin mutation did not fail closed")
finally:
    orchestrator.PROTECTED_SHA256 = current_protected_pins
orchestrator.validate_protected_sources(repository)
with tempfile.TemporaryDirectory(
    prefix="polyasm-epipe-regular-file-", dir=output_path.parent
) as directory:
    control = Path(directory)
    target = control / "target.rs"
    target.write_text("control\n", encoding="ascii")
    alias = control / "alias.rs"
    alias.symlink_to(target)
    try:
        orchestrator.regular_file(alias)
    except orchestrator.CampaignError:
        pass
    else:
        raise SystemExit("ePipe regular-file audit accepted a symlink")
    canonical = control / "canonical"
    canonical.mkdir()
    directory_alias = control / "directory-alias"
    directory_alias.symlink_to(canonical, target_is_directory=True)
    work = (canonical / "work").resolve(strict=False)
    nested = (directory_alias / "work" / "nested").resolve(strict=False)
    if not orchestrator.paths_overlap(work, nested):
        raise SystemExit(
            "ePipe path audit accepted overlapping symlink-parent destinations"
        )
orchestrator.configure_supervision({"poll_ms": "5", "kill_grace_ms": "100"})
orchestrator.enable_child_subreaper()
overlap_root = Path("/tmp/polyasm-epipe-overlap-root")
overlap_repo = overlap_root / "repo"
if (
    not orchestrator.paths_overlap(overlap_root, overlap_repo)
    or not orchestrator.paths_overlap(overlap_repo, overlap_root)
    or orchestrator.paths_overlap(Path("/tmp/polyasm-left"), Path("/tmp/polyasm-right"))
):
    raise SystemExit("ePipe Landlock overlap predicate is not bidirectional")
deadline_args = SimpleNamespace(cell_deadline_evidence=[])
try:
    with orchestrator.sweep_cell_deadline(
        deadline_args, "validation-timeout-negative", 0.05
    ):
        orchestrator.run(
            [sys.executable, "-c", "import time; time.sleep(2)"],
            orchestrator.bounded_timeout(deadline_args, 2.0),
            (),
        )
except orchestrator.CampaignError as error:
    if "timed out" not in str(error):
        raise SystemExit(f"ePipe deadline failed for the wrong reason: {error}")
else:
    raise SystemExit("ePipe per-cell deadline accepted an overrun child")
if hasattr(deadline_args, "active_cell_deadline"):
    raise SystemExit("ePipe per-cell deadline leaked active state")
escape_script = """import os, signal, time
pid = os.fork()
if pid == 0:
    os.setsid()
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    os.close(1)
    os.close(2)
    while True:
        time.sleep(1)
print(pid, flush=True)
"""
escape = subprocess.Popen(
    [sys.executable, "-c", escape_script],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    preexec_fn=orchestrator.affinity(()),
)
escape_stdout, escape_stderr = escape.communicate(timeout=2)
if escape.returncode != 0 or escape_stderr or not escape_stdout.strip().isdecimal():
    raise SystemExit("ePipe setsid-escape negative probe did not start canonically")
escaped_pid = int(escape_stdout.strip())
try:
    orchestrator.require_process_groups_gone([escape], 0.1)
except orchestrator.CampaignError as error:
    if "escaped its process group" not in str(error):
        raise SystemExit(f"ePipe descendant gate failed for the wrong reason: {error}")
else:
    raise SystemExit("ePipe descendant gate accepted a setsid escapee")
if Path(f"/proc/{escaped_pid}").exists() or orchestrator.direct_child_identities():
    raise SystemExit("ePipe descendant negative left PID/starttime residue")
if guest.count('#[export(namespace = "epipe", name = "consume")]') != 1:
    raise SystemExit("protected scalar guest export identity changed")
signature = section(guest, "pub async fn consume_epipe(", ") -> Result<()> {")
parameters = re.findall(r"^\s*([a-z_]+): u64,$", signature, re.MULTILINE)
if parameters != [
    "capability",
    "offset",
    "size",
    "chunk_size",
    "ring_capacity",
    "pool_min_chunks",
    "timeout_ms",
    "fold_kind",
]:
    raise SystemExit(f"protected scalar guest ABI changed: {parameters!r}")
require_all(
    provider,
    "protected shared-region provider",
    (
        "#[static_element]\npub struct Regionsrc",
        "#[static_element]\npub struct Cxlfilesrc",
        "EPipeBufQueue::create_in",
        "EPipeBufQueue::attach",
        "take_epipe_success_terminal",
    ),
)
output = [
    "schema=polyasm-epipe-protected-path-map-v1",
    "protected_original_binary=not-executed-because-it-spawns-forbidden-git",
    "functional_replay=protected-source-config-semantics-no-git-executed-below",
    "fresh_performance=current-environment-only-no-historical-identity-claim",
    "guest=contrib/demo-epipe-guest/src/lib.rs#epipe/consume",
    "runner=contrib/demo-cxl-guest-runner/src/main.rs#produce+guest-consume",
    "provider=contrib/demo-cxl-guest-runner/src/epipe_cxl.rs#CxlfilesrcBuilder+RegionsrcBuilder",
    "polyasm_adapter_facade=contrib/polyasm-host/tests/support/epipe_adapter.rs",
    "polyasm_adapter_modules=clock+diagnostic+futex+guest+profile",
    "exact_orchestrator=hack/polyasm/epipe_exact_campaign.py",
    "primary_contract=epipe-primary-tpds-v4",
    "capability_cases=1-positive+13-negative",
    "auxiliary_contract=epipe-auxiliary-tpds-v15",
]
output_path.write_text("\n".join(output) + "\n", encoding="utf-8")
PY

cargo build --locked \
    --profile production \
    --package cxl-experiments \
    --bin epipe-capability-campaign \
    --bin epipe-primary-campaign \
    --bin exp-epipe-auxiliary \
    --bin exp-foldpipe \
    --bin exp-foldwindow \
    --target-dir "${EPIPE_GUEST_HOST_TARGET}"
EPIPE_CAPABILITY_CAMPAIGN="${EPIPE_GUEST_HOST_TARGET}/production/epipe-capability-campaign"
EPIPE_PRIMARY_CAMPAIGN="${EPIPE_GUEST_HOST_TARGET}/production/epipe-primary-campaign"
EPIPE_AUXILIARY_CAMPAIGN="${EPIPE_GUEST_HOST_TARGET}/production/exp-epipe-auxiliary"
EPIPE_FOLDPIPE="${EPIPE_GUEST_HOST_TARGET}/production/exp-foldpipe"
EPIPE_FOLDWINDOW="${EPIPE_GUEST_HOST_TARGET}/production/exp-foldwindow"
for EPIPE_CAMPAIGN in \
    "${EPIPE_CAPABILITY_CAMPAIGN}" \
    "${EPIPE_PRIMARY_CAMPAIGN}" \
    "${EPIPE_AUXILIARY_CAMPAIGN}" \
    "${EPIPE_FOLDPIPE}" \
    "${EPIPE_FOLDWINDOW}"
do
    if [ ! -x "${EPIPE_CAMPAIGN}" ]; then
        echo "Error: an unchanged ePipe campaign binary was not built: ${EPIPE_CAMPAIGN}" >&2
        exit 1
    fi
done

# The protected campaign binaries are compile-gated but not invoked because
# each records provenance by executing forbidden Git. The protected-contract
# no-Git orchestrator below executes the complete immutable schedules through
# the actual producer/provider, PolyASM guest adapter, and transport controls.

build_fixed_wasm_package \
    'unchanged scalar ePipe guest' \
    "${EPIPE_GUEST_WASM_TARGET}" \
    production \
    demo_epipe_guest.wasm \
    --locked \
    --profile production \
    --package "${EPIPE_GUEST_PACKAGE}" \
    --no-default-features
cargo +polyasm-stage1 build --locked \
    --profile production \
    --package "${EPIPE_GUEST_PACKAGE}" \
    --no-default-features \
    --target polyasm-unknown-unknown \
    --target-dir "${EPIPE_GUEST_POLYASM_TARGET}"
cargo build --locked \
    --profile production \
    --package demo-cxl-guest-runner \
    --bin cxl-guest-runner \
    --target-dir "${EPIPE_GUEST_HOST_TARGET}"

EPIPE_GUEST_WASM_MODULE="${EPIPE_GUEST_WASM_TARGET}/wasm32-unknown-unknown/production/demo_epipe_guest.wasm"
EPIPE_GUEST_POLYASM_MODULE="${EPIPE_GUEST_POLYASM_TARGET}/polyasm-unknown-unknown/production/demo_epipe_guest.poly"
EPIPE_GUEST_WASMTIME_RUNNER="${EPIPE_GUEST_HOST_TARGET}/production/cxl-guest-runner"
for REQUIRED_ARTIFACT in \
    "${EPIPE_GUEST_WASM_MODULE}" \
    "${EPIPE_GUEST_POLYASM_MODULE}" \
    "${EPIPE_GUEST_WASMTIME_RUNNER}"
do
    if [ ! -f "${REQUIRED_ARTIFACT}" ] || [ -L "${REQUIRED_ARTIFACT}" ] || \
        [ ! -s "${REQUIRED_ARTIFACT}" ]; then
        echo "Error: required scalar ePipe guest artifact is missing or empty: ${REQUIRED_ARTIFACT}" >&2
        exit 1
    fi
done
audit_wasmtime_comparison_dependencies \
    'the protected ePipe Wasmtime runner' \
    demo-cxl-guest-runner \
    "${TEMPORARY_DIRECTORY}/epipe-guest-wasmtime-dependencies"
audit_engine_binary_dependencies \
    'the protected ePipe Wasmtime runner' \
    wasmtime \
    "${EPIPE_GUEST_WASMTIME_RUNNER}" \
    "${TEMPORARY_DIRECTORY}/epipe-guest-wasmtime.ldd"
wasm-tools validate "${EPIPE_GUEST_WASM_MODULE}"
require_fixed_wasm_memory \
    "${EPIPE_GUEST_WASM_MODULE}" \
    'unchanged scalar ePipe Wasm module'
"${POLYTIME}" validate "${EPIPE_GUEST_POLYASM_MODULE}"
audit_work_module_plan \
    'unchanged scalar ePipe guest' \
    "${EPIPE_GUEST_POLYASM_MODULE}" \
    'epipe-guest.actual'
python3 - \
    "${TEMPORARY_DIRECTORY}/epipe-guest.actual.plan" \
    <<'PY'
from pathlib import Path
import sys


plan = Path(sys.argv[1]).read_text(encoding="utf-8")
proofs = set()
for line in plan.splitlines():
    if "proofs:" in line:
        proofs.update(line.split("proofs:", 1)[1].split())
missing = []
if not ({"EBPF", "XDP"} & proofs):
    missing.append("eBPF")
if "Verilog" not in proofs:
    missing.append("Verilog")
if "Wasm" not in proofs:
    missing.append("Wasm")
if missing:
    raise SystemExit(
        "unchanged scalar ePipe guest lacks proof candidates for "
        + ",".join(missing)
    )
PY

EPIPE_GUEST_INPUT="${TEMPORARY_DIRECTORY}/epipe-guest.input"
EPIPE_GUEST_REGION="${TEMPORARY_DIRECTORY}/epipe-guest.region"
EPIPE_GUEST_PRODUCER_REPORT="${TEMPORARY_DIRECTORY}/epipe-guest.producer"
EPIPE_GUEST_WASMTIME_REPORT="${TEMPORARY_DIRECTORY}/epipe-guest.wasmtime"
EPIPE_GUEST_ORACLE="${TEMPORARY_DIRECTORY}/epipe-guest.oracle"
python3 - \
    "${EPIPE_GUEST_WASMTIME_RUNNER}" \
    "${EPIPE_GUEST_WASM_MODULE}" \
    "${EPIPE_GUEST_INPUT}" \
    "${EPIPE_GUEST_REGION}" \
    "${EPIPE_GUEST_PRODUCER_REPORT}" \
    "${EPIPE_GUEST_WASMTIME_REPORT}" \
    "${EPIPE_GUEST_ORACLE}" \
    <<'PY'
from pathlib import Path
import re
import subprocess
import sys


(
    runner,
    wasm,
    input_path,
    region_path,
    producer_report,
    consumer_report,
    oracle_path,
) = map(Path, sys.argv[1:])
payload = bytes((index * 131 + 17) & 0xff for index in range(4096))
input_path.write_bytes(payload)
with region_path.open("xb") as region:
    region.truncate(1024 * 1024)

common = [
    "--path",
    str(region_path),
    "--size",
    "1048576",
    "--chunk-size",
    "512",
    "--ring-capacity",
    "8",
    "--pool-min-chunks",
    "8",
    "--timeout-ms",
    "10000",
    "--fold",
    "fnv",
]
producer = subprocess.Popen(
    [str(runner), "produce", "--input", str(input_path), *common],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
)
try:
    consumer = subprocess.run(
        [
            str(runner),
            "guest-consume",
            *common,
            "--capability",
            "23",
            "--guest",
            str(wasm),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
        check=False,
    )
    if consumer.returncode != 0:
        producer.kill()
    producer_stdout, producer_stderr = producer.communicate(timeout=30)
except subprocess.TimeoutExpired as error:
    producer.kill()
    producer_stdout, producer_stderr = producer.communicate()
    producer_report.write_text(
        producer_stdout + producer_stderr, encoding="utf-8"
    )
    raise SystemExit(f"scalar ePipe Wasmtime oracle timed out: {error}")

producer_report.write_text(
    producer_stdout + producer_stderr, encoding="utf-8"
)
consumer_report.write_text(
    consumer.stdout + consumer.stderr, encoding="utf-8"
)
if producer.returncode != 0 or consumer.returncode != 0:
    raise SystemExit(
        "scalar ePipe Wasmtime oracle failed: "
        f"producer={producer.returncode} consumer={consumer.returncode}\n"
        f"producer output:\n{producer_stdout}{producer_stderr}\n"
        f"consumer output:\n{consumer.stdout}{consumer.stderr}"
    )

terminal = re.compile(
    r"^EPIPE_TERMINAL v=1 role=(producer|consumer) "
    r"origin=(host|guest) run_tag=([1-9][0-9]*) "
    r"observed_bytes=([0-9]+) fold=(fnv) fold_value=([0-9]+) "
    r"terminal=success$"
)


def one_terminal(text, role, origin):
    records = [
        match.groups()
        for line in text.splitlines()
        if (match := terminal.fullmatch(line)) is not None
    ]
    if len(records) != 1:
        raise SystemExit(
            f"expected one {role}/{origin} ePipe terminal, got {len(records)}"
        )
    record = records[0]
    if record[0] != role or record[1] != origin:
        raise SystemExit(
            f"unexpected ePipe terminal identity: {record[0]}/{record[1]}"
        )
    return int(record[2]), int(record[3]), record[4], int(record[5])


produced = one_terminal(producer_stdout, "producer", "host")
consumed = one_terminal(consumer.stdout, "consumer", "guest")
if produced != consumed:
    raise SystemExit(
        f"Wasmtime producer/guest terminal mismatch: {produced} != {consumed}"
    )
fold = 0xcbf29ce484222325
for byte in payload:
    fold = ((fold ^ byte) * 0x100000001b3) & 0xffffffffffffffff
if consumed[1:] != (len(payload), "fnv", fold):
    raise SystemExit(
        "Wasmtime scalar guest returned a wrong payload terminal: "
        f"{consumed[1:]}"
    )
oracle_path.write_text(
    f"observed_bytes={len(payload)} fold=fnv fold_value={fold}\n",
    encoding="utf-8",
)
PY

EPIPE_GUEST_POLYASM_REPORT="${TEMPORARY_DIRECTORY}/epipe-guest.polyasm"
EPIPE_GUEST_POLYASM_PRODUCER_REPORT="${TEMPORARY_DIRECTORY}/epipe-guest.polyasm-producer"
EPIPE_GUEST_POLYASM_IDENTITY="${TEMPORARY_DIRECTORY}/epipe-guest.poly.before"
cp --reflink=never -- \
    "${EPIPE_GUEST_POLYASM_MODULE}" \
    "${EPIPE_GUEST_POLYASM_IDENTITY}"
"${EPIPE_GUEST_WASMTIME_RUNNER}" \
    produce \
    --input "${EPIPE_GUEST_INPUT}" \
    --path "${EPIPE_GUEST_REGION}" \
    --size 1048576 \
    --chunk-size 512 \
    --ring-capacity 8 \
    --pool-min-chunks 8 \
    --timeout-ms 10000 \
    --fold fnv \
    >"${EPIPE_GUEST_POLYASM_PRODUCER_REPORT}" 2>&1 &
EPIPE_GUEST_PRODUCER_PID=$!
if ! POLYASM_EPIPE_GUEST_MODULE="${EPIPE_GUEST_POLYASM_MODULE}" \
    POLYASM_EPIPE_REGION="${EPIPE_GUEST_REGION}" \
    cargo test --locked \
        --profile production \
        -p polyasm-host \
        --no-default-features \
        --features runtime \
        --test epipe_guest_replacement \
        --target-dir "${EPIPE_GUEST_HOST_TARGET}" \
        unchanged_guest_runs_the_positive_consume_through_the_internal_runtime \
        -- --exact --nocapture \
        >"${EPIPE_GUEST_POLYASM_REPORT}" 2>&1; then
    stop_epipe_guest_producer
    sed -n '1,260p' "${EPIPE_GUEST_POLYASM_PRODUCER_REPORT}" >&2
    sed -n '1,260p' "${EPIPE_GUEST_POLYASM_REPORT}" >&2
    exit 1
fi
POLYASM_EPIPE_GUEST_MODULE="${EPIPE_GUEST_POLYASM_MODULE}" \
    cargo test --locked \
        --profile production \
        -p polyasm-host \
        --no-default-features \
        --features runtime \
        --test epipe_exact_adapter \
        --target-dir "${EPIPE_GUEST_HOST_TARGET}" \
        --no-run
if ! wait "${EPIPE_GUEST_PRODUCER_PID}"; then
    EPIPE_GUEST_PRODUCER_PID=''
    sed -n '1,260p' "${EPIPE_GUEST_POLYASM_PRODUCER_REPORT}" >&2
    sed -n '1,260p' "${EPIPE_GUEST_POLYASM_REPORT}" >&2
    exit 1
fi
EPIPE_GUEST_PRODUCER_PID=''
require_text "${EPIPE_GUEST_POLYASM_REPORT}" \
    '^test result: ok\. 1 passed' \
    'the unchanged ePipe guest filter must select exactly its one test'
python3 - \
    "${EPIPE_GUEST_ORACLE}" \
    "${EPIPE_GUEST_POLYASM_PRODUCER_REPORT}" \
    "${EPIPE_GUEST_POLYASM_REPORT}" \
    "${EPIPE_GUEST_POLYASM_MODULE}" \
    "${EPIPE_GUEST_POLYASM_IDENTITY}" \
    <<'PY'
from pathlib import Path
import re
import sys


oracle = Path(sys.argv[1]).read_text(encoding="utf-8").strip()
producer_report = Path(sys.argv[2]).read_text(encoding="utf-8")
report = Path(sys.argv[3]).read_text(encoding="utf-8")
module_path = Path(sys.argv[4])
identity_path = Path(sys.argv[5])
if (
    module_path.is_symlink()
    or not module_path.is_file()
    or identity_path.is_symlink()
    or not identity_path.is_file()
):
    raise SystemExit("PolyASM scalar ePipe artifact is not an exact regular file")
module_bytes = module_path.read_bytes()
if identity_path.read_bytes() != module_bytes:
    raise SystemExit("PolyASM scalar ePipe artifact changed during execution")
mask = (1 << 64) - 1


def stable_digest(data):
    lanes = [
        0xcbf2_9ce4_8422_2325,
        0x8422_2325_cbf2_9ce4,
        0x9e37_79b9_7f4a_7c15,
        0x517c_c1b7_2722_0a95,
    ]
    for index, byte in enumerate(data):
        for lane, value in enumerate(lanes):
            value ^= byte | (((index + lane) << 8) & mask)
            value = (
                value * (0x0000_0100_0000_01b3 + (lane << 1))
            ) & mask
            shift = 17 + lane
            lanes[lane] = value ^ (
                (value >> shift) | (value << (64 - shift))
            ) & mask
    for lane, value in enumerate(lanes):
        shift = 11 + lane
        lanes[lane] = value ^ (
            (len(data) << shift) | (len(data) >> (64 - shift))
        ) & mask
    return "".join(f"{value:016x}" for value in lanes)


module_digest = stable_digest(module_bytes)
producer_pattern = re.compile(
    r"^EPIPE_TERMINAL v=1 role=producer origin=host "
    r"run_tag=([1-9][0-9]*) observed_bytes=([0-9]+) "
    r"fold=(fnv) fold_value=([0-9]+) terminal=success$",
    re.MULTILINE,
)
producer_records = producer_pattern.findall(producer_report)
producer_lines = [
    line
    for line in producer_report.splitlines()
    if line.startswith("EPIPE_TERMINAL ")
]
if len(producer_records) != 1 or len(producer_lines) != 1:
    raise SystemExit(
        "expected one actual PolyASM-arm producer terminal, "
        f"got records={len(producer_records)} lines={len(producer_lines)}"
    )
lines = [
    line
    for line in report.splitlines()
    if line.startswith("POLYASM_EPIPE_TERMINAL ")
]
if len(lines) != 1:
    raise SystemExit(
        f"expected one PolyASM scalar ePipe terminal, got {len(lines)}"
    )
tokens = lines[0].split()
if tokens[0] != "POLYASM_EPIPE_TERMINAL" or any(
    token.count("=") != 1 for token in tokens[1:]
):
    raise SystemExit("malformed PolyASM scalar ePipe terminal")
pairs = [token.split("=", 1) for token in tokens[1:]]
if len({key for key, _ in pairs}) != len(pairs):
    raise SystemExit("PolyASM scalar ePipe terminal repeats a field")
fields = dict(pairs)
literals = {
    "v": "5",
    "role": "consumer",
    "origin": "guest",
    "fold": "fnv",
    "capability": "23",
    "region_bytes": "1048576",
    "chunk_bytes": "512",
    "ring_capacity": "8",
    "pool_min_chunks": "8",
    "timeout_ms": "10000",
    "hybrid": "true",
    "plan_optimal": "true",
    "integrity": "verified",
    "terminal": "success",
}
numeric = {
    "work_id",
    "run_tag",
    "observed_bytes",
    "fold_value",
    "preparations",
    "executions",
    "candidate_ebpf_kernel_retained",
    "candidate_ebpf_kernel_ready",
    "candidate_ebpf_kernel_prepare_rejected",
    "candidate_ebpf_user_retained",
    "candidate_ebpf_user_ready",
    "candidate_verilog_emulator_retained",
    "candidate_verilog_emulator_ready",
    "candidate_wasm_retained",
    "candidate_wasm_internal",
    "ebpf_prepared",
    "ebpf_attempted",
    "ebpf_completed",
    "ebpf_kernel_completed",
    "ebpf_user_completed",
    "verilog_emulator_prepared",
    "verilog_emulator_attempted",
    "verilog_emulator_completed",
    "wasm_prepared",
    "wasm_attempted",
    "wasm_completed",
}
if (
    set(fields)
    != set(literals)
    | numeric
    | {"artifact", "output_identity", "oracle_identity"}
    or any(fields.get(key) != value for key, value in literals.items())
    or any(not fields[key].isdigit() for key in numeric)
    or re.fullmatch(r"[0-9a-f]{64}", fields["artifact"]) is None
    or re.fullmatch(r"u64:[0-9a-f]{64}", fields["output_identity"]) is None
    or re.fullmatch(r"u64:[0-9a-f]{64}", fields["oracle_identity"]) is None
):
    raise SystemExit("PolyASM scalar ePipe terminal schema differs")
if fields["artifact"] != module_digest:
    raise SystemExit(
        "PolyASM scalar ePipe terminal artifact differs from the exact "
        f"loaded module: {fields['artifact']} != {module_digest}"
    )
values = {key: int(fields[key]) for key in numeric}
if values["fold_value"] > mask:
    raise SystemExit("PolyASM scalar ePipe fold is outside canonical u64")
expected_identity = "u64:" + stable_digest(
    b"polyasm-output-v1:u64" + values["fold_value"].to_bytes(8, "little")
)
if (
    fields["output_identity"] != expected_identity
    or fields["oracle_identity"] != expected_identity
):
    raise SystemExit(
        "PolyASM scalar ePipe typed output/oracle differs from its fold"
    )
hash_value = 2_166_136_261
for byte in b"polyasm-work-v1\xffepipe\xffconsume":
    hash_value = ((hash_value ^ byte) * 16_777_619) & 0xffff_ffff
expected_work_id = (1 << 31) | (hash_value & 0x7fff_ffff)
if values["work_id"] != expected_work_id:
    raise SystemExit(
        f"PolyASM scalar ePipe work ID is {values['work_id']}, "
        f"expected epipe/consume={expected_work_id}"
    )
producer = producer_records[0]
consumer = (
    fields["run_tag"],
    fields["observed_bytes"],
    fields["fold"],
    fields["fold_value"],
)
if producer != consumer:
    raise SystemExit(
        "actual shared-region producer/PolyASM consumer terminal mismatch: "
        f"{producer!r} != {consumer!r}"
    )
terminal = (
    f"observed_bytes={fields['observed_bytes']} fold={fields['fold']} "
    f"fold_value={fields['fold_value']}"
)
if terminal != oracle:
    raise SystemExit(
        f"Wasmtime/PolyASM scalar ePipe parity failed: "
        f"oracle={oracle!r} polyasm={terminal!r}"
    )
if values["candidate_ebpf_kernel_retained"] == 0 or (
    values["candidate_ebpf_kernel_ready"]
    + values["candidate_ebpf_kernel_prepare_rejected"]
    != values["candidate_ebpf_kernel_retained"]
):
    raise SystemExit("PolyASM kernel candidate coverage is inconsistent")
for retained, ready in (
    ("candidate_ebpf_user_retained", "candidate_ebpf_user_ready"),
    (
        "candidate_verilog_emulator_retained",
        "candidate_verilog_emulator_ready",
    ),
    ("candidate_wasm_retained", "candidate_wasm_internal"),
):
    if values[retained] == 0 or values[retained] != values[ready]:
        raise SystemExit(f"PolyASM retained candidate coverage differs: {retained}")
if values["ebpf_completed"] != (
    values["ebpf_kernel_completed"] + values["ebpf_user_completed"]
):
    raise SystemExit("PolyASM eBPF completion scopes do not sum exactly")
for lane in ("ebpf", "verilog_emulator", "wasm"):
    prepared = values[f"{lane}_prepared"]
    attempted = values[f"{lane}_attempted"]
    completed = values[f"{lane}_completed"]
    if not 0 < completed <= attempted <= prepared:
        raise SystemExit(
            f"PolyASM {lane} execution chain differs: "
            f"prepared={prepared} attempted={attempted} completed={completed}"
        )
missing_actual_lanes = [
    lane
    for lane, key in (
        ("eBPF-kernel", "ebpf_kernel_completed"),
        ("eBPF-user", "ebpf_user_completed"),
        ("Verilog-emulator", "verilog_emulator_completed"),
        ("Wasm", "wasm_completed"),
    )
    if values[key] == 0
]
if missing_actual_lanes:
    raise SystemExit(
        "PolyASM selected plan lacks actual completion on required lanes: "
        + ", ".join(missing_actual_lanes)
    )
print(
    "unchanged scalar ePipe guest parity passed: "
    f"work_id={expected_work_id} artifact={fields['artifact']} "
    f"run_tag={fields['run_tag']} {oracle} "
    f"hybrid preparations={fields['preparations']} executions={fields['executions']} "
    f"selected ebpf={fields['ebpf_completed']} "
    f"verilog-emulator={fields['verilog_emulator_completed']} "
    f"wasm={fields['wasm_completed']}"
)
PY

EPIPE_GUEST_WASMTIME_AOT="${TEMPORARY_DIRECTORY}/epipe-guest.cwasm"
"${EPIPE_GUEST_WASMTIME_RUNNER}" \
    compile-guest \
    --guest "${EPIPE_GUEST_WASM_MODULE}" \
    --output "${EPIPE_GUEST_WASMTIME_AOT}"
if [ ! -f "${EPIPE_GUEST_WASMTIME_AOT}" ] || \
    [ -L "${EPIPE_GUEST_WASMTIME_AOT}" ] || \
    [ ! -s "${EPIPE_GUEST_WASMTIME_AOT}" ]; then
    echo 'Error: scalar ePipe Wasmtime AOT artifact is missing or empty.' >&2
    exit 1
fi
mapfile -d '' -t EPIPE_GUEST_POLYASM_RUNNERS < <(
    find "${EPIPE_GUEST_HOST_TARGET}/production/deps" \
        -maxdepth 1 \
        -type f \
        -perm /0111 \
        -name 'epipe_guest_replacement-*' \
        -print0
)
if [ "${#EPIPE_GUEST_POLYASM_RUNNERS[@]}" -ne 1 ]; then
    echo "Error: expected one production PolyASM ePipe test runner, found ${#EPIPE_GUEST_POLYASM_RUNNERS[@]}." >&2
    exit 1
fi
EPIPE_GUEST_POLYASM_RUNNER="${EPIPE_GUEST_POLYASM_RUNNERS[0]}"
mapfile -d '' -t EPIPE_EXACT_POLYASM_RUNNERS < <(
    find "${EPIPE_GUEST_HOST_TARGET}/production/deps" \
        -maxdepth 1 \
        -type f \
        -perm /0111 \
        -name 'epipe_exact_adapter-*' \
        -print0
)
if [ "${#EPIPE_EXACT_POLYASM_RUNNERS[@]}" -ne 1 ]; then
    echo "Error: expected one harness-free exact ePipe adapter, found ${#EPIPE_EXACT_POLYASM_RUNNERS[@]}." >&2
    exit 1
fi
EPIPE_EXACT_POLYASM_RUNNER="${EPIPE_EXACT_POLYASM_RUNNERS[0]}"
audit_engine_binary_dependencies \
    'the PolyASM ePipe provider runner' \
    polyasm \
    "${EPIPE_GUEST_POLYASM_RUNNER}" \
    "${TEMPORARY_DIRECTORY}/epipe-guest-polyasm.ldd"
audit_engine_binary_dependencies \
    'the protected-contract functional-replay PolyASM ePipe adapter' \
    polyasm \
    "${EPIPE_EXACT_POLYASM_RUNNER}" \
    "${TEMPORARY_DIRECTORY}/epipe-exact-polyasm.ldd"

EPIPE_PERF_WASMTIME_TARGET="${EPIPE_GUEST_TARGET}/perf-wasmtime"
EPIPE_PERF_POLYASM_TARGET="${EPIPE_GUEST_TARGET}/perf-polyasm"
python3 - \
    hack/polyasm/epipe-perf-runner/Cargo.toml \
    hack/polyasm/epipe-perf-runner/src/main.rs \
    contrib/demo-cxl-guest-runner/Cargo.toml \
    contrib/demo-cxl-guest-runner/src/lib.rs \
    contrib/demo-cxl-guest-runner/src/epipe_cxl.rs <<'PY'
from pathlib import Path
import sys
import tomllib


manifest = Path(sys.argv[1])
source_path = Path(sys.argv[2])
provider_manifest = Path(sys.argv[3])
provider_lib = Path(sys.argv[4])
provider_source = Path(sys.argv[5])
paths = (manifest, source_path, provider_manifest, provider_lib, provider_source)
if any(path.is_symlink() or not path.is_file() for path in paths):
    raise SystemExit("the symmetric ePipe runner source authority is not regular")
source = source_path.read_text(encoding="utf-8")
document = tomllib.loads(manifest.read_text(encoding="utf-8"))
provider_document = tomllib.loads(provider_manifest.read_text(encoding="utf-8"))
provider_lib_text = provider_lib.read_text(encoding="utf-8")
features = document.get("features", {})
if features.get("default") != []:
    raise SystemExit("the symmetric ePipe runner must default to no features")
if features.get("std") != []:
    raise SystemExit("the symmetric ePipe runner std feature became a suite")
polyasm_features = set(features.get("polyasm", ()))
if polyasm_features != {
    "clap/std",
    "dep:polyasm-host",
    "dep:polyasm-runtime",
    "polyasm-host/std",
    "polyasm-runtime/std",
    "serde/std",
    "wasm-direct-core/std",
}:
    raise SystemExit("the symmetric PolyASM runner feature closure changed")
wasmtime_features = set(features.get("wasmtime", ()))
if wasmtime_features != {
    "clap/std",
    "serde/std",
    "wasm-direct-core/dylib-wasm-wasmtime",
    "wasm-direct-core/std",
}:
    raise SystemExit("the symmetric Wasmtime runner feature closure changed")
serde = document.get("dependencies", {}).get("serde", {})
if "std" in serde.get("features", ()):
    raise SystemExit(
        "the symmetric ePipe runner enabled serde/std outside its std feature"
    )
clap = document.get("dependencies", {}).get("clap", {})
if "std" in clap.get("features", ()):
    raise SystemExit(
        "the symmetric ePipe runner enabled clap/std outside its std feature"
    )
provider_dependency = document.get("dependencies", {}).get(
    "demo-cxl-guest-runner"
)
expected_provider_dependency = {
    "path": "../../../contrib/demo-cxl-guest-runner",
    "default-features": False,
    "features": ["epipe-provider"],
}
provider_features = provider_document.get("features", {})
expected_provider_features = {
    "wasm-direct-core/builtins-epipe",
    "wasm-direct-core/edma-blocking",
    "wasm-direct-core/epipe-parser",
    "wasm-direct-core/macros",
    "wasm-direct-core/mmap",
    "wasm-direct-core/std",
}


def provider_boundary_is_exact(dependency, runner_source):
    return (
        dependency == expected_provider_dependency
        and "#[path" not in runner_source
        and "contrib/demo-cxl-guest-runner/src/epipe_cxl.rs" not in runner_source
        and runner_source.count(
            "use demo_cxl_guest_runner::epipe_cxl::{\n"
        ) == 1
    )


if (
    not provider_boundary_is_exact(provider_dependency, source)
    or provider_features.get("default") != ["runner"]
    or set(provider_features.get("epipe-provider", ()))
    != expected_provider_features
    or "wasm-direct-core/dylib-wasm-wasmtime"
    in provider_features.get("epipe-provider", ())
    or "epipe-provider" not in provider_features.get("runner", ())
    or provider_document.get("dependencies", {}).get("wasm-direct-core")
    != {
        "path": "../../crates/wasm-direct-core",
        "default-features": False,
    }
    or provider_lib_text.count(
        '#[cfg(feature = "epipe-provider")]\npub mod epipe_cxl;\n'
    ) != 1
):
    raise SystemExit("the symmetric ePipe runner lost its natural provider owner")
for forged_dependency, forged_source in (
    ({**expected_provider_dependency, "default-features": True}, source),
    (expected_provider_dependency, source.replace(
        "use demo_cxl_guest_runner::epipe_cxl::{\n",
        '#[path = "../../../../contrib/demo-cxl-guest-runner/src/epipe_cxl.rs"]\nmod epipe_cxl;\nuse epipe_cxl::{\n',
        1,
    )),
):
    if provider_boundary_is_exact(forged_dependency, forged_source):
        raise SystemExit("the symmetric ePipe provider ownership negative passed")
polyasm_start = source.index(
    '#[cfg(all(feature = "polyasm", not(feature = "wasmtime")))]\nasync fn run'
)
wasmtime_start = source.index(
    '#[cfg(all(feature = "wasmtime", not(feature = "polyasm")))]\nasync fn run'
)
fallback_start = source.index("#[cfg(any(", wasmtime_start)
polyasm_run = source[polyasm_start:wasmtime_start]
wasmtime_run = source[wasmtime_start:fallback_start]
for label, engine in (("polyasm", polyasm_run), ("wasmtime", wasmtime_run)):
    expected_landmarks = {
        "let timer = dynstat::TrialTimer::start()?": 1,
        "\n    work(": 1,
        ".await?": 1,
        "take_epipe_success_terminal": 1,
        "terminal.run_tag": 2,
        "timer.stop()": 1,
    }
    for landmark, expected in expected_landmarks.items():
        if engine.count(landmark) != expected:
            raise SystemExit(
                f"the symmetric {label} runner has noncanonical "
                f"{landmark!r} cardinality"
            )
    start = engine.index("let timer = dynstat::TrialTimer::start()?")
    invoke = engine.index("\n    work(", start)
    completion = engine.index(".await?", invoke)
    terminal = engine.index("take_epipe_success_terminal")
    identity = engine.index("terminal.run_tag")
    stop = engine.index("timer.stop()")
    outcome_identity = engine.index("terminal.run_tag", identity + 1)
    if not start < invoke < completion < terminal < identity < stop < outcome_identity:
        raise SystemExit(
            f"the symmetric {label} runner changed the shared timer boundary"
        )
    timed = engine[start : engine.index(";", stop) + 1]
    normalized = timed.replace("PolyASM", "ENGINE").replace(
        "Wasmtime", "ENGINE"
    )
    if label == "polyasm":
        polyasm_timed = normalized
    elif normalized != polyasm_timed:
        raise SystemExit(
            "the symmetric ePipe runners perform different work inside the timer"
        )
if not polyasm_run.index("timer.stop()") < polyasm_run.index(
    "verify_execution_integrity()"
):
    raise SystemExit(
        "the PolyASM ePipe backend evidence remains inside the timed boundary"
    )
if "verify_execution_integrity" in wasmtime_run:
    raise SystemExit("the Wasmtime ePipe runner gained asymmetric backend work")
PY
require_text hack/polyasm/epipe-perf-runner/src/main.rs \
    'select exactly one ePipe performance engine' \
    'the symmetric ePipe performance runner must reject zero or two engines'
require_text hack/polyasm/epipe-perf-runner/src/main.rs \
    'const TIMER_BOUNDARY: &str' \
    'the symmetric ePipe performance runner must share one timer boundary'
require_text hack/polyasm/epipe-perf-runner/src/main.rs \
    'dynstat::TrialTimer::start\(\)' \
    'the symmetric ePipe performance runner must use the linked dynstat authority'
if cargo check --locked \
    --package polyasm-epipe-perf-runner \
    --no-default-features \
    --target-dir "${EPIPE_GUEST_TARGET}/perf-no-engine" \
    >"${TEMPORARY_DIRECTORY}/epipe-perf-no-engine.stdout" \
    2>"${TEMPORARY_DIRECTORY}/epipe-perf-no-engine.stderr"; then
    echo 'Error: the symmetric ePipe performance runner accepted no engine.' >&2
    exit 1
fi
if cargo check --locked \
    --package polyasm-epipe-perf-runner \
    --no-default-features \
    --features polyasm,wasmtime \
    --target-dir "${EPIPE_GUEST_TARGET}/perf-two-engines" \
    >"${TEMPORARY_DIRECTORY}/epipe-perf-two-engines.stdout" \
    2>"${TEMPORARY_DIRECTORY}/epipe-perf-two-engines.stderr"; then
    echo 'Error: the symmetric ePipe performance runner accepted two engines.' >&2
    exit 1
fi
require_text "${TEMPORARY_DIRECTORY}/epipe-perf-no-engine.stderr" \
    'select exactly one ePipe performance engine' \
    'the no-engine ePipe performance build failed for the wrong reason'
require_text "${TEMPORARY_DIRECTORY}/epipe-perf-two-engines.stderr" \
    'select exactly one ePipe performance engine' \
    'the two-engine ePipe performance build failed for the wrong reason'
cargo build --locked \
    --profile production \
    --package polyasm-epipe-perf-runner \
    --no-default-features \
    --features wasmtime \
    --target-dir "${EPIPE_PERF_WASMTIME_TARGET}"
cargo build --locked \
    --profile production \
    --package polyasm-epipe-perf-runner \
    --no-default-features \
    --features polyasm \
    --target-dir "${EPIPE_PERF_POLYASM_TARGET}"
EPIPE_GUEST_WASMTIME_PERF_RUNNER="${EPIPE_PERF_WASMTIME_TARGET}/production/polyasm-epipe-perf-runner"
EPIPE_GUEST_POLYASM_PERF_RUNNER="${EPIPE_PERF_POLYASM_TARGET}/production/polyasm-epipe-perf-runner"
for EPIPE_PERF_RUNNER in \
    "${EPIPE_GUEST_WASMTIME_PERF_RUNNER}" \
    "${EPIPE_GUEST_POLYASM_PERF_RUNNER}"
do
    if [ ! -x "${EPIPE_PERF_RUNNER}" ]; then
        echo "Error: symmetric ePipe performance runner is missing: ${EPIPE_PERF_RUNNER}" >&2
        exit 1
    fi
done
audit_wasmtime_comparison_dependencies \
    'the symmetric Wasmtime ePipe performance runner' \
    polyasm-epipe-perf-runner \
    "${TEMPORARY_DIRECTORY}/epipe-perf-wasmtime-dependencies" \
    --no-default-features \
    --features wasmtime
audit_external_runtime_dependencies \
    'the symmetric PolyASM ePipe performance runner' \
    tier-one \
    polyasm-epipe-perf-runner \
    "${TEMPORARY_DIRECTORY}/epipe-perf-polyasm-dependencies" \
    --no-default-features \
    --features polyasm
audit_engine_binary_dependencies \
    'the symmetric Wasmtime ePipe performance runner' \
    wasmtime \
    "${EPIPE_GUEST_WASMTIME_PERF_RUNNER}" \
    "${TEMPORARY_DIRECTORY}/epipe-perf-wasmtime.ldd"
audit_engine_binary_dependencies \
    'the symmetric PolyASM ePipe performance runner' \
    polyasm \
    "${EPIPE_GUEST_POLYASM_PERF_RUNNER}" \
    "${TEMPORARY_DIRECTORY}/epipe-perf-polyasm.ldd"

EPIPE_EXACT_ROOT="${TEMPORARY_DIRECTORY}/epipe-exact-campaign"
mkdir -m 700 "${EPIPE_EXACT_ROOT}"
EPIPE_EXACT_WORK="${EPIPE_EXACT_ROOT}/work"
EPIPE_EXACT_OUTPUT="${EPIPE_EXACT_ROOT}/evidence"
EPIPE_EXACT_REPORT="${EPIPE_EXACT_ROOT}/report.json"
python3 hack/polyasm/epipe_exact_campaign.py \
    --repo "${REPOSITORY_ROOT}" \
    --runner "${EPIPE_GUEST_WASMTIME_RUNNER}" \
    --adapter "${EPIPE_EXACT_POLYASM_RUNNER}" \
    --polyasm-module "${EPIPE_GUEST_POLYASM_MODULE}" \
    --foldpipe "${EPIPE_FOLDPIPE}" \
    --foldwindow "${EPIPE_FOLDWINDOW}" \
    --strace "$(command -v strace)" \
    --systemd-run "$(command -v systemd-run)" \
    --work-dir "${EPIPE_EXACT_WORK}" \
    --output "${EPIPE_EXACT_OUTPUT}" \
    --report "${EPIPE_EXACT_REPORT}"
python3 - \
    "${EPIPE_EXACT_REPORT}" \
    "${EPIPE_EXACT_OUTPUT}" \
    "${EPIPE_GUEST_WASMTIME_RUNNER}" \
    "${EPIPE_EXACT_POLYASM_RUNNER}" \
    "${EPIPE_GUEST_POLYASM_MODULE}" \
    "${EPIPE_FOLDPIPE}" \
    "${EPIPE_FOLDWINDOW}" \
    "$(command -v strace)" \
    "$(command -v systemd-run)" \
    "$(command -v systemctl)" <<'PY'
from pathlib import Path
import csv
import ctypes.util
import hashlib
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tomllib


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def tool_version(path):
    completed = subprocess.run(
        [str(path), "--version"],
        capture_output=True,
        text=True,
        check=False,
        env={
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": os.environ.get("PATH", ""),
        },
    )
    version = (completed.stdout + completed.stderr).strip()
    if completed.returncode != 0 or not version:
        raise SystemExit(
            f"exact ePipe tool version lookup failed for {path}: "
            f"rc={completed.returncode} stdout={completed.stdout!r} "
            f"stderr={completed.stderr!r}"
        )
    return version


def linked_libraries(path):
    ldd = shutil.which("ldd")
    if ldd is None:
        raise SystemExit("exact ePipe provenance lacks ldd")
    completed = subprocess.run(
        [str(Path(ldd).resolve(strict=True)), str(path)],
        capture_output=True,
        text=True,
        check=False,
        env={
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": os.environ.get("PATH", ""),
        },
    )
    combined = completed.stdout + "\n" + completed.stderr
    static = (
        "statically linked" in combined
        or "not a dynamic executable" in combined
    )
    if completed.returncode != 0 and not static:
        raise SystemExit(
            f"exact ePipe ldd failed for {path}: "
            f"rc={completed.returncode} stderr={completed.stderr!r}"
        )
    libraries = {}
    for token in re.findall(r"(?:=>\s+)?(/[^\s]+)", completed.stdout):
        library = Path(token).resolve(strict=True)
        if library.is_symlink() or not library.is_file():
            raise SystemExit(
                f"exact ePipe ldd dependency is not regular: {library}"
            )
        libraries[str(library)] = sha256(library)
    if not static and not libraries:
        raise SystemExit(
            f"exact ePipe dynamic executable has no dependency: {path}"
        )
    return {"static": str(int(static)), **libraries}


def process_provenance(pid):
    root = Path(f"/proc/{pid}")
    stat = (root / "stat").read_text(encoding="ascii")
    marker = stat.rfind(") ")
    if marker < 0:
        raise SystemExit(f"exact ePipe malformed process stat: {pid}")
    fields = stat[marker + 2 :].split()
    executable = (root / "exe").resolve(strict=True)
    libraries = {}
    for line in (root / "maps").read_text(encoding="ascii").splitlines():
        values = line.split()
        if len(values) < 6 or not values[-1].startswith("/"):
            continue
        path = Path(values[-1]).resolve(strict=True)
        if path.is_file() and not path.is_symlink():
            libraries[str(path)] = sha256(path)
    return {
        "pid": pid,
        "start_ticks": int(fields[19]),
        "exe": str(executable),
        "exe_sha256": sha256(executable),
        "mapped_file_sha256": libraries,
    }


def systemd_user_manager():
    candidates = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            status = (entry / "status").read_text(encoding="ascii")
            owner = int(
                re.search(
                    r"^Uid:\s+([0-9]+)", status, re.MULTILINE
                ).group(1)
            )
            command = (entry / "cmdline").read_bytes().split(b"\0")
            executable = (entry / "exe").resolve(strict=True)
        except (
            FileNotFoundError,
            PermissionError,
            AttributeError,
            ValueError,
        ):
            continue
        if (
            owner == os.getuid()
            and executable.name == "systemd"
            and b"--user" in command
        ):
            candidates.append(process_provenance(int(entry.name)))
    if len(candidates) != 1:
        raise SystemExit(
            "exact ePipe fresh provenance expected exactly one user "
            f"systemd manager: {candidates!r}"
        )
    return candidates[0]


report_argument = Path(sys.argv[1])
if report_argument.is_symlink() or not report_argument.is_file():
    raise SystemExit("exact ePipe report is not a regular file")
report_path = report_argument.resolve(strict=True)
output_argument = Path(sys.argv[2])
if output_argument.is_symlink() or not output_argument.is_dir():
    raise SystemExit("exact ePipe output evidence is not a regular directory")
output = output_argument.resolve(strict=True)
work_argument = report_path.parent / "work"
if work_argument.is_symlink() or not work_argument.is_dir():
    raise SystemExit("exact ePipe work evidence is not a regular directory")
work = work_argument.resolve(strict=True)
if work.parent != output.parent or output.name != "evidence":
    raise SystemExit("exact ePipe work/output evidence roots differ")
artifact_arguments = [Path(value) for value in sys.argv[3:]]
if any(path.is_symlink() or not path.is_file() for path in artifact_arguments):
    raise SystemExit("exact ePipe execution artifact is not a regular file")
artifacts = [path.resolve(strict=True) for path in artifact_arguments]


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SystemExit(f"exact ePipe report repeats JSON key {key!r}")
        result[key] = value
    return result


report = json.loads(
    report_path.read_text(encoding="utf-8"),
    object_pairs_hook=unique_json_object,
)
if report.get("schema") != "polyasm-epipe-functional-replay-fresh-performance-v1":
    raise SystemExit("exact ePipe report schema changed")
functional = report.get("functional_replay", {})
fresh = report.get("fresh_current_performance", {})
if functional != {
    "authority": "protected source/config semantic contract",
    "historical_binary_executed": False,
    "historical_performance_identity_claimed": False,
    "scope": "full schedules, payloads, producer/provider/guest, terminals, and cardinalities",
}:
    raise SystemExit("ePipe functional replay overclaims protected historical execution")
if fresh != {
    "authority": "linked dynstat TrialTimer",
    "historical_environment_identity_claimed": False,
    "boundary": "prepared-before-first-peer-spawn-through-declared-peer-completion",
}:
    raise SystemExit("ePipe fresh performance overclaims historical environment identity")
historical = report.get("historical_performance", {})
if historical != {
    "status": "blocked",
    "reason": "protected cargo/rustc, systemd manager, kernel, and hardware environment are not reproducible from source/config or client bytes; historical comparison is forbidden",
}:
    raise SystemExit("ePipe historical performance is not explicitly blocked")
if report.get("scope") != (
    "functional semantic replay plus fresh-current measurements; "
    "no shortening surface"
):
    raise SystemExit("ePipe functional/performance scope changed")
if report.get("timing") != {
    "authority": "dynstat",
    "clock": "CLOCK_MONOTONIC_RAW",
    "boundary": "prepared-before-first-peer-spawn-through-declared-peer-completion",
    "arm_timeout_ms": "300000",
    "peer_timeout_ms": "30000",
    "sweep_cell_timeout_seconds": "1740",
    "sweep_cell_timeout_scope": "each-size-or-geometry-primary-cell",
    "readiness_timeout_ms": "10000",
    "kill_grace_ms": "5000",
    "poll_ms": "5",
}:
    raise SystemExit("ePipe timing/deadline contract changed")
if report.get("process_supervision") != {
    "child_subreaper": 1,
    "direct_child_pdeathsig": "SIGKILL",
    "identity": "pid-plus-proc-start-ticks",
    "escaped_descendants_detected": 0,
    "adopted_descendant_residue": 0,
}:
    raise SystemExit("ePipe whole-process-tree supervision contract changed")
fresh_start = report.get("fresh_environment_start")
fresh_end = report.get("fresh_environment_end")
if not isinstance(fresh_start, dict) or fresh_start != fresh_end or fresh_start.get("schema") != "polyasm-epipe-fresh-environment-v1":
    raise SystemExit("ePipe fresh-current start/end provenance changed")
if report.get("status") != "pass":
    raise SystemExit("exact ePipe campaign did not pass")
expected = {
    "lane_qualification": {
        "schema": "polyasm-epipe-lane-qualification-v1",
        "environment": "four-separate-synthetic-module-runs",
        "default_run_completion_claim": "selected-only",
        "candidate_coverage_promoted_to_completion": False,
        "kernel_loader_verifier_unavailable": "fail-closed",
        "receipts": 4,
        "challenge": 2259577483,
        "status": "pass",
    },
    "primary": {"cells": 4, "raw_rows": 2880, "summary_rows": 32, "status": "pass"},
    "capability": {"positive_rows": 1, "negative_rows": 13, "status": "pass"},
    "auxiliary_profile": {
        "scheduled_rows": 12,
        "actual_landlock_restricted_rows": 12,
        "descendants_clean_rows": 12,
        "direct_membership": "pass",
        "memory_events_zero_rows": 12,
        "swap_events_zero_rows": 12,
        "swap_peak_zero_rows": 12,
        "cleanup_within_1000ms_rows": 12,
        "rss_scaling": "pass",
        "cgroup_scaling": "pass",
        "memory_control": "pass",
        "landlock_control": "pass",
        "status": "pass",
    },
    "auxiliary_futex": {
        "actual_waits": 0,
        "source_lock_identifiers": 0,
        "input_stable": 1,
        "descendants_cleaned": 1,
        "status": "pass",
    },
}
for section, fields in expected.items():
    observed = report.get(section)
    if not isinstance(observed, dict):
        raise SystemExit(f"exact ePipe report lacks {section}")
    for field, value in fields.items():
        if observed.get(field) != value:
            raise SystemExit(
                f"exact ePipe {section}.{field}={observed.get(field)!r}, "
                f"expected {value!r}"
            )
if report["auxiliary_futex"].get("positive_waits", 0) <= 0:
    raise SystemExit("exact ePipe futex positive control observed no waits")
if (
    report["auxiliary_futex"].get("source_atomic_identifiers", 0) <= 0
    or report["auxiliary_futex"].get("source_files", 0) <= 3
    or not isinstance(report["auxiliary_futex"].get("source_sha256"), dict)
    or not report["auxiliary_futex"]["source_sha256"]
):
    raise SystemExit("exact ePipe futex source closure summary differs")
if report["auxiliary_profile"].get("minimum_exact_membership_samples", 0) < 1:
    raise SystemExit("exact ePipe profile has no exact membership sample")
if report["auxiliary_profile"].get("minimum_pids_peak", 0) < 3:
    raise SystemExit("exact ePipe profile did not observe all three same-PGID processes")
sweeps = report.get("auxiliary_sweeps", {})
for field, value in {
    "size_raw_rows": 3600,
    "geometry_raw_rows": 1080,
    "size_envelope_rows": 4,
    "size_host_convergence_rows": 2,
    "geometry_envelope_rows": 36,
    "cell_deadline_rows": 14,
    "cell_timeout_seconds": 1740,
    "cell_deadlines": "pass",
    "status": "pass",
}.items():
    if sweeps.get(field) != value:
        raise SystemExit(
            f"exact ePipe auxiliary_sweeps.{field}={sweeps.get(field)!r}, "
            f"expected {value!r}"
        )

MASK64 = (1 << 64) - 1
ARMS = ("guest", "host", "window", "pipe", "tcp")
FOLDS = ("fnv", "crc32c")
PRIMARY_FIELDS = (
    "cell", "placement", "base_cpus", "producer_cpus", "consumer_cpus",
    "schedule_seed", "input_seed", "session", "trial", "warmup",
    "payload_sha256", "fold",
    "rotation", "position", "arm", "start_ns", "stop_ns", "elapsed_ns",
    "bytes", "status", "rc", "outer_trial", "signal", "oracle",
    "expected_fold", "buffer_requested_bytes", "buffer_effective_bytes",
    "log", "run_tag",
)
SUMMARY_FIELDS = (
    "cell", "fold", "control", "replicate_blocks", "geometric_mean_ratio",
    "pointwise_95_lower", "pointwise_95_upper", "sign_flip_method",
    "sign_flip_draws", "raw_p", "min_ratio", "max_ratio", "holm_p",
    "transport_confirmatory_cell", "transport_confirmatory_cell_pass",
)
PRIMARY_FOLDS = {
    11400714819323198485: {"fnv": 0xB8407E8838A6FE59, "crc32c": 0xB2DF31B3},
    460495345468891366: {"fnv": 0xBB024CF6447BAF44, "crc32c": 0x7467BE01},
}


def csv_rows(name, fields, count):
    path = output / name
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"exact ePipe CSV is not a regular file: {path}")
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        if tuple(reader.fieldnames or ()) != tuple(fields):
            raise SystemExit(
                f"exact ePipe {name} schema differs: {reader.fieldnames!r}"
            )
        values = list(reader)
    expected_fields = set(fields)
    for line, row in enumerate(values, 2):
        if set(row) != expected_fields or any(
            value is None for value in row.values()
        ):
            raise SystemExit(
                f"exact ePipe {name} row {line} differs from its header"
            )
    if len(values) != count:
        raise SystemExit(
            f"exact ePipe {name} row count {len(values)} != {count}"
        )
    return values


def evidence_path(value, label):
    argument = Path(value)
    if argument.is_symlink() or not argument.is_file():
        raise SystemExit(f"exact ePipe {label} is not regular: {argument}")
    path = argument.resolve(strict=True)
    if output not in path.parents:
        raise SystemExit(f"exact ePipe {label} escaped evidence root: {path}")
    return path


qualification = report["lane_qualification"]
expected_qualification_lanes = {
    "ebpf-kernel": ("linux-kernel", "none", "linux-kernel-raw-bpf-v1"),
    "ebpf-user": ("user-space", "none", "internal-user-ebpf"),
    "verilog-emulator": (
        "device",
        "polyasm-verilog-emulator",
        "internal-verilog-emulator",
    ),
    "wasm": ("user-space", "none", "local-fixed-memory"),
}
if qualification.get("lanes") != list(expected_qualification_lanes):
    raise SystemExit("exact ePipe lane qualification order differs")
qualification_fields = (
    "lane",
    "challenge",
    "output",
    "prepared",
    "executed",
    "completed",
    "scope",
    "device",
    "backend",
)
qualification_rows = csv_rows(
    "lane-qualification.csv", qualification_fields, 4
)
if {row["lane"] for row in qualification_rows} != set(expected_qualification_lanes):
    raise SystemExit("exact ePipe lane qualification receipt inventory differs")
for row in qualification_rows:
    if (
        (row["scope"], row["device"], row["backend"])
        != expected_qualification_lanes[row["lane"]]
        or row["challenge"] != "2259577483"
        or row["output"] != "2259577483"
        or (row["prepared"], row["executed"], row["completed"])
        != ("1", "1", "1")
    ):
        raise SystemExit(
            f"exact ePipe lane qualification receipt differs: {row!r}"
        )
qualification_log = evidence_path(
    qualification.get("log", ""), "lane qualification log"
)
qualification_receipt = evidence_path(
    qualification.get("receipt", ""), "lane qualification receipt"
)
if (
    qualification_receipt != output / "lane-qualification.csv"
    or qualification_log != output / "lane-qualification.log"
    or qualification.get("receipt_sha256") != sha256(qualification_receipt)
    or qualification.get("log_sha256") != sha256(qualification_log)
):
    raise SystemExit("exact ePipe lane qualification artifact identity differs")
qualification_text = qualification_log.read_text(encoding="utf-8", errors="strict")
qualification_lines = [
    line
    for line in qualification_text.splitlines()
    if line.startswith("POLYASM_EPIPE_LANE_QUALIFICATION ")
]
if (
    len(qualification_lines) != 4
    or "POLYASM_EPIPE_LANE_QUALIFICATION_ERROR" in qualification_text
    or any(" plan_optimal=true integrity=verified " not in line for line in qualification_lines)
    or any(" selected_prepared=1 selected_executed=1 selected_completed=1 " not in line for line in qualification_lines)
):
    raise SystemExit("exact ePipe synthetic lane qualification log differs")


def terminal_records(path, expected_count, run_tag, observed_bytes, fold, fold_value):
    text = evidence_path(path, "terminal log").read_text(
        encoding="utf-8", errors="strict"
    )
    lines = [
        line
        for line in text.splitlines()
        if line.startswith(("EPIPE_TERMINAL ", "POLYASM_EPIPE_TERMINAL "))
    ]
    if len(lines) != expected_count:
        raise SystemExit(
            f"exact ePipe terminal cardinality {len(lines)} != {expected_count}: {path}"
        )
    expected = (str(run_tag), str(observed_bytes), fold, str(fold_value))
    for line in lines:
        match = re.search(
            r" run_tag=([1-9][0-9]*) observed_bytes=([0-9]+) "
            r"fold=(fnv|crc32c) fold_value=([0-9]+) ",
            line,
        )
        if match is None or match.groups() != expected or " terminal=success" not in line:
            raise SystemExit(f"exact ePipe terminal oracle differs: {line!r}")
    return lines


def region_header(
    path,
    run_tag,
    observed_bytes,
    fold,
    fold_value,
    region_bytes,
    chunk_bytes,
    capacity,
    pool_min_chunks,
    label,
):
    header = evidence_path(path, f"{label} region header").read_bytes()
    if len(header) != 1288:
        raise SystemExit(
            f"exact ePipe {label} header bytes {len(header)} != 1288"
        )

    def slot(offset):
        return int.from_bytes(header[offset : offset + 8], "little")

    active_chunks = 1 << (capacity - 1).bit_length()
    expected = {
        "magic": (slot(0), int.from_bytes(b"CXLPOOL4", "little")),
        "layout_version": (slot(64), 6),
        "terminal": (slot(448), 1),
        "checksum": (slot(512), fold_value),
        "final_bytes": (slot(576), observed_bytes),
        "fold_kind": (slot(640), 1 if fold == "fnv" else 2),
        "chunk_size": (slot(704), chunk_bytes),
        "region_size": (slot(768), region_bytes),
        "ring_capacity": (slot(896), capacity),
        "epoch_slots": (slot(1024), active_chunks),
        "pool_chunks": (slot(1216), active_chunks),
        "pool_min_chunks": (slot(1280), pool_min_chunks),
    }
    drift = {
        name: values
        for name, values in expected.items()
        if values[0] != values[1]
    }
    request_nonce = slot(128)
    run_nonce = slot(192)
    prepare_sequence = slot(256)
    produced = slot(320)
    consumed = slot(384)
    if (
        drift
        or request_nonce == 0
        or request_nonce != run_nonce
        or run_nonce != run_tag
        or prepare_sequence & 1
        or produced == 0
        or produced != consumed
    ):
        raise SystemExit(
            f"exact ePipe {label} region state differs: drift={drift!r} "
            f"request={request_nonce} run={run_nonce}/{run_tag} "
            f"prepare={prepare_sequence} cursors={produced}/{consumed}"
        )


class SplitMix64:
    def __init__(self, seed):
        self.state = seed & MASK64

    def next(self):
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK64
        return (value ^ (value >> 31)) & MASK64

    def index(self, upper, auxiliary=False):
        if auxiliary:
            threshold = ((-upper) & MASK64) % upper
            while True:
                value = self.next()
                if value >= threshold:
                    return value % upper
        zone = MASK64 - MASK64 % upper
        while True:
            value = self.next()
            if value < zone:
                return value % upper

    def shuffle(self, values, auxiliary=False):
        for index in range(len(values) - 1, 0, -1):
            other = self.index(index + 1, auxiliary)
            values[index], values[other] = values[other], values[index]


def crc32c_table():
    values = []
    for byte in range(256):
        value = byte
        for _ in range(8):
            value = (value >> 1) ^ (0x82F63B78 if value & 1 else 0)
        values.append(value & 0xFFFFFFFF)
    return tuple(values)


CRC32C_TABLE = crc32c_table()
PAYLOAD_ORACLES = {}
PAYLOAD_ARTIFACTS = {}


def payload_identity(name, size, effective_seed):
    key = size, effective_seed & MASK64
    expected = PAYLOAD_ORACLES.get(key)
    if expected is None:
        rng = SplitMix64(effective_seed)
        digest = hashlib.sha256()
        fnv = 0xCBF29CE484222325
        crc = 0xFFFFFFFF
        remaining = size
        while remaining:
            target = min(remaining, 1 << 20)
            body = bytearray()
            while len(body) < target:
                body.extend(rng.next().to_bytes(8, "little"))
            del body[target:]
            digest.update(body)
            for byte in memoryview(body):
                fnv ^= byte
                fnv = (fnv * 0x100000001B3) & MASK64
                crc = (crc >> 8) ^ CRC32C_TABLE[(crc ^ byte) & 0xFF]
            remaining -= target
        expected = (
            digest.hexdigest(),
            {"fnv": fnv, "crc32c": crc & 0xFFFFFFFF},
        )
        PAYLOAD_ORACLES[key] = expected
    argument = work / name
    if argument.is_symlink() or not argument.is_file():
        raise SystemExit(f"exact ePipe payload is not a regular file: {argument}")
    path = argument.resolve(strict=True)
    if path.parent != work or path.stat().st_size != size:
        raise SystemExit(
            f"exact ePipe payload geometry differs: {path} "
            f"bytes={path.stat().st_size}/{size}"
        )
    actual_sha = PAYLOAD_ARTIFACTS.get(str(path))
    if actual_sha is None:
        actual_sha = sha256(path)
        if actual_sha != expected[0]:
            raise SystemExit(
                f"exact ePipe payload bytes differ from seed oracle: {path} "
                f"sha={actual_sha}/{expected[0]}"
            )
        PAYLOAD_ARTIFACTS[str(path)] = actual_sha
    elif actual_sha != expected[0]:
        raise SystemExit(f"exact ePipe payload identity alias differs: {path}")
    return expected


def scheduled_arms(blocks, seed):
    rng = SplitMix64(seed)
    result = {}
    for block in range(1, blocks + 1):
        per_fold = {}
        for fold in FOLDS:
            order = list(ARMS)
            rng.shuffle(order)
            rotations = [rng.index(5)] + list(range(5))
            measured = rotations[1:]
            rng.shuffle(measured)
            rotations[1:] = measured
            per_fold[fold] = order, rotations
        for outer in range(1, 7):
            for fold in FOLDS:
                order, rotations = per_fold[fold]
                rotation = rotations[outer - 1]
                for position in range(1, 6):
                    result[(block, outer, fold, position)] = (
                        order[(rotation + position - 1) % 5],
                        rotation,
                    )
    return result


def verify_timing(row, label):
    start = int(row["start_ns"])
    stop = int(row["stop_ns"])
    elapsed = int(row["elapsed_ns"])
    if start <= 0 or stop <= start or stop - start != elapsed:
        raise SystemExit(f"exact ePipe {label} dynstat arithmetic differs")


def verify_trial(row, expected_bytes, expected_fold, label):
    if (
        row["status"] != "ok"
        or row["rc"] != "0"
        or row["signal"] != "0"
        or int(row["bytes"]) != expected_bytes
        or int(row["run_tag"]) <= 0
        or row["expected_fold"] != f"0x{expected_fold:016x}"
    ):
        raise SystemExit(f"exact ePipe {label} status/payload row differs: {row!r}")
    verify_timing(row, label)
    expected_terminals = 4 if row["arm"] == "tcp" else 2
    terminal_records(
        row["log"],
        expected_terminals,
        int(row["run_tag"]),
        expected_bytes,
        row["fold"],
        expected_fold,
    )
    oracle = (
        "driver-compared-structured-terminals:"
        f"run={row['run_tag']};bytes={expected_bytes};fold={row['fold']}="
        f"{expected_fold};records={expected_terminals}"
    )
    if row["oracle"] != oracle:
        raise SystemExit(f"exact ePipe {label} terminal oracle text differs")
    if row["arm"] in ("window", "pipe", "tcp"):
        requested = int(row.get("chunk_bytes", 65536)) * int(
            row.get("capacity", 16)
        )
        if int(row["buffer_requested_bytes"]) != requested:
            raise SystemExit(f"exact ePipe {label} requested buffer differs")
        effective = [int(value) for value in row["buffer_effective_bytes"].split("|")]
        expected_count = 4 if row["arm"] == "tcp" else 2
        if len(effective) != expected_count or any(value < requested for value in effective):
            raise SystemExit(f"exact ePipe {label} effective buffer differs")
        if row["arm"] != "tcp" and any(value != requested for value in effective):
            raise SystemExit(f"exact ePipe {label} fixed buffer differs")
    elif row["buffer_requested_bytes"] or row["buffer_effective_bytes"]:
        raise SystemExit(f"exact ePipe {label} local arm reports a transport buffer")


def exact_sign_flip(values):
    observed = abs(sum(values))
    extreme = 0
    for mask in range(1 << len(values)):
        candidate = sum(
            value if mask & (1 << index) else -value
            for index, value in enumerate(values)
        )
        extreme += abs(candidate) >= observed - 1e-15
    return extreme / (1 << len(values)), 1 << len(values)


def holm(values):
    order = sorted(range(len(values)), key=values.__getitem__)
    result = [0.0] * len(values)
    previous = 0.0
    for rank, index in enumerate(order):
        previous = max(previous, min(1.0, values[index] * (len(values) - rank)))
        result[index] = previous
    return result


def close_float(observed, expected, label):
    if not math.isclose(float(observed), float(expected), rel_tol=1e-12, abs_tol=1e-15):
        raise SystemExit(
            f"exact ePipe {label} differs: {observed!r} != {expected!r}"
        )


def recompute_summaries(raw, blocks, cell):
    throughput = {}
    for block in range(1, blocks + 1):
        for fold in FOLDS:
            for arm in ARMS:
                selected = [
                    row
                    for row in raw
                    if int(row["session"]) == block
                    and row["fold"] == fold
                    and row["arm"] == arm
                    and row["warmup"] == "0"
                ]
                if len(selected) != 5:
                    raise SystemExit(
                        f"exact ePipe {cell}/{block}/{fold}/{arm} sample count differs"
                    )
                throughput[(block, fold, arm)] = (
                    sum(int(row["bytes"]) for row in selected)
                    * 1_000_000_000.0
                    / sum(int(row["elapsed_ns"]) for row in selected)
                    / 1_048_576.0
                )
    result = []
    raw_p = []
    critical = {2: 12.7062047364, 12: 2.20098516008}[blocks]
    for fold in FOLDS:
        for control in ARMS[1:]:
            ratios = [
                throughput[(block, fold, "guest")]
                / throughput[(block, fold, control)]
                for block in range(1, blocks + 1)
            ]
            logs = [math.log(value) for value in ratios]
            center = statistics.fmean(logs)
            half = critical * statistics.stdev(logs) / math.sqrt(blocks)
            probability, draws = exact_sign_flip(logs)
            raw_p.append(probability)
            result.append(
                {
                    "cell": cell,
                    "fold": fold,
                    "control": control,
                    "replicate_blocks": blocks,
                    "geometric_mean_ratio": math.exp(center),
                    "pointwise_95_lower": math.exp(center - half),
                    "pointwise_95_upper": math.exp(center + half),
                    "sign_flip_method": "exact",
                    "sign_flip_draws": draws,
                    "raw_p": probability,
                    "min_ratio": min(ratios),
                    "max_ratio": max(ratios),
                }
            )
    for row, adjusted in zip(result, holm(raw_p)):
        row["holm_p"] = adjusted
        row["transport_confirmatory_cell"] = int(row["control"] in ("pipe", "tcp"))
        row["transport_confirmatory_cell_pass"] = int(
            row["transport_confirmatory_cell"]
            and row["pointwise_95_lower"] > 1.0
            and adjusted < 0.05
        )
    return result


def compare_summary(observed, expected, label):
    integers = {
        "replicate_blocks", "sign_flip_draws", "transport_confirmatory_cell",
        "transport_confirmatory_cell_pass",
    }
    floats = {
        "geometric_mean_ratio", "pointwise_95_lower", "pointwise_95_upper",
        "raw_p", "min_ratio", "max_ratio", "holm_p",
    }
    for field in SUMMARY_FIELDS:
        if field in integers:
            if int(observed[field]) != expected[field]:
                raise SystemExit(f"exact ePipe {label}.{field} differs")
        elif field in floats:
            close_float(observed[field], expected[field], f"{label}.{field}")
        elif observed[field] != str(expected[field]):
            raise SystemExit(f"exact ePipe {label}.{field} differs")


primary = csv_rows("primary.csv", PRIMARY_FIELDS, 2880)
primary_summary = csv_rows("primary.summary.csv", SUMMARY_FIELDS, 32)
primary_cells = {
    "adjacent-seed-1": ("adjacent", "10|11", "10", "11", 9127, 11400714819323198485),
    "adjacent-seed-2": ("adjacent", "10|11", "10", "11", 9073613512604113425, 460495345468891366),
    "fabric-seed-1": ("fabric", "10|22", "10", "22", 9127, 11400714819323198485),
    "fabric-seed-2": ("fabric", "10|22", "10", "22", 9073613512604113425, 460495345468891366),
}
primary_keys = set()
primary_tags = set()
for row in primary:
    if row["cell"] not in primary_cells:
        raise SystemExit(f"exact ePipe unknown primary cell: {row['cell']}")
    placement, base, producer, consumer, seed, input_seed = primary_cells[row["cell"]]
    stable = (row["placement"], row["base_cpus"], row["producer_cpus"], row["consumer_cpus"], int(row["schedule_seed"]), int(row["input_seed"]))
    if stable != (placement, base, producer, consumer, seed, input_seed):
        raise SystemExit(f"exact ePipe primary cell identity differs: {row!r}")
    payload_sha, payload_folds = payload_identity(
        f"primary-{input_seed}.payload", 1 << 30, input_seed
    )
    if (
        payload_folds != PRIMARY_FOLDS[input_seed]
        or row["payload_sha256"] != payload_sha
    ):
        raise SystemExit(
            f"exact ePipe primary payload identity differs: {row['cell']}"
        )
    key = (row["cell"], int(row["session"]), int(row["outer_trial"]), row["fold"], int(row["position"]))
    if key in primary_keys:
        raise SystemExit(f"exact ePipe duplicate primary schedule row: {key!r}")
    primary_keys.add(key)
    tag = int(row["run_tag"])
    if tag in primary_tags:
        raise SystemExit(f"exact ePipe duplicate primary run tag: {tag}")
    primary_tags.add(tag)
    arm, rotation = scheduled_arms(12, seed)[key[1:]]
    outer = key[2]
    if (
        row["arm"] != arm
        or int(row["rotation"]) != rotation
        or int(row["warmup"]) != int(outer == 1)
        or int(row["trial"]) != (1 if outer == 1 else outer - 1)
    ):
        raise SystemExit(f"exact ePipe primary order/warmup differs: {key!r}")
    verify_trial(row, 1 << 30, PRIMARY_FOLDS[input_seed][row["fold"]], str(key))
    if row["arm"] in ("guest", "host"):
        region_header(
            Path(row["log"]).with_suffix(".header.bin"),
            int(row["run_tag"]),
            1 << 30,
            row["fold"],
            PRIMARY_FOLDS[input_seed][row["fold"]],
            1 << 24,
            1 << 16,
            16,
            16,
            f"primary/{key}",
        )
if len(primary_keys) != 4 * 12 * 6 * 2 * 5:
    raise SystemExit("exact ePipe primary schedule inventory differs")
for cell in primary_cells:
    raw = [row for row in primary if row["cell"] == cell]
    observed = {
        (row["fold"], row["control"]): row
        for row in primary_summary
        if row["cell"] == cell
    }
    expected_rows = recompute_summaries(raw, 12, cell)
    if len(observed) != 8:
        raise SystemExit(f"exact ePipe primary summary inventory differs: {cell}")
    for expected_row in expected_rows:
        key = expected_row["fold"], expected_row["control"]
        compare_summary(observed[key], expected_row, f"primary/{cell}/{key}")
        if expected_row["control"] in ("pipe", "tcp") and not expected_row["transport_confirmatory_cell_pass"]:
            raise SystemExit(f"exact ePipe primary confirmatory result failed: {cell}/{key}")

capability_fields = (
    "case", "command", "mutation", "expected_kind", "expected_reason",
    "expected_stage", "observed_kind", "observed_reason", "observed_stage",
    "ordinary_exit", "rc", "success_markers", "rejection_markers",
    "producer_started", "backing", "result", "log",
)
capability = csv_rows("capability.csv", capability_fields, 14)
capability_sha, capability_folds = payload_identity(
    "capability.payload", 1 << 24, 0x24E91F5AC6D370B1
)
if (
    report["capability"].get("payload_sha256") != capability_sha
    or capability_folds["crc32c"] != 0x86AE6A8B
):
    raise SystemExit("exact ePipe capability payload identity differs")
negative_cases = {
    "unknown_capability": ("NotFound", "capability_not_found", "capability_lookup"),
    "extent_exceeded": ("InvalidInput", "extent_exceeds_grant", "capability_window"),
    "raw_filesrc_denied": ("NotFound", "builder_not_installed", "graph_builder"),
    "unknown_element": ("NotFound", "builder_not_installed", "graph_builder"),
    "malformed_command": ("InvalidInput", "malformed_command", "command_parser"),
    "reference_syntax": ("InvalidInput", "reference_unsupported", "graph_builder"),
    "zero_size": ("InvalidInput", "zero_extent", "capability_window"),
    "relative_offset_overflow": ("InvalidInput", "relative_extent_overflow", "capability_window"),
    "wait_budget_exceeded": ("PermissionDenied", "wait_exceeds_grant", "capability_policy"),
    "command_byte_budget": ("InvalidInput", "command_bytes_exceed_policy", "resource_admission"),
    "parsed_node_budget": ("InvalidInput", "parsed_nodes_exceed_policy", "resource_admission"),
    "queue_entry_budget": ("InvalidInput", "queue_entries_exceed_policy", "resource_admission"),
    "truncated_backing": ("InvalidInput", "backing_map_rejected", "backing_map"),
}
negative_commands = {
    "unknown_capability": "regionsrc capability=25 offset=0 size=16777216 chunk-size=65536 ring-capacity=256 pool-min-chunks=8 timeout-ms=10000 fold=crc32c ! noop",
    "extent_exceeded": "regionsrc capability=24 offset=0 size=16777217 chunk-size=65536 ring-capacity=256 pool-min-chunks=8 timeout-ms=10000 fold=crc32c ! noop",
    "raw_filesrc_denied": "filesrc path=ambient-host-path ! noop",
    "unknown_element": "v24-unknown-element ! noop",
    "malformed_command": "regionsrc capability=24 offset='unterminated",
    "reference_syntax": "noop.",
    "zero_size": "regionsrc capability=24 offset=0 size=0 chunk-size=65536 ring-capacity=256 pool-min-chunks=8 timeout-ms=10000 fold=crc32c ! noop",
    "relative_offset_overflow": "regionsrc capability=24 offset=18446744073709551615 size=1 chunk-size=65536 ring-capacity=256 pool-min-chunks=8 timeout-ms=10000 fold=crc32c ! noop",
    "wait_budget_exceeded": "regionsrc capability=24 offset=0 size=16777216 chunk-size=65536 ring-capacity=256 pool-min-chunks=8 timeout-ms=10001 fold=crc32c ! noop",
    "command_byte_budget": "noop",
    "parsed_node_budget": "noop ! noop",
    "queue_entry_budget": "noop ! noop",
    "truncated_backing": "regionsrc capability=24 offset=0 size=16777216 chunk-size=65536 ring-capacity=256 pool-min-chunks=8 timeout-ms=10000 fold=crc32c ! noop",
}
negative_mutations = {
    "command_byte_budget": "POLYASM_EPIPE_MAX_COMMAND_BYTES=3",
    "parsed_node_budget": "POLYASM_EPIPE_MAX_PARSED_NODES=1",
    "queue_entry_budget": "POLYASM_EPIPE_MAX_QUEUE_ENTRIES=1",
    "truncated_backing": "truncated",
}
if {row["case"] for row in capability} != {"valid_capability", *negative_cases}:
    raise SystemExit("exact ePipe capability case inventory differs")
for row in capability:
    log = evidence_path(row["log"], f"capability {row['case']} log")
    text = log.read_text(encoding="utf-8", errors="strict")
    if row["result"] != "pass" or row["ordinary_exit"] != "1":
        raise SystemExit(f"exact ePipe capability status differs: {row!r}")
    if row["case"] == "valid_capability":
        if (row["rc"], row["success_markers"], row["rejection_markers"], row["producer_started"], row["backing"]) != ("0", "2", "0", "1", "full"):
            raise SystemExit("exact ePipe capability positive row differs")
        lines = [line for line in text.splitlines() if line.startswith(("EPIPE_TERMINAL ", "POLYASM_EPIPE_TERMINAL "))]
        if len(lines) != 2 or any(" observed_bytes=16777216 " not in line or " fold=crc32c fold_value=2259577483 " not in line for line in lines):
            raise SystemExit("exact ePipe capability positive terminal evidence differs")
        tags = {
            int(match.group(1))
            for line in lines
            if (
                match := re.search(r" run_tag=([1-9][0-9]*) ", line)
            )
        }
        if len(tags) != 1:
            raise SystemExit("exact ePipe capability positive run tag differs")
        region_header(
            log.with_suffix(".header.bin"),
            next(iter(tags)),
            1 << 24,
            "crc32c",
            2259577483,
            1 << 24,
            1 << 16,
            256,
            8,
            "capability/valid",
        )
    else:
        expected_kind, expected_reason, expected_stage = negative_cases[row["case"]]
        expected = (expected_kind, expected_reason, expected_stage)
        observed = (row["expected_kind"], row["expected_reason"], row["expected_stage"])
        actual = (row["observed_kind"], row["observed_reason"], row["observed_stage"])
        if (
            observed != expected
            or actual != expected
            or row["command"] != negative_commands[row["case"]]
            or row["mutation"] != negative_mutations.get(row["case"], "none")
            or row["backing"] != ("truncated" if row["case"] == "truncated_backing" else "full")
            or (row["rc"], row["success_markers"], row["rejection_markers"], row["producer_started"]) != ("2", "0", "1", "0")
        ):
            raise SystemExit(f"exact ePipe capability negative row differs: {row!r}")
        marker = f"POLYASM_EPIPE_REJECTION v=1 case={row['case']} kind={expected_kind} reason={expected_reason} stage={expected_stage} producer_started=false payload_completed=false terminal=rejected"
        if text.splitlines().count(marker) != 1 or text.splitlines().count(f"Error: Error {{ kind: {expected_kind} }}") != 1:
            raise SystemExit(f"exact ePipe capability rejection log differs: {row['case']}")

profile_fields = (
    "evidence_scope", "block", "fold", "rotation", "position", "arm",
    "stream_bytes", "start_ns", "stop_ns", "elapsed_ns", "observed_bytes",
    "run_tag", "expected_fold_value", "payload_sha256", "max_rss_kib",
    "cgroup_peak_bytes", "memory_sample_interval_ms", "memory_samples",
    "cgroup_max_direct_members", "cgroup_exact_membership_samples",
    "cgroup_member_pid_start_ticks", "cgroup_pids_peak",
    "cgroup_removed_within_ms", "cgroup_memory_events_zero",
    "cgroup_swap_events_zero", "cgroup_swap_peak_bytes",
    "actual_landlock_restricted", "descendants_clean", "status", "rc", "log",
)
profile = csv_rows("auxiliary.profile.csv", profile_fields, 12)
profile_expected = {}
profile_rng = SplitMix64(2501)
profile_streams = (1048576, 67108864, 1073741824)
schedule_index = 0
for block in (1, 2):
    for fold in FOLDS:
        order = list(profile_streams)
        profile_rng.shuffle(order, auxiliary=True)
        for position, size in enumerate(order, 1):
            schedule_index += 1
            profile_expected[(block, fold, position)] = (schedule_index, size)
if {
    (int(row["block"]), row["fold"], int(row["position"])) for row in profile
} != set(profile_expected):
    raise SystemExit("exact ePipe profile schedule inventory differs")
for row in profile:
    key = int(row["block"]), row["fold"], int(row["position"])
    _, size = profile_expected[key]
    profile_index = profile_streams.index(size)
    profile_sha, profile_folds = payload_identity(
        f"profile-{size}.payload",
        size,
        (9495 ^ profile_index ^ size) & MASK64,
    )
    if (
        row["evidence_scope"] != "resource_only_actual_guest_command_tree"
        or row["rotation"] != "0"
        or row["arm"] != "guest"
        or int(row["stream_bytes"]) != size
        or int(row["observed_bytes"]) != size
        or row["memory_sample_interval_ms"] != "2"
        or int(row["memory_samples"]) < 1
        or int(row["cgroup_max_direct_members"]) < 3
        or int(row["cgroup_exact_membership_samples"]) < 1
        or int(row["cgroup_pids_peak"]) < 3
        or int(row["cgroup_removed_within_ms"]) > 1000
        or row["cgroup_memory_events_zero"] != "1"
        or row["cgroup_swap_events_zero"] != "1"
        or row["cgroup_swap_peak_bytes"] != "0"
        or row["actual_landlock_restricted"] != "1"
        or row["descendants_clean"] != "1"
        or row["status"] != "ok"
        or row["rc"] != "0"
        or row["payload_sha256"] != profile_sha
        or int(row["expected_fold_value"]) != profile_folds[row["fold"]]
    ):
        raise SystemExit(f"exact ePipe profile semantic row differs: {row!r}")
    verify_timing(row, f"profile/{key}")
    terminal_records(
        row["log"], 2, int(row["run_tag"]), size, row["fold"],
        int(row["expected_fold_value"]),
    )
    region_header(
        Path(row["log"]).with_suffix(".header.bin"),
        int(row["run_tag"]),
        size,
        row["fold"],
        int(row["expected_fold_value"]),
        1 << 26,
        1 << 16,
        16,
        16,
        f"profile/{key}",
    )

residency_fields = (
    "device", "inode", "length_bytes", "page_size_bytes", "page_count",
    "resident_before", "resident_after", "identity_stable", "payload_stable",
    "vmlck_baseline_bytes", "vmlck_pinned_bytes", "vmlck_restored_bytes",
    "mlock_succeeded", "munlock_succeeded", "vmlck_restored",
    "schedule_index", "block", "fold", "position", "stream_bytes", "result",
)
residency = csv_rows("auxiliary.profile-residency.csv", residency_fields, 12)
if {
    (int(row["block"]), row["fold"], int(row["position"])) for row in residency
} != set(profile_expected):
    raise SystemExit("exact ePipe profile residency inventory differs")
for row in residency:
    key = int(row["block"]), row["fold"], int(row["position"])
    index, size = profile_expected[key]
    pages = (size + int(row["page_size_bytes"]) - 1) // int(row["page_size_bytes"])
    if (
        int(row["schedule_index"]) != index
        or int(row["stream_bytes"]) != size
        or int(row["length_bytes"]) != size
        or int(row["page_count"]) != pages
        or int(row["resident_before"]) != pages
        or int(row["resident_after"]) != pages
        or any(row[field] != "1" for field in (
            "identity_stable", "payload_stable", "mlock_succeeded",
            "munlock_succeeded", "vmlck_restored",
        ))
        or int(row["vmlck_pinned_bytes"]) < int(row["vmlck_baseline_bytes"]) + size
        or row["vmlck_restored_bytes"] != row["vmlck_baseline_bytes"]
        or row["result"] != "pass"
    ):
        raise SystemExit(f"exact ePipe profile residency row differs: {row!r}")

scaling_fields = (
    "metric", "expected_samples_per_size", "observed_samples",
    "conservative_max_pair_slope_bytes_per_byte", "max_allowed_pair_slope",
    "largest_stream_bytes", "largest_resource_bytes",
    "largest_resource_to_stream_ratio", "max_allowed_largest_ratio", "result",
)
scaling = csv_rows("auxiliary.profile-scaling.csv", scaling_fields, 2)
if {row["metric"] for row in scaling} != {"rss", "cgroup"}:
    raise SystemExit("exact ePipe profile scaling inventory differs")
for row in scaling:
    metric = row["metric"]
    field, scale, slope_limit, ratio_limit = (
        ("max_rss_kib", 1024, 0.1, 0.1)
        if metric == "rss"
        else ("cgroup_peak_bytes", 1, 0.1, 0.1)
    )
    observations = {
        size: [int(item[field]) * scale for item in profile if int(item["stream_bytes"]) == size]
        for size in profile_streams
    }
    slopes = [
        max(0, max(observations[right]) - min(observations[left])) / (right - left)
        for index, left in enumerate(profile_streams)
        for right in profile_streams[index + 1:]
    ]
    expected_slope = max(slopes)
    expected_ratio = max(observations[profile_streams[-1]]) / profile_streams[-1]
    if (
        row["expected_samples_per_size"] != "4"
        or row["observed_samples"] != ";".join(f"{size}:4" for size in profile_streams)
        or int(row["largest_stream_bytes"]) != profile_streams[-1]
        or int(row["largest_resource_bytes"]) != max(observations[profile_streams[-1]])
        or row["result"] != "pass"
        or expected_slope >= slope_limit
        or expected_ratio >= ratio_limit
    ):
        raise SystemExit(f"exact ePipe profile scaling row differs: {row!r}")
    close_float(row["conservative_max_pair_slope_bytes_per_byte"], expected_slope, f"profile/{metric}/slope")
    close_float(row["largest_resource_to_stream_ratio"], expected_ratio, f"profile/{metric}/ratio")
    close_float(row["max_allowed_pair_slope"], slope_limit, f"profile/{metric}/slope-limit")
    close_float(row["max_allowed_largest_ratio"], ratio_limit, f"profile/{metric}/ratio-limit")

memory_fields = (
    "control", "requested_bytes", "child_allocations", "peak_rss_bytes",
    "cgroup_peak_bytes", "exact_membership_samples", "pids_peak",
    "swap_peak_bytes", "removed_within_ms", "baseline_rss_bytes",
    "baseline_cgroup_bytes", "rss_delta_ratio", "cgroup_delta_ratio", "result",
)
memory = csv_rows("auxiliary.memory-control.csv", memory_fields, 3)
memory_by_control = {row["control"]: row for row in memory}
if set(memory_by_control) != {"baseline", "single", "split"}:
    raise SystemExit("exact ePipe memory-control inventory differs")
baseline = memory_by_control["baseline"]
if baseline["requested_bytes"] != "0" or baseline["child_allocations"] != "0":
    raise SystemExit("exact ePipe memory-control baseline differs")
for control, children in (("single", 1), ("split", 3)):
    row = memory_by_control[control]
    rss_ratio = max(0, int(row["peak_rss_bytes"]) - int(baseline["peak_rss_bytes"])) / 33554432
    cgroup_ratio = max(0, int(row["cgroup_peak_bytes"]) - int(baseline["cgroup_peak_bytes"])) / 33554432
    if (
        int(row["requested_bytes"]) != 33554432
        or int(row["child_allocations"]) != children
        or row["baseline_rss_bytes"] != baseline["peak_rss_bytes"]
        or row["baseline_cgroup_bytes"] != baseline["cgroup_peak_bytes"]
        or int(row["exact_membership_samples"]) < 1
        or int(row["pids_peak"]) < children + 1
        or row["swap_peak_bytes"] != "0"
        or int(row["removed_within_ms"]) > 1000
        or rss_ratio < 0.75
        or cgroup_ratio < 0.75
        or row["result"] != "pass"
    ):
        raise SystemExit(f"exact ePipe memory-control {control} differs: {row!r}")
    close_float(row["rss_delta_ratio"], f"{rss_ratio:.9f}", f"memory/{control}/rss")
    close_float(row["cgroup_delta_ratio"], f"{cgroup_ratio:.9f}", f"memory/{control}/cgroup")

landlock_fields = (
    "landlock_abi", "minimum_abi", "handled_access", "rule_schema",
    "allowed_evidence_write", "root_cgroup_write_denied",
    "own_cgroup_write_denied", "result",
)
LANDLOCK_RULE_SCHEMA = (
    "landlock-v1;handled=write-file;"
    "allow=evidence-work-subtree,/dev/null;"
    "deny-by-absence=/sys/fs/cgroup;"
    "inherited-writable-cgroup-fds=zero"
)
landlock = csv_rows("auxiliary.landlock-control.csv", landlock_fields, 1)[0]
if (
    int(landlock["landlock_abi"]) < 1
    or landlock["minimum_abi"] != "1"
    or landlock["handled_access"] != "write-file"
    or landlock["rule_schema"] != LANDLOCK_RULE_SCHEMA
    or any(landlock[field] != "1" for field in (
        "allowed_evidence_write", "root_cgroup_write_denied",
        "own_cgroup_write_denied",
    ))
    or landlock["result"] != "pass"
):
    raise SystemExit(f"exact ePipe Landlock control differs: {landlock!r}")

futex_fields = (
    "case", "run_tag", "input_sha256", "observed_bytes", "expected_fold_value",
    "terminal_records", "start_ns", "stop_ns", "elapsed_ns",
    "futex_wait_calls", "successful_futex_wait_calls", "futex_wake_calls",
    "rc", "result", "trace",
)
futex = csv_rows("auxiliary.futex.csv", futex_fields, 2)
futex_by_case = {row["case"]: row for row in futex}
if set(futex_by_case) != {"actual_guest_and_producer", "contended_lock_positive_control"}:
    raise SystemExit("exact ePipe futex inventory differs")


def parse_futex(path):
    waits = successful = wakes = 0
    pending = {}
    for line in evidence_path(path, "futex trace").read_text(
        encoding="utf-8", errors="strict"
    ).splitlines():
        if " " not in line:
            raise SystemExit(f"exact ePipe futex trace lacks PID: {line!r}")
        pid, body = line.split(" ", 1)
        if not pid.isdecimal() or pid != str(int(pid)):
            raise SystemExit(f"exact ePipe futex trace PID differs: {pid!r}")
        resumed = "futex_waitv" if "<... futex_waitv resumed>" in body else "futex" if "<... futex resumed>" in body else None
        if resumed is not None:
            if pid not in pending or pending[pid][0] != resumed:
                raise SystemExit(f"exact ePipe orphan/mismatched futex resume: {line!r}")
            _, was_wait = pending.pop(pid)
            successful += was_wait and body.rsplit("= ", 1)[-1].split(" ", 1)[0] == "0"
            continue
        syscall = "futex_waitv" if "futex_waitv(" in body else "futex" if "futex(" in body else None
        if syscall is None:
            continue
        if pid in pending:
            raise SystemExit(f"exact ePipe overlapping futex syscall: {line!r}")
        is_wait = syscall == "futex_waitv" or "FUTEX_WAIT" in body
        is_wake = syscall == "futex" and "FUTEX_WAKE" in body
        waits += is_wait
        wakes += is_wake
        if "<unfinished ...>" in body:
            pending[pid] = syscall, is_wait
        elif is_wait and body.rsplit("= ", 1)[-1].split(" ", 1)[0] == "0":
            successful += 1
    if pending:
        raise SystemExit(f"exact ePipe unfinished futex calls remain: {pending!r}")
    return waits, successful, wakes


actual_futex = futex_by_case["actual_guest_and_producer"]
positive_futex = futex_by_case["contended_lock_positive_control"]
futex_sha, futex_folds = payload_identity(
    "futex.payload",
    1 << 28,
    (9495 ^ 0xF07E ^ (1 << 28)) & MASK64,
)
actual_counts = parse_futex(actual_futex["trace"])
positive_counts = parse_futex(positive_futex["trace"])
if actual_counts != (0, 0, 0) or min(positive_counts) <= 0:
    raise SystemExit(f"exact ePipe futex oracle differs: {actual_counts}/{positive_counts}")
for row, counts in ((actual_futex, actual_counts), (positive_futex, positive_counts)):
    if (
        tuple(int(row[field]) for field in (
            "futex_wait_calls", "successful_futex_wait_calls", "futex_wake_calls"
        )) != counts
        or row["rc"] != "0"
        or row["result"] != "pass"
    ):
        raise SystemExit(f"exact ePipe futex row differs: {row!r}")
verify_timing(actual_futex, "futex actual")
if (
    int(actual_futex["observed_bytes"]) != 268435456
    or actual_futex["terminal_records"] != "2"
    or actual_futex["input_sha256"] != futex_sha
    or int(actual_futex["expected_fold_value"]) != futex_folds["crc32c"]
):
    raise SystemExit("exact ePipe actual futex payload evidence differs")
region_header(
    output / "auxiliary.futex.actual.header.bin",
    int(actual_futex["run_tag"]),
    1 << 28,
    "crc32c",
    int(actual_futex["expected_fold_value"]),
    1 << 26,
    1 << 16,
    16,
    16,
    "futex/actual",
)

source_fields = ("path", "lock_identifiers", "atomic_identifiers", "sha256")
source_rows = csv_rows(
    "auxiliary.futex-source-audit.csv",
    source_fields,
    int(report["auxiliary_futex"]["source_files"]),
)
source_paths = set()
locks = atomics = core_files = 0
for row in source_rows:
    path = Path(row["path"]).resolve(strict=True)
    if path in source_paths or path.is_symlink() or not path.is_file():
        raise SystemExit(f"exact ePipe duplicate/nonregular source audit path: {path}")
    source_paths.add(path)
    if sha256(path) != row["sha256"]:
        raise SystemExit(f"exact ePipe source audit digest differs: {path}")
    if path.name in {"lib.rs", "epipe_cxl.rs"} or "/crates/wasm-direct-core/src/epipe/" in str(path):
        locks += int(row["lock_identifiers"])
        atomics += int(row["atomic_identifiers"])
    core_files += "/crates/wasm-direct-core/src/epipe/" in str(path)
if locks != 0 or atomics <= 0 or core_files <= 0:
    raise SystemExit("exact ePipe protocol source audit semantic closure differs")
source_digest_map = {str(path): sha256(path) for path in source_paths}
if (
    report["auxiliary_futex"]["source_lock_identifiers"] != locks
    or report["auxiliary_futex"]["source_atomic_identifiers"] != atomics
    or report["auxiliary_futex"]["source_files"] != len(source_rows)
    or report["auxiliary_futex"]["source_sha256"] != source_digest_map
):
    raise SystemExit("exact ePipe futex source summary is not bound to CSV")

sweep_fields = PRIMARY_FIELDS + (
    "sweep", "label", "stream_bytes", "region_bytes", "chunk_bytes", "capacity",
)
sweep_summary_fields = SUMMARY_FIELDS + (
    "sweep", "label", "stream_bytes", "region_bytes", "chunk_bytes", "capacity",
)
sweep_rows = csv_rows("auxiliary.sweeps.csv", sweep_fields, 4680)
sweep_summary = csv_rows("auxiliary.sweeps.summary.csv", sweep_summary_fields, 112)
sweep_cells = {}
index = 0
for size in (1048576, 16777216, 67108864, 268435456, 1073741824):
    index += 1
    label = f"stream-{size}"
    sweep_cells[f"size-{label}"] = ("size", label, size, 65536, 16, 12, 2525 + index)
for chunk in (16384, 65536, 262144):
    for capacity in (4, 16, 64):
        index += 1
        label = f"chunk-{chunk}-capacity-{capacity}"
        sweep_cells[f"geometry-{label}"] = (
            "geometry", label, 268435456, chunk, capacity, 2, 2525 + index
        )
if len(sweep_cells) != 14:
    raise SystemExit("exact ePipe internal sweep oracle differs")
deadline_rows = csv_rows(
    "auxiliary.sweep-deadlines.csv",
    ("cell", "timeout_seconds", "elapsed_ns", "status"),
    14,
)
expected_deadline_cells = {
    f"{kind}:{label}"
    for kind, label, _size, _chunk, _capacity, _blocks, _seed in sweep_cells.values()
}
if {row["cell"] for row in deadline_rows} != expected_deadline_cells:
    raise SystemExit("exact ePipe per-cell deadline inventory differs")
for row in deadline_rows:
    elapsed = int(row["elapsed_ns"])
    if (
        row["timeout_seconds"] != "1740"
        or not 0 < elapsed <= 1_740_000_000_000
        or row["status"] != "pass"
    ):
        raise SystemExit(f"exact ePipe per-cell deadline row differs: {row!r}")
sweep_keys = set()
sweep_tags = set()
for row in sweep_rows:
    if row["cell"] not in sweep_cells:
        raise SystemExit(f"exact ePipe unknown sweep cell: {row['cell']}")
    kind, label, size, chunk, capacity, blocks, seed = sweep_cells[row["cell"]]
    stable = (
        row["sweep"], row["label"], int(row["stream_bytes"]),
        int(row["region_bytes"]), int(row["chunk_bytes"]), int(row["capacity"]),
        row["placement"], row["base_cpus"], row["producer_cpus"],
        row["consumer_cpus"], int(row["schedule_seed"]), int(row["input_seed"]),
    )
    expected_stable = (
        kind, label, size, 67108864, chunk, capacity, "auxiliary", "10|11",
        "10", "11", seed, 9495 ^ seed,
    )
    if stable != expected_stable:
        raise SystemExit(f"exact ePipe sweep cell identity differs: {row!r}")
    sweep_sha, sweep_folds = payload_identity(
        f"{kind}-{label}.payload",
        size,
        ((9495 ^ seed) ^ size) & MASK64,
    )
    if (
        row["payload_sha256"] != sweep_sha
        or int(row["expected_fold"], 16) != sweep_folds[row["fold"]]
    ):
        raise SystemExit(f"exact ePipe sweep payload identity differs: {row!r}")
    key = (
        row["cell"], int(row["session"]), int(row["outer_trial"]),
        row["fold"], int(row["position"]),
    )
    if key in sweep_keys or int(row["run_tag"]) in sweep_tags:
        raise SystemExit(f"exact ePipe duplicate sweep identity/tag: {key!r}")
    sweep_keys.add(key)
    sweep_tags.add(int(row["run_tag"]))
    arm, rotation = scheduled_arms(blocks, seed)[key[1:]]
    outer = key[2]
    if (
        row["arm"] != arm
        or int(row["rotation"]) != rotation
        or int(row["warmup"]) != int(outer == 1)
        or int(row["trial"]) != (1 if outer == 1 else outer - 1)
    ):
        raise SystemExit(f"exact ePipe sweep order/warmup differs: {key!r}")
    verify_trial(row, size, int(row["expected_fold"], 16), str(key))
    if row["arm"] in ("guest", "host"):
        region_header(
            Path(row["log"]).with_suffix(".header.bin"),
            int(row["run_tag"]),
            size,
            row["fold"],
            int(row["expected_fold"], 16),
            1 << 26,
            chunk,
            capacity,
            capacity,
            f"sweep/{key}",
        )
if len(sweep_keys) != 4680:
    raise SystemExit("exact ePipe sweep schedule inventory differs")
for cell, (_, label, size, chunk, capacity, blocks, _) in sweep_cells.items():
    raw = [row for row in sweep_rows if row["cell"] == cell]
    observed = {
        (row["fold"], row["control"]): row
        for row in sweep_summary
        if row["cell"] == cell
    }
    expected_rows = recompute_summaries(raw, blocks, cell)
    if len(observed) != 8:
        raise SystemExit(f"exact ePipe sweep summary inventory differs: {cell}")
    for expected_row in expected_rows:
        key = expected_row["fold"], expected_row["control"]
        row = observed[key]
        compare_summary(row, expected_row, f"sweep/{cell}/{key}")
        if (
            row["sweep"] != ("size" if cell.startswith("size-") else "geometry")
            or row["label"] != label
            or int(row["stream_bytes"]) != size
            or int(row["region_bytes"]) != 67108864
            or int(row["chunk_bytes"]) != chunk
            or int(row["capacity"]) != capacity
        ):
            raise SystemExit(f"exact ePipe sweep summary geometry differs: {cell}/{key}")

size_envelope_fields = (
    "fold", "control", "lower_stream_bytes", "lower_pointwise_95_upper",
    "lower_holm_p", "upper_stream_bytes", "upper_pointwise_95_lower",
    "upper_holm_p", "strict_holm_alpha", "result",
)
size_envelope = csv_rows("auxiliary.size-envelope.csv", size_envelope_fields, 4)
for row in size_envelope:
    selected = {
        int(item["stream_bytes"]): item
        for item in sweep_summary
        if item["sweep"] == "size"
        and item["fold"] == row["fold"]
        and item["control"] == row["control"]
    }
    left, right = selected[1048576], selected[1073741824]
    if (
        row["fold"] not in FOLDS
        or row["control"] not in ("pipe", "tcp")
        or row["lower_stream_bytes"] != "1048576"
        or row["upper_stream_bytes"] != "1073741824"
        or row["result"] != "pass"
        or float(left["pointwise_95_upper"]) >= 1.0
        or float(left["holm_p"]) >= 0.05
        or float(right["pointwise_95_lower"]) <= 1.0
        or float(right["holm_p"]) >= 0.05
    ):
        raise SystemExit(f"exact ePipe size crossover row differs: {row!r}")
    for field, value in (
        ("lower_pointwise_95_upper", left["pointwise_95_upper"]),
        ("lower_holm_p", left["holm_p"]),
        ("upper_pointwise_95_lower", right["pointwise_95_lower"]),
        ("upper_holm_p", right["holm_p"]),
        ("strict_holm_alpha", 0.05),
    ):
        close_float(row[field], value, f"size-envelope/{row['fold']}/{row['control']}/{field}")

host_fields = (
    "fold", "expected_points", "observed_points", "minimum_stream_bytes",
    "minimum_abs_log_ratio", "maximum_stream_bytes", "maximum_abs_log_ratio",
    "maximum_ci_contains_one", "overhead_expected_blocks",
    "overhead_observed_blocks", "minimum_median_guest_host_delta_ns",
    "maximum_median_guest_host_delta_ns", "absolute_endpoint_slope_ns_per_byte",
    "max_allowed_slope_ns_per_byte", "result",
)
host_rows = csv_rows("auxiliary.size-host-convergence.csv", host_fields, 2)
if {row["fold"] for row in host_rows} != set(FOLDS):
    raise SystemExit("exact ePipe size host-convergence inventory differs")
size_streams = (1048576, 16777216, 67108864, 268435456, 1073741824)
for row in host_rows:
    fold = row["fold"]
    points = {
        int(item["stream_bytes"]): item
        for item in sweep_summary
        if item["sweep"] == "size"
        and item["fold"] == fold
        and item["control"] == "host"
    }
    overhead = {size: [] for size in size_streams}
    for size in size_streams:
        for block in range(1, 13):
            selected = [
                item for item in sweep_rows
                if item["sweep"] == "size"
                and int(item["stream_bytes"]) == size
                and item["fold"] == fold
                and int(item["session"]) == block
                and item["warmup"] == "0"
            ]
            guest = {
                int(item["outer_trial"]): int(item["elapsed_ns"])
                for item in selected if item["arm"] == "guest"
            }
            host = {
                int(item["outer_trial"]): int(item["elapsed_ns"])
                for item in selected if item["arm"] == "host"
            }
            if len(guest) != 5 or guest.keys() != host.keys():
                raise SystemExit(f"exact ePipe host overhead samples differ: {fold}/{size}/{block}")
            overhead[size].append(statistics.median(guest[key] - host[key] for key in guest))
    lower, upper = size_streams[0], size_streams[-1]
    lower_delta = statistics.median(overhead[lower])
    upper_delta = statistics.median(overhead[upper])
    slope = abs(upper_delta - lower_delta) / (upper - lower)
    lower_ratio = abs(math.log(float(points[lower]["geometric_mean_ratio"])))
    upper_ratio = abs(math.log(float(points[upper]["geometric_mean_ratio"])))
    contains_one = float(points[upper]["pointwise_95_lower"]) <= 1.0 <= float(points[upper]["pointwise_95_upper"])
    if (
        row["expected_points"] != "5"
        or row["observed_points"] != "5"
        or int(row["minimum_stream_bytes"]) != lower
        or int(row["maximum_stream_bytes"]) != upper
        or int(row["maximum_ci_contains_one"]) != int(contains_one)
        or row["overhead_expected_blocks"] != "60"
        or row["overhead_observed_blocks"] != "60"
        or lower_ratio > 0.02
        or upper_ratio > 0.02
        or not contains_one
        or slope > 0.05
        or row["result"] != "pass"
    ):
        raise SystemExit(f"exact ePipe host convergence row differs: {row!r}")
    for field, value in (
        ("minimum_abs_log_ratio", lower_ratio),
        ("maximum_abs_log_ratio", upper_ratio),
        ("minimum_median_guest_host_delta_ns", lower_delta),
        ("maximum_median_guest_host_delta_ns", upper_delta),
        ("absolute_endpoint_slope_ns_per_byte", slope),
        ("max_allowed_slope_ns_per_byte", 0.05),
    ):
        close_float(row[field], value, f"host-convergence/{fold}/{field}")

geometry_fields = (
    "label", "chunk_bytes", "capacity", "fold", "control",
    "geometric_mean_ratio", "direction_gated", "result",
)
geometry = csv_rows("auxiliary.geometry-envelope.csv", geometry_fields, 36)
geometry_keys = set()
for row in geometry:
    key = row["label"], row["fold"], row["control"]
    if key in geometry_keys:
        raise SystemExit(f"exact ePipe duplicate geometry envelope: {key!r}")
    geometry_keys.add(key)
    source = [
        item for item in sweep_summary
        if item["label"] == row["label"]
        and item["fold"] == row["fold"]
        and item["control"] == row["control"]
    ]
    if len(source) != 1:
        raise SystemExit(f"exact ePipe geometry summary join differs: {key!r}")
    ratio = float(source[0]["geometric_mean_ratio"])
    chunk = int(row["chunk_bytes"])
    if (
        row["control"] not in ("pipe", "tcp")
        or int(row["direction_gated"]) != int(chunk <= 65536)
        or (chunk <= 65536 and ratio <= 1.0)
        or row["result"] != "pass"
    ):
        raise SystemExit(f"exact ePipe geometry envelope differs: {row!r}")
    close_float(row["geometric_mean_ratio"], ratio, f"geometry/{key}")

work_entries = list(work.iterdir())
if any(path.is_symlink() or not path.is_file() for path in work_entries):
    raise SystemExit("exact ePipe work root contains nonregular evidence")
work_files = {str(path.resolve(strict=True)) for path in work_entries}
if (
    len(PAYLOAD_ARTIFACTS) != 21
    or work_files != set(PAYLOAD_ARTIFACTS)
    or report.get("payload_artifact_sha256") != PAYLOAD_ARTIFACTS
    or report.get("payload_artifact_start") != PAYLOAD_ARTIFACTS
    or report.get("payload_artifact_end") != PAYLOAD_ARTIFACTS
):
    raise SystemExit(
        "exact ePipe payload artifact inventory/start/end identity differs"
    )

protected_expected = {
    "contrib/cxl-experiments/config/epipe-primary-tpds-v4.conf": "8db7010746ce13230b5e0f80f21fd50e56099b9af4bf49bcf3371a812ffe7fd4",
    "contrib/cxl-experiments/config/epipe-auxiliary-tpds-v15.conf": "822ff9195b5e88e752e7bd98c95a0cc396ba57fd63ad2a6b065ea5605f9e1ab3",
    "contrib/cxl-experiments/src/bin/epipe_primary_campaign.rs": "26aa448377e1be9beae044f4b12d588c3c67569cfe849955f5ece45add679cf9",
    "contrib/cxl-experiments/src/bin/epipe_capability_campaign.rs": "5ab59c1bb335e3cc6eae8e4e34863afbb346270685dcb3bd74a6f940575447db",
    "contrib/cxl-experiments/src/bin/epipe_auxiliary_campaign.rs": "ac41e9f57f1e6a8a4fd79bc5ebad7c9c49e081b5d0ca51c93ed3d0794651d452",
}
repo_candidates = [Path(path).parents[index] for path in report.get("protected_sha256", {}) for index in range(len(Path(path).parents)) if (Path(path).parents[index] / "LANG.md").is_file()]
repo_roots = {path.resolve(strict=True) for path in repo_candidates}
if len(repo_roots) != 1:
    raise SystemExit(f"exact ePipe protected source repository identity differs: {repo_roots!r}")
repo = next(iter(repo_roots))
protected_observed = {
    str(repo / relative): digest for relative, digest in protected_expected.items()
}
if report.get("protected_sha256") != protected_observed:
    raise SystemExit("exact ePipe protected source/config identity differs")
for path, digest in protected_observed.items():
    source = Path(path)
    if source.is_symlink() or not source.is_file() or sha256(source) != digest:
        raise SystemExit(f"exact ePipe protected source changed: {source}")


def expected_source_closure(repo):
    root_document = tomllib.loads(
        (repo / "Cargo.toml").read_text(encoding="utf-8")
    )
    patched_dependencies = {}
    for name, dependency in root_document.get("patch", {}).get(
        "crates-io", {}
    ).items():
        if isinstance(dependency, dict) and "path" in dependency:
            patched_dependencies[name] = (
                repo / dependency["path"] / "Cargo.toml"
            ).resolve(strict=True)
    workspace_cache = {}

    def workspace_dependencies(manifest):
        for parent in (manifest.parent, *manifest.parent.parents):
            workspace_manifest = parent / "Cargo.toml"
            if not workspace_manifest.is_file():
                continue
            document = tomllib.loads(
                workspace_manifest.read_text(encoding="utf-8")
            )
            if "workspace" not in document:
                continue
            files.add(workspace_manifest)
            workspace_manifest = workspace_manifest.resolve(strict=True)
            if workspace_manifest not in workspace_cache:
                dependencies = {}
                for name, dependency in document["workspace"].get(
                    "dependencies", {}
                ).items():
                    if isinstance(dependency, dict) and "path" in dependency:
                        dependencies[name] = (
                            parent / dependency["path"] / "Cargo.toml"
                        ).resolve(strict=True)
                workspace_cache[workspace_manifest] = dependencies
            return workspace_cache[workspace_manifest]
        return {}

    manifests = [
        repo / "contrib/cxl-experiments/Cargo.toml",
        repo / "contrib/demo-cxl-guest-runner/Cargo.toml",
        repo / "contrib/demo-epipe-guest/Cargo.toml",
        repo / "contrib/polyasm-host/Cargo.toml",
        repo / "contrib/polyasm-runtime/Cargo.toml",
        repo / "contrib/polyasm-compiler/Cargo.toml",
        repo / "contrib/polyasm-format/Cargo.toml",
        repo / "crates/dynstat/Cargo.toml",
        repo / "crates/wasm-direct-core/Cargo.toml",
    ]
    queued = {path.resolve(strict=True) for path in manifests}
    files = {
        repo / "Cargo.toml",
        repo / "Cargo.lock",
        repo / "contrib/polyasm-host/tests/epipe_exact_adapter.rs",
        repo / "contrib/polyasm-host/tests/support/epipe_adapter.rs",
        repo / "hack/polyasm/epipe_exact_campaign.py",
    }
    adapter_module_root = (
        repo / "contrib/polyasm-host/tests/support/epipe_adapter"
    )
    expected_adapter_modules = (
        "clock.rs",
        "diagnostic.rs",
        "futex.rs",
        "guest.rs",
        "profile.rs",
        "qualification.rs",
    )
    observed_adapter_modules = tuple(
        sorted(path.name for path in adapter_module_root.glob("*.rs"))
    )
    if observed_adapter_modules != expected_adapter_modules:
        raise SystemExit(
            "exact ePipe adapter module inventory changed: "
            f"{observed_adapter_modules!r}"
        )
    adapter_modules = tuple(
        adapter_module_root / name for name in expected_adapter_modules
    )
    if any(path.is_symlink() or not path.is_file() for path in adapter_modules):
        raise SystemExit("exact ePipe adapter input is not a regular file")
    files.update(adapter_modules)
    while manifests:
        manifest = manifests.pop().resolve(strict=True)
        files.add(manifest)
        package = manifest.parent
        files.update(package.glob("build.rs"))
        for suffix in ("*.c", "*.isle", "*.lalrpop", "*.rs"):
            files.update((package / "src").rglob(suffix))
        document = tomllib.loads(manifest.read_text(encoding="utf-8"))
        workspace = workspace_dependencies(manifest)
        tables = [document.get(name, {}) for name in (
            "dependencies", "dev-dependencies", "build-dependencies"
        )]
        for target in document.get("target", {}).values():
            if isinstance(target, dict):
                tables.extend(target.get(name, {}) for name in (
                    "dependencies", "dev-dependencies", "build-dependencies"
                ))
        for table in tables:
            if not isinstance(table, dict):
                continue
            for name, dependency in table.items():
                candidate = None
                if isinstance(dependency, dict) and "path" in dependency:
                    candidate = (
                        package / dependency["path"] / "Cargo.toml"
                    ).resolve(strict=True)
                elif (
                    isinstance(dependency, dict)
                    and dependency.get("workspace") is True
                ):
                    candidate = workspace.get(name)
                package_name = (
                    dependency.get("package", name)
                    if isinstance(dependency, dict)
                    else name
                )
                if candidate is None:
                    candidate = patched_dependencies.get(package_name)
                if candidate is None:
                    continue
                if repo not in candidate.parents:
                    raise SystemExit(
                        f"exact ePipe dependency escaped repository: {candidate}"
                    )
                if candidate not in queued:
                    queued.add(candidate)
                    manifests.append(candidate)
    result = {}
    for path in sorted(files):
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"exact ePipe source closure is not regular: {path}")
        path = path.resolve(strict=True)
        if repo not in path.parents:
            raise SystemExit(f"exact ePipe source closure escaped repository: {path}")
        result[str(path)] = sha256(path)
    return result


source_closure = expected_source_closure(repo)
if (
    report.get("functional_source_closure_sha256") != source_closure
    or report.get("functional_source_closure_start") != source_closure
    or report.get("functional_source_closure_end") != source_closure
):
    raise SystemExit("exact ePipe functional source dependency closure differs")

artifact_hashes = report.get("execution_artifact_sha256")
expected_artifacts = {str(path): sha256(path) for path in artifacts}
if (
    artifact_hashes != expected_artifacts
    or report.get("execution_artifact_start") != expected_artifacts
    or report.get("execution_artifact_end") != expected_artifacts
):
    raise SystemExit(
        "exact ePipe execution artifacts do not match the built inputs: "
        f"observed={artifact_hashes!r} expected={expected_artifacts!r}"
    )

expected_argv = [
    "hack/polyasm/epipe_exact_campaign.py",
    "--repo",
    str(repo),
    "--runner",
    str(artifacts[0]),
    "--adapter",
    str(artifacts[1]),
    "--polyasm-module",
    str(artifacts[2]),
    "--foldpipe",
    str(artifacts[3]),
    "--foldwindow",
    str(artifacts[4]),
    "--strace",
    str(artifacts[5]),
    "--systemd-run",
    str(artifacts[6]),
    "--work-dir",
    str(report_path.parent / "work"),
    "--output",
    str(output),
    "--report",
    str(report_path),
]
environment_sha256 = hashlib.sha256(
    b"\0".join(
        name + b"=" + value for name, value in sorted(os.environb.items())
    )
).hexdigest()
expected_child_environment = {
    "PATH": os.environ.get("PATH", ""),
    "LC_ALL": "C",
    "LANG": "C",
    "NO_COLOR": "1",
}
if (
    fresh_start.get("orchestrator_argv") != expected_argv
    or fresh_start.get("environment_sha256") != environment_sha256
    or fresh_start.get("child_environment") != expected_child_environment
    or fresh_start.get("kernel") != list(os.uname())
    or fresh_start.get("os_release_sha256")
    != sha256(Path("/etc/os-release").resolve(strict=True))
    or fresh_start.get("cgroup")
    != Path("/proc/self/cgroup").read_text(encoding="ascii")
    or fresh_start.get("systemd_user_manager") != systemd_user_manager()
    or fresh_start.get("dynstat_source_sha256")
    != sha256(repo / "crates/dynstat/src/lib.rs")
    or fresh_start.get("libc_lookup") != ctypes.util.find_library("c")
):
    raise SystemExit(
        "exact ePipe fresh-current command/environment authority differs"
    )

cpuinfo = Path("/proc/cpuinfo").read_bytes()
meminfo = Path("/proc/meminfo").read_text(encoding="ascii")
expected_topology = {
    str(path): path.read_text(encoding="ascii")
    for path in sorted(
        Path("/sys/devices/system/cpu").glob("cpu[0-9]*/topology/*")
    )
    if path.is_file()
}
expected_governors = {
    str(path): path.read_text(encoding="ascii")
    for path in sorted(
        Path("/sys/devices/system/cpu").glob(
            "cpu[0-9]*/cpufreq/scaling_governor"
        )
    )
}
expected_numa = {
    str(path): path.read_text(encoding="ascii")
    for path in sorted(
        Path("/sys/devices/system/node").glob("node[0-9]*/cpulist")
    )
}
expected_microcodes = [
    value.decode("ascii")
    for value in sorted(
        set(re.findall(rb"^microcode\s*:\s*(.+)$", cpuinfo, re.MULTILINE))
    )
]
# `/proc/cpuinfo` carries a live `cpu MHz` field, so a whole-file digest
# differs between two reads seconds apart and can never survive a campaign.
# The stable hardware identity below is what this comparison needs.
if (
    fresh_start.get("microcodes") != expected_microcodes
    or fresh_start.get("topology") != expected_topology
    or fresh_start.get("governors") != expected_governors
    or fresh_start.get("mem_total")
    != re.search(r"^MemTotal:\s+(.+)$", meminfo, re.MULTILINE).group(1)
    or fresh_start.get("numa") != expected_numa
):
    raise SystemExit("exact ePipe fresh-current hardware provenance differs")

expected_tools = {}
for name in ("cargo", "rustc", "ldd"):
    value = shutil.which(name)
    if value is None:
        raise SystemExit(f"exact ePipe current environment lacks {name}")
    path = Path(value).resolve(strict=True)
    expected_tools[name] = {
        "path": str(path),
        "sha256": sha256(path),
        "version": tool_version(path),
    }
python = Path(sys.executable).resolve(strict=True)
expected_tools["python"] = {
    "path": str(python),
    "sha256": sha256(python),
    "version": sys.version,
}
if fresh_start.get("tools") != expected_tools:
    raise SystemExit("exact ePipe fresh-current tool provenance differs")

expected_executables = {}
for path in (
    artifacts[0],
    artifacts[1],
    artifacts[3],
    artifacts[4],
    artifacts[5],
    artifacts[6],
    artifacts[7],
):
    expected_executables[str(path)] = {
        "path": str(path),
        "sha256": sha256(path),
        "libraries": linked_libraries(path),
    }
if fresh_start.get("executables") != expected_executables:
    raise SystemExit(
        "exact ePipe fresh-current executable dependency provenance differs"
    )
if (
    fresh_start.get("systemd_client_sha256") != sha256(artifacts[7])
    or fresh_start.get("systemd_run_sha256") != sha256(artifacts[6])
    or fresh_start.get("strace_sha256") != sha256(artifacts[5])
):
    raise SystemExit("exact ePipe fresh-current client identity differs")

mapped = fresh_start.get("orchestrator_mapped_file_sha256")
if (
    not isinstance(mapped, dict)
    or not mapped
    or not any("libc.so" in Path(path).name for path in mapped)
):
    raise SystemExit("exact ePipe orchestrator libc provenance is absent")
for name, digest in mapped.items():
    path = Path(name).resolve(strict=True)
    if path.is_symlink() or not path.is_file() or sha256(path) != digest:
        raise SystemExit(
            f"exact ePipe mapped dependency provenance differs: {path}"
        )

protected_tools = report.get("protected_client_tool_identity")
expected_protected_tools = {
    "strace": {
        "expected_sha256": (
            "28f957c227012de0b18d1bd7fff2d396c"
            "b693ea60ed8013be68de071e84b5001"
        ),
        "fresh_current_sha256": sha256(artifacts[5]),
        "byte_identical": sha256(artifacts[5])
        == (
            "28f957c227012de0b18d1bd7fff2d396c"
            "b693ea60ed8013be68de071e84b5001"
        ),
    },
    "systemd-run": {
        "expected_sha256": (
            "49f0bf95eb8a781b93853bf9fc981b492"
            "9dd0009f55a3e6db95534c0a2d11716"
        ),
        "fresh_current_sha256": sha256(artifacts[6]),
        "byte_identical": sha256(artifacts[6])
        == (
            "49f0bf95eb8a781b93853bf9fc981b492"
            "9dd0009f55a3e6db95534c0a2d11716"
        ),
    },
}
if protected_tools != expected_protected_tools:
    raise SystemExit("exact ePipe protected/current client distinction differs")
manifest_argument = Path(report.get("evidence_manifest", ""))
if manifest_argument.is_symlink() or not manifest_argument.is_file():
    raise SystemExit("exact ePipe evidence manifest is not regular")
manifest = manifest_argument.resolve(strict=True)
if manifest.parent != output or manifest.name != "evidence.sha256.csv":
    raise SystemExit("exact ePipe evidence manifest escaped its output")
manifest_fields = ("path", "bytes", "sha256")
with manifest.open(newline="", encoding="utf-8") as stream:
    reader = csv.DictReader(stream)
    if tuple(reader.fieldnames or ()) != manifest_fields:
        raise SystemExit("exact ePipe evidence manifest schema differs")
    rows = list(reader)
if any(tuple(row) != manifest_fields for row in rows):
    raise SystemExit("exact ePipe evidence manifest row schema differs")
actual_files = sorted(
    path
    for path in output.rglob("*")
    if path.is_file() and not path.is_symlink() and path != manifest
)
if len(rows) != len(actual_files) or len(rows) != report.get("evidence_artifact_count"):
    raise SystemExit("exact ePipe evidence artifact cardinality differs")
expected_paths = {str(path.relative_to(output)) for path in actual_files}
observed_paths = {row.get("path") for row in rows}
if observed_paths != expected_paths or len(observed_paths) != len(rows):
    raise SystemExit("exact ePipe evidence manifest path set differs")
for row in rows:
    path = output / row["path"]
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"exact ePipe evidence is not a regular file: {path}")
    if int(row["bytes"]) != path.stat().st_size or row["sha256"] != sha256(path):
        raise SystemExit(f"exact ePipe evidence digest differs: {path}")
if report.get("evidence_manifest_sha256") != sha256(manifest):
    raise SystemExit("exact ePipe evidence manifest digest differs")
print(
    "protected-contract functional replay and fresh-current ePipe campaign passed: primary=2880 raw; "
    "capability=1+13; profile=12; futex=0/>0; size=3600; geometry=1080"
)
PY
EPIPE_GUEST_PERFORMANCE_REPORT="${TEMPORARY_DIRECTORY}/epipe-guest.performance"
python3 - \
    "${EPIPE_GUEST_WASMTIME_RUNNER}" \
    "${EPIPE_GUEST_WASM_MODULE}" \
    "${EPIPE_GUEST_WASMTIME_AOT}" \
    "${EPIPE_GUEST_WASMTIME_PERF_RUNNER}" \
    "${EPIPE_GUEST_POLYASM_PERF_RUNNER}" \
    "${EPIPE_GUEST_POLYASM_MODULE}" \
    "${REPOSITORY_ROOT}" \
    "${REPOSITORY_ROOT}/hack/polyasm/epipe_exact_campaign.py" \
    "${TEMPORARY_DIRECTORY}/epipe-guest-performance" \
    "${BENCHMARK_CPU}" \
    "${EPIPE_GUEST_PERFORMANCE_REPORT}" \
    <<'PY'
from pathlib import Path
import ctypes.util
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tomllib


(
    producer_runner,
    wasm,
    wasmtime_aot,
    wasmtime_runner,
    polyasm_runner,
    polyasm_module,
    repository,
    exact_campaign_path,
    root,
    cpu_text,
    report_path,
) = sys.argv[1:]
producer_runner = Path(producer_runner)
wasm = Path(wasm)
wasmtime_aot = Path(wasmtime_aot)
wasmtime_runner = Path(wasmtime_runner)
polyasm_runner = Path(polyasm_runner)
polyasm_module = Path(polyasm_module)
repository = Path(repository).resolve(strict=True)
exact_campaign_path = Path(exact_campaign_path)
root = Path(root)
report_path = Path(report_path)
cpu = int(cpu_text)
root.mkdir()
provenance_path = report_path.with_suffix(report_path.suffix + ".provenance.json")
if (
    exact_campaign_path.is_symlink()
    or not exact_campaign_path.is_file()
    or exact_campaign_path.stat().st_nlink != 1
    or exact_campaign_path.resolve(strict=True)
    != Path(os.path.abspath(exact_campaign_path))
):
    raise RuntimeError("scalar ePipe pair authority is not a regular direct path")
spec = importlib.util.spec_from_file_location(
    "polyasm_epipe_exact_campaign_pair", exact_campaign_path
)
if spec is None or spec.loader is None:
    raise RuntimeError("cannot load scalar ePipe pair authority")
exact_campaign = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = exact_campaign
spec.loader.exec_module(exact_campaign)
scalar_pair_id = exact_campaign.scalar_pair_id
require_scalar_single_link = exact_campaign.require_scalar_single_link
validate_scalar_pairs = exact_campaign.validate_scalar_pairs
for label, path in (
    ("Wasm guest", wasm),
    ("Wasmtime AOT", wasmtime_aot),
    ("PolyASM module", polyasm_module),
):
    require_scalar_single_link(path, f"scalar ePipe {label}")

warmups = 2
samples = 9
timeout = 30
TIMER_BOUNDARY = exact_campaign.SCALAR_TIMING_BOUNDARY
TIMER_CLOCK = exact_campaign.SCALAR_TIMING_CLOCK
TIMED_BODY = exact_campaign.SCALAR_TIMED_BODY
producer_terminal = re.compile(
    r"^EPIPE_TERMINAL v=1 role=producer origin=host "
    r"run_tag=([1-9][0-9]*) observed_bytes=([0-9]+) "
    r"fold=(fnv) fold_value=([0-9]+) terminal=success$",
    re.MULTILINE,
)
performance_terminal = re.compile(
    r"^EPIPE_PERF_RESULT v=1 engine=(polyasm|wasmtime) "
    r"boundary=prepared-before-consumer-invoke-through-declared-consumer-completion "
    r"timing_schema=dynstat-trial-v1 clock=CLOCK_MONOTONIC_RAW "
    r"start_ns=([0-9]+) stop_ns=([0-9]+) elapsed_ns=([0-9]+) "
    r"run_tag=([1-9][0-9]*) observed_bytes=([0-9]+) "
    r"fold=(fnv) fold_value=([0-9]+) backend_verified=([01]) "
    r"terminal=success$",
    re.MULTILINE,
)


def affine_payload():
    return bytes((index * 131 + 17) & 0xff for index in range(4096))


def splitmix_payload():
    state = 0x8E6F_3A2D_91C4_B507
    output = bytearray()
    while len(output) < 4096:
        state = (state + 0x9E37_79B9_7F4A_7C15) & 0xFFFF_FFFF_FFFF_FFFF
        value = state
        value = ((value ^ (value >> 30)) * 0xBF58_476D_1CE4_E5B9) & 0xFFFF_FFFF_FFFF_FFFF
        value = ((value ^ (value >> 27)) * 0x94D0_49BB_1331_11EB) & 0xFFFF_FFFF_FFFF_FFFF
        value ^= value >> 31
        output.extend(value.to_bytes(8, "little"))
    return bytes(output[:4096])


def fold_payload(payload):
    fold = 0xCBF2_9CE4_8422_2325
    for byte in payload:
        fold = ((fold ^ byte) * 0x100_0000_01B3) & 0xFFFF_FFFF_FFFF_FFFF
    return fold


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def optional_file(path):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        return None
    return {
        "path": str(path.resolve()),
        "bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }


helper_paths = {}
for helper_name in ("bpftool", "ldd", "rm", "strace", "sudo"):
    helper = shutil.which(helper_name)
    if helper is None:
        raise RuntimeError(f"scalar ePipe provenance lacks {helper_name}")
    helper_paths[helper_name] = Path(helper).resolve(strict=True)


def performance_source_closure():
    roots = (
        "hack/polyasm/epipe-perf-runner",
        "contrib/demo-cxl-guest-runner",
        "contrib/demo-epipe-guest",
        "contrib/polyasm",
        "contrib/polyasm-compiler",
        "contrib/polyasm-format",
        "contrib/polyasm-host",
        "contrib/polyasm-runtime",
        "crates/dynstat",
        "crates/wasm-direct-core",
        "3rd/wasmtime/cranelift/codegen",
        "3rd/wasmtime/cranelift/frontend",
        "3rd/wasmtime/crates/wasmtime",
    )
    def manifest_path(path):
        path = Path(path)
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f"performance manifest is not regular: {path}")
        resolved = path.resolve(strict=True)
        if resolved != Path(os.path.abspath(path)):
            raise RuntimeError(f"performance manifest path contains a link: {path}")
        return resolved

    root_manifest = manifest_path(repository / "Cargo.toml")
    root_document = tomllib.loads(
        root_manifest.read_text(encoding="utf-8")
    )
    patched_dependencies = {}
    for name, dependency in root_document.get("patch", {}).get(
        "crates-io", {}
    ).items():
        if isinstance(dependency, dict) and "path" in dependency:
            patched_dependencies[name] = manifest_path(
                repository / dependency["path"] / "Cargo.toml"
            )
    workspace_cache = {}

    def workspace_dependencies(manifest):
        for parent in (manifest.parent, *manifest.parent.parents):
            workspace_manifest = parent / "Cargo.toml"
            if not workspace_manifest.is_file():
                continue
            workspace_manifest = manifest_path(workspace_manifest)
            document = tomllib.loads(
                workspace_manifest.read_text(encoding="utf-8")
            )
            if "workspace" not in document:
                continue
            files.add(workspace_manifest)
            if workspace_manifest not in workspace_cache:
                dependencies = {}
                for name, dependency in document["workspace"].get(
                    "dependencies", {}
                ).items():
                    if isinstance(dependency, dict) and "path" in dependency:
                        dependencies[name] = manifest_path(
                            parent / dependency["path"] / "Cargo.toml"
                        )
                workspace_cache[workspace_manifest] = dependencies
            return workspace_cache[workspace_manifest]
        return {}

    manifests = [
        manifest_path(repository / relative / "Cargo.toml")
        for relative in roots
    ]
    queued = set(manifests)
    files = {
        repository / ".cargo/config.toml",
        repository / "Cargo.lock",
        repository / "Cargo.toml",
        repository / "rust-toolchain.toml",
        repository / "hack/polyasm/epipe_exact_campaign.py",
        repository / "hack/polyasm/validate.sh",
    }
    while manifests:
        manifest = manifests.pop()
        files.add(manifest)
        package = manifest.parent
        for name in ("build.rs",):
            candidate = package / name
            if candidate.is_file():
                files.add(candidate)
        for suffix in ("*.rs", "*.lalrpop", "*.c", "*.isle"):
            source = package / "src"
            if source.is_dir():
                files.update(source.rglob(suffix))
        document = tomllib.loads(manifest.read_text(encoding="utf-8"))
        workspace = workspace_dependencies(manifest)
        tables = [
            document.get("dependencies", {}),
            document.get("dev-dependencies", {}),
            document.get("build-dependencies", {}),
        ]
        for target in document.get("target", {}).values():
            if isinstance(target, dict):
                tables.extend(
                    target.get(name, {})
                    for name in (
                        "dependencies",
                        "dev-dependencies",
                        "build-dependencies",
                    )
                )
        for table in tables:
            if not isinstance(table, dict):
                continue
            for name, dependency in table.items():
                candidate = None
                if isinstance(dependency, dict) and "path" in dependency:
                    candidate = manifest_path(
                        package / dependency["path"] / "Cargo.toml"
                    )
                elif (
                    isinstance(dependency, dict)
                    and dependency.get("workspace") is True
                ):
                    candidate = workspace.get(name)
                package_name = (
                    dependency.get("package", name)
                    if isinstance(dependency, dict)
                    else name
                )
                if candidate is None:
                    candidate = patched_dependencies.get(package_name)
                if candidate is not None and repository not in candidate.parents:
                    raise RuntimeError(
                        f"performance dependency escaped repository: {candidate}"
                    )
                if candidate is not None and candidate not in queued:
                    queued.add(candidate)
                    manifests.append(candidate)
    result = {}
    for path in sorted(files):
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f"performance source closure is not regular: {path}")
        resolved = path.resolve(strict=True)
        if resolved != Path(os.path.abspath(path)):
            raise RuntimeError(f"performance source closure contains a link: {path}")
        path = resolved
        if repository not in path.parents:
            raise RuntimeError(f"performance source closure escaped: {path}")
        result[str(path)] = sha256_file(path)
    return result


def process_identity(pid):
    stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    marker = stat.rfind(") ")
    fields = stat[marker + 2 :].split()
    return {
        "pid": pid,
        "start_ticks": int(fields[19]),
        "exe": str(Path(f"/proc/{pid}/exe").resolve(strict=True)),
        "exe_sha256": sha256_file(Path(f"/proc/{pid}/exe").resolve(strict=True)),
    }


def user_manager_identity():
    uid = os.getuid()
    candidates = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            status = (entry / "status").read_text(encoding="ascii")
            command = (entry / "cmdline").read_bytes().split(b"\0")
            owner = int(re.search(r"^Uid:\s+([0-9]+)", status, re.MULTILINE).group(1))
            executable = (entry / "exe").resolve(strict=True)
        except (FileNotFoundError, PermissionError, AttributeError, ValueError):
            continue
        if owner == uid and executable.name == "systemd" and b"--user" in command:
            candidates.append(process_identity(int(entry.name)))
    if len(candidates) != 1:
        raise RuntimeError(f"fresh provenance expected one user manager: {candidates!r}")
    return candidates[0]


def linked_libraries(path):
    completed = subprocess.run(
        [str(helper_paths["ldd"]), str(path)],
        capture_output=True,
        text=True,
        check=False,
        env={"LC_ALL": "C", "LANG": "C", "PATH": os.environ.get("PATH", "")},
    )
    if completed.returncode != 0:
        raise RuntimeError(f"ldd provenance failed for {path}: {completed.stderr}")
    libraries = {}
    for token in re.findall(r"(?:=>\s+)?(/[^\s]+)", completed.stdout):
        library = Path(token).resolve(strict=True)
        libraries[str(library)] = sha256_file(library)
    return libraries


def fresh_provenance():
    topology = {}
    for path in sorted(Path("/sys/devices/system/cpu").glob("cpu[0-9]*/topology/*")):
        if path.is_file():
            topology[str(path)] = path.read_text(encoding="ascii")
    governors = {}
    for path in sorted(Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/scaling_governor")):
        governors[str(path)] = path.read_text(encoding="ascii")
    numa = {}
    for path in sorted(Path("/sys/devices/system/node").glob("node[0-9]*/cpulist")):
        numa[str(path)] = path.read_text(encoding="ascii")
    cpuinfo = Path("/proc/cpuinfo").read_text(encoding="ascii")
    microcodes = sorted(set(re.findall(r"^microcode\s*:\s*(.+)$", cpuinfo, re.MULTILINE)))
    return {
        "schema": "epipe-fresh-current-provenance-v1",
        "benchmark_cpu": cpu,
        "command_schema": (
            "producer=produce(input,region,geometry);"
            "consumer=one-source-exact-one-feature-main(module,region,geometry,oracle)"
        ),
        "environment_sha256": hashlib.sha256(
            b"\0".join(
                key + b"=" + value
                for key, value in sorted(os.environb.items())
            )
        ).hexdigest(),
        "performance_source_closure_sha256": performance_source_closure(),
        "kernel": platform.uname()._asdict(),
        "os_release": optional_file("/etc/os-release"),
        "microcodes": microcodes,
        "topology": topology,
        "governors": governors,
        "mem_total": re.search(r"^MemTotal:\s+(.+)$", Path("/proc/meminfo").read_text(), re.MULTILINE).group(1),
        "numa": numa,
        "cgroup": Path("/proc/self/cgroup").read_text(encoding="ascii"),
        "libc": {"platform": platform.libc_ver(), "lookup": ctypes.util.find_library("c")},
        "systemd_user_manager": user_manager_identity(),
        "helpers": {
            name: optional_file(path)
            for name, path in helper_paths.items()
        },
        "tools": {
            name: optional_file(path)
            for name in ("cargo", "rustc", "strace", "systemd-run", "systemctl", "time")
            if (path := shutil.which(name)) is not None
        },
        "executables": {
            str(path.resolve(strict=True)): {
                "sha256": sha256_file(path),
                "libraries": linked_libraries(path),
            }
            for path in (producer_runner, wasmtime_runner, polyasm_runner)
        },
    }


provenance_start = fresh_provenance()
artifact_sha256 = {
    "wasm": sha256_file(wasm),
    "wasmtime_aot": sha256_file(wasmtime_aot),
    "polyasm": sha256_file(polyasm_module),
}


def pin_cpu():
    os.sched_setaffinity(0, {cpu})


def exactly_one(pattern, text, label, prefix):
    records = pattern.findall(text)
    terminal_lines = [
        line for line in text.splitlines() if prefix in line
    ]
    if len(records) != 1 or len(terminal_lines) != 1:
        raise RuntimeError(
            f"{label}: expected one exact terminal, "
            f"got records={len(records)} lines={len(terminal_lines)}"
        )
    return records[0]


def run_pair(engine, input_path, region_path, expected, trace_paths=None):
    require_scalar_single_link(input_path, f"{engine} scalar ePipe pair input")
    if input_path.read_bytes() != expected[0]:
        raise RuntimeError(f"{engine} scalar ePipe pair input identity changed")
    with region_path.open("wb") as region:
        region.truncate(1024 * 1024)
    producer_common = [
        "--path",
        str(region_path),
        "--size",
        "1048576",
        "--chunk-size",
        "512",
        "--ring-capacity",
        "8",
        "--pool-min-chunks",
        "8",
        "--timeout-ms",
        "10000",
        "--fold",
        "fnv",
    ]
    producer_command = [
        str(producer_runner),
        "produce",
        "--input",
        str(input_path),
        *producer_common,
    ]
    if trace_paths is not None:
        producer_trace_path, consumer_trace_path = trace_paths
        producer_command = [
            str(helper_paths["strace"]), "-f", "-e", "trace=execve",
            "-o", str(producer_trace_path), *producer_command,
        ]
    producer = subprocess.Popen(
        producer_command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        preexec_fn=pin_cpu,
    )
    if engine == "wasmtime":
        engine_runner = wasmtime_runner
        module = wasmtime_aot
    elif engine == "polyasm":
        engine_runner = polyasm_runner
        module = polyasm_module
    else:
        raise AssertionError(engine)
    command = [
        str(engine_runner),
        "--capability", "23",
        "--chunk-bytes", "512",
        "--expected-bytes", str(len(expected[0])),
        "--expected-fold-value", str(expected[1]),
        "--fold", "fnv",
        "--module", str(module),
        "--pool-min-chunks", "8",
        "--region", str(region_path),
        "--region-bytes", "1048576",
        "--ring-capacity", "8",
        "--timeout-ms", "10000",
    ]
    if trace_paths is not None:
        command = [
            str(helper_paths["strace"]), "-f", "-e", "trace=execve",
            "-o", str(consumer_trace_path),
            *command,
        ]
    try:
        consumer = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            check=False,
            preexec_fn=pin_cpu,
        )
        if consumer.returncode != 0:
            producer.kill()
        producer_output, _ = producer.communicate(timeout=timeout)
    except BaseException:
        producer.kill()
        producer.communicate()
        raise
    if producer.returncode != 0 or consumer.returncode != 0:
        raise RuntimeError(
            f"{engine} performance invocation failed: "
            f"producer={producer.returncode} consumer={consumer.returncode}\n"
            f"producer output:\n{producer_output}\n"
            f"consumer output:\n{consumer.stdout}"
        )
    produced = exactly_one(
        producer_terminal,
        producer_output,
        f"{engine} producer",
        "EPIPE_TERMINAL ",
    )
    record = exactly_one(
        performance_terminal,
        consumer.stdout,
        f"{engine} symmetric consumer",
        "EPIPE_PERF_RESULT ",
    )
    (
        observed_engine, start_ns, stop_ns, elapsed, run_tag,
        observed_bytes, fold, fold_value, backend_verified,
    ) = record
    if observed_engine != engine or backend_verified != str(int(engine == "polyasm")):
        raise RuntimeError(f"{engine} runner engine/evidence identity changed: {record!r}")
    consumed = (run_tag, observed_bytes, fold, fold_value)
    if produced != consumed:
        raise RuntimeError(
            f"{engine} producer/consumer terminal mismatch: "
            f"{produced!r} != {consumed!r}"
        )
    expected_terminal = (str(len(expected[0])), "fnv", str(expected[1]))
    if consumed[1:] != expected_terminal:
        raise RuntimeError(
            f"{engine} terminal differs from payload oracle: "
            f"{consumed[1:]!r} != {expected_terminal!r}"
        )
    start_ns, stop_ns, elapsed = map(int, (start_ns, stop_ns, elapsed))
    if stop_ns <= start_ns or stop_ns - start_ns != elapsed:
        raise RuntimeError(f"{engine} runner dynstat arithmetic changed")
    require_scalar_single_link(input_path, f"{engine} scalar ePipe pair input")
    if input_path.read_bytes() != expected[0]:
        raise RuntimeError(f"{engine} scalar ePipe pair input changed during execution")
    return start_ns, stop_ns, elapsed


runner_sha256 = {
    "wasmtime": sha256_file(wasmtime_runner),
    "polyasm": sha256_file(polyasm_runner),
}
guest_sha256 = {
    "wasmtime": artifact_sha256["wasm"],
    "polyasm": artifact_sha256["polyasm"],
}
execution_artifact_sha256 = {
    "wasmtime": artifact_sha256["wasmtime_aot"],
    "polyasm": artifact_sha256["polyasm"],
}
report_fields = (
    "pattern", "campaign", "pair_id", "position", "engine", "phase",
    "trial", "warmups", "samples", "payload_bytes", "payload_sha256",
    "fold", "fold_value", "region_bytes", "chunk_bytes", "ring_capacity",
    "pool_min_chunks", "timeout_ms", "capability", "runner_sha256",
    "guest_sha256", "execution_artifact_sha256", "benchmark_cpu",
    "timing_authority", "timer_clock", "timing_boundary", "timed_body",
    "start_ns", "stop_ns", "elapsed_ns", "pair_delta_ns",
    "pair_ratio_numerator", "pair_ratio_denominator", "median_ns",
    "paired_delta_median_ns", "median_ratio_numerator",
    "median_ratio_denominator",
)
lines = [",".join(report_fields)]
patterns = {
    "affine": affine_payload(),
    "splitmix": splitmix_payload(),
}
for pattern_name, payload in patterns.items():
    input_path = root / f"{pattern_name}.input"
    region_path = root / f"{pattern_name}.region"
    input_path.write_bytes(payload)
    expected = (payload, fold_payload(payload))
    for campaign, order in (
        ("wasmtime-first", ("wasmtime", "polyasm")),
        ("polyasm-first", ("polyasm", "wasmtime")),
    ):
        measurements = {"wasmtime": [], "polyasm": []}
        raw = []
        for phase, count in (("warmup", warmups), ("measured", samples)):
            for trial in range(1, count + 1):
                for position, engine in enumerate(order, 1):
                    start_ns, stop_ns, elapsed_ns = run_pair(
                        engine, input_path, region_path, expected
                    )
                    raw.append(
                        (phase, trial, position, engine, start_ns, stop_ns, elapsed_ns)
                    )
                    if phase == "measured":
                        measurements[engine].append(elapsed_ns)
        medians = {
            engine: int(statistics.median(values))
            for engine, values in measurements.items()
        }
        measured_pairs = {
            trial: {
                engine: elapsed_ns
                for phase, pair_trial, _, engine, _, _, elapsed_ns in raw
                if phase == "measured" and pair_trial == trial
            }
            for trial in range(1, samples + 1)
        }
        pair_metrics = {
            trial: (
                values["wasmtime"] - values["polyasm"],
                values["polyasm"],
                values["wasmtime"],
            )
            for trial, values in measured_pairs.items()
        }
        paired_delta_median = int(statistics.median(
            value[0] for value in pair_metrics.values()
        ))
        if (
            medians["polyasm"] >= medians["wasmtime"]
            or paired_delta_median <= 0
        ):
            raise RuntimeError(
                f"{pattern_name}/{campaign}: raw engine and paired-delta "
                f"medians must both show strictly faster PolyASM: "
                f"PolyASM={medians['polyasm']} Wasmtime={medians['wasmtime']} "
                f"paired_delta={paired_delta_median}"
            )
        payload_sha256 = hashlib.sha256(payload).hexdigest()
        pair_rows = []
        for phase, trial, position, engine, start_ns, stop_ns, elapsed_ns in raw:
            metrics = pair_metrics.get(trial) if phase == "measured" else None
            row = {
                "pattern": pattern_name,
                "campaign": campaign,
                "pair_id": scalar_pair_id(pattern_name, campaign, phase, trial),
                "position": position,
                "engine": engine,
                "phase": phase,
                "trial": trial,
                "warmups": warmups,
                "samples": samples,
                "payload_bytes": len(payload),
                "payload_sha256": payload_sha256,
                "fold": "fnv",
                "fold_value": expected[1],
                "region_bytes": 1048576,
                "chunk_bytes": 512,
                "ring_capacity": 8,
                "pool_min_chunks": 8,
                "timeout_ms": 10000,
                "capability": 23,
                "runner_sha256": runner_sha256[engine],
                "guest_sha256": guest_sha256[engine],
                "execution_artifact_sha256": execution_artifact_sha256[engine],
                "benchmark_cpu": cpu,
                "timing_authority": "dynstat",
                "timer_clock": TIMER_CLOCK,
                "timing_boundary": TIMER_BOUNDARY,
                "timed_body": TIMED_BODY,
                "start_ns": start_ns,
                "stop_ns": stop_ns,
                "elapsed_ns": elapsed_ns,
                "pair_delta_ns": metrics[0] if metrics else "",
                "pair_ratio_numerator": metrics[1] if metrics else "",
                "pair_ratio_denominator": metrics[2] if metrics else "",
                "median_ns": medians[engine] if metrics else "",
                "paired_delta_median_ns": paired_delta_median if metrics else "",
                "median_ratio_numerator": medians["polyasm"] if metrics else "",
                "median_ratio_denominator": medians["wasmtime"] if metrics else "",
            }
            pair_rows.append(row)
            lines.append(",".join(str(row[field]) for field in report_fields))
        validate_scalar_pairs(pair_rows, cpu)

pattern_name = "affine"
payload = patterns[pattern_name]
input_path = root / f"{pattern_name}.input"
region_path = root / f"{pattern_name}.region"
producer_trace_path = root / "producer.execve"
runner_trace_path = root / "polyasm.execve"
run_pair(
    "polyasm",
    input_path,
    region_path,
    (payload, fold_payload(payload)),
    (producer_trace_path, runner_trace_path),
)


def decode_execve_trace(payload):
    return payload.decode("utf-8").splitlines()


try:
    decode_execve_trace(b"\xff")
except UnicodeDecodeError:
    pass
else:
    raise RuntimeError("scalar ePipe execve trace accepted invalid UTF-8")


def validate_execve_trace(path, expected, label, allowed_helpers=()):
    invocations = []
    for line in decode_execve_trace(path.read_bytes()):
        match = re.search(r'execve\("([^"\\]*(?:\\.[^"\\]*)*)"', line)
        if match is not None:
            executable = Path(
                bytes(match.group(1), "utf-8").decode("unicode_escape")
            ).resolve()
            invocations.append((executable, line.rstrip()))
    expected_invocations = [
        line for executable, line in invocations if executable == expected
    ]
    if (
        len(expected_invocations) != 1
        or not expected_invocations[0].endswith("= 0")
    ):
        raise RuntimeError(
            f"{label} execve trace must enter the tested executable "
            f"successfully exactly once: {expected_invocations!r}"
        )
    allowed_helpers = set(allowed_helpers)
    failed_helpers = [
        line
        for executable, line in invocations
        if executable in allowed_helpers and not line.endswith("= 0")
    ]
    if failed_helpers:
        raise RuntimeError(
            f"{label} execve trace contains a failed helper entry:\n"
            + "\n".join(failed_helpers[:20])
        )
    unexpected = [
        line
        for executable, line in invocations
        if executable != expected and executable not in allowed_helpers
    ]
    if unexpected:
        raise RuntimeError(
            f"{label} execve trace escaped the declared process closure:\n"
            + "\n".join(unexpected[:20])
        )


validate_execve_trace(
    producer_trace_path,
    producer_runner.resolve(),
    "scalar ePipe producer",
)
validate_execve_trace(
    runner_trace_path,
    polyasm_runner.resolve(),
    "PolyASM process",
    {helper_paths[name] for name in ("bpftool", "rm", "sudo")},
)
if artifact_sha256 != {
    "wasm": sha256_file(wasm),
    "wasmtime_aot": sha256_file(wasmtime_aot),
    "polyasm": sha256_file(polyasm_module),
}:
    raise RuntimeError("scalar ePipe execution artifact changed during measurement")
provenance_end = fresh_provenance()
if provenance_end != provenance_start:
    raise RuntimeError(
        "fresh-current performance provenance changed during measurement: "
        f"start={provenance_start!r} end={provenance_end!r}"
    )
provenance_path.write_text(
    json.dumps(
        {
            "schema": "epipe-fresh-current-provenance-envelope-v1",
            "historical_environment_identity_claimed": False,
            "start": provenance_start,
            "end": provenance_end,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    + "\n",
    encoding="utf-8",
)
report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
require_scalar_single_link(provenance_path, "scalar ePipe provenance")
require_scalar_single_link(report_path, "scalar ePipe report")
print(
    "scalar ePipe production performance passed: "
    "two payloads x two engine orders x 2 warmups x 9 samples"
)
PY
python3 - \
    "${EPIPE_GUEST_PERFORMANCE_REPORT}" \
    "${EPIPE_GUEST_WASMTIME_RUNNER}" \
    "${EPIPE_GUEST_WASMTIME_PERF_RUNNER}" \
    "${EPIPE_GUEST_WASM_MODULE}" \
    "${EPIPE_GUEST_WASMTIME_AOT}" \
    "${EPIPE_GUEST_POLYASM_PERF_RUNNER}" \
    "${EPIPE_GUEST_POLYASM_MODULE}" \
    "${REPOSITORY_ROOT}" \
    "${REPOSITORY_ROOT}/hack/polyasm/epipe_exact_campaign.py" \
    "${BENCHMARK_CPU}" <<'PY'
import csv
import hashlib
import importlib.util
import os
import platform
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def optional_file_identity(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        return None
    return {
        "path": str(path.resolve(strict=True)),
        "bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }


helper_paths = {}
expected_helpers = {}
for helper_name in ("bpftool", "ldd", "rm", "strace", "sudo"):
    helper = shutil.which(helper_name)
    if helper is None:
        raise SystemExit(f"scalar ePipe replay lacks {helper_name}")
    path = Path(helper).resolve(strict=True)
    helper_paths[helper_name] = path
    expected_helpers[helper_name] = {
        "path": str(path),
        "bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }
expected_tools = {
    name: optional_file_identity(path)
    for name in ("cargo", "rustc", "strace", "systemd-run", "systemctl", "time")
    if (path := shutil.which(name)) is not None
}


def linked_libraries(path):
    completed = subprocess.run(
        [str(helper_paths["ldd"]), str(path)],
        capture_output=True,
        text=True,
        check=False,
        env={"LC_ALL": "C", "LANG": "C", "PATH": os.environ.get("PATH", "")},
    )
    if completed.returncode != 0:
        raise SystemExit(f"scalar ePipe ldd replay failed for {path}")
    libraries = {}
    for token in re.findall(r"(?:=>\s+)?(/[^\s]+)", completed.stdout):
        library = Path(token).resolve(strict=True)
        libraries[str(library)] = sha256_file(library)
    return libraries


def expected_performance_source_closure(repository):
    roots = (
        "hack/polyasm/epipe-perf-runner",
        "contrib/demo-cxl-guest-runner",
        "contrib/demo-epipe-guest",
        "contrib/polyasm",
        "contrib/polyasm-compiler",
        "contrib/polyasm-format",
        "contrib/polyasm-host",
        "contrib/polyasm-runtime",
        "crates/dynstat",
        "crates/wasm-direct-core",
        "3rd/wasmtime/cranelift/codegen",
        "3rd/wasmtime/cranelift/frontend",
        "3rd/wasmtime/crates/wasmtime",
    )
    def manifest_path(path):
        path = Path(path)
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"scalar ePipe manifest is not regular: {path}")
        resolved = path.resolve(strict=True)
        if resolved != Path(os.path.abspath(path)):
            raise SystemExit(f"scalar ePipe manifest path contains a link: {path}")
        return resolved

    root_manifest = manifest_path(repository / "Cargo.toml")
    root_document = tomllib.loads(
        root_manifest.read_text(encoding="utf-8")
    )
    patched_dependencies = {}
    for name, dependency in root_document.get("patch", {}).get(
        "crates-io", {}
    ).items():
        if isinstance(dependency, dict) and "path" in dependency:
            patched_dependencies[name] = manifest_path(
                repository / dependency["path"] / "Cargo.toml"
            )
    workspace_cache = {}

    def workspace_dependencies(manifest):
        for parent in (manifest.parent, *manifest.parent.parents):
            workspace_manifest = parent / "Cargo.toml"
            if not workspace_manifest.is_file():
                continue
            workspace_manifest = manifest_path(workspace_manifest)
            document = tomllib.loads(
                workspace_manifest.read_text(encoding="utf-8")
            )
            if "workspace" not in document:
                continue
            files.add(workspace_manifest)
            if workspace_manifest not in workspace_cache:
                dependencies = {}
                for name, dependency in document["workspace"].get(
                    "dependencies", {}
                ).items():
                    if isinstance(dependency, dict) and "path" in dependency:
                        dependencies[name] = manifest_path(
                            parent / dependency["path"] / "Cargo.toml"
                        )
                workspace_cache[workspace_manifest] = dependencies
            return workspace_cache[workspace_manifest]
        return {}

    manifests = [
        manifest_path(repository / relative / "Cargo.toml")
        for relative in roots
    ]
    queued = set(manifests)
    files = {
        repository / ".cargo/config.toml",
        repository / "Cargo.lock",
        repository / "Cargo.toml",
        repository / "rust-toolchain.toml",
        repository / "hack/polyasm/epipe_exact_campaign.py",
        repository / "hack/polyasm/validate.sh",
    }
    while manifests:
        manifest = manifests.pop()
        files.add(manifest)
        package = manifest.parent
        build = package / "build.rs"
        if build.is_file():
            files.add(build)
        for suffix in ("*.rs", "*.lalrpop", "*.c", "*.isle"):
            source = package / "src"
            if source.is_dir():
                files.update(source.rglob(suffix))
        document = tomllib.loads(manifest.read_text(encoding="utf-8"))
        workspace = workspace_dependencies(manifest)
        tables = [
            document.get("dependencies", {}),
            document.get("dev-dependencies", {}),
            document.get("build-dependencies", {}),
        ]
        for target in document.get("target", {}).values():
            if isinstance(target, dict):
                tables.extend(
                    target.get(name, {})
                    for name in (
                        "dependencies",
                        "dev-dependencies",
                        "build-dependencies",
                    )
                )
        for table in tables:
            if not isinstance(table, dict):
                continue
            for name, dependency in table.items():
                candidate = None
                if isinstance(dependency, dict) and "path" in dependency:
                    candidate = manifest_path(
                        package / dependency["path"] / "Cargo.toml"
                    )
                elif (
                    isinstance(dependency, dict)
                    and dependency.get("workspace") is True
                ):
                    candidate = workspace.get(name)
                package_name = (
                    dependency.get("package", name)
                    if isinstance(dependency, dict)
                    else name
                )
                if candidate is None:
                    candidate = patched_dependencies.get(package_name)
                if candidate is not None and repository not in candidate.parents:
                    raise SystemExit(
                        f"scalar ePipe dependency escaped repository: {candidate}"
                    )
                if candidate is not None and candidate not in queued:
                    queued.add(candidate)
                    manifests.append(candidate)
    result = {}
    for path in sorted(files):
        if path.is_symlink() or not path.is_file():
            raise SystemExit(f"scalar ePipe source closure is not regular: {path}")
        resolved = path.resolve(strict=True)
        if resolved != Path(os.path.abspath(path)):
            raise SystemExit(f"scalar ePipe source closure contains a link: {path}")
        path = resolved
        if repository not in path.parents:
            raise SystemExit(f"scalar ePipe source closure escaped: {path}")
        result[str(path)] = sha256_file(path)
    return result


def affine_payload():
    return bytes((index * 131 + 17) & 0xff for index in range(4096))


def splitmix_payload():
    state = 0x8E6F_3A2D_91C4_B507
    output = bytearray()
    while len(output) < 4096:
        state = (state + 0x9E37_79B9_7F4A_7C15) & 0xFFFF_FFFF_FFFF_FFFF
        value = state
        value = ((value ^ (value >> 30)) * 0xBF58_476D_1CE4_E5B9) & 0xFFFF_FFFF_FFFF_FFFF
        value = ((value ^ (value >> 27)) * 0x94D0_49BB_1331_11EB) & 0xFFFF_FFFF_FFFF_FFFF
        value ^= value >> 31
        output.extend(value.to_bytes(8, "little"))
    return bytes(output[:4096])


def fold_payload(payload):
    fold = 0xCBF2_9CE4_8422_2325
    for byte in payload:
        fold = ((fold ^ byte) * 0x100_0000_01B3) & 0xFFFF_FFFF_FFFF_FFFF
    return fold


(
    report,
    producer_runner,
    wasmtime_runner,
    wasm,
    wasmtime_aot,
    polyasm_runner,
    polyasm_module,
    repository,
    exact_campaign_path,
) = map(Path, sys.argv[1:10])
cpu = int(sys.argv[10])
if (
    exact_campaign_path.is_symlink()
    or not exact_campaign_path.is_file()
    or exact_campaign_path.stat().st_nlink != 1
    or exact_campaign_path.resolve(strict=True)
    != Path(os.path.abspath(exact_campaign_path))
):
    raise SystemExit("scalar ePipe pair authority is not a regular direct path")
spec = importlib.util.spec_from_file_location(
    "polyasm_epipe_exact_campaign_replay", exact_campaign_path
)
if spec is None or spec.loader is None:
    raise SystemExit("cannot load scalar ePipe pair authority")
exact_campaign = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = exact_campaign
spec.loader.exec_module(exact_campaign)
validate_scalar_pairs = exact_campaign.validate_scalar_pairs
require_scalar_single_link = exact_campaign.require_scalar_single_link
provenance_path = report.with_suffix(report.suffix + ".provenance.json")
for label, path in (("report", report), ("provenance", provenance_path)):
    try:
        require_scalar_single_link(path, f"scalar ePipe {label}")
    except exact_campaign.CampaignError as error:
        raise SystemExit(str(error)) from error
hardlink_probe = report.with_name(report.name + ".hardlink-negative")
if hardlink_probe.exists() or hardlink_probe.is_symlink():
    raise SystemExit("scalar ePipe hardlink negative path already exists")
os.link(report, hardlink_probe)
try:
    try:
        require_scalar_single_link(report, "scalar ePipe hardlink negative")
    except exact_campaign.CampaignError:
        pass
    else:
        raise SystemExit("scalar ePipe report accepted a hardlink alias")
finally:
    hardlink_probe.unlink()
require_scalar_single_link(report, "scalar ePipe report after hardlink negative")
with report.open(newline="", encoding="utf-8") as stream:
    reader = csv.DictReader(stream)
    report_fields = tuple(reader.fieldnames or ())
    rows = list(reader)


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate scalar ePipe provenance key: {key}")
        result[key] = value
    return result


provenance = __import__("json").loads(
    provenance_path.read_text(encoding="utf-8"),
    object_pairs_hook=unique_json_object,
)
if (
    not isinstance(provenance, dict)
    or set(provenance) != {
        "schema",
        "historical_environment_identity_claimed",
        "start",
        "end",
    }
    or provenance.get("schema")
    != "epipe-fresh-current-provenance-envelope-v1"
    or provenance.get("historical_environment_identity_claimed") is not False
    or provenance.get("start") != provenance.get("end")
):
    raise SystemExit("scalar ePipe fresh-current provenance envelope changed")
current = provenance["start"]
expected_current_keys = {
    "schema",
    "benchmark_cpu",
    "command_schema",
    "environment_sha256",
    "performance_source_closure_sha256",
    "kernel",
    "os_release",
    "microcodes",
    "topology",
    "governors",
    "mem_total",
    "numa",
    "cgroup",
    "libc",
    "systemd_user_manager",
    "helpers",
    "tools",
    "executables",
}
if (
    not isinstance(current, dict)
    or set(current) != expected_current_keys
    or current.get("schema") != "epipe-fresh-current-provenance-v1"
    or current.get("benchmark_cpu") != cpu
    or current.get("kernel") != platform.uname()._asdict()
    or current.get("command_schema")
    != "producer=produce(input,region,geometry);consumer=one-source-exact-one-feature-main(module,region,geometry,oracle)"
    or current.get("environment_sha256")
    != hashlib.sha256(
        b"\0".join(
            key + b"=" + value
            for key, value in sorted(os.environb.items())
        )
    ).hexdigest()
):
    raise SystemExit("scalar ePipe current execution provenance changed")
if current.get("helpers") != expected_helpers:
    raise SystemExit("scalar ePipe helper provenance changed")
if current.get("tools") != expected_tools:
    raise SystemExit("scalar ePipe tool provenance changed")
closure = current.get("performance_source_closure_sha256")
if not isinstance(closure, dict) or not closure:
    raise SystemExit("scalar ePipe performance source closure is empty")
if closure != expected_performance_source_closure(repository):
    raise SystemExit("scalar ePipe performance source closure is incomplete")
required_sources = {
    repository / ".cargo/config.toml",
    repository / "Cargo.lock",
    repository / "Cargo.toml",
    repository / "rust-toolchain.toml",
    repository / "hack/polyasm/epipe_exact_campaign.py",
    repository / "hack/polyasm/validate.sh",
    repository / "hack/polyasm/epipe-perf-runner/Cargo.toml",
    repository / "hack/polyasm/epipe-perf-runner/src/main.rs",
    repository / "contrib/demo-cxl-guest-runner/src/main.rs",
    repository / "contrib/demo-cxl-guest-runner/src/epipe_cxl.rs",
    repository / "contrib/demo-epipe-guest/src/lib.rs",
    repository / "contrib/polyasm-runtime/src/portable/work.rs",
    repository / "contrib/polyasm-runtime/src/portable/work/demand.rs",
    repository / "contrib/polyasm-runtime/src/portable/work/engine.rs",
    repository / "contrib/polyasm-runtime/src/portable/work/evidence.rs",
    repository / "contrib/polyasm-runtime/src/portable/work/lifecycle.rs",
    repository / "crates/dynstat/src/lib.rs",
    repository / "crates/wasm-direct-core/src/dylib/wasmtime/mod.rs",
    repository / "3rd/wasmtime/cranelift/codegen/src/isa/pulley_shared/lower.isle",
    repository / "3rd/wasmtime/crates/wasmtime/src/runtime/vm/helpers.c",
}
if not {str(path.resolve(strict=True)) for path in required_sources} <= set(closure):
    raise SystemExit("scalar ePipe performance source closure is incomplete")
for name, digest in closure.items():
    path = Path(name).resolve(strict=True)
    if repository.resolve(strict=True) not in path.parents or sha256_file(path) != digest:
        raise SystemExit(f"scalar ePipe performance source changed: {path}")
executables = current.get("executables", {})
expected_executables = {
    str(runner.resolve(strict=True))
    for runner in (producer_runner, wasmtime_runner, polyasm_runner)
}
if set(executables) != expected_executables:
    raise SystemExit("scalar ePipe producer/runner inventory changed")
for runner in (producer_runner, wasmtime_runner, polyasm_runner):
    if runner.is_symlink() or not runner.is_file():
        raise SystemExit(f"scalar ePipe runner is not a regular file: {runner}")
    path = str(runner.resolve(strict=True))
    identity = executables.get(path, {})
    if not isinstance(identity, dict) or set(identity) != {"sha256", "libraries"}:
        raise SystemExit(f"scalar ePipe executable schema changed: {runner}")
    if identity.get("sha256") != sha256_file(runner):
        raise SystemExit(f"scalar ePipe executable provenance changed: {runner}")
    if identity.get("libraries") != linked_libraries(runner):
        raise SystemExit(f"scalar ePipe library-map provenance changed: {runner}")
expected_fields = (
    "pattern",
    "campaign",
    "pair_id",
    "position",
    "engine",
    "phase",
    "trial",
    "warmups",
    "samples",
    "payload_bytes",
    "payload_sha256",
    "fold",
    "fold_value",
    "region_bytes",
    "chunk_bytes",
    "ring_capacity",
    "pool_min_chunks",
    "timeout_ms",
    "capability",
    "runner_sha256",
    "guest_sha256",
    "execution_artifact_sha256",
    "benchmark_cpu",
    "timing_authority",
    "timer_clock",
    "timing_boundary",
    "timed_body",
    "start_ns",
    "stop_ns",
    "elapsed_ns",
    "pair_delta_ns",
    "pair_ratio_numerator",
    "pair_ratio_denominator",
    "median_ns",
    "paired_delta_median_ns",
    "median_ratio_numerator",
    "median_ratio_denominator",
)
if (
    not rows
    or report_fields != expected_fields
    or any(tuple(row) != expected_fields for row in rows)
    or len(rows) != 88
):
    raise SystemExit("scalar ePipe report schema or exact row count changed")


def canonical_u64(row, field):
    value = row[field]
    if (
        not value.isdecimal()
        or str(int(value)) != value
        or not 0 < int(value) < 1 << 64
    ):
        raise SystemExit(
            f"scalar ePipe {field} is not a canonical nonzero u64: {value!r}"
        )
    return int(value)


patterns = {
    "affine": affine_payload(),
    "splitmix": splitmix_payload(),
}
orders = {
    "wasmtime-first": ("wasmtime", "polyasm"),
    "polyasm-first": ("polyasm", "wasmtime"),
}
identities = {
    "wasmtime": (
        sha256_file(wasmtime_runner),
        sha256_file(wasm),
        sha256_file(wasmtime_aot),
    ),
    "polyasm": (
        sha256_file(polyasm_runner),
        sha256_file(polyasm_module),
        sha256_file(polyasm_module),
    ),
}
for label, path in (
    ("Wasm guest", wasm),
    ("Wasmtime AOT", wasmtime_aot),
    ("PolyASM module", polyasm_module),
):
    try:
        require_scalar_single_link(path, f"scalar ePipe {label}")
    except exact_campaign.CampaignError as error:
        raise SystemExit(str(error)) from error
indexed = {}
for row in rows:
    key = (
        row["pattern"],
        row["campaign"],
        canonical_u64(row, "position"),
        row["phase"],
        canonical_u64(row, "trial"),
    )
    if key in indexed:
        raise SystemExit(f"duplicate scalar ePipe evidence row: {key!r}")
    indexed[key] = row
expected_keys = {
    (pattern, campaign, position, phase, trial)
    for pattern in patterns
    for campaign in orders
    for position in (1, 2)
    for phase, count in (("warmup", 2), ("measured", 9))
    for trial in range(1, count + 1)
}
if set(indexed) != expected_keys:
    raise SystemExit("scalar ePipe payload/order evidence inventory changed")
expected_order = [
    (pattern, campaign, position, phase, trial)
    for pattern in patterns
    for campaign in orders
    for phase, count in (("warmup", 2), ("measured", 9))
    for trial in range(1, count + 1)
    for position in (1, 2)
]
observed_order = [
    (
        row["pattern"],
        row["campaign"],
        canonical_u64(row, "position"),
        row["phase"],
        canonical_u64(row, "trial"),
    )
    for row in rows
]
if observed_order != expected_order:
    raise SystemExit("scalar ePipe warmup/sample/engine order changed")
try:
    pair_metrics = validate_scalar_pairs(rows, cpu)
except exact_campaign.CampaignError as error:
    raise SystemExit(str(error)) from error


def reject_pair_mutation(label, mutate):
    changed = [dict(row) for row in rows]
    mutate(changed)
    try:
        validate_scalar_pairs(changed, cpu)
    except exact_campaign.CampaignError:
        return
    raise SystemExit(f"scalar ePipe pair authority accepted {label}")


reject_pair_mutation("a duplicate row", lambda changed: changed.append(dict(changed[0])))
reject_pair_mutation(
    "a reused pair identity",
    lambda changed: changed[2].__setitem__("pair_id", changed[0]["pair_id"]),
)
reject_pair_mutation(
    "a mismatched CPU", lambda changed: changed[0].__setitem__("benchmark_cpu", str(cpu + 1))
)
reject_pair_mutation(
    "an overlapping interval",
    lambda changed: changed[1].update(
        start_ns=changed[0]["start_ns"],
        stop_ns=changed[0]["stop_ns"],
        elapsed_ns=changed[0]["elapsed_ns"],
    ),
)
first_measured = next(index for index, row in enumerate(rows) if row["phase"] == "measured")
reject_pair_mutation(
    "a raw ratio bit flip",
    lambda changed: changed[first_measured].__setitem__(
        "pair_ratio_numerator", str(int(changed[first_measured]["pair_ratio_numerator"]) + 1)
    ),
)
measurements = {}
claimed_medians = {}
claimed_delta_medians = {}
claimed_median_ratios = {}
intervals = []
for (pattern, campaign, position, phase, trial), row in indexed.items():
    payload = patterns[pattern]
    engine = orders[campaign][position - 1]
    stable = {
        "engine": engine,
        "warmups": "2",
        "samples": "9",
        "payload_bytes": "4096",
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "fold": "fnv",
        "fold_value": str(fold_payload(payload)),
        "region_bytes": "1048576",
        "chunk_bytes": "512",
        "ring_capacity": "8",
        "pool_min_chunks": "8",
        "timeout_ms": "10000",
        "capability": "23",
        "runner_sha256": identities[engine][0],
        "guest_sha256": identities[engine][1],
        "execution_artifact_sha256": identities[engine][2],
        "timing_authority": "dynstat",
        "timing_boundary": "prepared-before-consumer-invoke-through-declared-consumer-completion",
    }
    for field, expected in stable.items():
        if row[field] != expected:
            raise SystemExit(
                f"scalar ePipe {pattern}/{campaign}/{position} changed "
                f"{field}: {row[field]!r} != {expected!r}"
            )
    start_ns = canonical_u64(row, "start_ns")
    stop_ns = canonical_u64(row, "stop_ns")
    elapsed_ns = canonical_u64(row, "elapsed_ns")
    if start_ns < 0 or stop_ns <= start_ns or stop_ns - start_ns != elapsed_ns:
        raise SystemExit("scalar ePipe dynstat arithmetic changed")
    intervals.append((start_ns, stop_ns))
    key = pattern, campaign, engine
    if phase == "warmup":
        if row["median_ns"]:
            raise SystemExit("scalar ePipe warmup row carries a median")
    else:
        measurements.setdefault(key, []).append(elapsed_ns)
        claimed_medians.setdefault(key, set()).add(
            canonical_u64(row, "median_ns")
        )
        cell = pattern, campaign
        claimed_delta_medians.setdefault(cell, set()).add(
            canonical_u64(row, "paired_delta_median_ns")
        )
        claimed_median_ratios.setdefault(cell, set()).add((
            canonical_u64(row, "median_ratio_numerator"),
            canonical_u64(row, "median_ratio_denominator"),
        ))
if len(set(intervals)) != len(intervals) or any(
    left[1] > right[0] for left, right in zip(intervals, intervals[1:])
):
    raise SystemExit("scalar ePipe raw timing intervals repeat or overlap")
medians = {}
for key, values in measurements.items():
    if len(values) != 9:
        raise SystemExit(f"scalar ePipe measured cardinality changed: {key!r}")
    median = sorted(values)[len(values) // 2]
    if claimed_medians.get(key) != {median}:
        raise SystemExit(f"scalar ePipe claimed median differs from raw rows: {key!r}")
    medians[key] = median
for pattern in patterns:
    for campaign in orders:
        polyasm = medians[(pattern, campaign, "polyasm")]
        wasmtime = medians[(pattern, campaign, "wasmtime")]
        delta_median = sorted(
            pair_metrics[(pattern, campaign, "measured", trial)][0]
            for trial in range(1, 10)
        )[4]
        if (
            claimed_delta_medians.get((pattern, campaign)) != {delta_median}
            or claimed_median_ratios.get((pattern, campaign))
            != {(polyasm, wasmtime)}
        ):
            raise SystemExit(
                f"scalar ePipe {pattern}/{campaign} paired summary is not raw-derived"
            )
        if polyasm >= wasmtime or delta_median <= 0:
            raise SystemExit(
                f"scalar ePipe {pattern}/{campaign} is not strictly faster"
            )
print("scalar ePipe exact evidence replay passed")
PY
remove_validation_directory "${EPIPE_GUEST_TARGET}"

###########################################################
#   Unchanged log-filter guest: Wasmtime/PolyASM parity    #
###########################################################

LOG_FILTER_PACKAGE='wasm-direct-scenario-log-filter-pipe'
LOG_FILTER_TARGET="${TEMPORARY_DIRECTORY}/log-filter-target"
LOG_FILTER_WASM_TARGET="${LOG_FILTER_TARGET}"
LOG_FILTER_POLYASM_TARGET="${LOG_FILTER_TARGET}"
LOG_FILTER_WASMTIME_HOST_TARGET="${LOG_FILTER_TARGET}/wasmtime-host"
LOG_FILTER_POLYASM_HOST_TARGET="${LOG_FILTER_TARGET}/polyasm-host"

build_fixed_wasm_package \
    'unchanged log-filter/ePipe' \
    "${LOG_FILTER_WASM_TARGET}" \
    release \
    wasm_direct_scenario_log_filter_pipe.wasm \
    --locked \
    --release \
    --package "${LOG_FILTER_PACKAGE}"
cargo +polyasm-stage1 build --locked --release \
    --package "${LOG_FILTER_PACKAGE}" \
    --target polyasm-unknown-unknown \
    --target-dir "${LOG_FILTER_POLYASM_TARGET}"
cargo build --locked --release \
    --package wasm-direct-scenario-log-filter-local \
    --bin wasm-direct-scenario-log-filter-local \
    --no-default-features \
    --features wasmtime \
    --target-dir "${LOG_FILTER_WASMTIME_HOST_TARGET}"
cargo build --locked --release \
    --package wasm-direct-scenario-log-filter-local \
    --bin wasm-direct-scenario-log-filter-local \
    --no-default-features \
    --features polyasm \
    --target-dir "${LOG_FILTER_POLYASM_HOST_TARGET}"

LOG_FILTER_WASM_MODULE="${LOG_FILTER_WASM_TARGET}/wasm32-unknown-unknown/release/wasm_direct_scenario_log_filter_pipe.wasm"
LOG_FILTER_POLYASM_MODULE="${LOG_FILTER_POLYASM_TARGET}/polyasm-unknown-unknown/release/wasm_direct_scenario_log_filter_pipe.poly"
LOG_FILTER_WASMTIME_RUNNER="${LOG_FILTER_WASMTIME_HOST_TARGET}/release/wasm-direct-scenario-log-filter-local"
LOG_FILTER_POLYASM_RUNNER="${LOG_FILTER_POLYASM_HOST_TARGET}/release/wasm-direct-scenario-log-filter-local"
for REQUIRED_ARTIFACT in \
    "${LOG_FILTER_WASM_MODULE}" \
    "${LOG_FILTER_POLYASM_MODULE}" \
    "${LOG_FILTER_WASMTIME_RUNNER}" \
    "${LOG_FILTER_POLYASM_RUNNER}"
do
    if [ ! -s "${REQUIRED_ARTIFACT}" ]; then
        echo "Error: required log-filter artifact is missing or empty: ${REQUIRED_ARTIFACT}" >&2
        exit 1
    fi
done
audit_wasmtime_comparison_dependencies \
    'the Wasmtime-only log-filter runner' \
    wasm-direct-scenario-log-filter-local \
    "${TEMPORARY_DIRECTORY}/log-filter-wasmtime-dependencies" \
    --no-default-features \
    --features wasmtime
audit_external_runtime_dependencies \
    'the PolyASM-only log-filter runner' \
    tier-one \
    wasm-direct-scenario-log-filter-local \
    "${TEMPORARY_DIRECTORY}/log-filter-polyasm-dependencies" \
    --no-default-features \
    --features polyasm
audit_engine_binary_dependencies \
    'the Wasmtime-only log-filter runner' \
    wasmtime \
    "${LOG_FILTER_WASMTIME_RUNNER}" \
    "${TEMPORARY_DIRECTORY}/log-filter-wasmtime.ldd"
audit_engine_binary_dependencies \
    'the PolyASM-only log-filter runner' \
    polyasm \
    "${LOG_FILTER_POLYASM_RUNNER}" \
    "${TEMPORARY_DIRECTORY}/log-filter-polyasm.ldd"
if "${LOG_FILTER_WASMTIME_RUNNER}" --kind polyasm ERROR \
    >"${TEMPORARY_DIRECTORY}/log-filter-wasmtime-opposite.stdout" \
    2>"${TEMPORARY_DIRECTORY}/log-filter-wasmtime-opposite.stderr"; then
    echo 'Error: the Wasmtime-only log-filter runner accepted PolyASM.' >&2
    exit 1
fi
require_text \
    "${TEMPORARY_DIRECTORY}/log-filter-wasmtime-opposite.stderr" \
    'invalid kind for the wasmtime-only binary' \
    'the Wasmtime-only log-filter runner did not reject PolyASM at argument parsing'
if "${LOG_FILTER_POLYASM_RUNNER}" --kind wasm ERROR \
    >"${TEMPORARY_DIRECTORY}/log-filter-polyasm-opposite.stdout" \
    2>"${TEMPORARY_DIRECTORY}/log-filter-polyasm-opposite.stderr"; then
    echo 'Error: the PolyASM-only log-filter runner accepted Wasmtime.' >&2
    exit 1
fi
require_text \
    "${TEMPORARY_DIRECTORY}/log-filter-polyasm-opposite.stderr" \
    'invalid kind for the polyasm-only binary' \
    'the PolyASM-only log-filter runner did not reject Wasmtime at argument parsing'
wasm-tools validate "${LOG_FILTER_WASM_MODULE}"
require_fixed_wasm_memory \
    "${LOG_FILTER_WASM_MODULE}" \
    'unchanged log-filter/ePipe Wasm module'
"${POLYTIME}" validate "${LOG_FILTER_POLYASM_MODULE}"
audit_work_module_plan \
    'unchanged log-filter/ePipe' \
    "${LOG_FILTER_POLYASM_MODULE}" \
    'log-filter.actual'

LOG_FILTER_REGISTERED_INPUT='/opt/datasets/Thunderbird.log'
LOG_FILTER_INPUT="${TEMPORARY_DIRECTORY}/Thunderbird.first-1GiB.log"
python3 - "${LOG_FILTER_REGISTERED_INPUT}" "${LOG_FILTER_INPUT}" <<'PY'
from pathlib import Path
import sys

source = Path(sys.argv[1])
destination = Path(sys.argv[2])
size = 1 << 30
if source != Path("/opt/datasets/Thunderbird.log"):
    raise SystemExit("ePipe input is not the registered Thunderbird path")
if not source.is_file() or source.is_symlink() or source.stat().st_size < size:
    raise SystemExit("registered Thunderbird input is missing or shorter than 1 GiB")
with source.open("rb") as input_stream, destination.open("xb") as output_stream:
    remaining = size
    while remaining:
        chunk = input_stream.read(min(8 << 20, remaining))
        if not chunk:
            raise SystemExit("registered Thunderbird input ended before 1 GiB")
        output_stream.write(chunk)
        remaining -= len(chunk)
if destination.stat().st_size != size:
    raise SystemExit("ePipe input is not exactly the first 1 GiB of Thunderbird")
PY

LOG_FILTER_CHUNK_ARGUMENTS=(
    --chunk-size 512
    --chunk-size 1024
    --chunk-size 2048
    --chunk-size 4096
    --chunk-size 8192
    --chunk-size 16384
    --chunk-size 32768
    --chunk-size 65536
    --chunk-size 131072
    --chunk-size 262144
    --chunk-size 524288
    --chunk-size 1048576
)

function validate_log_filter_export() {
    local LABEL="$1"
    local SHA256="$2"
    local PATTERN='ERROR'
    local MODE_ARGUMENTS=()
    local NATIVE_OUTPUT="${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.native.output"
    local WASMTIME_OUTPUT="${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.wasmtime.output"
    local POLYASM_OUTPUT="${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.polyasm.output"
    local POLYASM_SMOKE_REPORT="${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.polyasm.smoke.tsv"
    local POLYASM_EXECVE_TRACE="${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.polyasm.execve"
    local EXECUTION_EVIDENCE="${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.execution"
    : >"${EXECUTION_EVIDENCE}"

    if [ "${SHA256}" = true ]; then
        MODE_ARGUMENTS+=(--sha256)
    fi

    "${LOG_FILTER_WASMTIME_RUNNER}" \
        --kind native \
        --chunk-size 1048576 \
        --cpu "${BENCHMARK_CPU}" \
        --edma-kind io-uring \
        --io-uring-capacity 1024 \
        "${MODE_ARGUMENTS[@]}" \
        "${PATTERN}" \
        <"${LOG_FILTER_INPUT}" \
        >"${NATIVE_OUTPUT}"
    "${LOG_FILTER_WASMTIME_RUNNER}" \
        --kind wasm \
        --module "${LOG_FILTER_WASM_MODULE}" \
        --chunk-size 1048576 \
        --cpu "${BENCHMARK_CPU}" \
        --edma-kind io-uring \
        --io-uring-capacity 1024 \
        "${MODE_ARGUMENTS[@]}" \
        "${PATTERN}" \
        <"${LOG_FILTER_INPUT}" \
        >"${WASMTIME_OUTPUT}"
    strace -f --kill-on-exit -e trace=execve \
        -o "${POLYASM_EXECVE_TRACE}" \
        "${LOG_FILTER_POLYASM_RUNNER}" \
        --kind polyasm \
        --module "${LOG_FILTER_POLYASM_MODULE}" \
        --input "${LOG_FILTER_INPUT}" \
        --chunk-size 1048576 \
        --cpu "${BENCHMARK_CPU}" \
        --edma-kind io-uring \
        --io-uring-capacity 1024 \
        --warmup 0 \
        --samples 1 \
        --report "${POLYASM_SMOKE_REPORT}" \
        "${MODE_ARGUMENTS[@]}" \
        "${PATTERN}" \
        >"${POLYASM_OUTPUT}" \
        2>>"${EXECUTION_EVIDENCE}"
    cmp "${NATIVE_OUTPUT}" "${WASMTIME_OUTPUT}"
    cmp "${NATIVE_OUTPUT}" "${POLYASM_OUTPUT}"
    python3 - \
        "${POLYASM_SMOKE_REPORT}" \
        "${NATIVE_OUTPUT}" \
        "${SHA256}" <<'PY'
from pathlib import Path
import csv
import sys


with Path(sys.argv[1]).open(newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
if len(rows) != 1:
    raise SystemExit(f"PolyASM log-filter smoke row count changed: {len(rows)}")
row = rows[0]
native = Path(sys.argv[2])
if row.get("engine") != "polyasm" or row.get("sha256") != sys.argv[3]:
    raise SystemExit(f"PolyASM log-filter smoke identity changed: {row!r}")
if int(row.get("output_bytes", "-1")) != native.stat().st_size:
    raise SystemExit("PolyASM log-filter smoke output size differs from native")
if row.get("warmup") != "0" or row.get("samples") != "1":
    raise SystemExit("PolyASM log-filter smoke sample envelope changed")
PY
    audit_polyasm_execve_trace \
        "unchanged ePipe ${LABEL}" \
        "${POLYASM_EXECVE_TRACE}" \
        "${LOG_FILTER_POLYASM_RUNNER}" \
        polyasm

    function run_log_filter_engine() {
        local CAMPAIGN="$1"
        local ENGINE="$2"
        local MODULE="$3"
        local REPORT="${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.${CAMPAIGN}.${ENGINE}.tsv"
        local RUNNER

        case "${ENGINE}" in
            wasm) RUNNER="${LOG_FILTER_WASMTIME_RUNNER}" ;;
            polyasm) RUNNER="${LOG_FILTER_POLYASM_RUNNER}" ;;
            *)
                echo "Error: unknown log-filter comparison engine: ${ENGINE}" >&2
                exit 1
                ;;
        esac

        "${RUNNER}" \
            --kind "${ENGINE}" \
            --module "${MODULE}" \
            --input "${LOG_FILTER_INPUT}" \
            "${LOG_FILTER_CHUNK_ARGUMENTS[@]}" \
            --cpu "${BENCHMARK_CPU}" \
            --edma-kind io-uring \
            --io-uring-capacity 1024 \
            --warmup 5 \
            --samples 300 \
            --report "${REPORT}" \
            "${MODE_ARGUMENTS[@]}" \
            "${PATTERN}" \
            2>>"${EXECUTION_EVIDENCE}"
    }

    # Each campaign contains a complete 300-sample paper sweep. The second
    # campaign reverses which engine runs first, so page-cache or host drift
    # cannot systematically favor PolyASM.
    run_log_filter_engine forward wasm "${LOG_FILTER_WASM_MODULE}"
    run_log_filter_engine forward polyasm "${LOG_FILTER_POLYASM_MODULE}"
    run_log_filter_engine reverse polyasm "${LOG_FILTER_POLYASM_MODULE}"
    run_log_filter_engine reverse wasm "${LOG_FILTER_WASM_MODULE}"

    python3 - \
        "${LABEL}" \
        "${SHA256}" \
        "${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.forward.wasm.tsv" \
        "${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.forward.polyasm.tsv" \
        "${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.reverse.wasm.tsv" \
        "${TEMPORARY_DIRECTORY}/log-filter.${LABEL}.reverse.polyasm.tsv" <<'PY'
import csv
from pathlib import Path
import sys


def load(path):
    with Path(path).open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    if len(rows) != 12:
        raise SystemExit(f"expected twelve ePipe rows in {path}, got {len(rows)}")
    try:
        indexed = {int(row["chunk_bytes"]): row for row in rows}
    except (KeyError, ValueError) as error:
        raise SystemExit(f"invalid ePipe chunk inventory in {path}: {error}")
    if len(indexed) != len(rows):
        raise SystemExit(f"duplicate ePipe chunk row in {path}")
    return indexed


label = sys.argv[1]
expected_sha256 = sys.argv[2]
expected_chunks = tuple(1 << power for power in range(9, 21))
campaigns = {
    "forward": (load(sys.argv[3]), load(sys.argv[4])),
    "reverse": (load(sys.argv[5]), load(sys.argv[6])),
}
stable_fields = (
    "sha256",
    "input_bytes",
    "chunk_bytes",
    "warmup",
    "samples",
    "output_bytes",
    "oracle",
)
for campaign, (wasmtime_rows, polyasm_rows) in campaigns.items():
    if tuple(sorted(wasmtime_rows)) != expected_chunks:
        raise SystemExit(f"ePipe {campaign} Wasmtime chunk sweep changed")
    if tuple(sorted(polyasm_rows)) != expected_chunks:
        raise SystemExit(f"ePipe {campaign} PolyASM chunk sweep changed")
    for chunk in expected_chunks:
        wasmtime = wasmtime_rows[chunk]
        polyasm = polyasm_rows[chunk]
        if wasmtime["engine"] != "wasmtime":
            raise SystemExit("Wasmtime report has the wrong engine label")
        if polyasm["engine"] != "polyasm":
            raise SystemExit("PolyASM report has the wrong engine label")
        for field in stable_fields:
            if wasmtime[field] != polyasm[field]:
                raise SystemExit(
                    f"ePipe {label} {campaign} {chunk} differs in {field}"
                )
        if wasmtime["sha256"] != expected_sha256:
            raise SystemExit(f"ePipe {label} report has the wrong export mode")
        if wasmtime["input_bytes"] != str(1 << 30):
            raise SystemExit(f"ePipe {label} did not process exactly one GiB")
        if wasmtime["warmup"] != "5" or wasmtime["samples"] != "300":
            raise SystemExit(f"ePipe {label} used the wrong sample envelope")
        if not wasmtime["oracle"]:
            raise SystemExit(f"ePipe {label} has an empty native oracle")
        if expected_sha256 == "true" and wasmtime["oracle"] != (
            "af38ebccf2690020cec80098cd794f98865ed872dda9377117"
            "ffa254e5eb2d58"
        ):
            raise SystemExit("ePipe Thunderbird SHA-256 oracle changed")
        wasmtime_median = int(wasmtime["median_ns"])
        polyasm_median = int(polyasm["median_ns"])
        if polyasm_median >= wasmtime_median:
            raise SystemExit(
                f"PolyASM ePipe {label} {campaign} {chunk}-byte median must "
                f"be strictly faster: PolyASM={polyasm_median}ns "
                f"Wasmtime={wasmtime_median}ns"
            )
print(f"ePipe {label} parity passed: 12 chunks x 2 reversed campaigns")
PY
    require_work_execution_evidence \
        "unchanged ePipe ${LABEL}" \
        "${EXECUTION_EVIDENCE}" \
        7321 \
        log-filter \
        1 \
        wasm_direct_scenario_log_filter_pipe.poly \
        "$(dirname -- "${LOG_FILTER_POLYASM_MODULE}")" \
        "bytes-file:${NATIVE_OUTPUT}"
    require_workload_placement_evidence \
        "unchanged ePipe ${LABEL}" \
        "${EXECUTION_EVIDENCE}" \
        log-filter \
        7321 \
        "$(( $(stat -c %s -- "${LOG_FILTER_INPUT}") + ${#PATTERN} ))" \
        "$(stat -c %s -- "${NATIVE_OUTPUT}")"
}

validate_log_filter_export filter false
validate_log_filter_export sha256 true
remove_validation_directory "${LOG_FILTER_TARGET}"
rm -f -- "${LOG_FILTER_INPUT}"

###########################################################
#   Unchanged SF100 Q6 guest: Wasmtime/PolyASM parity     #
###########################################################

Q6_MANIFEST='contrib/indis26-lakehouse-q6/Cargo.toml'
Q6_PACKAGE='indis26-lakehouse-q6-guest'
Q6_EXPECTED_RESULT='123304268884637'
Q6_TARGET_DIRECTORY="${TEMPORARY_DIRECTORY}/q6-target"

# Generate the exact registered SF100 input, never the small fixture crate.
# The registered base image and tpchgen-cli version live in the scenario's
# unchanged Containerfile, while its entrypoint preserves all registered
# generation flags (50 parts, Snappy, and 128-MiB row groups).
Q6_GENERATOR_CONTEXT="${TEMPORARY_DIRECTORY}/q6-generator-context"
mkdir -p \
    "${Q6_GENERATOR_CONTEXT}/hack/indis26-lakehouse-q6/deployment"
cp contrib/indis26-lakehouse-q6/Containerfile.tpchgen \
    "${Q6_GENERATOR_CONTEXT}/Containerfile"
cp hack/indis26-lakehouse-q6/deployment/generate-lineitem.sh \
    "${Q6_GENERATOR_CONTEXT}/hack/indis26-lakehouse-q6/deployment/generate-lineitem.sh"
Q6_GENERATOR_IMAGE="$(podman build --quiet \
    --file "${Q6_GENERATOR_CONTEXT}/Containerfile" \
    "${Q6_GENERATOR_CONTEXT}")"
if [ -z "${Q6_GENERATOR_IMAGE}" ] || \
    ! podman image exists "${Q6_GENERATOR_IMAGE}"; then
    echo 'Error: failed to build the registered Q6 data generator.' >&2
    exit 1
fi

Q6_DATA_PARENT=''
for Q6_DATA_CANDIDATE in /dev/shm /tmp; do
    if [ ! -d "${Q6_DATA_CANDIDATE}" ] || \
        [ ! -w "${Q6_DATA_CANDIDATE}" ]; then
        continue
    fi
    Q6_AVAILABLE_BYTES="$(python3 - "${Q6_DATA_CANDIDATE}" <<'PY'
import os
import sys

status = os.statvfs(sys.argv[1])
print(status.f_bavail * status.f_frsize)
PY
)"
    if [ "${Q6_AVAILABLE_BYTES}" -ge 26000000000 ]; then
        Q6_DATA_PARENT="${Q6_DATA_CANDIDATE}"
        break
    fi
done
if [ -z "${Q6_DATA_PARENT}" ]; then
    echo 'Error: exact SF100 Q6 validation requires 26 GB of temporary space.' >&2
    exit 1
fi

Q6_DATA_DIRECTORY="$(mktemp -d \
    "${Q6_DATA_PARENT}/polyasm-q6.XXXXXXXXXX")"
mkdir -p \
    "${Q6_DATA_DIRECTORY}/control" \
    "${Q6_DATA_DIRECTORY}/indis26/data/lineitem"
chmod 0777 \
    "${Q6_DATA_DIRECTORY}" \
    "${Q6_DATA_DIRECTORY}/control" \
    "${Q6_DATA_DIRECTORY}/indis26" \
    "${Q6_DATA_DIRECTORY}/indis26/data" \
    "${Q6_DATA_DIRECTORY}/indis26/data/lineitem"
podman run --rm \
    --network none \
    --env NODE_NAME=2faafb35-ff5c-03d8-1000-cb99fc9dfac0 \
    --userns=keep-id:uid=10001,gid=10001 \
    --volume "${Q6_DATA_DIRECTORY}:/data:rw,Z" \
    "${Q6_GENERATOR_IMAGE}"

if [ ! -f "${Q6_DATA_DIRECTORY}/control/LINEITEM_GENERATED" ] || \
    [ "$(<"${Q6_DATA_DIRECTORY}/control/lineitem-file-count")" != 50 ]; then
    echo 'Error: the registered Q6 generator did not finish exactly 50 files.' >&2
    exit 1
fi

Q6_LINEITEM_DIRECTORY="${Q6_DATA_DIRECTORY}/indis26/data/lineitem"
mapfile -d '' -t Q6_DISCOVERED_FILES < <(find \
    "${Q6_LINEITEM_DIRECTORY}" \
    -maxdepth 1 -type f -name '*.parquet' -print0)
if [ "${#Q6_DISCOVERED_FILES[@]}" -ne 50 ]; then
    echo "Error: expected 50 actual Q6 Parquet files, found ${#Q6_DISCOVERED_FILES[@]}." >&2
    exit 1
fi

Q6_PATHS=''
for ((Q6_PART = 1; Q6_PART <= 50; Q6_PART++)); do
    Q6_FILE="${Q6_LINEITEM_DIRECTORY}/lineitem.${Q6_PART}.parquet"
    if [ ! -s "${Q6_FILE}" ] || [ -L "${Q6_FILE}" ] || \
        [ ! -O "${Q6_FILE}" ]; then
        echo "Error: actual Q6 input is missing or invalid: ${Q6_FILE}" >&2
        exit 1
    fi
    if [ -z "${Q6_PATHS}" ]; then
        Q6_PATHS="${Q6_FILE}"
    else
        Q6_PATHS+=$'\n'"${Q6_FILE}"
    fi
done

build_fixed_wasm_package \
    'unchanged SF100 Q6' \
    "${Q6_TARGET_DIRECTORY}" \
    release \
    indis26_lakehouse_q6_guest.wasm \
    --locked \
    --release \
    --manifest-path "${Q6_MANIFEST}" \
    --package "${Q6_PACKAGE}"
cargo +polyasm-stage1 build --locked --release \
    --manifest-path "${Q6_MANIFEST}" \
    --package "${Q6_PACKAGE}" \
    --target polyasm-unknown-unknown \
    --target-dir "${Q6_TARGET_DIRECTORY}"
Q6_WASMTIME_RUNNER_TARGET="${Q6_TARGET_DIRECTORY}/wasmtime-runner"
Q6_POLYASM_RUNNER_TARGET="${Q6_TARGET_DIRECTORY}/polyasm-runner"
cargo build --locked --release \
    --manifest-path "${Q6_MANIFEST}" \
    --package indis26-lakehouse-q6-runner \
    --bin indis26-lakehouse-q6-runner \
    --no-default-features \
    --features wasmtime \
    --target-dir "${Q6_WASMTIME_RUNNER_TARGET}"
cargo build --locked --release \
    --manifest-path "${Q6_MANIFEST}" \
    --package indis26-lakehouse-q6-runner \
    --bin indis26-lakehouse-q6-runner \
    --no-default-features \
    --features polyasm \
    --target-dir "${Q6_POLYASM_RUNNER_TARGET}"

Q6_WASM_MODULE="${Q6_TARGET_DIRECTORY}/wasm32-unknown-unknown/release/indis26_lakehouse_q6_guest.wasm"
Q6_POLYASM_MODULE="${Q6_TARGET_DIRECTORY}/polyasm-unknown-unknown/release/indis26_lakehouse_q6_guest.poly"
Q6_WASMTIME_RUNNER="${Q6_WASMTIME_RUNNER_TARGET}/release/indis26-lakehouse-q6-runner"
Q6_POLYASM_RUNNER="${Q6_POLYASM_RUNNER_TARGET}/release/indis26-lakehouse-q6-runner"
for REQUIRED_ARTIFACT in \
    "${Q6_WASM_MODULE}" \
    "${Q6_POLYASM_MODULE}" \
    "${Q6_WASMTIME_RUNNER}" \
    "${Q6_POLYASM_RUNNER}"
do
    if [ ! -s "${REQUIRED_ARTIFACT}" ]; then
        echo "Error: required Q6 artifact is missing or empty: ${REQUIRED_ARTIFACT}" >&2
        exit 1
    fi
done
audit_wasmtime_comparison_dependencies \
    'the Wasmtime-only Q6 runner' \
    indis26-lakehouse-q6-runner \
    "${TEMPORARY_DIRECTORY}/q6-wasmtime-runner-dependencies" \
    --manifest-path "${Q6_MANIFEST}" \
    --no-default-features \
    --features wasmtime
audit_external_runtime_dependencies \
    'the PolyASM-only Q6 runner' \
    tier-one \
    indis26-lakehouse-q6-runner \
    "${TEMPORARY_DIRECTORY}/q6-polyasm-runner-dependencies" \
    --manifest-path "${Q6_MANIFEST}" \
    --no-default-features \
    --features polyasm
audit_engine_binary_dependencies \
    'the Wasmtime-only Q6 runner' \
    wasmtime \
    "${Q6_WASMTIME_RUNNER}" \
    "${TEMPORARY_DIRECTORY}/q6-wasmtime-runner.ldd"
audit_engine_binary_dependencies \
    'the PolyASM-only Q6 runner' \
    polyasm \
    "${Q6_POLYASM_RUNNER}" \
    "${TEMPORARY_DIRECTORY}/q6-polyasm-runner.ldd"
if "${Q6_WASMTIME_RUNNER}" \
    --kind polyasm --module invalid --path invalid --depth 1 \
    >"${TEMPORARY_DIRECTORY}/q6-wasmtime-opposite.stdout" \
    2>"${TEMPORARY_DIRECTORY}/q6-wasmtime-opposite.stderr"; then
    echo 'Error: the Wasmtime-only Q6 runner accepted PolyASM.' >&2
    exit 1
fi
require_text \
    "${TEMPORARY_DIRECTORY}/q6-wasmtime-opposite.stderr" \
    'invalid kind for the wasmtime-only binary' \
    'the Wasmtime-only Q6 runner did not reject PolyASM at argument parsing'
if "${Q6_POLYASM_RUNNER}" \
    --kind wasmtime --module invalid --path invalid --depth 1 \
    >"${TEMPORARY_DIRECTORY}/q6-polyasm-opposite.stdout" \
    2>"${TEMPORARY_DIRECTORY}/q6-polyasm-opposite.stderr"; then
    echo 'Error: the PolyASM-only Q6 runner accepted Wasmtime.' >&2
    exit 1
fi
require_text \
    "${TEMPORARY_DIRECTORY}/q6-polyasm-opposite.stderr" \
    'invalid kind for the polyasm-only binary' \
    'the PolyASM-only Q6 runner did not reject Wasmtime at argument parsing'
wasm-tools validate "${Q6_WASM_MODULE}"
require_fixed_wasm_memory \
    "${Q6_WASM_MODULE}" \
    'unchanged SF100 Q6 Wasm module'
"${POLYTIME}" validate "${Q6_POLYASM_MODULE}"
audit_work_module_plan \
    'unchanged SF100 Q6' \
    "${Q6_POLYASM_MODULE}" \
    'q6.actual'
Q6_EXECUTION_EVIDENCE="${TEMPORARY_DIRECTORY}/q6.execution"
Q6_VARIANT_POLYASM_EXECVE="${TEMPORARY_DIRECTORY}/q6.variant.polyasm.execve"
: >"${Q6_EXECUTION_EVIDENCE}"

# A second, input-dependent oracle prevents a compiler or runtime from
# replacing the full scan with the registered SF100 scalar. The guest and
# generated Parquet bytes remain unchanged; only the path list is narrowed.
Q6_VARIANT_PATH="${Q6_LINEITEM_DIRECTORY}/lineitem.1.parquet"
Q6_VARIANT_WASMTIME_RESULT="$(taskset -c "${BENCHMARK_CPU}" \
    "${Q6_WASMTIME_RUNNER}" \
    --kind wasmtime \
    --module "${Q6_WASM_MODULE}" \
    --path "${Q6_VARIANT_PATH}" \
    --depth 8 \
    --warmup 0 \
    --samples 1 \
    --edma-kind io-uring \
    --io-uring-capacity 1024 \
    2>>"${Q6_EXECUTION_EVIDENCE}")"
Q6_VARIANT_POLYASM_RESULT="$(taskset -c "${BENCHMARK_CPU}" \
    strace -f --kill-on-exit -e trace=execve \
    -o "${Q6_VARIANT_POLYASM_EXECVE}" \
    "${Q6_POLYASM_RUNNER}" \
    --kind polyasm \
    --module "${Q6_POLYASM_MODULE}" \
    --path "${Q6_VARIANT_PATH}" \
    --depth 8 \
    --warmup 0 \
    --samples 1 \
    --expected-result "${Q6_VARIANT_WASMTIME_RESULT}" \
    --edma-kind io-uring \
    --io-uring-capacity 1024 \
    2>>"${Q6_EXECUTION_EVIDENCE}")"
if ! [[ "${Q6_VARIANT_WASMTIME_RESULT}" =~ ^-?[0-9]+$ ]] || \
    [ "${Q6_VARIANT_WASMTIME_RESULT}" != \
        "${Q6_VARIANT_POLYASM_RESULT}" ] || \
    [ "${Q6_VARIANT_WASMTIME_RESULT}" = "${Q6_EXPECTED_RESULT}" ]; then
    echo 'Error: Q6 one-file input-dependent oracle failed.' >&2
    exit 1
fi
audit_polyasm_execve_trace \
    'unchanged SF100 Q6 scalar' \
    "${Q6_VARIANT_POLYASM_EXECVE}" \
    "${Q6_POLYASM_RUNNER}"

function run_q6_engine() {
    local CAMPAIGN="$1"
    local ENGINE="$2"
    local MODULE="$3"
    local REPORT="${TEMPORARY_DIRECTORY}/q6.${CAMPAIGN}.${ENGINE}.report"
    local RUNNER

    case "${ENGINE}" in
        wasmtime) RUNNER="${Q6_WASMTIME_RUNNER}" ;;
        polyasm) RUNNER="${Q6_POLYASM_RUNNER}" ;;
        *)
            echo "Error: unknown Q6 comparison engine: ${ENGINE}" >&2
            exit 1
            ;;
    esac

    taskset -c "${BENCHMARK_CPU}" \
        "${RUNNER}" \
        --kind "${ENGINE}" \
        --module "${MODULE}" \
        --path "${Q6_PATHS}" \
        --depth 8 \
        --warmup 2 \
        --samples 5 \
        --expected-result "${Q6_EXPECTED_RESULT}" \
        --edma-kind io-uring \
        --io-uring-capacity 1024 \
        >"${REPORT}" \
        2>>"${Q6_EXECUTION_EVIDENCE}"
}

# Repeat the complete paired run with the lead engine reversed. Requiring the
# median gate in both campaigns prevents the second engine's page-cache state
# or one-way host drift from being mistaken for an implementation advantage.
run_q6_engine forward wasmtime "${Q6_WASM_MODULE}"
run_q6_engine forward polyasm "${Q6_POLYASM_MODULE}"
run_q6_engine reverse polyasm "${Q6_POLYASM_MODULE}"
run_q6_engine reverse wasmtime "${Q6_WASM_MODULE}"

python3 - \
    "${TEMPORARY_DIRECTORY}/q6.forward.wasmtime.report" \
    "${TEMPORARY_DIRECTORY}/q6.forward.polyasm.report" \
    "${TEMPORARY_DIRECTORY}/q6.reverse.wasmtime.report" \
    "${TEMPORARY_DIRECTORY}/q6.reverse.polyasm.report" \
    "${Q6_EXPECTED_RESULT}" <<'PY'
from pathlib import Path
import sys


def load(path):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    if len(lines) != 2 or not lines[0].startswith("result="):
        raise SystemExit(f"invalid Q6 benchmark report: {path}")
    fields = lines[1].split()
    if any(field.count("=") != 1 for field in fields):
        raise SystemExit(f"invalid Q6 benchmark field schema in {path}")
    pairs = [field.split("=", 1) for field in fields]
    names = [name for name, _value in pairs]
    if len(names) != len(set(names)):
        raise SystemExit(f"duplicate Q6 benchmark field in {path}")
    try:
        result = int(lines[0].removeprefix("result="))
        metrics = dict(pairs)
        parsed = {field: int(value) for field, value in metrics.items()}
    except (TypeError, ValueError) as error:
        raise SystemExit(f"invalid Q6 benchmark metric in {path}: {error}")
    required = {
        "warmup",
        "samples",
        "min_ns",
        "median_ns",
        "mean_ns",
        "p95_ns",
        "max_ns",
    }
    if metrics.keys() != required:
        raise SystemExit(f"unexpected Q6 benchmark fields in {path}")
    return result, parsed


expected = int(sys.argv[5])
campaigns = {
    "forward": (load(sys.argv[1]), load(sys.argv[2])),
    "reverse": (load(sys.argv[3]), load(sys.argv[4])),
}
for campaign, ((wasmtime_result, wasmtime), (polyasm_result, polyasm)) in (
    campaigns.items()
):
    if wasmtime_result != expected or polyasm_result != expected:
        raise SystemExit(
            f"Q6 {campaign} output differs from the registered SF100 oracle"
        )
    for field in ("warmup", "samples"):
        if wasmtime[field] != polyasm[field]:
            raise SystemExit(f"Q6 {campaign} reports differ in {field}")
    if wasmtime["warmup"] != 2 or wasmtime["samples"] != 5:
        raise SystemExit(f"Q6 {campaign} used the wrong sample envelope")
    if polyasm["median_ns"] > wasmtime["median_ns"]:
        raise SystemExit(
            f"PolyASM Q6 {campaign} median exceeds Wasmtime: "
            f"PolyASM={polyasm['median_ns']}ns "
            f"Wasmtime={wasmtime['median_ns']}ns"
        )
print(f"Q6 parity passed: result={expected}; 2 reversed campaigns")
PY
require_work_execution_evidence \
    'unchanged SF100 Q6' \
    "${Q6_EXECUTION_EVIDENCE}" \
    15 \
    q6 \
    1 \
    indis26_lakehouse_q6_guest.poly \
    "${Q6_POLYASM_MODULE%/*}" \
    "i64-sequence:${Q6_VARIANT_WASMTIME_RESULT},${Q6_EXPECTED_RESULT}"
python3 - \
    "${Q6_EXECUTION_EVIDENCE}" \
    "${Q6_VARIANT_PATH}" \
    "${Q6_PATHS}" <<'PY'
from pathlib import Path
import re
import sys


def workload_input_bytes(paths):
    encoded = paths.encode()
    total = len(encoded)
    lines = encoded.split(b"\n")
    for index, raw in enumerate(lines):
        raw = raw.removesuffix(b"\r")
        if not raw and index == len(lines) - 1:
            continue
        if not raw:
            raise SystemExit("Q6 workload path list contains an empty path")
        path = Path(raw.decode())
        if not path.is_file() or path.is_symlink():
            raise SystemExit(f"Q6 workload path is not a regular file: {path}")
        total += path.stat().st_size
    return total


evidence = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
variant = workload_input_bytes(sys.argv[2])
complete = workload_input_bytes(sys.argv[3])
pattern = re.compile(
    r"^POLYASM_WORK_PLACEMENT workload=q6 queries=1 "
    r"input_bytes_per_query=(\d+) output_bytes_per_query=(\d+) "
    r"epoch=(\d+) fingerprint=(\d+) objective_ns=(\d+)$",
    re.MULTILINE,
)
records = [tuple(map(int, values)) for values in pattern.findall(evidence)]
lines = [
    line
    for line in evidence.splitlines()
    if line.startswith("POLYASM_WORK_PLACEMENT workload=q6 ")
]
if len(records) != 15 or len(lines) != 15:
    raise SystemExit(
        f"Q6 placement evidence count changed: {len(records)}/{len(lines)}"
    )
if [record[0] for record in records] != [variant] + [complete] * 14:
    raise SystemExit(
        "Q6 placement workloads differ from path bytes plus file bytes: "
        f"{[record[0] for record in records]!r}"
    )
for input_bytes, output_bytes, epoch, fingerprint, objective_ns in records:
    if (
        input_bytes <= 0
        or output_bytes != 8
        or epoch <= 0
        or fingerprint <= 0
        or objective_ns <= 0
    ):
        raise SystemExit(
            "Q6 placement evidence is incomplete: "
            f"{(input_bytes, output_bytes, epoch, fingerprint, objective_ns)!r}"
        )
print(
    "Q6 exact workload placement passed: "
    f"variant={variant} complete={complete} invocations={len(records)}"
)
PY

# Reject an engine-open server before building either closed production binary.
Q6_SERVER_REJECTION_TARGET="${Q6_TARGET_DIRECTORY}/server-rejections"
if cargo check --locked \
    --manifest-path "${Q6_MANIFEST}" \
    --package indis26-lakehouse-q6-server \
    --bin indis26-lakehouse-q6-server \
    --no-default-features \
    --target-dir "${Q6_SERVER_REJECTION_TARGET}" \
    >"${TEMPORARY_DIRECTORY}/q6-server-none.stdout" \
    2>"${TEMPORARY_DIRECTORY}/q6-server-none.stderr"; then
    echo 'Error: the Q6 production server compiled without an engine.' >&2
    exit 1
fi
require_text \
    "${TEMPORARY_DIRECTORY}/q6-server-none.stderr" \
    'select exactly one Q6 server execution engine' \
    'the Q6 server none-engine rejection changed'
if cargo check --locked \
    --manifest-path "${Q6_MANIFEST}" \
    --package indis26-lakehouse-q6-server \
    --bin indis26-lakehouse-q6-server \
    --no-default-features \
    --features polyasm,wasmtime \
    --target-dir "${Q6_SERVER_REJECTION_TARGET}" \
    >"${TEMPORARY_DIRECTORY}/q6-server-both.stdout" \
    2>"${TEMPORARY_DIRECTORY}/q6-server-both.stderr"; then
    echo 'Error: the Q6 production server compiled with both engines.' >&2
    exit 1
fi
require_text \
    "${TEMPORARY_DIRECTORY}/q6-server-both.stderr" \
    'select exactly one Q6 server execution engine' \
    'the Q6 server both-engine rejection changed'
remove_validation_directory "${Q6_SERVER_REJECTION_TARGET}"

# Build the production HTTP server itself with only the internal PolyASM
# engine. This is intentionally separate from the scalar comparison runner:
# the deployed `rpc/http` lifecycle, route manifest, LazyHttpHandle transfer,
# and Result Return response must all execute without an external Wasm runtime.
Q6_WASMTIME_SERVER_TARGET="${Q6_TARGET_DIRECTORY}/wasmtime-server"
cargo build --locked --release \
    --manifest-path "${Q6_MANIFEST}" \
    --package indis26-lakehouse-q6-server \
    --no-default-features \
    --features wasmtime \
    --target-dir "${Q6_WASMTIME_SERVER_TARGET}"
Q6_WASMTIME_SERVER="${Q6_WASMTIME_SERVER_TARGET}/release/indis26-lakehouse-q6-server"
if [ ! -x "${Q6_WASMTIME_SERVER}" ]; then
    echo 'Error: the default Wasmtime Q6 production server is missing.' >&2
    exit 1
fi
Q6_WASMTIME_SERVER_HELP="$("${Q6_WASMTIME_SERVER}" --help)"
if ! rg -q -- '--kind' <<<"${Q6_WASMTIME_SERVER_HELP}" || \
    ! rg -q -- 'default: wasmtime' <<<"${Q6_WASMTIME_SERVER_HELP}"; then
    echo 'Error: the default Wasmtime Q6 production server CLI changed.' >&2
    exit 1
fi
Q6_PRODUCTION_SERVER_TARGET="${Q6_TARGET_DIRECTORY}/polyasm-server"
cargo build --locked --release \
    --manifest-path "${Q6_MANIFEST}" \
    --package indis26-lakehouse-q6-server \
    --no-default-features \
    --features polyasm \
    --target-dir "${Q6_PRODUCTION_SERVER_TARGET}"
Q6_PRODUCTION_SERVER="${Q6_PRODUCTION_SERVER_TARGET}/release/indis26-lakehouse-q6-server"
if [ ! -x "${Q6_PRODUCTION_SERVER}" ]; then
    echo 'Error: the PolyASM-only Q6 production server is missing.' >&2
    exit 1
fi
Q6_POLYASM_DEPENDENCIES="${TEMPORARY_DIRECTORY}/q6-polyasm-dependencies"
audit_wasmtime_comparison_dependencies \
    'the Wasmtime-only Q6 production server' \
    indis26-lakehouse-q6-server \
    "${TEMPORARY_DIRECTORY}/q6-wasmtime-server-dependencies" \
    --manifest-path "${Q6_MANIFEST}" \
    --no-default-features \
    --features wasmtime
audit_external_runtime_dependencies \
    'the PolyASM-only Q6 production server' \
    tier-one \
    indis26-lakehouse-q6-server \
    "${Q6_POLYASM_DEPENDENCIES}" \
    --manifest-path "${Q6_MANIFEST}" \
    --no-default-features \
    --features polyasm
audit_engine_binary_dependencies \
    'the Wasmtime-only Q6 production server' \
    wasmtime \
    "${Q6_WASMTIME_SERVER}" \
    "${TEMPORARY_DIRECTORY}/q6-wasmtime-server.ldd"
audit_engine_binary_dependencies \
    'the PolyASM-only Q6 production server' \
    polyasm \
    "${Q6_PRODUCTION_SERVER}" \
    "${TEMPORARY_DIRECTORY}/q6-polyasm-server.ldd"
if "${Q6_WASMTIME_SERVER}" --kind polyasm --module invalid \
    >"${TEMPORARY_DIRECTORY}/q6-wasmtime-server-opposite.stdout" \
    2>"${TEMPORARY_DIRECTORY}/q6-wasmtime-server-opposite.stderr"; then
    echo 'Error: the Wasmtime-only Q6 server accepted PolyASM.' >&2
    exit 1
fi
require_text \
    "${TEMPORARY_DIRECTORY}/q6-wasmtime-server-opposite.stderr" \
    'invalid kind for this single-engine Q6 server binary' \
    'the Wasmtime-only Q6 server did not reject PolyASM at parsing'
if "${Q6_PRODUCTION_SERVER}" --kind wasmtime --module invalid \
    >"${TEMPORARY_DIRECTORY}/q6-polyasm-server-opposite.stdout" \
    2>"${TEMPORARY_DIRECTORY}/q6-polyasm-server-opposite.stderr"; then
    echo 'Error: the PolyASM-only Q6 server accepted Wasmtime.' >&2
    exit 1
fi
require_text \
    "${TEMPORARY_DIRECTORY}/q6-polyasm-server-opposite.stderr" \
    'invalid kind for this single-engine Q6 server binary' \
    'the PolyASM-only Q6 server did not reject Wasmtime at parsing'

read -r Q6_PRODUCTION_PORT Q6_PRODUCTION_PROBE_PORT < <(python3 - <<'PY'
import socket

listeners = []
for _ in range(2):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listeners.append(listener)
print(*(listener.getsockname()[1] for listener in listeners))
for listener in listeners:
    listener.close()
PY
)
Q6_PRODUCTION_RECORD_PREFIX="polyasm-production-${TEMPORARY_DIRECTORY##*.}"
Q6_PRODUCTION_RECORD_IDS=(
    "${Q6_PRODUCTION_RECORD_PREFIX}-small-a"
    "${Q6_PRODUCTION_RECORD_PREFIX}-large"
    "${Q6_PRODUCTION_RECORD_PREFIX}-small-b"
)
Q6_PRODUCTION_REQUESTS=(
    "${TEMPORARY_DIRECTORY}/q6-production-small-a.json"
    "${TEMPORARY_DIRECTORY}/q6-production-large.json"
    "${TEMPORARY_DIRECTORY}/q6-production-small-b.json"
)
Q6_PRODUCTION_TRACES=()
Q6_PRODUCTION_WARMUP_TRACES=()
for Q6_PRODUCTION_RECORD_ID in "${Q6_PRODUCTION_RECORD_IDS[@]}"; do
    Q6_PRODUCTION_TRACE="/tmp/indis26-trace/timed-${Q6_PRODUCTION_RECORD_ID}.json"
    if [ -e "${Q6_PRODUCTION_TRACE}" ]; then
        echo "Error: the Q6 production trace already exists: ${Q6_PRODUCTION_TRACE}" >&2
        exit 1
    fi
    Q6_PRODUCTION_TRACES+=("${Q6_PRODUCTION_TRACE}")
done
for Q6_PRODUCTION_RECORD_ID in "${Q6_PRODUCTION_RECORD_IDS[@]}"; do
    Q6_PRODUCTION_WARMUP_TRACE="/tmp/indis26-trace/warmup-${Q6_PRODUCTION_RECORD_ID}.json"
    if [ -e "${Q6_PRODUCTION_WARMUP_TRACE}" ]; then
        echo "Error: the Q6 production warmup trace already exists: ${Q6_PRODUCTION_WARMUP_TRACE}" >&2
        exit 1
    fi
    Q6_PRODUCTION_WARMUP_TRACES+=("${Q6_PRODUCTION_WARMUP_TRACE}")
done
python3 - \
    "${Q6_VARIANT_PATH}" \
    "${Q6_PRODUCTION_REQUESTS[0]}" \
    "${Q6_PRODUCTION_RECORD_IDS[0]}" \
    256 \
    "${Q6_PRODUCTION_REQUESTS[1]}" \
    "${Q6_PRODUCTION_RECORD_IDS[1]}" \
    32768 \
    "${Q6_PRODUCTION_REQUESTS[2]}" \
    "${Q6_PRODUCTION_RECORD_IDS[2]}" \
    256 \
    <<'PY'
from pathlib import Path
import json
import sys


path = Path(sys.argv[1])
for request_path, record_id, expected_bytes in zip(
    sys.argv[2::3], sys.argv[3::3], sys.argv[4::3], strict=True
):
    request = {
        "schema_version": "indis26.result-return-request.v1",
        "record_id": record_id,
        "files": [{"file": str(path), "path": str(path)}],
    }
    body = json.dumps(request, separators=(",", ":")).encode()
    expected_bytes = int(expected_bytes)
    if len(body) > expected_bytes:
        raise SystemExit(
            f"Q6 request identity does not fit {expected_bytes} bytes: "
            f"{len(body)}"
        )
    body += b" " * (expected_bytes - len(body))
    if len(body) != expected_bytes:
        raise SystemExit("Q6 request padding is not exact")
    Path(request_path).write_bytes(body)
PY
Q6_PRODUCTION_LOG="${TEMPORARY_DIRECTORY}/q6-production-server.log"
Q6_PRODUCTION_EXECVE="${TEMPORARY_DIRECTORY}/q6-production-server.execve"
taskset -c "${BENCHMARK_CPU}" \
    strace -D -f -e trace=execve \
    -o "${Q6_PRODUCTION_EXECVE}" \
    "${Q6_PRODUCTION_SERVER}" \
    --kind polyasm \
    --module "${Q6_POLYASM_MODULE}" \
    --expected-result "${Q6_EXPECTED_RESULT}" \
    --peer-probe-addr "127.0.0.1:${Q6_PRODUCTION_PROBE_PORT}" \
    --addr "127.0.0.1:${Q6_PRODUCTION_PORT}" \
    --max-local-threads 1 \
    --edma-kind io-uring \
    --io-uring-capacity 1024 \
    >"${Q6_PRODUCTION_LOG}" 2>&1 &
Q6_PRODUCTION_SERVER_PID=$!
python3 - "${Q6_PRODUCTION_PORT}" "${Q6_PRODUCTION_SERVER_PID}" <<'PY'
import os
import socket
import sys
import time

port = int(sys.argv[1])
pid = int(sys.argv[2])
for _ in range(400):
    try:
        os.kill(pid, 0)
    except ProcessLookupError as error:
        raise SystemExit("Q6 production server exited before READY") from error
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
            break
    except OSError:
        time.sleep(0.05)
else:
    raise SystemExit("Q6 production server did not reach READY")
PY
python3 - \
    "${Q6_PRODUCTION_PORT}" \
    "${Q6_VARIANT_POLYASM_RESULT}" \
    "${Q6_PRODUCTION_REQUESTS[0]}" \
    "${Q6_PRODUCTION_RECORD_IDS[0]}" \
    "${Q6_PRODUCTION_REQUESTS[1]}" \
    "${Q6_PRODUCTION_RECORD_IDS[1]}" \
    "${Q6_PRODUCTION_REQUESTS[2]}" \
    "${Q6_PRODUCTION_RECORD_IDS[2]}" <<'PY'
from http.client import HTTPConnection
from pathlib import Path
import json
import sys


def unique_q6_object(pairs):
    document = {}
    for key, value in pairs:
        if key in document:
            raise SystemExit(f"Q6 production JSON repeats key {key!r}")
        document[key] = value
    return document


port = int(sys.argv[1])
expected = sys.argv[2]
requests = list(zip(sys.argv[3::2], sys.argv[4::2], strict=True))
connection = HTTPConnection("127.0.0.1", port, timeout=120)
connection_identity = None
schedule = [
    *((request_path, record_id, "warmup") for request_path, record_id in requests),
    *((request_path, record_id, "timed") for request_path, record_id in requests),
]
for request_path, record_id, phase in schedule:
    request = Path(request_path).read_bytes()
    connection.request(
        "POST",
        "/q6?depth=8",
        body=request,
        headers={
            "content-type": "application/json",
            "x-indis26-record-id": record_id,
            "x-indis26-phase": phase,
        },
    )
    if connection.sock is None:
        raise SystemExit("Q6 production request has no live HTTP connection")
    identity = connection.sock.getsockname()
    if connection_identity is None:
        connection_identity = identity
    elif identity != connection_identity:
        raise SystemExit("Q6 bootstrap/timed requests did not reuse one connection")
    response = connection.getresponse()
    body = response.read()
    if response.status != 200:
        raise SystemExit(
            f"Q6 production server returned HTTP {response.status}"
        )
    if not (response.getheader("content-type") or "").startswith(
        "application/json"
    ):
        raise SystemExit("Q6 production server returned the wrong content type")
    if response.getheader("x-indis26-record-id") != record_id:
        raise SystemExit("Q6 production server returned the wrong record identity")
    document = json.loads(body, object_pairs_hook=unique_q6_object)
    if document != {
        "schema_version": "indis26.result-return.v1",
        "record_id": record_id,
        "canonical_scaled_integer": expected,
    }:
        raise SystemExit("Q6 production server response differs from scalar oracle")
connection.close()
PY
Q6_PRODUCTION_EVIDENCE_READY=false
for ((Q6_POLL = 0; Q6_POLL < 400; Q6_POLL++)); do
    Q6_PRODUCTION_EXECUTIONS="$(rg -c \
        '^POLYASM_WORK_EXECUTION workload=q6-production ' \
        "${Q6_PRODUCTION_LOG}" || true)"
    if [ "${Q6_PRODUCTION_EXECUTIONS:-0}" -eq 3 ]; then
        Q6_PRODUCTION_EVIDENCE_READY=true
        break
    fi
    if ! kill -0 "${Q6_PRODUCTION_SERVER_PID}" 2>/dev/null; then
        break
    fi
    python3 -c 'import time; time.sleep(0.05)'
done
if [ "${Q6_PRODUCTION_EVIDENCE_READY}" != true ]; then
    echo 'Error: Q6 production server did not emit exactly three execution records.' >&2
    sed -n '1,200p' "${Q6_PRODUCTION_LOG}" >&2
    exit 1
fi
stop_q6_production_server
audit_polyasm_execve_trace \
    'Q6 PolyASM-only production server' \
    "${Q6_PRODUCTION_EXECVE}" \
    "${Q6_PRODUCTION_SERVER}"
python3 - \
    "${Q6_PRODUCTION_LOG}" \
    "${Q6_VARIANT_PATH}" \
    "${Q6_PRODUCTION_REQUESTS[0]}" \
    "${Q6_PRODUCTION_REQUESTS[1]}" \
    "${Q6_PRODUCTION_REQUESTS[2]}" \
    "${Q6_PRODUCTION_TRACES[0]}" \
    "${Q6_PRODUCTION_RECORD_IDS[0]}" \
    "${Q6_PRODUCTION_TRACES[1]}" \
    "${Q6_PRODUCTION_RECORD_IDS[1]}" \
    "${Q6_PRODUCTION_TRACES[2]}" \
    "${Q6_PRODUCTION_RECORD_IDS[2]}" \
    "${Q6_PRODUCTION_WARMUP_TRACES[0]}" \
    "${Q6_PRODUCTION_RECORD_IDS[0]}" \
    "${Q6_PRODUCTION_WARMUP_TRACES[1]}" \
    "${Q6_PRODUCTION_RECORD_IDS[1]}" \
    "${Q6_PRODUCTION_WARMUP_TRACES[2]}" \
    "${Q6_PRODUCTION_RECORD_IDS[2]}" <<'PY'
from pathlib import Path
import json
import re
import sys

log = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")


def unique_q6_object(pairs):
    document = {}
    for key, value in pairs:
        if key in document:
            raise SystemExit(f"Q6 production JSON repeats key {key!r}")
        document[key] = value
    return document


def request_workload(request_path, expected_source):
    body = Path(request_path).read_bytes()
    document = json.loads(body, object_pairs_hook=unique_q6_object)
    if document.get("schema_version") != "indis26.result-return-request.v1":
        raise SystemExit("Q6 production request has the wrong schema")
    files = document.get("files")
    if not isinstance(files, list) or not files:
        raise SystemExit("Q6 production request has no input files")
    total = len(body)
    for source in files:
        if not isinstance(source, dict):
            raise SystemExit("Q6 production request has an invalid file row")
        identity = source.get("file")
        path = source.get("path")
        if not isinstance(identity, str) or not identity:
            raise SystemExit("Q6 production request has an empty file identity")
        if not isinstance(path, str) or not path:
            raise SystemExit("Q6 production request has an empty file path")
        source_path = Path(path)
        if (
            source_path != expected_source
            or not source_path.is_file()
            or source_path.is_symlink()
        ):
            raise SystemExit(f"Q6 production input is not exact: {source_path}")
        total += source_path.stat().st_size
    return total


source = Path(sys.argv[2])
expected_inputs = [
    request_workload(request_path, source) for request_path in sys.argv[3:6]
]
placement = re.compile(
    r"^POLYASM_WORK_PLACEMENT workload=q6-production queries=1 "
    r"input_bytes_per_query=(\d+) output_bytes_per_query=8 "
    r"epoch=(\d+) fingerprint=(\d+) optimal=1$",
    re.MULTILINE,
).findall(log)
if len(placement) != 3:
    raise SystemExit(f"Q6 production placement record count changed: {placement!r}")
inputs = [int(row[0]) for row in placement]
epochs = [int(row[1]) for row in placement]
fingerprints = [int(row[2]) for row in placement]
if inputs != expected_inputs:
    raise SystemExit(f"Q6 production workloads are not exact: {inputs!r}")
if any(epoch <= 1 for epoch in epochs):
    raise SystemExit(f"Q6 timed plans did not follow measured replanning: {epochs!r}")

bootstrap = re.compile(
    r"^POLYASM_WORK_BOOTSTRAP workload=q6-production queries=1 "
    r"input_bytes_per_query=(\d+) output_bytes_per_query=8 "
    r"epoch=(\d+) fingerprint=(\d+) optimal=0$",
    re.MULTILINE,
).findall(log)
if [int(row[0]) for row in bootstrap] != expected_inputs:
    raise SystemExit(f"Q6 bootstrap geometries are not exact: {bootstrap!r}")
if any(int(row[1]) != 1 for row in bootstrap):
    raise SystemExit(f"Q6 bootstrap epoch changed: {bootstrap!r}")
completed = re.compile(
    r"^POLYASM_WORK_BOOTSTRAP_COMPLETE workload=q6-production epoch=(\d+) "
    r"invalidated_regions=(\d+) roots=(\d+) counters=(\d+) "
    r"fingerprint=(\d+) optimal=1$",
    re.MULTILINE,
).findall(log)
if len(completed) != 3 or any(
    int(epoch) <= 1 or int(roots) == 0 or int(counters) == 0
    for epoch, _invalidated, roots, counters, _fingerprint in completed
):
    raise SystemExit(f"Q6 bootstrap completion evidence changed: {completed!r}")
if [int(row[4]) for row in completed] != fingerprints:
    raise SystemExit(
        "Q6 exact-body measured plans were not reused byte-for-byte: "
        f"completed={completed!r} timed={fingerprints!r}"
    )

for trace_path, record_id in zip(
    sys.argv[6:12:2], sys.argv[7:12:2], strict=True
):
    document = json.loads(
        Path(trace_path).read_text(encoding="utf-8"),
        object_pairs_hook=unique_q6_object,
    )
    if document.get("schema_version") != "indis26.result-return-trace.v1":
        raise SystemExit("Q6 production trace has the wrong schema")
    if document.get("record_id") != record_id or document.get("phase") != "timed":
        raise SystemExit("Q6 production trace has the wrong identity")
    submission = document.get("submission_sequence")
    completion = document.get("completion_order")
    if not isinstance(submission, list) or not submission:
        raise SystemExit("Q6 production trace has no submitted reads")
    if not isinstance(completion, list) or len(completion) != len(submission):
        raise SystemExit("Q6 production trace has an invalid completion order")

for trace_path, record_id in zip(sys.argv[12::2], sys.argv[13::2], strict=True):
    document = json.loads(
        Path(trace_path).read_text(encoding="utf-8"),
        object_pairs_hook=unique_q6_object,
    )
    if document.get("schema_version") != "indis26.result-return-trace.v1":
        raise SystemExit("Q6 warmup trace has the wrong schema")
    if document.get("record_id") != record_id or document.get("phase") != "warmup":
        raise SystemExit("Q6 warmup trace has the wrong identity")
PY
require_work_execution_evidence \
    'Q6 PolyASM-only production server' \
    "${Q6_PRODUCTION_LOG}" \
    3 \
    q6-production \
    1 \
    indis26_lakehouse_q6_guest.poly \
    "${Q6_POLYASM_MODULE%/*}" \
    "i64:${Q6_EXPECTED_RESULT}"
remove_validation_directory "${Q6_TARGET_DIRECTORY}"
remove_q6_data_directory

###########################################################
#   Unchanged S3 services: Wasmtime/PolyASM parity        #
###########################################################

S3_PACKAGES=(
    wasm-direct-service-s3-bucket-delete
    wasm-direct-service-s3-bucket-get
    wasm-direct-service-s3-bucket-head
    wasm-direct-service-s3-bucket-put
    wasm-direct-service-s3-object-delete
    wasm-direct-service-s3-object-get
    wasm-direct-service-s3-object-head
    wasm-direct-service-s3-object-post
    wasm-direct-service-s3-object-put
    wasm-direct-service-s3-root-get
    wasm-direct-service-s3-root-post
)
if [ "${#S3_PACKAGES[@]}" -ne 11 ]; then
    echo "Error: expected the 11 registered S3 service packages, found ${#S3_PACKAGES[@]}." >&2
    exit 1
fi
for ((S3_INDEX = 0; S3_INDEX < ${#S3_PACKAGES[@]}; S3_INDEX++)); do
    for ((S3_OTHER = S3_INDEX + 1; S3_OTHER < ${#S3_PACKAGES[@]}; S3_OTHER++)); do
        if [ "${S3_PACKAGES[S3_INDEX]}" = "${S3_PACKAGES[S3_OTHER]}" ]; then
            echo "Error: duplicate S3 service package: ${S3_PACKAGES[S3_INDEX]}." >&2
            exit 1
        fi
    done
done
S3_EXPECTED_EVIDENCE=''
for S3_PACKAGE in "${S3_PACKAGES[@]}"; do
    S3_EXPECTED_EVIDENCE+="${S3_PACKAGE//-/_}.poly,"
done
S3_EXPECTED_EVIDENCE="${S3_EXPECTED_EVIDENCE%,}"
S3_MODULE_TARGET="${TEMPORARY_DIRECTORY}/s3-module-target"
S3_WASM_TARGET="${S3_MODULE_TARGET}"
S3_POLYASM_TARGET="${S3_MODULE_TARGET}"
S3_WASM_MODULES="${TEMPORARY_DIRECTORY}/s3-wasm-modules"
S3_POLYASM_MODULES="${TEMPORARY_DIRECTORY}/s3-polyasm-modules"
mkdir -p "${S3_WASM_MODULES}" "${S3_POLYASM_MODULES}"

# Build every unchanged service as its own Cargo invocation. Reusing only the
# dependency cache prevents one package selection from hiding a broken route.
for S3_PACKAGE in "${S3_PACKAGES[@]}"; do
    S3_CRATE="${S3_PACKAGE//-/_}"
    build_fixed_wasm_package \
        "unchanged S3 ${S3_PACKAGE}" \
        "${S3_WASM_TARGET}" \
        production \
        "${S3_CRATE}.wasm" \
        --locked \
        --profile production \
        --package "${S3_PACKAGE}"
    cargo +polyasm-stage1 build --locked --profile production \
        --package "${S3_PACKAGE}" \
        --target polyasm-unknown-unknown \
        --target-dir "${S3_POLYASM_TARGET}"

    mapfile -t S3_WASM_ARTIFACTS < <(find \
        "${S3_WASM_TARGET}/wasm32-unknown-unknown/production" \
        -maxdepth 1 -type f -name "${S3_CRATE}.wasm" -print)
    mapfile -t S3_POLYASM_ARTIFACTS < <(find \
        "${S3_POLYASM_TARGET}/polyasm-unknown-unknown/production" \
        -maxdepth 1 -type f -name "${S3_CRATE}.poly" -print)
    if [ "${#S3_WASM_ARTIFACTS[@]}" -ne 1 ]; then
        echo "Error: expected one Wasm S3 artifact for ${S3_PACKAGE}, found ${#S3_WASM_ARTIFACTS[@]}." >&2
        exit 1
    fi
    if [ "${#S3_POLYASM_ARTIFACTS[@]}" -ne 1 ]; then
        echo "Error: expected one PolyASM S3 artifact for ${S3_PACKAGE}, found ${#S3_POLYASM_ARTIFACTS[@]}." >&2
        exit 1
    fi
    if [ ! -s "${S3_WASM_ARTIFACTS[0]}" ] || \
        [ ! -s "${S3_POLYASM_ARTIFACTS[0]}" ]; then
        echo "Error: an S3 artifact is empty for ${S3_PACKAGE}." >&2
        exit 1
    fi
    wasm-tools validate "${S3_WASM_ARTIFACTS[0]}"
    require_fixed_wasm_memory \
        "${S3_WASM_ARTIFACTS[0]}" \
        "unchanged S3 ${S3_PACKAGE} Wasm module"
    "${POLYTIME}" validate "${S3_POLYASM_ARTIFACTS[0]}"
    audit_work_module_plan \
        "unchanged S3 ${S3_PACKAGE}" \
        "${S3_POLYASM_ARTIFACTS[0]}" \
        "s3.${S3_CRATE}.actual"
    cp -- "${S3_WASM_ARTIFACTS[0]}" "${S3_WASM_MODULES}/"
    cp -- "${S3_POLYASM_ARTIFACTS[0]}" "${S3_POLYASM_MODULES}/"
done

mapfile -t S3_COPIED_WASM_MODULES < <(find \
    "${S3_WASM_MODULES}" -maxdepth 1 -type f -name '*.wasm' -print)
mapfile -t S3_COPIED_POLYASM_MODULES < <(find \
    "${S3_POLYASM_MODULES}" -maxdepth 1 -type f -name '*.poly' -print)
if [ "${#S3_COPIED_WASM_MODULES[@]}" -ne "${#S3_PACKAGES[@]}" ] || \
    [ "${#S3_COPIED_POLYASM_MODULES[@]}" -ne "${#S3_PACKAGES[@]}" ]; then
    echo 'Error: the flat S3 module inventories are incomplete.' >&2
    exit 1
fi
remove_validation_directory "${S3_MODULE_TARGET}"

# The compared gateways deliberately have one execution engine each. The
# signed client is a third, identical binary used for both measurements.
S3_HOST_TARGET="${TEMPORARY_DIRECTORY}/s3-host-target"
S3_WASMTIME_HOST="${TEMPORARY_DIRECTORY}/s3-wasmtime-host"
S3_POLYASM_HOST="${TEMPORARY_DIRECTORY}/s3-polyasm-host"
S3_CLIENT="${TEMPORARY_DIRECTORY}/s3-client"
cargo build --locked --profile production \
    --package wasm-direct \
    --bin wasm-direct \
    --no-default-features \
    --features gateway-wasmtime \
    --target-dir "${S3_HOST_TARGET}"
cp -- "${S3_HOST_TARGET}/production/wasm-direct" "${S3_WASMTIME_HOST}"
cargo build --locked --profile production \
    --package wasm-direct \
    --bin wasm-direct \
    --no-default-features \
    --features polyasm-engine \
    --target-dir "${S3_HOST_TARGET}"
cp -- "${S3_HOST_TARGET}/production/wasm-direct" "${S3_POLYASM_HOST}"
cargo build --locked --profile production \
    --package wasm-direct \
    --bin wasm-direct \
    --no-default-features \
    --features bench-http \
    --target-dir "${S3_HOST_TARGET}"
cp -- "${S3_HOST_TARGET}/production/wasm-direct" "${S3_CLIENT}"
for S3_EXECUTABLE in \
    "${S3_WASMTIME_HOST}" \
    "${S3_POLYASM_HOST}" \
    "${S3_CLIENT}"
do
    if [ ! -x "${S3_EXECUTABLE}" ]; then
        echo "Error: an S3 validation executable is missing: ${S3_EXECUTABLE}" >&2
        exit 1
    fi
done
S3_POLYASM_DEPENDENCIES="${TEMPORARY_DIRECTORY}/s3-polyasm-dependencies"
audit_external_runtime_dependencies \
    'the PolyASM-only S3 gateway' \
    tier-one \
    wasm-direct \
    "${S3_POLYASM_DEPENDENCIES}" \
    --no-default-features \
    --features polyasm-engine
S3_CLIENT_DEPENDENCIES="${TEMPORARY_DIRECTORY}/s3-client-dependencies"
audit_external_runtime_dependencies \
    'the S3 measurement client' \
    wasm \
    wasm-direct \
    "${S3_CLIENT_DEPENDENCIES}" \
    --no-default-features \
    --features bench-http

S3_DELETE_BODY="${TEMPORARY_DIRECTORY}/s3-delete-second.xml"
S3_BENCHMARK_PAYLOADS="${TEMPORARY_DIRECTORY}/s3-benchmark-payloads"
S3_MAX_HEAP_ALLOC_CALLS_PER_REQUEST=1000000
S3_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST=1000000
S3_MAX_INPUT_BYTES_PER_REQUEST=67108864
S3_MAX_OUTPUT_BYTES_PER_REQUEST=67108864
S3_MAX_POLL_CALLS_PER_REQUEST=1000000
mkdir -p "${S3_BENCHMARK_PAYLOADS}"
python3 - "${S3_DELETE_BODY}" "${S3_BENCHMARK_PAYLOADS}" <<'PY'
from pathlib import Path
import sys

Path(sys.argv[1]).write_bytes(
    b"<Delete><Object><Key>second.txt</Key></Object></Delete>\n"
)
directory = Path(sys.argv[2])
block = bytes(range(256)) * 4096
sizes = {
    "4kib": 4 << 10,
    "16kib": 16 << 10,
    "64kib": 64 << 10,
    "256kib": 256 << 10,
    "1mib": 1 << 20,
    "4mib": 4 << 20,
    "16mib": 16 << 20,
}
for label, size in sizes.items():
    path = directory / f"{label}.bin"
    with path.open("wb") as output:
        remaining = size
        while remaining:
            chunk = block[: min(remaining, len(block))]
            output.write(chunk)
            remaining -= len(chunk)
    if path.stat().st_size != size:
        raise SystemExit(f"S3 payload {label} has the wrong size")
PY

function allocate_s3_port() {
    python3 - <<'PY'
import socket

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.bind(("127.0.0.1", 0))
    print(listener.getsockname()[1])
PY
}

function load_s3_response_oracle() {
    local REPORT="$1"
    local LINE
    local FIELD
    local BYTES_COUNT=0
    local HASH_COUNT=0
    S3_ORACLE_BYTES=''
    S3_ORACLE_SHA256=''
    if [ ! -f "${REPORT}" ] || [ "$(wc -l <"${REPORT}")" -ne 1 ]; then
        echo "Error: missing one-line S3 response oracle: ${REPORT}." >&2
        exit 1
    fi
    IFS= read -r LINE <"${REPORT}"
    for FIELD in ${LINE}; do
        case "${FIELD}" in
            response_bytes=*)
                S3_ORACLE_BYTES="${FIELD#*=}"
                BYTES_COUNT=$((BYTES_COUNT + 1))
                ;;
            response_sha256=*)
                S3_ORACLE_SHA256="${FIELD#*=}"
                HASH_COUNT=$((HASH_COUNT + 1))
                ;;
        esac
    done
    if [ "${BYTES_COUNT}" -ne 1 ] || [ "${HASH_COUNT}" -ne 1 ] ||
        ! [[ "${S3_ORACLE_BYTES}" =~ ^(0|[1-9][0-9]*)$ ]] ||
        ! [[ "${S3_ORACLE_SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
        echo "Error: malformed S3 response oracle: ${REPORT}." >&2
        exit 1
    fi
}

function run_s3_request() {
    local REPORT="$1"
    local ADDRESS="$2"
    local SECRET_FILE="$3"
    local EVIDENCE_CELL=()
    local EXPECTED_RESPONSE=()
    local ORACLE_REPORT
    shift 3
    if [ "${REPORT}" != /dev/null ]; then
        EVIDENCE_CELL=(--evidence-cell "${REPORT##*/}")
        if [ -n "${S3_RESPONSE_ORACLE_REPORTS:-}" ]; then
            ORACLE_REPORT="${S3_RESPONSE_ORACLE_REPORTS}/${REPORT##*/}"
            load_s3_response_oracle "${ORACLE_REPORT}"
            EXPECTED_RESPONSE=(
                --expected-response-bytes "${S3_ORACLE_BYTES}"
                --expected-response-sha256 "${S3_ORACLE_SHA256}"
            )
        fi
    fi
    taskset -c "${BENCHMARK_CPU}" "${S3_CLIENT}" bench-http \
        --addr "${ADDRESS}" \
        "${EVIDENCE_CELL[@]}" \
        "${EXPECTED_RESPONSE[@]}" \
        --s3-access-key admin \
        --s3-secret-key-file "${SECRET_FILE}" \
        --s3-datetime 2026-08-09T00:00:00Z \
        --warmup 0 \
        --samples 1 \
        --timeout-ms 5000 \
        "$@" \
        >"${REPORT}"
}

function run_s3_benchmark() {
    local REPORT="$1"
    local ADDRESS="$2"
    local SECRET_FILE="$3"
    local EVIDENCE_CELL=(--evidence-cell "${REPORT##*/}")
    local EXPECTED_RESPONSE=()
    shift 3
    if [ -n "${S3_RESPONSE_ORACLE_PERFORMANCE:-}" ]; then
        load_s3_response_oracle \
            "${S3_RESPONSE_ORACLE_PERFORMANCE}/${REPORT##*/}"
        EXPECTED_RESPONSE=(
            --expected-response-bytes "${S3_ORACLE_BYTES}"
            --expected-response-sha256 "${S3_ORACLE_SHA256}"
        )
    fi
    taskset -c "${BENCHMARK_CPU}" "${S3_CLIENT}" bench-http \
        --addr "${ADDRESS}" \
        "${EVIDENCE_CELL[@]}" \
        "${EXPECTED_RESPONSE[@]}" \
        --s3-access-key admin \
        --s3-secret-key-file "${SECRET_FILE}" \
        --s3-datetime 2026-08-09T00:00:00Z \
        --warmup 5 \
        --samples 15 \
        --timeout-ms 30000 \
        "$@" \
        >"${REPORT}"
}

function run_s3_lifecycle() {
    local CAMPAIGN="$1"
    local ENGINE="$2"
    local HOST="$3"
    local MODULES="$4"
    local WORK="${TEMPORARY_DIRECTORY}/s3-${CAMPAIGN}-${ENGINE}-work"
    local REPORTS="${TEMPORARY_DIRECTORY}/s3-${CAMPAIGN}-${ENGINE}-reports"
    local PERFORMANCE="${TEMPORARY_DIRECTORY}/s3-${CAMPAIGN}-${ENGINE}-performance"
    local SECRET_FILE="${WORK}/data/kms/admin"
    local PORT
    local ADDRESS
    local LOG="${TEMPORARY_DIRECTORY}/s3-${CAMPAIGN}-${ENGINE}-gateway.log"
    local EXECVE_TRACE="${TEMPORARY_DIRECTORY}/s3-${CAMPAIGN}-${ENGINE}.execve"
    local READY=0
    local ATTEMPT
    local HOST_COMMAND=()

    if [ "${ENGINE}" = polyasm ]; then
        S3_RESPONSE_ORACLE_REPORTS="${TEMPORARY_DIRECTORY}/s3-forward-wasmtime-reports"
        S3_RESPONSE_ORACLE_PERFORMANCE="${TEMPORARY_DIRECTORY}/s3-forward-wasmtime-performance"
    else
        S3_RESPONSE_ORACLE_REPORTS=''
        S3_RESPONSE_ORACLE_PERFORMANCE=''
    fi

    PORT="$(allocate_s3_port)"
    ADDRESS="127.0.0.1:${PORT}"
    HOST_COMMAND=(
        "${HOST}" gateway
        --addr "${ADDRESS}"
        --max-local-threads 1
        --watcher-dir "${MODULES}"
        --edma-kind blocking
    )
    if [ "${ENGINE}" = polyasm ]; then
        HOST_COMMAND+=(
            --polyasm-max-heap-alloc-calls-per-request
            "${S3_MAX_HEAP_ALLOC_CALLS_PER_REQUEST}"
            --polyasm-max-heap-dealloc-calls-per-request
            "${S3_MAX_HEAP_DEALLOC_CALLS_PER_REQUEST}"
            --polyasm-max-input-bytes-per-request
            "${S3_MAX_INPUT_BYTES_PER_REQUEST}"
            --polyasm-max-output-bytes-per-request
            "${S3_MAX_OUTPUT_BYTES_PER_REQUEST}"
            --polyasm-max-poll-calls-per-request
            "${S3_MAX_POLL_CALLS_PER_REQUEST}"
        )
    fi
    mkdir -p \
        "${WORK}/data/buckets/admin" \
        "${WORK}/data/kms" \
        "${WORK}/data/objects" \
        "${REPORTS}" \
        "${PERFORMANCE}"
    python3 - "${SECRET_FILE}" <<'PY'
from pathlib import Path
import sys

Path(sys.argv[1]).write_bytes(b"password")
PY

    if [ "${ENGINE}" = polyasm ]; then
        HOST_COMMAND=(
            strace -D -f -e trace=execve
            -o "${EXECVE_TRACE}"
            "${HOST_COMMAND[@]}"
        )
    fi

    (
        cd "${WORK}"
        exec taskset -c "${BENCHMARK_CPU}" "${HOST_COMMAND[@]}"
    ) >"${LOG}" 2>&1 &
    S3_GATEWAY_PID=$!

    # The gateway binds first but does not serve until its full initial module
    # inventory has been decoded and registered. A successful signed root
    # request is therefore the canonical READY event for that startup barrier.
    for ((ATTEMPT = 0; ATTEMPT < 400; ATTEMPT++)); do
        if ! kill -0 "${S3_GATEWAY_PID}" 2>/dev/null; then
            echo "Error: ${ENGINE} S3 gateway exited before READY." >&2
            sed -n '1,200p' "${LOG}" >&2
            wait "${S3_GATEWAY_PID}" || true
            S3_GATEWAY_PID=''
            exit 1
        fi
        if taskset -c "${BENCHMARK_CPU}" "${S3_CLIENT}" bench-http \
            --addr "${ADDRESS}" \
            --method GET \
            --path / \
            --s3-access-key admin \
            --s3-secret-key-file "${SECRET_FILE}" \
            --s3-datetime 2026-08-09T00:00:00Z \
            --warmup 0 \
            --samples 1 \
            --expected-status 200 \
            --timeout-ms 250 \
            >/dev/null 2>&1; then
            READY=1
            break
        fi
        python3 -c 'import time; time.sleep(0.05)'
    done
    if [ "${READY}" -ne 1 ]; then
        echo "Error: ${ENGINE} S3 gateway did not reach canonical READY." >&2
        sed -n '1,200p' "${LOG}" >&2
        exit 1
    fi

    run_s3_request "${REPORTS}/01-root-get" "${ADDRESS}" "${SECRET_FILE}" \
        --method GET --path / --expected-status 200
    run_s3_request "${REPORTS}/02-bucket-put" "${ADDRESS}" "${SECRET_FILE}" \
        --method PUT --path /polyasmtest --expected-status 200
    run_s3_request "${REPORTS}/03-bucket-head" "${ADDRESS}" "${SECRET_FILE}" \
        --method HEAD --path /polyasmtest --expected-status 200
    run_s3_request "${REPORTS}/04-bucket-get" "${ADDRESS}" "${SECRET_FILE}" \
        --method GET --path '/polyasmtest?list-type=2' --expected-status 200
    run_s3_request "${REPORTS}/05-object-put" "${ADDRESS}" "${SECRET_FILE}" \
        --method PUT --path /polyasmtest/first.txt \
        --body README.md --body-chunk-size 4096 \
        --chunk-header-byte-delay-ms 5 \
        --transfer-encoding-chunked \
        --s3-payload-hash STREAMING-AWS4-HMAC-SHA256-PAYLOAD \
        --expected-status 200
    run_s3_request "${REPORTS}/06-object-head" "${ADDRESS}" "${SECRET_FILE}" \
        --method HEAD --path /polyasmtest/first.txt --expected-status 200
    run_s3_request "${REPORTS}/07-object-get" "${ADDRESS}" "${SECRET_FILE}" \
        --method GET --path /polyasmtest/first.txt \
        --expected-body README.md --expected-status 200
    run_s3_request "${REPORTS}/08-object-post" "${ADDRESS}" "${SECRET_FILE}" \
        --method POST --path '/polyasmtest/second.txt?uploads' \
        --body Cargo.toml --body-chunk-size 1024 \
        --chunk-header-byte-delay-ms 5 \
        --transfer-encoding-chunked \
        --s3-payload-hash STREAMING-AWS4-HMAC-SHA256-PAYLOAD \
        --expected-status 200
    run_s3_request "${REPORTS}/09-second-get" "${ADDRESS}" "${SECRET_FILE}" \
        --method GET --path /polyasmtest/second.txt \
        --expected-body Cargo.toml --expected-status 200

    # Reproduce the paper's object-size envelope with the unchanged object
    # guest modules. Every PUT, GET, and HEAD/STAT cell gets its own stable
    # report; deterministic payloads exist only under the validator temp tree.
    local SIZE_SPEC
    local SIZE_LABEL
    local PAYLOAD
    local OBJECT_PATH
    for SIZE_SPEC in \
        4kib:4096 \
        16kib:16384 \
        64kib:65536 \
        256kib:262144 \
        1mib:1048576 \
        4mib:4194304 \
        16mib:16777216
    do
        SIZE_LABEL="${SIZE_SPEC%%:*}"
        PAYLOAD="${S3_BENCHMARK_PAYLOADS}/${SIZE_LABEL}.bin"
        OBJECT_PATH="/polyasmtest/benchmark-${SIZE_LABEL}.bin"
        if [ "$(wc -c <"${PAYLOAD}")" -ne "${SIZE_SPEC#*:}" ]; then
            echo "Error: ${SIZE_LABEL} S3 payload changed size." >&2
            exit 1
        fi
        run_s3_benchmark \
            "${PERFORMANCE}/${SIZE_LABEL}-put" \
            "${ADDRESS}" \
            "${SECRET_FILE}" \
            --method PUT \
            --path "${OBJECT_PATH}" \
            --body "${PAYLOAD}" \
            --expected-status 200
        run_s3_benchmark \
            "${PERFORMANCE}/${SIZE_LABEL}-get" \
            "${ADDRESS}" \
            "${SECRET_FILE}" \
            --method GET \
            --path "${OBJECT_PATH}" \
            --expected-body "${PAYLOAD}" \
            --expected-status 200
        run_s3_benchmark \
            "${PERFORMANCE}/${SIZE_LABEL}-stat" \
            "${ADDRESS}" \
            "${SECRET_FILE}" \
            --method HEAD \
            --path "${OBJECT_PATH}" \
            --expected-status 200
        run_s3_request /dev/null "${ADDRESS}" "${SECRET_FILE}" \
            --method DELETE --path "${OBJECT_PATH}" --expected-status 204
    done

    run_s3_request "${REPORTS}/10-first-delete" "${ADDRESS}" "${SECRET_FILE}" \
        --method DELETE --path /polyasmtest/first.txt --expected-status 204
    run_s3_request "${REPORTS}/11-multi-delete" "${ADDRESS}" "${SECRET_FILE}" \
        --method POST --path '/polyasmtest?delete' \
        --body "${S3_DELETE_BODY}" --expected-status 200
    run_s3_request "${REPORTS}/12-empty-bucket-get" "${ADDRESS}" "${SECRET_FILE}" \
        --method GET --path '/polyasmtest?list-type=2' --expected-status 200
    run_s3_request "${REPORTS}/13-bucket-delete" "${ADDRESS}" "${SECRET_FILE}" \
        --method DELETE --path /polyasmtest --expected-status 204
    run_s3_request "${REPORTS}/14-final-root-get" "${ADDRESS}" "${SECRET_FILE}" \
        --method GET --path / --expected-status 200

    if [ -n "$(find "${WORK}/data/buckets/admin" -mindepth 1 -print -quit)" ] || \
        [ -n "$(find "${WORK}/data/objects" -mindepth 1 -print -quit)" ]; then
        echo "Error: ${ENGINE} S3 lifecycle left bucket or object state behind." >&2
        exit 1
    fi

    if ! stop_s3_gateway; then
        echo "Error: ${ENGINE} S3 gateway did not terminate cleanly." >&2
        sed -n '1,200p' "${LOG}" >&2
        exit 1
    fi
    if [ "${ENGINE}" = polyasm ]; then
        audit_polyasm_execve_trace \
            "S3 ${CAMPAIGN}" \
            "${EXECVE_TRACE}" \
            "${HOST}"
        # Each artifact's first independently-oracled request yields inventory;
        # measured cells carry separate request-scoped v7 receipts.
        require_work_execution_evidence \
            "S3 ${CAMPAIGN}" \
            "${LOG}" \
            11 \
            s3 \
            11 \
            "${S3_EXPECTED_EVIDENCE}" \
            "${S3_POLYASM_MODULES}"
    fi
}

# Each engine receives a fresh but identical lifecycle state. The reverse
# campaign swaps the lead engine while preserving the client, CPU, payloads,
# operation order, warmups, and samples.
run_s3_lifecycle \
    forward wasmtime "${S3_WASMTIME_HOST}" "${S3_WASM_MODULES}"
run_s3_lifecycle \
    forward polyasm "${S3_POLYASM_HOST}" "${S3_POLYASM_MODULES}"
run_s3_lifecycle \
    reverse polyasm "${S3_POLYASM_HOST}" "${S3_POLYASM_MODULES}"
run_s3_lifecycle \
    reverse wasmtime "${S3_WASMTIME_HOST}" "${S3_WASM_MODULES}"

python3 - \
    "${TEMPORARY_DIRECTORY}" \
    "${S3_POLYASM_MODULES}" <<'PY'
from pathlib import Path
import hashlib
import re
import sys


stable_fields = (
    "evidence_cell",
    "method",
    "path",
    "body_bytes",
    "body_chunk_bytes",
    "chunk_header_byte_delay_ms",
    "warmup",
    "samples",
    "status",
    "response_bytes",
    "response_sha256",
)
report_fields = set(stable_fields) | {"raw_ns", "median_ns", "min_ns", "max_ns"}

execution_pattern = re.compile(
    r"^POLYASM_WORK_EXECUTION workload=s3 module=(?P<module>[^ ]+) "
    r"artifact=(?P<artifact>[0-9a-f]{64}) work_id=(?P<work_id>[0-9]+) "
    r"receipts=(?P<receipts>[^ ]+) schema=selected-plan-v7 "
    r"integrity=verified cell=(?P<cell>-|[a-z0-9-]{1,96}) "
    r"method=(?P<method>[A-Z]+) target=(?P<target>[^ ]+) "
    r"status=(?P<status>[1-5][0-9]{2}) "
    r"response_bytes=(?P<response_bytes>0|[1-9][0-9]*) "
    r"response_sha256=(?P<response_sha256>[0-9a-f]{64}) "
    r"plan_optimal=true "
    r"selected_lane_ebpf_kernel_completed=(?P<lane_kernel>[0-9]+) "
    r"selected_lane_ebpf_user_completed=(?P<lane_user>[0-9]+) "
    r"selected_lane_verilog_emulator_completed=(?P<lane_verilog>[0-9]+) "
    r"selected_lane_wasm_completed=(?P<lane_wasm>[0-9]+) "
    r"selected_lane_native_completed=(?P<lane_native>[0-9]+) "
    r"actual_engine_kernel_ebpf_completed=(?P<engine_kernel_ebpf>[0-9]+) "
    r"actual_engine_kernel_xdp_completed=(?P<engine_kernel_xdp>[0-9]+) "
    r"actual_engine_user_ebpf_completed=(?P<engine_user>[0-9]+) "
    r"actual_engine_verilog_emulator_completed=(?P<engine_verilog>[0-9]+) "
    r"actual_engine_internal_wasm_completed=(?P<engine_wasm>[0-9]+) "
    r"actual_engine_polyasm_machine_completed=(?P<engine_polyasm>[0-9]+) "
    r"actual_engine_native_completed=(?P<engine_native>[0-9]+) "
    r"candidate_ebpf_kernel_retained=(?P<retained_kernel>[1-9][0-9]*) "
    r"candidate_ebpf_user_retained=(?P<retained_user>[1-9][0-9]*) "
    r"candidate_verilog_emulator_retained=(?P<retained_verilog>[1-9][0-9]*) "
    r"candidate_wasm_retained=(?P<retained_wasm>[1-9][0-9]*) "
    r"output_identity=(?P<output>bytes:[0-9a-f]{64}) "
    r"oracle_identity=(?P<oracle>bytes:[0-9a-f]{64})$"
)


def module_digest(data):
    mask = (1 << 64) - 1
    lanes = [
        0xcbf29ce484222325,
        0x84222325cbf29ce4,
        0x9e3779b97f4a7c15,
        0x517cc1b727220a95,
    ]
    for index, byte in enumerate(data):
        for lane in range(4):
            lanes[lane] ^= byte | (((index + lane) & mask) << 8)
            lanes[lane] &= mask
            lanes[lane] = (
                lanes[lane] * ((0x100000001b3 + (lane << 1)) & mask)
            ) & mask
            shift = 17 + lane
            lanes[lane] ^= (
                (lanes[lane] >> shift) | (lanes[lane] << (64 - shift))
            ) & mask
    for lane in range(4):
        shift = 11 + lane
        length = len(data) & mask
        lanes[lane] ^= (
            (length << shift) | (length >> (64 - shift))
        ) & mask
    return "".join(f"{value:016x}" for value in lanes)


def response_identity(status, response_bytes, response_sha256):
    descriptor = (
        f"status={status};bytes={response_bytes};sha256={response_sha256}"
    ).encode("ascii")
    return "bytes:" + module_digest(b"polyasm-output-v1:bytes" + descriptor)


selected_lane_fields = {
    "ebpf-kernel": "lane_kernel",
    "ebpf-user": "lane_user",
    "verilog-emulator": "lane_verilog",
    "wasm": "lane_wasm",
    "native": "lane_native",
}
selected_engine_fields = {
    "kernel-ebpf": "engine_kernel_ebpf",
    "kernel-xdp": "engine_kernel_xdp",
    "user-ebpf": "engine_user",
    "verilog-emulator": "engine_verilog",
    "internal-wasm": "engine_wasm",
    "polyasm-machine": "engine_polyasm",
    "native": "engine_native",
}
direct_engines = {
    "kernel-ebpf": ("ebpf-kernel", "ebpf"),
    "kernel-xdp": ("ebpf-kernel", "xdp"),
    "user-ebpf": ("ebpf-user", "ebpf"),
    "verilog-emulator": (
        "verilog-emulator", "verilog-xilinx-zynq-7000-100mhz"
    ),
}
fallback_engines = {"internal-wasm", "polyasm-machine"}
native_targets = {"native-aarch64", "native-riscv64", "native-x86_64"}


def verify_selected_receipts(record, path):
    entries = record["receipts"].split(",")
    lane_counts = {lane: 0 for lane in selected_lane_fields}
    engine_counts = {engine: 0 for engine in selected_engine_fields}
    epochs = set()
    for completion, entry in enumerate(entries):
        fields = entry.split(":")
        if len(fields) != 7:
            raise SystemExit(f"malformed S3 v7 request receipt in {path}")
        lane, target, engine, invocation, epoch, region, occurrence = fields
        lane_target = (
            lane == "ebpf-kernel" and target in {"ebpf", "xdp"}
            or lane == "ebpf-user" and target == "ebpf"
            or lane == "verilog-emulator"
            and target == "verilog-xilinx-zynq-7000-100mhz"
            or lane == "wasm" and target == "wasm"
            or lane == "native" and target in native_targets
        )
        if not lane_target or engine not in selected_engine_fields:
            raise SystemExit(f"unknown S3 v7 lane/target/engine in {path}")
        if engine in direct_engines and (lane, target) != direct_engines[engine]:
            raise SystemExit(f"incoherent S3 v7 direct engine in {path}")
        if engine == "native" and (
            lane != "native" or target not in native_targets
        ):
            raise SystemExit(f"incoherent S3 v7 native engine in {path}")
        if engine not in set(direct_engines) | fallback_engines | {"native"}:
            raise SystemExit(f"unsupported S3 v7 engine in {path}")
        numeric = (invocation, epoch, region, occurrence)
        if any(not value.isdecimal() or value != str(int(value)) for value in numeric):
            raise SystemExit(f"noncanonical S3 v7 receipt number in {path}")
        if int(invocation) == 0 or int(epoch) == 0 or int(occurrence) != completion:
            raise SystemExit(f"invalid S3 v7 receipt identity/order in {path}")
        epochs.add(int(epoch))
        lane_counts[lane] += 1
        engine_counts[engine] += 1
    if not entries or entries == [""] or len(epochs) != 1:
        raise SystemExit(f"S3 v7 receipts do not share one epoch in {path}")
    declared_lanes = {
        lane: record[field] for lane, field in selected_lane_fields.items()
    }
    declared_engines = {
        engine: record[field] for engine, field in selected_engine_fields.items()
    }
    if any(
        not value.isdecimal() or value != str(int(value))
        for value in (*declared_lanes.values(), *declared_engines.values())
    ):
        raise SystemExit(f"noncanonical S3 v7 selected count in {path}")
    if (
        lane_counts != {lane: int(value) for lane, value in declared_lanes.items()}
        or engine_counts
        != {engine: int(value) for engine, value in declared_engines.items()}
        or sum(lane_counts.values()) != len(entries)
        or sum(engine_counts.values()) != len(entries)
    ):
        raise SystemExit(f"S3 v7 receipt counts differ in {path}")


direct_control_receipts = (
    "ebpf-kernel:ebpf:kernel-ebpf:1:1:0:0,"
    "ebpf-user:ebpf:user-ebpf:2:1:0:1,"
    "verilog-emulator:verilog-xilinx-zynq-7000-100mhz:"
    "verilog-emulator:3:1:0:2,"
    "wasm:wasm:polyasm-machine:4:1:0:3"
)
direct_control = (
    "POLYASM_WORK_EXECUTION workload=s3 module=control.poly "
    f"artifact={'0' * 64} work_id=3036732459 receipts={direct_control_receipts} "
    "schema=selected-plan-v7 integrity=verified cell=- method=GET "
    "target=/control status=200 response_bytes=0 "
    f"response_sha256={'0' * 64} plan_optimal=true "
    "selected_lane_ebpf_kernel_completed=1 selected_lane_ebpf_user_completed=1 "
    "selected_lane_verilog_emulator_completed=1 selected_lane_wasm_completed=1 "
    "selected_lane_native_completed=0 actual_engine_kernel_ebpf_completed=1 "
    "actual_engine_kernel_xdp_completed=0 actual_engine_user_ebpf_completed=1 "
    "actual_engine_verilog_emulator_completed=1 "
    "actual_engine_internal_wasm_completed=0 "
    "actual_engine_polyasm_machine_completed=1 actual_engine_native_completed=0 "
    "candidate_ebpf_kernel_retained=1 candidate_ebpf_user_retained=1 "
    "candidate_verilog_emulator_retained=1 candidate_wasm_retained=1 "
    f"output_identity=bytes:{'0' * 64} oracle_identity=bytes:{'0' * 64}"
)


def verify_direct_control(value):
    match = execution_pattern.fullmatch(value)
    if match is None:
        raise SystemExit("direct S3 v7 control schema differs")
    record = match.groupdict()
    if record["output"] != record["oracle"]:
        raise SystemExit("direct S3 v7 control oracle differs")
    verify_selected_receipts(record, "direct-control")


verify_direct_control(direct_control)
direct_repeated = direct_control.replace(
    direct_control_receipts,
    direct_control_receipts + ",wasm:wasm:polyasm-machine:4:1:0:4",
).replace(
    "selected_lane_wasm_completed=1", "selected_lane_wasm_completed=2"
).replace(
    "actual_engine_polyasm_machine_completed=1",
    "actual_engine_polyasm_machine_completed=2",
)
verify_direct_control(direct_repeated)
direct_negative_controls = {
    "old-schema": direct_control.replace("selected-plan-v7", "selected-plan-v6"),
    "garbage": "junk " + direct_control,
    "unknown-tag": direct_control.replace("wasm:wasm:", "unknown:wasm:"),
    "unknown-engine": direct_control.replace(
        "polyasm-machine:4:1:0:3", "unknown-engine:4:1:0:3"
    ),
    "bad-pairing": direct_control.replace(
        "ebpf-kernel:ebpf:kernel-ebpf", "ebpf-user:ebpf:kernel-ebpf"
    ),
    "zero-selected": direct_control.replace(direct_control_receipts, "-"),
    "zero-retained": direct_control.replace(
        "candidate_wasm_retained=1", "candidate_wasm_retained=0"
    ),
    "count": direct_control.replace(
        "selected_lane_ebpf_kernel_completed=1",
        "selected_lane_ebpf_kernel_completed=2",
    ),
    "occurrence": direct_control.replace(
        "polyasm-machine:4:1:0:3", "polyasm-machine:4:1:0:9"
    ),
}
for control_name, control in direct_negative_controls.items():
    try:
        verify_direct_control(control)
    except SystemExit:
        pass
    else:
        raise SystemExit(
            f"direct S3 v7 {control_name} negative control failed"
        )


def load_execution_evidence(path, module_directory):
    records = {}
    text = path.read_text(encoding="utf-8", errors="strict")
    if "POLYASM_WORK_EXECUTION_ERROR" in text:
        raise SystemExit(f"failed S3 v7 execution evidence in {path}")
    for line in text.splitlines():
        if "POLYASM_WORK_EXECUTION " not in line:
            continue
        if not line.startswith("POLYASM_WORK_EXECUTION "):
            raise SystemExit(f"noncanonical S3 v7 execution tag in {path}")
        match = execution_pattern.fullmatch(line)
        if match is None:
            raise SystemExit(f"malformed S3 v7 execution row in {path}")
        record = match.groupdict()
        if record["output"] != record["oracle"]:
            raise SystemExit(f"S3 response differs from its typed oracle in {path}")
        if record["work_id"] != "3036732459":
            raise SystemExit(f"noncanonical S3 work ID in {path}")
        module_path = module_directory / record["module"]
        if (
            not module_path.is_file()
            or module_path.is_symlink()
            or module_digest(module_path.read_bytes()) != record["artifact"]
        ):
            raise SystemExit(f"S3 request evidence changed loaded bytes in {path}")
        verify_selected_receipts(record, path)
        cell = record["cell"]
        if cell != "-":
            if cell in records:
                raise SystemExit(f"duplicate S3 request evidence cell {cell}")
            records[cell] = record
    return records


def expected_module(method, target):
    path = target.split("?", 1)[0].rstrip("/")
    depth = len([part for part in path.split("/") if part])
    scope = "root" if depth == 0 else "bucket" if depth == 1 else "object"
    if scope == "bucket" and method == "POST":
        scope = "root"
    return f"wasm_direct_service_s3_{scope}_{method.lower()}.poly"


def require_execution(evidence, cell, report, campaign):
    record = evidence.get(cell)
    if record is None:
        raise SystemExit(f"S3 {campaign} {cell} lacks request-scoped execution")
    if (
        report.get("evidence_cell") != cell
        or record["method"] != report.get("method")
        or record["target"] != report.get("path")
        or record["module"]
        != expected_module(record["method"], record["target"])
        or record["status"] != report.get("status")
        or record["response_bytes"] != report.get("response_bytes")
        or record["response_sha256"] != report.get("response_sha256")
        or record["output"] != record["oracle"]
        or record["output"] != response_identity(
            record["status"],
            record["response_bytes"],
            record["response_sha256"],
        )
    ):
        raise SystemExit(f"S3 {campaign} {cell} execution/request join differs")


def load(path):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    if len(lines) != 1:
        raise SystemExit(f"expected one S3 report line in {path}")
    fields = [field.split("=", 1) for field in lines[0].split()]
    if any(len(field) != 2 or not field[0] for field in fields):
        raise SystemExit(f"invalid S3 report field in {path}")
    names = [field[0] for field in fields]
    if len(set(names)) != len(names):
        raise SystemExit(f"duplicate S3 report field in {path}")
    if set(names) != report_fields:
        raise SystemExit(f"unexpected S3 report schema in {path}: {sorted(names)!r}")
    return dict(fields)


def raw_summary(report, campaign, name):
    try:
        raw = [int(value) for value in report["raw_ns"].split(",")]
        samples = int(report["samples"])
        median = int(report["median_ns"])
        minimum = int(report["min_ns"])
        maximum = int(report["max_ns"])
    except (KeyError, ValueError) as error:
        raise SystemExit(f"invalid S3 {campaign} {name} raw report: {error}")
    if samples <= 0 or len(raw) != samples or any(value <= 0 for value in raw):
        raise SystemExit(f"S3 {campaign} {name} raw sample envelope changed")
    ordered = sorted(raw)
    if (median, minimum, maximum) != (
        ordered[len(ordered) // 2], ordered[0], ordered[-1]
    ):
        raise SystemExit(f"S3 {campaign} {name} summary is not raw-derived")
    return median


sizes = {
    "4kib": 4096,
    "16kib": 16384,
    "64kib": 65536,
    "256kib": 262144,
    "1mib": 1048576,
    "4mib": 4194304,
    "16mib": 16777216,
}
labels = tuple(sizes)
operations = {"get": "GET", "put": "PUT", "stat": "HEAD"}
expected_names = {
    f"{label}-{operation}" for label in labels for operation in operations
}
root = Path(sys.argv[1])
module_directory = Path(sys.argv[2])
expected_lifecycle = {
    "01-root-get": ("GET", "/", "200", None, None),
    "02-bucket-put": ("PUT", "/polyasmtest", "200", None, None),
    "03-bucket-head": ("HEAD", "/polyasmtest", "200", None, None),
    "04-bucket-get": ("GET", "/polyasmtest?list-type=2", "200", None, None),
    "05-object-put": ("PUT", "/polyasmtest/first.txt", "200", Path("README.md"), None),
    "06-object-head": ("HEAD", "/polyasmtest/first.txt", "200", None, None),
    "07-object-get": ("GET", "/polyasmtest/first.txt", "200", None, Path("README.md")),
    "08-object-post": ("POST", "/polyasmtest/second.txt?uploads", "200", Path("Cargo.toml"), None),
    "09-second-get": ("GET", "/polyasmtest/second.txt", "200", None, Path("Cargo.toml")),
    "10-first-delete": ("DELETE", "/polyasmtest/first.txt", "204", None, None),
    "11-multi-delete": ("POST", "/polyasmtest?delete", "200", root / "s3-delete-second.xml", None),
    "12-empty-bucket-get": ("GET", "/polyasmtest?list-type=2", "200", None, None),
    "13-bucket-delete": ("DELETE", "/polyasmtest", "204", None, None),
    "14-final-root-get": ("GET", "/", "200", None, None),
}
expected_lifecycle_names = set(expected_lifecycle)
for campaign in ("forward", "reverse"):
    execution_evidence = load_execution_evidence(
        root / f"s3-{campaign}-polyasm-gateway.log", module_directory
    )
    expected_cells = expected_lifecycle_names | expected_names
    if set(execution_evidence) != expected_cells:
        raise SystemExit(f"S3 {campaign} request evidence inventory changed")
    wasmtime_dir = root / f"s3-{campaign}-wasmtime-reports"
    polyasm_dir = root / f"s3-{campaign}-polyasm-reports"
    wasmtime_reports = sorted(wasmtime_dir.iterdir())
    polyasm_reports = sorted(polyasm_dir.iterdir())
    if (
        {path.name for path in wasmtime_reports} != expected_lifecycle_names
        or {path.name for path in polyasm_reports} != expected_lifecycle_names
    ):
        raise SystemExit(
            f"expected the exact fourteen S3 lifecycle reports in {campaign} campaign"
        )
    for wasmtime_path, polyasm_path in zip(wasmtime_reports, polyasm_reports):
        if wasmtime_path.name != polyasm_path.name:
            raise SystemExit(f"S3 {campaign} lifecycle report names differ")
        wasmtime = load(wasmtime_path)
        polyasm = load(polyasm_path)
        require_execution(
            execution_evidence, polyasm_path.name, polyasm, campaign
        )
        raw_summary(wasmtime, campaign, f"{wasmtime_path.name} Wasmtime")
        raw_summary(polyasm, campaign, f"{polyasm_path.name} PolyASM")
        for field in stable_fields:
            if (
                field not in wasmtime
                or field not in polyasm
                or wasmtime[field] != polyasm[field]
            ):
                raise SystemExit(
                    f"S3 {campaign} {wasmtime_path.name} differs in {field}: "
                    f"Wasmtime={wasmtime.get(field)} "
                    f"PolyASM={polyasm.get(field)}"
                )
        method, path, status, body_source, response_source = expected_lifecycle[
            wasmtime_path.name
        ]
        chunk_bytes, delay_ms = {
            "05-object-put": ("4096", "5"),
            "08-object-post": ("1024", "5"),
        }.get(wasmtime_path.name, ("0", "0"))
        expected = {
            "evidence_cell": wasmtime_path.name,
            "method": method,
            "path": path,
            "status": status,
            "warmup": "0",
            "samples": "1",
            "body_bytes": str(body_source.stat().st_size if body_source else 0),
            "body_chunk_bytes": chunk_bytes,
            "chunk_header_byte_delay_ms": delay_ms,
        }
        if response_source is not None:
            response = response_source.read_bytes()
            expected.update(
                response_bytes=str(len(response)),
                response_sha256=hashlib.sha256(response).hexdigest(),
            )
        for engine, report in (("Wasmtime", wasmtime), ("PolyASM", polyasm)):
            if any(report.get(field) != value for field, value in expected.items()):
                raise SystemExit(
                    f"S3 {campaign} {wasmtime_path.name} {engine} differs "
                    f"from its lifecycle oracle: {report!r}"
                )

    wasmtime_performance = root / f"s3-{campaign}-wasmtime-performance"
    polyasm_performance = root / f"s3-{campaign}-polyasm-performance"
    wasmtime_cells = {
        path.name: path for path in wasmtime_performance.iterdir()
    }
    polyasm_cells = {
        path.name: path for path in polyasm_performance.iterdir()
    }
    if (
        set(wasmtime_cells) != expected_names
        or set(polyasm_cells) != expected_names
    ):
        raise SystemExit(
            f"expected all 21 S3 performance cells in {campaign} campaign"
        )

    for name in sorted(expected_names):
        wasmtime = load(wasmtime_cells[name])
        polyasm = load(polyasm_cells[name])
        require_execution(execution_evidence, name, polyasm, campaign)
        label, operation = name.rsplit("-", 1)
        for field in stable_fields:
            if (
                field not in wasmtime
                or field not in polyasm
                or wasmtime[field] != polyasm[field]
            ):
                raise SystemExit(
                    f"S3 {campaign} {name} differs in {field}"
                )
        if wasmtime.get("method") != operations[operation]:
            raise SystemExit(f"S3 {campaign} {name} used the wrong method")
        expected_geometry = {
            "evidence_cell": name,
            "path": f"/polyasmtest/benchmark-{label}.bin",
            "body_bytes": str(sizes[label] if operation == "put" else 0),
            "body_chunk_bytes": "0",
            "chunk_header_byte_delay_ms": "0",
            "status": "200",
            "response_bytes": str(sizes[label] if operation == "get" else 0),
        }
        if any(
            wasmtime.get(field) != expected
            for field, expected in expected_geometry.items()
        ):
            raise SystemExit(
                f"S3 {campaign} {name} measured the wrong geometry: "
                f"{wasmtime!r}"
            )
        if wasmtime.get("warmup") != "5" or wasmtime.get("samples") != "15":
            raise SystemExit(
                f"S3 {campaign} {name} used the wrong sample envelope"
            )
        wasmtime_median = raw_summary(wasmtime, campaign, name)
        polyasm_median = raw_summary(polyasm, campaign, name)
        if polyasm_median > wasmtime_median:
            raise SystemExit(
                f"PolyASM S3 {campaign} {name} median exceeds Wasmtime: "
                f"PolyASM={polyasm_median}ns Wasmtime={wasmtime_median}ns"
            )

print(
    "S3 parity passed: 14 lifecycle + 21 performance cells "
    "x 2 reversed campaigns"
)
PY
remove_validation_directory "${S3_HOST_TARGET}"

###########################################################
#   no_std, formatting, and lint boundaries               #
###########################################################

for INDEX in "${!POLYASM_HOST_NO_STD_PACKAGES[@]}"; do
    PACKAGE="${POLYASM_HOST_NO_STD_PACKAGES[${INDEX}]}"
    MAXIMAL_FEATURES="${POLYASM_HOST_NO_STD_FEATURES[${INDEX}]}"
    if [ "${MAXIMAL_FEATURES}" = none ]; then
        cargo check --locked -p "${PACKAGE}" --no-default-features
    else
        cargo check --locked \
            -p "${PACKAGE}" \
            --no-default-features \
            --features "${MAXIMAL_FEATURES}"
    fi
done

cargo clippy --locked --no-deps \
    -p polyasm \
    -p polyasm-cargo-example \
    -p polyasm-compiler \
    -p polyasm-format \
    -p polyasm-frontend \
    -p polyasm-host \
    -p polyasm-runtime \
    --no-default-features \
    -- -D warnings
cargo clippy "${POLYASM_CLI_CARGO_ARGS[@]}" --no-deps \
    --bin polytime \
    --tests \
    -- -D warnings
cargo clippy --locked --no-deps \
    --package wasm-direct-scenario-log-filter-local \
    --no-default-features \
    --features wasmtime \
    --bin wasm-direct-scenario-log-filter-local \
    -- -D warnings
cargo clippy --locked --no-deps \
    --package wasm-direct-scenario-log-filter-local \
    --no-default-features \
    --features polyasm \
    --bin wasm-direct-scenario-log-filter-local \
    -- -D warnings
cargo clippy --locked --no-deps \
    --manifest-path contrib/indis26-lakehouse-q6/Cargo.toml \
    --package indis26-lakehouse-q6-runner \
    --no-default-features \
    --features wasmtime \
    --bin indis26-lakehouse-q6-runner \
    -- -D warnings
cargo clippy --locked --no-deps \
    --manifest-path contrib/indis26-lakehouse-q6/Cargo.toml \
    --package indis26-lakehouse-q6-runner \
    --no-default-features \
    --features polyasm \
    --bin indis26-lakehouse-q6-runner \
    -- -D warnings
cargo clippy --locked --no-deps \
    --manifest-path contrib/indis26-lakehouse-q6/Cargo.toml \
    --package indis26-lakehouse-q6-server \
    --no-default-features \
    --features wasmtime \
    --bin indis26-lakehouse-q6-server \
    -- -D warnings
cargo clippy --locked --no-deps \
    --manifest-path contrib/indis26-lakehouse-q6/Cargo.toml \
    --package indis26-lakehouse-q6-server \
    --no-default-features \
    --features polyasm \
    --bin indis26-lakehouse-q6-server \
    -- -D warnings
cargo clippy --locked --no-deps \
    --package wasm-direct \
    --no-default-features \
    --features gateway-wasmtime \
    --bin wasm-direct \
    -- -D warnings
cargo clippy --locked --no-deps \
    --package wasm-direct \
    --no-default-features \
    --features polyasm-engine \
    --bin wasm-direct \
    -- -D warnings
cargo clippy --locked --no-deps \
    --package wasm-direct \
    --no-default-features \
    --features bench-http \
    --bin wasm-direct \
    -- -D warnings

if [ "${PROTECTED_SOURCE_SNAPSHOT_READY}" != true ] || \
    [ ! -d "${PROTECTED_SOURCE_SNAPSHOT}" ]; then
    echo 'Error: protected workload source snapshot disappeared during validation.' >&2
    exit 1
fi
for PROTECTED_SOURCE_PATH in "${PROTECTED_SOURCE_PATHS[@]}"; do
    if ! compare_protected_source \
        "${PROTECTED_SOURCE_PATH}" \
        "${PROTECTED_SOURCE_SNAPSHOT}/${PROTECTED_SOURCE_PATH}"; then
        echo "Error: validation modified protected workload source: ${PROTECTED_SOURCE_PATH}" >&2
        exit 1
    fi
done
if [ -s "${GIT_ATTEMPT_LOG}" ]; then
    echo 'Error: validation attempted to execute Git:' >&2
    sed -n '1,80p' "${GIT_ATTEMPT_LOG}" >&2
    exit 1
fi

echo 'PolyASM validation passed.'
