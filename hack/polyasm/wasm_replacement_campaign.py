#!/usr/bin/env python3
"""Run and verify the unchanged hello/get/log Wasm replacement campaign."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

WARMUP = 2
SAMPLES = 9
ENGINES = ("polyasm", "wasmtime")
ORDERS = (("polyasm", "wasmtime"), ("wasmtime", "polyasm"))
WORKS = (("bench-empty", 3072382659), ("foo", 3010742253))
CONTROLLER_UID = 1001
RUNTIME_PREFIX = ("/usr/bin/sudo", "-n", "--")
ROUTE_READY_TIMEOUT_SECONDS = 30.0
HTTP_CLIENT_TIMEOUT_SECONDS = 30.0
PROCESS_GROUP_TERM_GRACE_SECONDS = 0.25
PROCESS_GROUP_CLEANUP_SECONDS = 1.0
PROCESS_GROUP_KILL = Path("/usr/bin/kill")
POLYASM_MAX_INSTRUCTIONS_PER_INVOCATION = 100_000_000
BPF_PROGRAM_TYPES = ("socket_filter", "xdp")
LANE_FIELDS = {
    "ebpf-kernel": "selected_lane_ebpf_kernel_completed",
    "ebpf-user": "selected_lane_ebpf_user_completed",
    "verilog-emulator": "selected_lane_verilog_emulator_completed",
    "wasm": "selected_lane_wasm_completed",
    "native": "selected_lane_native_completed",
}
ENGINE_FIELDS = {
    "kernel-ebpf": "actual_engine_kernel_ebpf_completed",
    "kernel-xdp": "actual_engine_kernel_xdp_completed",
    "user-ebpf": "actual_engine_user_ebpf_completed",
    "verilog-emulator": "actual_engine_verilog_emulator_completed",
    "internal-wasm": "actual_engine_internal_wasm_completed",
    "polyasm-machine": "actual_engine_polyasm_machine_completed",
    "native": "actual_engine_native_completed",
}
RETAINED_FIELDS = (
    "candidate_ebpf_kernel_retained",
    "candidate_ebpf_user_retained",
    "candidate_verilog_emulator_retained",
    "candidate_wasm_retained",
)
DIRECT_ENGINES = {
    "kernel-ebpf": ("ebpf-kernel", "ebpf"),
    "kernel-xdp": ("ebpf-kernel", "xdp"),
    "user-ebpf": ("ebpf-user", "ebpf"),
    "verilog-emulator": (
        "verilog-emulator", "verilog-xilinx-zynq-7000-100mhz"
    ),
    "native": None,
}
FALLBACK_ENGINES = {"internal-wasm", "polyasm-machine"}
NATIVE_TARGETS = {"native-aarch64", "native-riscv64", "native-x86_64"}


def module_digest(data: bytes) -> str:
    """Reproduce the runtime's four-word identity for one fixed byte string."""
    lanes = [0xCBF29CE484222325, 0x84222325CBF29CE4,
             0x9E3779B97F4A7C15, 0x517CC1B727220A95]
    mask = (1 << 64) - 1
    for index, byte in enumerate(data):
        for lane, value in enumerate(lanes):
            value ^= byte | (((index + lane) & mask) << 8)
            value = (value * (0x00000100000001B3 + (lane << 1))) & mask
            rotation = 17 + lane
            rotated = ((value >> rotation) | (value << (64 - rotation))) & mask
            lanes[lane] = value ^ rotated
    length = len(data)
    for lane, value in enumerate(lanes):
        rotation = 11 + lane
        rotated = ((length << rotation) | (length >> (64 - rotation))) & mask
        lanes[lane] = value ^ rotated
    return "".join(f"{value:016x}" for value in lanes)


BPF_LOADER_FINGERPRINT = module_digest(b"polyasm-raw-bpf-syscall-v1")


def parse_runtime_prefix(value: str) -> tuple[str, ...]:
    prefix = tuple(value.split(" "))
    if prefix != RUNTIME_PREFIX:
        raise ValueError("runtime prefix must be exact noninteractive sudo")
    return prefix


def kernel_fingerprint(identity: dict[str, object]) -> str:
    fields = (
        "wasm-replacement-kernel-v1",
        str(identity["kernel_release"]),
        str(identity["kernel_boot_id"]),
        str(identity["cap_eff"]),
        ",".join(map(str, identity["bpf_program_types"])),
        str(identity["bpf_loader_fingerprint"]),
    )
    return hashlib.sha256("\0".join(fields).encode("utf-8")).hexdigest()


def canonical_boot_id(value: object) -> bool:
    if not isinstance(value, str) or value.lower() != value:
        return False
    parts = value.split("-")
    return [len(part) for part in parts] == [8, 4, 4, 4, 12] and all(
        byte in "0123456789abcdef" for part in parts for byte in part
    )


def verify_runtime_identity(identity: object) -> None:
    if not isinstance(identity, dict) or set(identity) != {
        "bpf_loader_fingerprint", "bpf_program_types", "cap_eff",
        "controller_uid", "kernel_boot_id", "kernel_fingerprint",
        "kernel_release", "launcher", "runtime_uid",
    }:
        raise ValueError("replacement runtime identity schema drift")
    cap_eff = identity["cap_eff"]
    if (
        identity["launcher"] != list(RUNTIME_PREFIX)
        or type(identity["controller_uid"]) is not int
        or identity["controller_uid"] != CONTROLLER_UID
        or type(identity["runtime_uid"]) is not int
        or identity["runtime_uid"] != 0
        or identity["bpf_program_types"] != list(BPF_PROGRAM_TYPES)
        or identity["bpf_loader_fingerprint"] != BPF_LOADER_FINGERPRINT
        or not isinstance(cap_eff, str)
        or len(cap_eff) != 16
        or any(byte not in "0123456789abcdef" for byte in cap_eff)
        or any(int(cap_eff, 16) & (1 << capability) == 0
               for capability in (12, 39))
        or not isinstance(identity["kernel_release"], str)
        or not identity["kernel_release"]
        or any(byte.isspace() for byte in identity["kernel_release"])
        or not canonical_boot_id(identity["kernel_boot_id"])
        or identity["kernel_fingerprint"] != kernel_fingerprint(identity)
    ):
        raise ValueError("replacement runtime identity did not verify")


def fields(line: str, prefix: str) -> dict[str, str]:
    if not line.startswith(prefix + " "):
        raise ValueError(f"missing {prefix} record: {line!r}")
    pairs = [token.split("=", 1) for token in line.split()[1:]]
    if any(len(pair) != 2 for pair in pairs):
        raise ValueError(f"malformed {prefix} record")
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError(f"duplicate {prefix} field")
    return record


def hello_fields(output: str) -> dict[str, str]:
    prefix = "HELLO_WORLD_EXECUTION"
    candidates = [
        line for line in output.splitlines() if line.startswith(prefix + " ")
    ]
    if output.count(prefix) != 1 or len(candidates) != 1:
        raise ValueError(f"expected exactly one {prefix} record")
    record = fields(candidates[0], prefix)
    if record.get("schema") != "hello-world-v2":
        raise ValueError("hello-world record schema drift")
    return record


def canonical_count(value: str, label: str, nonzero: bool = False) -> int:
    if not value.isdecimal():
        raise ValueError(f"{label} is not an unsigned decimal")
    parsed = int(value)
    if value != str(parsed) or nonzero and parsed == 0:
        raise ValueError(f"{label} is not canonical")
    return parsed


def canonical_lane_target(lane: str, target: str) -> bool:
    return (
        lane == "ebpf-kernel" and target in {"ebpf", "xdp"}
        or lane == "ebpf-user" and target == "ebpf"
        or lane == "verilog-emulator"
        and target == "verilog-xilinx-zynq-7000-100mhz"
        or lane == "wasm" and target == "wasm"
        or lane == "native" and target in NATIVE_TARGETS
    )


def verify_selected_receipts(record: dict[str, str], label: str) -> None:
    receipts = record["receipts"]
    if not receipts or receipts == "-":
        raise ValueError(f"{label} selected receipt is empty")
    entries = receipts.split(",")
    lane_counts = {lane: 0 for lane in LANE_FIELDS}
    engine_counts = {engine: 0 for engine in ENGINE_FIELDS}
    epochs = set()
    for completion, token in enumerate(entries):
        parts = token.split(":")
        if len(parts) != 7:
            raise ValueError(f"{label} selected receipt field count differs")
        lane, target, engine, invocation, epoch, region, occurrence = parts
        if not canonical_lane_target(lane, target):
            raise ValueError(f"{label} selected lane/target is not canonical")
        if engine in DIRECT_ENGINES:
            direct = DIRECT_ENGINES[engine]
            if direct is None:
                if lane != "native" or target not in NATIVE_TARGETS:
                    raise ValueError(f"{label} native engine pairing differs")
            elif (lane, target) != direct:
                raise ValueError(f"{label} direct engine pairing differs")
        elif engine not in FALLBACK_ENGINES:
            raise ValueError(f"{label} selected engine is unknown")
        invocation_id = canonical_count(
            invocation, f"{label} invocation", nonzero=True
        )
        plan_epoch = canonical_count(epoch, f"{label} epoch", nonzero=True)
        canonical_count(region, f"{label} region")
        observed = canonical_count(occurrence, f"{label} completion")
        if observed != completion:
            raise ValueError(f"{label} completion order is not contiguous")
        if invocation_id == 0:
            raise ValueError(f"{label} invocation is zero")
        epochs.add(plan_epoch)
        lane_counts[lane] += 1
        engine_counts[engine] += 1
    if len(epochs) != 1:
        raise ValueError(f"{label} receipts do not share one plan epoch")
    declared_lanes = {
        lane: canonical_count(record[field], f"{label} {field}")
        for lane, field in LANE_FIELDS.items()
    }
    declared_engines = {
        engine: canonical_count(record[field], f"{label} {field}")
        for engine, field in ENGINE_FIELDS.items()
    }
    if (
        lane_counts != declared_lanes
        or engine_counts != declared_engines
        or sum(declared_lanes.values()) != len(entries)
        or sum(declared_engines.values()) != len(entries)
    ):
        raise ValueError(f"{label} selected receipt counts differ")


def verify_zero_selected(record: dict[str, str], label: str) -> None:
    if record["receipts"] != "-" or any(
        canonical_count(record[field], f"{label} {field}") != 0
        for field in (*LANE_FIELDS.values(), *ENGINE_FIELDS.values())
    ):
        raise ValueError(f"{label} must not claim PolyASM selected receipts")


def regular_file(path: Path, single_link: bool = False) -> bytes:
    current = Path(path.anchor)
    for part in path.parts[1:] if path.is_absolute() else path.parts:
        current /= part
        if current.is_symlink():
            raise ValueError(f"symbolic campaign input: {path}")
    stat = path.stat()
    if not path.is_file() or single_link and stat.st_nlink != 1:
        raise ValueError(f"campaign input is not regular with required links: {path}")
    data = path.read_bytes()
    if not data:
        raise ValueError(f"empty campaign input: {path}")
    return data


def exact_file(path: Path) -> bytes:
    return regular_file(path, single_link=True)


def hello_artifact_digest(engine: str, data: bytes) -> str:
    if engine == "polyasm":
        return module_digest(data)
    if engine == "wasmtime":
        return hashlib.sha256(data).hexdigest()
    raise ValueError(f"unknown hello-world engine: {engine}")


def verify_hello_artifact_copies(
    modules: dict[str, Path], authorities: dict[str, str]
) -> None:
    if set(modules) != set(ENGINES) or set(authorities) != set(ENGINES):
        raise ValueError("hello-world artifact inventory differs")
    for engine in ENGINES:
        observed = hello_artifact_digest(engine, exact_file(modules[engine]))
        if observed != authorities[engine]:
            label = "PolyASM" if engine == "polyasm" else "Wasmtime"
            raise ValueError(f"{label} hello-world digest changed")


def process_group_exists(process_group: int) -> bool:
    try:
        os.killpg(process_group, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def signal_process_group(
    process_group: int, signal_number: signal.Signals,
    prefix: tuple[str, ...],
) -> None:
    if not process_group_exists(process_group):
        return
    if prefix:
        result = subprocess.run(
            [
                *prefix, str(PROCESS_GROUP_KILL), "--signal", signal_number.name,
                "--", f"-{process_group}",
            ],
            text=True,
            capture_output=True,
            timeout=PROCESS_GROUP_CLEANUP_SECONDS,
        )
        if result.returncode != 0 and process_group_exists(process_group):
            raise RuntimeError(
                "privileged process-group signal failed: "
                + result.stdout + result.stderr
            )
        return
    try:
        os.killpg(process_group, signal_number)
    except ProcessLookupError:
        pass


def wait_process_group_gone(process_group: int) -> None:
    deadline = time.monotonic() + PROCESS_GROUP_CLEANUP_SECONDS
    while process_group_exists(process_group):
        if time.monotonic() >= deadline:
            raise RuntimeError("timed command process group survived SIGKILL")
        time.sleep(0.01)


def close_process_group(
    process: subprocess.Popen[str], prefix: tuple[str, ...],
    term_grace: float,
) -> tuple[str, str]:
    process_group = process.pid
    errors: list[Exception] = []
    try:
        signal_process_group(process_group, signal.SIGTERM, prefix)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        errors.append(error)
    grace_deadline = time.monotonic() + max(0.0, term_grace)
    while (
        process_group_exists(process_group)
        and time.monotonic() < grace_deadline
    ):
        time.sleep(0.01)
    try:
        signal_process_group(process_group, signal.SIGKILL, prefix)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        errors.append(error)
        try:
            process.kill()
        except ProcessLookupError:
            pass
    output: tuple[str, str] | None = None
    try:
        output = process.communicate(
            timeout=PROCESS_GROUP_CLEANUP_SECONDS
        )
    except subprocess.TimeoutExpired as error:
        errors.append(error)
    try:
        wait_process_group_gone(process_group)
    except RuntimeError as error:
        errors.append(error)
    if output is None:
        stdout = stderr = ""
    else:
        stdout, stderr = output
    if errors:
        raise RuntimeError(
            "process-group cleanup failed: "
            + "; ".join(str(error) for error in errors)
            + "\n" + stdout + stderr
        ) from errors[0]
    return stdout, stderr


def open_process_group(
    invocation: list[str], cwd: Path | None = None,
) -> subprocess.Popen[str]:
    return subprocess.Popen(
        invocation, cwd=cwd, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, start_new_session=True,
    )


def run(
    command: list[object], cwd: Path | None = None,
    prefix: tuple[str, ...] = (), deadline: float | None = None,
) -> subprocess.CompletedProcess[str]:
    invocation = [*prefix, *(str(part) for part in command)]
    if deadline is None:
        result = subprocess.run(
            invocation, cwd=cwd, text=True, capture_output=True
        )
    else:
        process = open_process_group(invocation, cwd)
        try:
            stdout, stderr = process.communicate(
                timeout=max(0.0, deadline - time.monotonic())
            )
        except subprocess.TimeoutExpired:
            try:
                stdout, stderr = close_process_group(process, prefix, 0.0)
            except RuntimeError as error:
                raise RuntimeError(
                    f"timed command cleanup failed: {' '.join(invocation)}\n"
                    + str(error)
                ) from error
            raise RuntimeError(
                f"command exceeded deadline: {' '.join(invocation)}\n"
                + stdout + stderr
            ) from None
        returncode = process.returncode
        if process_group_exists(process.pid):
            residual_grace = min(
                PROCESS_GROUP_TERM_GRACE_SECONDS,
                max(0.0, deadline - time.monotonic()),
            )
            try:
                close_process_group(process, prefix, residual_grace)
            except RuntimeError as error:
                raise RuntimeError(
                    f"bounded command residual cleanup failed: "
                    f"{' '.join(invocation)}\n{error}"
                ) from error
        result = subprocess.CompletedProcess(
            invocation, returncode, stdout, stderr
        )
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(invocation)}\n"
            + result.stdout + result.stderr
        )
    return result


def runtime_preflight(prefix: tuple[str, ...]) -> dict[str, object]:
    if os.getuid() != CONTROLLER_UID or prefix != RUNTIME_PREFIX:
        raise ValueError("replacement controller or runtime prefix differs")
    regular_file(PROCESS_GROUP_KILL)
    if not os.access(PROCESS_GROUP_KILL, os.X_OK):
        raise ValueError("process-group kill helper is not executable")
    probe = run([
        sys.executable,
        "-c",
        "import json,os;"
        "status=open('/proc/self/status',encoding='ascii').read().splitlines();"
        "cap=next(line.split()[1] for line in status if line.startswith('CapEff:'));"
        "release=open('/proc/sys/kernel/osrelease',encoding='ascii').read().strip();"
        "boot=open('/proc/sys/kernel/random/boot_id',encoding='ascii').read().strip();"
        "print(json.dumps({'runtime_uid':os.getuid(),'cap_eff':cap.lower(),"
        "'kernel_release':release,'kernel_boot_id':boot},sort_keys=True))",
    ], prefix=prefix)
    try:
        observed = json.loads(probe.stdout)
    except json.JSONDecodeError as error:
        raise ValueError("privileged runtime preflight is not JSON") from error
    if not isinstance(observed, dict) or set(observed) != {
        "cap_eff", "kernel_boot_id", "kernel_release", "runtime_uid"
    }:
        raise ValueError("privileged runtime preflight schema drift")
    feature = run([
        "/usr/sbin/bpftool", "feature", "probe", "kernel"
    ], prefix=prefix)
    lines = {line.strip() for line in feature.stdout.splitlines()}
    if any(
        f"eBPF program_type {program} is available" not in lines
        for program in BPF_PROGRAM_TYPES
    ):
        raise ValueError("privileged runtime lacks required BPF program types")
    identity = {
        **observed,
        "bpf_loader_fingerprint": BPF_LOADER_FINGERPRINT,
        "bpf_program_types": list(BPF_PROGRAM_TYPES),
        "controller_uid": os.getuid(),
        "launcher": list(prefix),
    }
    identity["kernel_fingerprint"] = kernel_fingerprint(identity)
    verify_runtime_identity(identity)
    return identity


def hello(args: argparse.Namespace, root: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    binaries = {"polyasm": args.hello_polyasm, "wasmtime": args.hello_wasmtime}
    modules: dict[str, Path] = {}
    artifact_authorities: dict[str, str] = {}
    for engine, source in (
        ("polyasm", args.hello_poly), ("wasmtime", args.hello_wasm)
    ):
        destination = root / f"hello-world.{engine}"
        destination.write_bytes(regular_file(source))
        artifact_authorities[engine] = hello_artifact_digest(
            engine, exact_file(destination)
        )
        modules[engine] = destination
    for path in binaries.values():
        regular_file(path)
    for work, work_id in WORKS:
        for order in ORDERS:
            for phase, count in (("warmup", WARMUP), ("measured", SAMPLES)):
                for trial in range(count):
                    pair_id = f"hello-{work}-{order[0]}-first-{phase}-{trial:02d}"
                    for position, engine in enumerate(order):
                        result = run([
                            str(binaries[engine]), "--module", str(modules[engine]),
                            "--work", work, "--expected-output", "42",
                        ], prefix=args.runtime_prefix)
                        record = hello_fields(result.stdout)
                        expected = {
                            "artifact", "clock", "elapsed_ns", "engine", "integrity",
                            "oracle", "output", "receipts", "schema", "start_ns",
                            "stop_ns", "timing_schema", "work", "work_id",
                            *LANE_FIELDS.values(), *ENGINE_FIELDS.values(),
                        }
                        if set(record) != expected:
                            raise ValueError("hello-world record schema drift")
                        start = canonical_count(
                            record["start_ns"], "hello-world start", nonzero=True
                        )
                        stop = canonical_count(
                            record["stop_ns"], "hello-world stop", nonzero=True
                        )
                        elapsed = canonical_count(
                            record["elapsed_ns"],
                            "hello-world elapsed",
                            nonzero=True,
                        )
                        if (
                            record["schema"] != "hello-world-v2"
                            or record["integrity"] != "verified"
                            or record["engine"] != engine
                            or record["work"] != work
                            or canonical_count(
                                record["work_id"], "hello-world work ID", nonzero=True
                            ) != work_id
                            or record["output"] != record["oracle"]
                            or canonical_count(
                                record["output"], "hello-world output"
                            ) != 42
                            or record["timing_schema"] != "dynstat-trial-v1"
                            or record["clock"] != "CLOCK_MONOTONIC_RAW"
                            or stop - start != elapsed
                        ):
                            raise ValueError("hello-world receipt did not verify")
                        if record["artifact"] != artifact_authorities[engine]:
                            if engine == "polyasm":
                                raise ValueError("PolyASM hello-world digest changed")
                            raise ValueError("Wasmtime hello-world digest changed")
                        if engine == "polyasm":
                            verify_selected_receipts(record, "PolyASM hello-world")
                        else:
                            verify_zero_selected(record, "Wasmtime hello-world")
                        if phase == "measured":
                            rows.append({
                                "pair_id": pair_id, "position": position,
                                "engine": engine, "workload": f"hello-{work}",
                                "start_ns": start,
                                "stop_ns": stop,
                                "elapsed_ns": elapsed,
                            })
    verify_hello_artifact_copies(modules, artifact_authorities)
    return rows


def free_ports() -> dict[str, int]:
    reservations: list[socket.socket] = []
    try:
        for _ in ENGINES:
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            reservations.append(sock)
        return {
            engine: int(sock.getsockname()[1])
            for engine, sock in zip(ENGINES, reservations, strict=True)
        }
    finally:
        for sock in reservations:
            sock.close()


def gateway(args: argparse.Namespace, binary: Path, engine: str, modules: Path,
            port: int, cwd: Path):
    command = [
        str(binary), "gateway", "--addr", f"127.0.0.1:{port}",
        "--max-local-threads", "1", "--watcher-dir", str(modules),
        "--edma-kind", "blocking",
    ]
    if engine == "polyasm":
        command += [
            "--polyasm-max-instructions-per-invocation",
            str(POLYASM_MAX_INSTRUCTIONS_PER_INVOCATION),
            "--polyasm-max-poll-calls-per-request", "1000000",
            "--polyasm-max-heap-alloc-calls-per-request", "1000000",
            "--polyasm-max-heap-dealloc-calls-per-request", "1000000",
            "--polyasm-max-input-bytes-per-request", "67108864",
            "--polyasm-max-output-bytes-per-request", "67108864",
        ]
    return open_process_group([*args.runtime_prefix, *command], cwd)


def wait_gateway(process: subprocess.Popen[str], port: int) -> None:
    for _ in range(200):
        if process.poll() is not None:
            out, err = process.communicate()
            raise RuntimeError(f"gateway exited before READY\n{out}{err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.05):
                return
        except OSError:
            time.sleep(0.025)
    raise RuntimeError("gateway did not bind")


def wait_route(process: subprocess.Popen[str], args: argparse.Namespace,
               engine: str, port: int, workload: str, body: Path | None,
               expected: Path, target: str) -> None:
    deadline = time.monotonic() + ROUTE_READY_TIMEOUT_SECONDS
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            out, err = process.communicate()
            raise RuntimeError(f"gateway exited before route readiness\n{out}{err}")
        try:
            client(
                args, engine, port, workload, None, body, expected, target,
                deadline=deadline,
            )
            return
        except (RuntimeError, ValueError) as error:
            last_error = error
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(0.05, remaining))
    raise RuntimeError(f"gateway route did not become ready: {last_error}")


def client(
    args: argparse.Namespace, engine: str, port: int, workload: str,
    cell: str | None, body: Path | None, expected: Path,
    target: str, deadline: float | None = None,
) -> tuple[int, int, int]:
    invocation_deadline = time.monotonic() + HTTP_CLIENT_TIMEOUT_SECONDS
    if deadline is not None:
        invocation_deadline = min(invocation_deadline, deadline)
    expected_body = exact_file(expected)
    command = [
        str(args.client), "bench-http", "--addr", f"127.0.0.1:{port}",
        "--method", "POST" if body else "GET", "--path", target,
        "--expected-body", str(expected), "--expected-status", "200",
        "--expected-response-bytes", str(len(expected_body)),
        "--expected-response-sha256", hashlib.sha256(expected_body).hexdigest(),
        "--evidence-workload", workload, "--s3-access-key", "replacement",
        "--s3-secret-key-file", str(args.secret),
        "--s3-datetime", "2026-08-09T00:00:00Z", "--warmup", "0",
        "--samples", "1", "--timeout-ms", "30000",
    ]
    if body:
        command += ["--body", str(body)]
    if cell:
        command += ["--evidence-cell", cell]
    result = run(
        command, prefix=args.runtime_prefix, deadline=invocation_deadline
    )
    timing = fields(result.stdout.splitlines()[-1], "WASM_REPLACEMENT_TIMING")
    if set(timing) != {
        "clock", "engine_client", "evidence_cell", "integrity",
        "raw_intervals", "schema", "timing_schema", "workload",
    }:
        raise ValueError("HTTP timing record schema drift")
    if (
        timing["schema"] != "wasm-replacement-timing-v1"
        or timing["integrity"] != "verified"
        or timing["workload"] != workload
        or timing["engine_client"] != "shared"
        or timing["evidence_cell"] != (cell or "-")
        or timing["timing_schema"] != "dynstat-trial-v1"
        or timing["clock"] != "CLOCK_MONOTONIC_RAW"
    ):
        raise ValueError("HTTP timing receipt did not verify")
    interval = timing["raw_intervals"].split(":")
    if len(interval) != 3:
        raise ValueError("HTTP raw interval is malformed")
    parsed = tuple(
        canonical_count(value, "HTTP raw interval", nonzero=True)
        for value in interval
    )
    if parsed[1] - parsed[0] != parsed[2]:
        raise ValueError("HTTP raw interval is not self-consistent")
    return parsed


def response_identity(status: int, size: int, digest: str) -> str:
    descriptor = f"status={status};bytes={size};sha256={digest}".encode("ascii")
    return "bytes:" + module_digest(b"polyasm-output-v1:bytes" + descriptor)


def verify_polyasm_gateway_record(
    record: dict[str, str], label: str
) -> None:
    expected = {
        "artifact", "cell", "integrity", "method", "module",
        "oracle_identity", "output_identity", "plan_optimal", "receipts",
        "response_bytes", "response_sha256", "schema", "status", "target",
        "work_id", "workload", *LANE_FIELDS.values(),
        *ENGINE_FIELDS.values(), *RETAINED_FIELDS,
    }
    if set(record) != expected:
        raise ValueError(f"{label} record schema drift")
    if (
        record["schema"] != "selected-plan-v7"
        or record["integrity"] != "verified"
        or record["plan_optimal"] != "true"
        or canonical_count(record["work_id"], f"{label} work ID", True)
        != 3036732459
        or record["output_identity"] != record["oracle_identity"]
        or not record["output_identity"].startswith("bytes:")
        or len(record["output_identity"]) != 70
        or any(
            byte not in "0123456789abcdef"
            for byte in record["output_identity"][6:]
        )
        or any(
            canonical_count(record[field], f"{label} {field}", True) == 0
            for field in RETAINED_FIELDS
        )
    ):
        raise ValueError(f"{label} selected-plan authority differs")
    verify_selected_receipts(record, label)


def verify_wasmtime_gateway_record(
    record: dict[str, str], label: str
) -> None:
    if set(record) != {
        "artifact", "cell", "integrity", "module", "schema", "workload"
    } or record["schema"] != "wasm-replacement-v1" or record[
        "integrity"
    ] != "verified":
        raise ValueError(f"{label} record schema drift")


def self_test_selected_receipts() -> None:
    receipts = (
        "ebpf-kernel:ebpf:kernel-ebpf:1:1:0:0,"
        "ebpf-user:ebpf:user-ebpf:2:1:0:1,"
        "verilog-emulator:verilog-xilinx-zynq-7000-100mhz:"
        "verilog-emulator:3:1:0:2,"
        "wasm:wasm:polyasm-machine:4:1:0:3"
    )
    selected = {
        "receipts": receipts,
        **{field: "0" for field in LANE_FIELDS.values()},
        **{field: "0" for field in ENGINE_FIELDS.values()},
    }
    selected.update({
        "selected_lane_ebpf_kernel_completed": "1",
        "selected_lane_ebpf_user_completed": "1",
        "selected_lane_verilog_emulator_completed": "1",
        "selected_lane_wasm_completed": "1",
        "actual_engine_kernel_ebpf_completed": "1",
        "actual_engine_user_ebpf_completed": "1",
        "actual_engine_verilog_emulator_completed": "1",
        "actual_engine_polyasm_machine_completed": "1",
    })
    gateway = {
        "artifact": "0" * 64,
        "cell": "-",
        "integrity": "verified",
        "method": "GET",
        "module": "control.poly",
        "oracle_identity": "bytes:" + "0" * 64,
        "output_identity": "bytes:" + "0" * 64,
        "plan_optimal": "true",
        "response_bytes": "0",
        "response_sha256": "0" * 64,
        "schema": "selected-plan-v7",
        "status": "200",
        "target": "/control",
        "work_id": "3036732459",
        "workload": "s3",
        **{field: "1" for field in RETAINED_FIELDS},
        **selected,
    }
    verify_polyasm_gateway_record(gateway, "v7 positive control")
    repeated = dict(gateway)
    repeated["receipts"] += ",wasm:wasm:polyasm-machine:4:1:0:4"
    repeated["selected_lane_wasm_completed"] = "2"
    repeated["actual_engine_polyasm_machine_completed"] = "2"
    verify_polyasm_gateway_record(repeated, "v7 repeated-base control")
    mutations = {
        "old schema": ("schema", "selected-plan-v6"),
        "unknown tag": (
            "receipts", receipts.replace("wasm:wasm:", "unknown:wasm:")
        ),
        "unknown engine": (
            "receipts", receipts.replace(
                "polyasm-machine:4:1:0:3", "unknown-engine:4:1:0:3"
            )
        ),
        "bad pairing": (
            "receipts", receipts.replace(
                "ebpf-kernel:ebpf:kernel-ebpf",
                "ebpf-user:ebpf:kernel-ebpf",
            )
        ),
        "zero": ("receipts", receipts.replace(":1:1:0:0", ":0:1:0:0")),
        "count": ("selected_lane_ebpf_kernel_completed", "2"),
        "occurrence": (
            "receipts", receipts.replace(
                "polyasm-machine:4:1:0:3", "polyasm-machine:4:1:0:9"
            )
        ),
        "zero retained": ("candidate_wasm_retained", "0"),
        "wrong type": ("output_identity", "u64:" + "0" * 64),
    }
    for name, (field, value) in mutations.items():
        changed = dict(gateway)
        changed[field] = value
        try:
            verify_polyasm_gateway_record(changed, f"v7 {name} control")
        except ValueError:
            pass
        else:
            raise ValueError(f"v7 {name} negative control failed")
    for line in (
        "junk POLYASM_WORK_EXECUTION field=value",
        "POLYASM_WORK_EXECUTION garbage",
    ):
        try:
            fields(line, "POLYASM_WORK_EXECUTION")
        except ValueError:
            pass
        else:
            raise ValueError("v7 garbage negative control failed")
    wasmtime = {
        "receipts": "-",
        **{field: "0" for field in LANE_FIELDS.values()},
        **{field: "0" for field in ENGINE_FIELDS.values()},
    }
    verify_zero_selected(wasmtime, "Wasmtime positive control")
    wasmtime["selected_lane_wasm_completed"] = "1"
    try:
        verify_zero_selected(wasmtime, "Wasmtime count control")
    except ValueError:
        pass
    else:
        raise ValueError("Wasmtime count negative control failed")


def self_test_hello_artifact_copies() -> None:
    path = Path(__file__)
    payload = exact_file(path)
    modules = {engine: path for engine in ENGINES}
    authorities = {
        engine: hello_artifact_digest(engine, payload) for engine in ENGINES
    }
    if (
        authorities["polyasm"] != module_digest(payload)
        or authorities["wasmtime"] != hashlib.sha256(payload).hexdigest()
    ):
        raise ValueError("hello-world artifact authority differs")
    verify_hello_artifact_copies(modules, authorities)
    for engine in ENGINES:
        changed = dict(authorities)
        changed[engine] = hello_artifact_digest(engine, payload + b" changed")
        try:
            verify_hello_artifact_copies(modules, changed)
        except ValueError:
            pass
        else:
            raise ValueError(
                f"{engine} hello-world mutation negative control failed"
            )


def self_test_hello_fields() -> None:
    record = "HELLO_WORLD_EXECUTION schema=hello-world-v2 integrity=verified"
    observed = hello_fields(
        "Foo linking diagnostics\nFoo execution diagnostics\n" + record + "\n"
    )
    if observed != {"schema": "hello-world-v2", "integrity": "verified"}:
        raise ValueError("hello-world multiline positive control failed")
    rejections = {
        "missing": "Foo linking diagnostics\nFoo execution diagnostics\n",
        "duplicate": record + "\n" + record + "\n",
        "embedded": "diagnostic: " + record + "\n",
        "exact plus embedded": record + "\ndiagnostic: " + record + "\n",
        "indented": "  " + record + "\n",
        "old schema": record.replace("hello-world-v2", "hello-world-v1"),
    }
    for label, output in rejections.items():
        try:
            hello_fields(output)
        except ValueError:
            pass
        else:
            raise ValueError(f"hello-world {label} negative control failed")


def self_test_process_group_deadline() -> None:
    global HTTP_CLIENT_TIMEOUT_SECONDS, ROUTE_READY_TIMEOUT_SECONDS

    controller_process_group = os.getpgrp()
    success = run(
        [sys.executable, "-c", "print('bounded-success')"],
        deadline=time.monotonic() + 2.0,
    )
    if success.stdout != "bounded-success\n" or success.stderr:
        raise ValueError("bounded command positive control failed")
    try:
        run(
            [sys.executable, "-c", "raise SystemExit(7)"],
            deadline=time.monotonic() + 2.0,
        )
    except RuntimeError as error:
        if not str(error).startswith("command failed (7):"):
            raise ValueError("bounded command exit control changed") from error
    else:
        raise ValueError("bounded command nonzero negative control failed")

    residual_fixture = """
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

child = subprocess.Popen(
    [
        sys.executable,
        "-c",
        "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
    ],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
Path(sys.argv[1]).write_text(
    f"{os.getpid()} {child.pid} {os.getpgrp()} {os.getpgid(child.pid)}",
    encoding="ascii",
)
print(f"residual-parent-{sys.argv[2]}")
raise SystemExit(int(sys.argv[2]))
"""
    with tempfile.TemporaryDirectory(
        prefix="wasm-replacement-residual-group-"
    ) as directory:
        root = Path(directory)
        for exit_code in (0, 7):
            pid_file = root / f"pids-{exit_code}"
            try:
                result = run(
                    [
                        sys.executable, "-c", residual_fixture,
                        pid_file, exit_code,
                    ],
                    deadline=time.monotonic() + 2.0,
                )
            except RuntimeError as error:
                if (
                    exit_code != 7
                    or not str(error).startswith("command failed (7):")
                    or "residual-parent-7\n" not in str(error)
                ):
                    raise ValueError(
                        "bounded residual nonzero control changed"
                    ) from error
            else:
                if (
                    exit_code != 0
                    or result.returncode != 0
                    or result.stdout != "residual-parent-0\n"
                    or result.stderr
                ):
                    raise ValueError("bounded residual success control changed")
            identities = pid_file.read_text(encoding="ascii").split()
            survivors = [
                int(identity) for identity in identities[:2]
                if identity.isdecimal()
                and Path(f"/proc/{identity}").exists()
            ]
            for process_id in survivors:
                try:
                    os.kill(process_id, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if (
                len(identities) != 4
                or any(not identity.isdecimal() for identity in identities)
                or identities[2] != identities[3]
                or int(identities[2]) == controller_process_group
                or survivors
            ):
                raise ValueError(
                    f"bounded residual exit {exit_code} left an orphan process"
                )

    fixture = """
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

child = subprocess.Popen([
    sys.executable,
    "-c",
    "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
])
Path(sys.argv[1]).write_text(
    f"{os.getpid()} {child.pid} {os.getpgrp()} {os.getpgid(child.pid)}",
    encoding="ascii",
)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(60)
"""
    launcher_source = """
import os
import sys

os.execv(sys.argv[1], sys.argv[1:])
"""
    with tempfile.TemporaryDirectory(
        prefix="wasm-replacement-deadline-"
    ) as directory:
        root = Path(directory)
        launcher = root / "prefix.py"
        launcher.write_text(launcher_source, encoding="utf-8")
        pid_file = root / "pids"
        started = time.monotonic()
        try:
            run(
                [sys.executable, "-c", fixture, pid_file],
                prefix=(sys.executable, str(launcher)),
                deadline=started + 2.0,
            )
        except RuntimeError as error:
            if not str(error).startswith("command exceeded deadline:"):
                raise ValueError("bounded command timeout control changed") from error
        else:
            raise ValueError("bounded command timeout negative control failed")
        if time.monotonic() - started > 4.0:
            raise ValueError("bounded command exceeded cleanup allowance")
        identities = pid_file.read_text(encoding="ascii").split()
        if (
            len(identities) != 4
            or any(
                not identity.isdecimal() or int(identity) <= 0
                for identity in identities
            )
            or identities[2] != identities[3]
            or int(identities[2]) == controller_process_group
        ):
            raise ValueError("bounded command PID fixture differs")
        survivors = [
            int(identity) for identity in identities[:2]
            if Path(f"/proc/{identity}").exists()
        ]
        for process_id in survivors:
            try:
                os.kill(process_id, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if survivors:
            raise ValueError("bounded command left an orphan process")

    route_fixture = f"""#!{sys.executable}
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

child = subprocess.Popen([
    sys.executable,
    "-c",
    "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
])
secret = Path(sys.argv[sys.argv.index("--s3-secret-key-file") + 1])
secret.with_name("route-pids").write_text(
    f"{{os.getpid()}} {{child.pid}} {{os.getpgrp()}} {{os.getpgid(child.pid)}}",
    encoding="ascii",
)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(60)
"""

    class ReadyGateway:
        @staticmethod
        def poll():
            return None

        @staticmethod
        def communicate():
            raise ValueError("ready gateway must not be consumed")

    with tempfile.TemporaryDirectory(
        prefix="wasm-replacement-route-deadline-"
    ) as directory:
        root = Path(directory)
        executable = root / "client.py"
        executable.write_text(route_fixture, encoding="utf-8")
        executable.chmod(0o755)
        expected = root / "expected"
        expected.write_bytes(b"expected")
        secret = root / "secret"
        secret.write_text("secret", encoding="ascii")
        args = argparse.Namespace(
            client=executable, runtime_prefix=(), secret=secret
        )
        saved_timeout = ROUTE_READY_TIMEOUT_SECONDS
        ROUTE_READY_TIMEOUT_SECONDS = 1.0
        started = time.monotonic()
        try:
            wait_route(
                ReadyGateway(), args, "polyasm", 1, "get-http", None,
                expected, "/",
            )
        except RuntimeError as error:
            if not str(error).startswith(
                "gateway route did not become ready: "
                "command exceeded deadline:"
            ):
                raise ValueError("route deadline control changed") from error
        else:
            raise ValueError("route deadline negative control failed")
        finally:
            ROUTE_READY_TIMEOUT_SECONDS = saved_timeout
        if time.monotonic() - started > 3.0:
            raise ValueError("route deadline exceeded cleanup allowance")
        identities = (root / "route-pids").read_text(encoding="ascii").split()
        survivors = [
            int(identity) for identity in identities[:2]
            if identity.isdecimal() and Path(f"/proc/{identity}").exists()
        ]
        for process_id in survivors:
            try:
                os.kill(process_id, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if (
            len(identities) != 4
            or any(not identity.isdecimal() for identity in identities)
            or identities[2] != identities[3]
            or int(identities[2]) == controller_process_group
            or survivors
        ):
            raise ValueError("route deadline left an orphan process")

        saved_client_timeout = HTTP_CLIENT_TIMEOUT_SECONDS
        HTTP_CLIENT_TIMEOUT_SECONDS = 1.0
        started = time.monotonic()
        try:
            client(
                args, "polyasm", 1, "get-http", "measured-control",
                None, expected, "/",
            )
        except RuntimeError as error:
            if not str(error).startswith("command exceeded deadline:"):
                raise ValueError("HTTP client deadline control changed") from error
        else:
            raise ValueError("HTTP client deadline negative control failed")
        finally:
            HTTP_CLIENT_TIMEOUT_SECONDS = saved_client_timeout
        if time.monotonic() - started > 3.0:
            raise ValueError("HTTP client deadline exceeded cleanup allowance")
        identities = (root / "route-pids").read_text(encoding="ascii").split()
        survivors = [
            int(identity) for identity in identities[:2]
            if identity.isdecimal() and Path(f"/proc/{identity}").exists()
        ]
        for process_id in survivors:
            try:
                os.kill(process_id, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if (
            len(identities) != 4
            or any(not identity.isdecimal() for identity in identities)
            or identities[2] != identities[3]
            or int(identities[2]) == controller_process_group
            or survivors
        ):
            raise ValueError("HTTP client deadline left an orphan process")

    gateway_fixture = f"""#!{sys.executable}
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

child = subprocess.Popen([
    sys.executable,
    "-c",
    "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
])
modules = Path(sys.argv[sys.argv.index("--watcher-dir") + 1])
(modules / "gateway-pids").write_text(
    f"{{os.getpid()}} {{child.pid}} {{os.getpgrp()}} {{os.getpgid(child.pid)}}",
    encoding="ascii",
)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(60)
"""
    with tempfile.TemporaryDirectory(
        prefix="wasm-replacement-gateway-cleanup-"
    ) as directory:
        root = Path(directory)
        launcher = root / "prefix.py"
        launcher.write_text(launcher_source, encoding="utf-8")
        executable = root / "gateway.py"
        executable.write_text(gateway_fixture, encoding="utf-8")
        executable.chmod(0o755)
        args = argparse.Namespace(
            runtime_prefix=(sys.executable, str(launcher))
        )
        process = gateway(
            args, executable, "wasmtime", root, 1, root
        )
        pid_file = root / "gateway-pids"
        ready_deadline = time.monotonic() + 2.0
        while not pid_file.exists() and process.poll() is None:
            if time.monotonic() >= ready_deadline:
                break
            time.sleep(0.01)
        if not pid_file.exists():
            close_process_group(
                process, args.runtime_prefix,
                PROCESS_GROUP_TERM_GRACE_SECONDS,
            )
            raise ValueError("gateway cleanup fixture did not start")
        stdout, stderr = close_process_group(
            process, args.runtime_prefix,
            PROCESS_GROUP_TERM_GRACE_SECONDS,
        )
        if stdout or stderr:
            raise ValueError("gateway cleanup fixture emitted output")
        identities = pid_file.read_text(encoding="ascii").split()
        survivors = [
            int(identity) for identity in identities[:2]
            if identity.isdecimal() and Path(f"/proc/{identity}").exists()
        ]
        for process_id in survivors:
            try:
                os.kill(process_id, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if (
            len(identities) != 4
            or any(not identity.isdecimal() for identity in identities)
            or identities[2] != identities[3]
            or int(identities[2]) == controller_process_group
            or survivors
        ):
            raise ValueError("gateway cleanup left an orphan process")

    with tempfile.TemporaryDirectory(
        prefix="wasm-replacement-second-gateway-spawn-"
    ) as directory:
        root = Path(directory)
        executable = root / "gateway.py"
        executable.write_text(gateway_fixture, encoding="utf-8")
        executable.chmod(0o755)
        inputs = {}
        for name in ("get-poly", "get-wasm", "log-poly", "log-wasm"):
            path = root / name
            path.write_bytes(name.encode("ascii"))
            inputs[name] = path
        campaign_root = root / "campaign"
        campaign_root.mkdir()
        pid_file = campaign_root / "polyasm-modules" / "gateway-pids"
        args = argparse.Namespace(
            client=executable,
            get_poly=inputs["get-poly"],
            get_wasm=inputs["get-wasm"],
            log_poly=inputs["log-poly"],
            log_wasm=inputs["log-wasm"],
            polyasm_gateway=executable,
            runtime_prefix=(),
            wasm_gateway=executable,
        )
        opened = []

        def fail_second_gateway(
            fixture_args, binary, engine, modules, port, cwd,
        ):
            if opened:
                raise RuntimeError("second gateway spawn control")
            process = gateway(
                fixture_args, binary, engine, modules, port, cwd
            )
            opened.append(process)
            ready_deadline = time.monotonic() + 2.0
            while not pid_file.exists() and process.poll() is None:
                if time.monotonic() >= ready_deadline:
                    break
                time.sleep(0.01)
            if not pid_file.exists():
                close_process_group(
                    process, fixture_args.runtime_prefix,
                    PROCESS_GROUP_TERM_GRACE_SECONDS,
                )
                raise ValueError("first gateway spawn fixture did not start")
            return process

        try:
            http(args, campaign_root, fail_second_gateway)
        except RuntimeError as error:
            if str(error) != "second gateway spawn control":
                raise ValueError(
                    "second gateway spawn failure control changed"
                ) from error
        else:
            raise ValueError("second gateway spawn negative control failed")
        identities = pid_file.read_text(encoding="ascii").split()
        survivors = [
            int(identity) for identity in identities[:2]
            if identity.isdecimal() and Path(f"/proc/{identity}").exists()
        ]
        for process_id in survivors:
            try:
                os.kill(process_id, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if (
            len(opened) != 1
            or len(identities) != 4
            or any(not identity.isdecimal() for identity in identities)
            or identities[2] != identities[3]
            or int(identities[2]) != opened[0].pid
            or int(identities[2]) == controller_process_group
            or survivors
        ):
            raise ValueError("second gateway spawn failure left an orphan")


def self_test_privileged_gateway_cleanup() -> None:
    residual_fixture = """
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

child = subprocess.Popen(
    [
        sys.executable,
        "-c",
        "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
    ],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
Path(sys.argv[1]).write_text(
    f"{os.getpid()} {child.pid} {os.getpgrp()} {os.getpgid(child.pid)}",
    encoding="ascii",
)
print(f"privileged-residual-{sys.argv[2]}")
raise SystemExit(int(sys.argv[2]))
"""
    with tempfile.TemporaryDirectory(
        prefix="wasm-replacement-privileged-residual-"
    ) as directory:
        root = Path(directory)
        for exit_code in (0, 7):
            pid_file = root / f"pids-{exit_code}"
            try:
                result = run(
                    [
                        sys.executable, "-c", residual_fixture,
                        pid_file, exit_code,
                    ],
                    prefix=RUNTIME_PREFIX,
                    deadline=time.monotonic() + 2.0,
                )
            except RuntimeError as error:
                if (
                    exit_code != 7
                    or not str(error).startswith("command failed (7):")
                    or "privileged-residual-7\n" not in str(error)
                ):
                    raise ValueError(
                        "privileged residual nonzero control changed"
                    ) from error
            else:
                if (
                    exit_code != 0
                    or result.returncode != 0
                    or result.stdout != "privileged-residual-0\n"
                    or result.stderr
                ):
                    raise ValueError(
                        "privileged residual success control changed"
                    )
            identities = pid_file.read_text(encoding="ascii").split()
            survivors = [
                int(identity) for identity in identities[:2]
                if identity.isdecimal()
                and Path(f"/proc/{identity}").exists()
            ]
            for process_id in survivors:
                try:
                    subprocess.run(
                        [
                            *RUNTIME_PREFIX, str(PROCESS_GROUP_KILL),
                            "--signal", signal.SIGKILL.name, "--",
                            str(process_id),
                        ],
                        check=False, capture_output=True, text=True,
                        timeout=PROCESS_GROUP_CLEANUP_SECONDS,
                    )
                except subprocess.SubprocessError:
                    pass
            if (
                len(identities) != 4
                or any(not identity.isdecimal() for identity in identities)
                or identities[2] != identities[3]
                or int(identities[2]) == os.getpgrp()
                or survivors
            ):
                raise ValueError(
                    f"privileged residual exit {exit_code} left an orphan"
                )

    fixture = f"""#!{sys.executable}
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

child = subprocess.Popen([
    sys.executable,
    "-c",
    "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
])
modules = Path(sys.argv[sys.argv.index("--watcher-dir") + 1])
(modules / "gateway-pids").write_text(
    f"{{os.getpid()}} {{child.pid}} {{os.getpgrp()}} {{os.getpgid(child.pid)}}",
    encoding="ascii",
)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(60)
"""
    with tempfile.TemporaryDirectory(
        prefix="wasm-replacement-privileged-gateway-"
    ) as directory:
        root = Path(directory)
        executable = root / "gateway.py"
        executable.write_text(fixture, encoding="utf-8")
        executable.chmod(0o755)
        args = argparse.Namespace(runtime_prefix=RUNTIME_PREFIX)
        process = gateway(
            args, executable, "wasmtime", root, 1, root
        )
        process_group = process.pid
        pid_file = root / "gateway-pids"
        ready_deadline = time.monotonic() + 2.0
        while not pid_file.exists() and process.poll() is None:
            if time.monotonic() >= ready_deadline:
                break
            time.sleep(0.01)
        if not pid_file.exists():
            close_process_group(
                process, RUNTIME_PREFIX,
                PROCESS_GROUP_TERM_GRACE_SECONDS,
            )
            raise ValueError("privileged gateway cleanup fixture did not start")
        stdout, stderr = close_process_group(
            process, RUNTIME_PREFIX, PROCESS_GROUP_TERM_GRACE_SECONDS,
        )
        if stdout or stderr:
            raise ValueError("privileged gateway cleanup fixture emitted output")
        identities = pid_file.read_text(encoding="ascii").split()
        survivors = [
            int(identity) for identity in identities[:2]
            if identity.isdecimal() and Path(f"/proc/{identity}").exists()
        ]
        for process_id in survivors:
            try:
                subprocess.run(
                    [
                        *RUNTIME_PREFIX, str(PROCESS_GROUP_KILL),
                        "--signal", signal.SIGKILL.name, "--",
                        str(process_id),
                    ],
                    check=False, capture_output=True, text=True,
                    timeout=PROCESS_GROUP_CLEANUP_SECONDS,
                )
            except subprocess.SubprocessError:
                pass
        if (
            len(identities) != 4
            or any(not identity.isdecimal() for identity in identities)
            or identities[2] != str(process_group)
            or identities[3] != str(process_group)
            or survivors
        ):
            raise ValueError("privileged gateway cleanup left an orphan process")


def http(
    args: argparse.Namespace, root: Path, gateway_opener=gateway,
) -> list[dict[str, object]]:
    regular_file(args.wasm_gateway)
    regular_file(args.polyasm_gateway)
    regular_file(args.client)
    regular_file(args.get_wasm)
    regular_file(args.get_poly)
    regular_file(args.log_wasm)
    regular_file(args.log_poly)
    wasm_dir, poly_dir = root / "wasm-modules", root / "polyasm-modules"
    wasm_dir.mkdir()
    poly_dir.mkdir()
    for source, destination in (
        (args.get_wasm, wasm_dir / args.get_wasm.name),
        (args.log_wasm, wasm_dir / args.log_wasm.name),
        (args.get_poly, poly_dir / args.get_poly.name),
        (args.log_poly, poly_dir / args.log_poly.name),
    ):
        destination.write_bytes(regular_file(source))
        exact_file(destination)
    input_path = root / "input.log"
    expected_path = root / "expected.log"
    input_path.write_bytes(b"keep one\ndrop two\nkeep three\n")
    expected_path.write_bytes(b"keep one\nkeep three\n")
    args.secret = root / "secret"
    args.secret.write_text("replacement-secret", encoding="utf-8")
    specs = {
        "get-http": (None, input_path,
                     "/scenario/get/wasm?path=" + quote(str(input_path), safe="")),
        "log-filter-http": (input_path, expected_path,
                            "/scenario/log-filter/wasm?pattern=%5Ekeep%20&sha256=false"),
    }
    module_authority = {
        "polyasm": {
            "get-http": (
                args.get_poly.name,
                module_digest(exact_file(poly_dir / args.get_poly.name)),
            ),
            "log-filter-http": (
                args.log_poly.name,
                module_digest(exact_file(poly_dir / args.log_poly.name)),
            ),
        },
        "wasmtime": {
            "get-http": (
                args.get_wasm.name,
                hashlib.sha256(
                    exact_file(wasm_dir / args.get_wasm.name)
                ).hexdigest(),
            ),
            "log-filter-http": (
                args.log_wasm.name,
                hashlib.sha256(
                    exact_file(wasm_dir / args.log_wasm.name)
                ).hexdigest(),
            ),
        },
    }
    response_authority = {}
    for workload, (body, expected, target) in specs.items():
        expected_body = exact_file(expected)
        digest = hashlib.sha256(expected_body).hexdigest()
        response_authority[workload] = {
            "bytes": len(expected_body),
            "identity": response_identity(200, len(expected_body), digest),
            "method": "POST" if body else "GET",
            "sha256": digest,
            "target": target,
        }
    ports = free_ports()
    processes = {}
    rows: list[dict[str, object]] = []
    expected_cells = {engine: set() for engine in ENGINES}
    try:
        processes["polyasm"] = gateway_opener(
            args, args.polyasm_gateway, "polyasm", poly_dir,
            ports["polyasm"], root,
        )
        processes["wasmtime"] = gateway_opener(
            args, args.wasm_gateway, "wasmtime", wasm_dir,
            ports["wasmtime"], root,
        )
        for engine in ENGINES:
            wait_gateway(processes[engine], ports[engine])
            for workload, (body, expected, target) in specs.items():
                wait_route(processes[engine], args, engine, ports[engine],
                           workload, body, expected, target)
        for workload, (body, expected, target) in specs.items():
            for order in ORDERS:
                for _ in range(WARMUP):
                    for engine in order:
                        client(args, engine, ports[engine], workload, None, body, expected, target)
                for trial in range(SAMPLES):
                    pair_id = f"{workload}-{order[0]}-first-{trial:02d}"
                    for position, engine in enumerate(order):
                        cell = f"{pair_id}-{engine}"
                        start, stop, elapsed = client(
                            args, engine, ports[engine], workload, cell,
                            body, expected, target,
                        )
                        expected_cells[engine].add(cell)
                        rows.append({"pair_id": pair_id, "position": position,
                                     "engine": engine, "workload": workload,
                                     "start_ns": start, "stop_ns": stop,
                                     "elapsed_ns": elapsed})
    finally:
        logs = {}
        cleanup_errors = []
        for engine, process in processes.items():
            try:
                out, err = close_process_group(
                    process, args.runtime_prefix,
                    PROCESS_GROUP_TERM_GRACE_SECONDS,
                )
            except RuntimeError as error:
                cleanup_errors.append(f"{engine}: {error}")
                logs[engine] = ""
            else:
                logs[engine] = out + err
        if cleanup_errors:
            raise RuntimeError(
                "gateway process-group cleanup failed\n"
                + "\n".join(cleanup_errors)
            )
    for engine, prefix in (("polyasm", "POLYASM_WORK_EXECUTION"),
                           ("wasmtime", "WASM_WORK_EXECUTION")):
        if engine == "polyasm" and "POLYASM_WORK_EXECUTION_ERROR" in logs[engine]:
            raise ValueError("PolyASM gateway reported failed execution evidence")
        cells = []
        inventory = []
        for line in logs[engine].splitlines():
            if prefix not in line:
                continue
            record = fields(line, prefix)
            label = f"{engine} gateway"
            if engine == "polyasm":
                verify_polyasm_gateway_record(record, label)
            else:
                verify_wasmtime_gateway_record(record, label)
            workload = record["workload"]
            if workload not in specs:
                raise ValueError(f"{label} workload is unknown")
            module_name, artifact = module_authority[engine][workload]
            if record["module"] != module_name or record["artifact"] != artifact:
                raise ValueError(f"{label} module identity differs")
            cell = record["cell"]
            if engine == "polyasm":
                authority = response_authority[workload]
                status = canonical_count(record["status"], f"{label} status", True)
                response_bytes = canonical_count(
                    record["response_bytes"], f"{label} response bytes"
                )
                if (
                    record["method"] != authority["method"]
                    or record["target"] != authority["target"]
                    or status != 200
                    or response_bytes != authority["bytes"]
                    or record["response_sha256"] != authority["sha256"]
                    or record["output_identity"] != authority["identity"]
                    or record["oracle_identity"] != authority["identity"]
                ):
                    raise ValueError(f"{label} request/output oracle join differs")
            if cell == "-":
                inventory.append(workload)
            else:
                cells.append(cell)
        if (
            len(cells) != len(set(cells))
            or set(cells) != expected_cells[engine]
            or engine == "polyasm"
            and set(inventory) != set(specs)
        ):
            raise ValueError(f"{engine} gateway receipt/cell join is not exact")
    return rows


def verify_pairs(rows: list[dict[str, object]]) -> dict[str, dict[str, int]]:
    pairs: dict[tuple[str, str], dict[str, int]] = {}
    for row in rows:
        key = str(row["workload"]), str(row["pair_id"])
        engine = str(row["engine"])
        if engine in pairs.setdefault(key, {}):
            raise ValueError("duplicate replacement pair member")
        pairs[key][engine] = int(row["elapsed_ns"])
    if any(set(pair) != set(ENGINES) for pair in pairs.values()):
        raise ValueError("incomplete replacement pair")
    summary = {}
    for workload in sorted({key[0] for key in pairs}):
        values = {engine: [pair[engine] for (name, _), pair in pairs.items()
                           if name == workload] for engine in ENGINES}
        medians = {engine: int(statistics.median(samples))
                   for engine, samples in values.items()}
        if medians["polyasm"] > medians["wasmtime"]:
            raise ValueError(f"{workload}: PolyASM is slower than Wasmtime")
        summary[workload] = medians
    return summary


def verify_report(path: Path) -> None:
    data = exact_file(path)

    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate report key: {key}")
            result[key] = value
        return result

    report = json.loads(data.decode("utf-8", errors="strict"),
                        object_pairs_hook=object_pairs)
    if set(report) != {"pairs", "rows", "runtime", "schema", "summary"}:
        raise ValueError("replacement report schema drift")
    if (
        report["schema"] != "wasm-replacement-campaign-v2"
        or type(report["pairs"]) is not int
        or report["pairs"] != 72
    ):
        raise ValueError("replacement report identity/count drift")
    verify_runtime_identity(report["runtime"])
    rows = report["rows"]
    if not isinstance(rows, list) or len(rows) != 144:
        raise ValueError("replacement report row count drift")
    expected_pairs = {
        *(f"hello-{work}-{first}-first-measured-{trial:02d}"
          for work, _ in WORKS for first in ENGINES for trial in range(SAMPLES)),
        *(f"{workload}-{first}-first-{trial:02d}"
          for workload in ("get-http", "log-filter-http")
          for first in ENGINES for trial in range(SAMPLES)),
    }
    observed = set()
    intervals = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
            "elapsed_ns", "engine", "pair_id", "position", "start_ns",
            "stop_ns", "workload"
        }:
            raise ValueError("replacement row schema drift")
        if (
            row["pair_id"] not in expected_pairs
            or row["engine"] not in ENGINES
            or type(row["elapsed_ns"]) is not int
            or row["elapsed_ns"] <= 0
            or type(row["start_ns"]) is not int
            or type(row["stop_ns"]) is not int
            or row["stop_ns"] - row["start_ns"] != row["elapsed_ns"]
            or type(row["position"]) is not int
            or row["position"] not in (0, 1)
        ):
            raise ValueError("replacement row identity/value drift")
        identity = row["pair_id"], row["engine"]
        if identity in observed:
            raise ValueError("duplicate replacement report row")
        observed.add(identity)
        first = "polyasm" if "-polyasm-first-" in row["pair_id"] else "wasmtime"
        workload = next((name for name in (
            "hello-bench-empty", "hello-foo", "get-http", "log-filter-http"
        ) if row["pair_id"].startswith(name + "-")), None)
        if (
            workload != row["workload"]
            or (row["engine"] == first) != (row["position"] == 0)
        ):
            raise ValueError("replacement pair position/workload drift")
        intervals.append((row["start_ns"], row["stop_ns"], identity))
    if {pair for pair, _ in observed} != expected_pairs:
        raise ValueError("replacement report pair inventory drift")
    intervals.sort()
    if any(left[1] > right[0] for left, right in zip(intervals, intervals[1:])):
        raise ValueError("replacement timing intervals overlap or were reused")
    derived = verify_pairs(rows)
    summary = report["summary"]
    if (
        not isinstance(summary, dict)
        or set(summary) != set(derived)
        or any(
            not isinstance(medians, dict)
            or set(medians) != set(ENGINES)
            or any(type(medians[engine]) is not int for engine in ENGINES)
            for medians in summary.values()
        )
    ):
        raise ValueError("replacement summary median schema drift")
    if summary != derived:
        raise ValueError("replacement summary is not raw-derived")


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test-selected-receipts":
        self_test_selected_receipts()
        self_test_hello_artifact_copies()
        self_test_hello_fields()
        self_test_process_group_deadline()
        print("Wasm replacement selected-receipt parser controls passed")
        return 0
    if (
        len(sys.argv) == 2
        and sys.argv[1] == "--self-test-privileged-process-group"
    ):
        if os.getuid() != CONTROLLER_UID:
            raise ValueError("privileged process-group test requires controller UID")
        self_test_privileged_gateway_cleanup()
        print("Wasm replacement privileged process-group cleanup passed")
        return 0
    if os.getuid() != CONTROLLER_UID:
        raise ValueError("replacement controller must remain uid 1001")
    if len(sys.argv) == 3 and sys.argv[1] == "--preflight-runtime-prefix":
        identity = runtime_preflight(parse_runtime_prefix(sys.argv[2]))
        print(json.dumps(identity, sort_keys=True))
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "--verify-report":
        verify_report(Path(sys.argv[2]))
        print("Wasm replacement report verified: 72 exact pairs")
        return 0
    parser = argparse.ArgumentParser()
    for name in ("hello-polyasm", "hello-wasmtime", "hello-poly", "hello-wasm",
                 "polyasm-gateway", "wasm-gateway", "client", "get-poly",
                 "get-wasm", "log-poly", "log-wasm"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--runtime-prefix", required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    args.runtime_prefix = parse_runtime_prefix(args.runtime_prefix)
    runtime = runtime_preflight(args.runtime_prefix)
    with tempfile.TemporaryDirectory(prefix="wasm-replacement-") as directory:
        root = Path(directory)
        rows = hello(args, root) + http(args, root)
    summary = verify_pairs(rows)
    report = {"schema": "wasm-replacement-campaign-v2", "pairs": len(rows) // 2,
              "rows": rows, "runtime": runtime, "summary": summary}
    args.report.write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf-8")
    verify_report(args.report)
    print(json.dumps({"pairs": report["pairs"], "summary": summary}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
