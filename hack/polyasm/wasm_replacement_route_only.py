#!/usr/bin/env python3
"""Run one fail-closed PolyASM log-filter route authority check."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile
import time
from types import ModuleType


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
CAMPAIGN_PATH = Path(__file__).with_name("wasm_replacement_campaign.py")
FIXED_SOURCE_PATHS = (
    Path("Cargo.lock"),
    Path("contrib/polyasm-runtime/Cargo.toml"),
    Path("crates/wasm-direct-core/Cargo.toml"),
    Path("crates/wasm-direct-http/Cargo.toml"),
    Path("crates/wasm-direct/Cargo.toml"),
    Path("hack/polyasm/wasm_replacement_campaign.py"),
    Path("hack/polyasm/wasm_replacement_route_only.py"),
    Path("scenarios/log-filter-http-server/Cargo.toml"),
)
SOURCE_DIRECTORIES = (
    Path("contrib/polyasm-runtime/src"),
    Path("crates/wasm-direct-core/src"),
    Path("crates/wasm-direct-http/src"),
    Path("crates/wasm-direct/src"),
    Path("scenarios/log-filter-http-server/src"),
)
WORKLOAD = "log-filter-http"
CELL = "log-filter-route-only-polyasm"
TARGET = "/scenario/log-filter/wasm?pattern=%5Ekeep%20&sha256=false"
INPUT = b"keep one\ndrop two\nkeep three\n"
EXPECTED = b"keep one\nkeep three\n"
EXPECTED_SHA256 = "1410f9e9dbca501cda455d834a2749378bb246f4ddf27d21fa5c7348656147bd"
IDLE_QUIESCENCE_SECONDS = 2.0
IDLE_INTERVAL_SECONDS = 5.0
IDLE_INTERVALS = 3
MAX_MAIN_TICKS_PER_INTERVAL = 1
MAX_PROCESS_CPU_PERCENT = 1.0
MAX_REPORT_BYTES = 1024 * 1024
MAX_SOURCE_BYTES = 1024 * 1024
MAX_DEPENDENCY_BYTES = 8 * 1024 * 1024
MAX_DEPENDENCY_AGGREGATE_BYTES = 64 * 1024 * 1024
MAX_DEPENDENCY_COUNT = 4096
MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
PRIVILEGED_INSPECTOR = r'''
import json
import os
from pathlib import Path
import sys
import time


def stat_fields(path):
    raw = path.read_text(encoding="ascii")
    close = raw.rfind(")")
    if close < 0:
        raise ValueError(f"malformed stat: {path}")
    fields = raw[close + 2:].split()
    if len(fields) < 20:
        raise ValueError(f"short stat: {path}")
    return fields


def context(path):
    values = {}
    for line in path.read_text(encoding="ascii").splitlines():
        for key in ("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"):
            if line.startswith(key + ":"):
                if key in values:
                    raise ValueError(f"duplicate {key}: {path}")
                values[key] = int(line.split()[1])
    if set(values) != {"voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"}:
        raise ValueError(f"missing context switches: {path}")
    return values


def members(group):
    result = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            fields = stat_fields(entry / "stat")
            if int(fields[2]) != group:
                continue
            result.append({
                "exe": os.readlink(entry / "exe"),
                "pgrp": int(fields[2]),
                "pid": int(entry.name),
                "starttime": int(fields[19]),
                "uid": entry.stat().st_uid,
            })
        except (FileNotFoundError, ProcessLookupError):
            continue
    result.sort(key=lambda item: item["pid"])
    return result


def sample(pid):
    process = Path("/proc") / str(pid)
    process_stat = stat_fields(process / "stat")
    tasks = []
    for task in sorted(
        (process / "task").iterdir(), key=lambda path: int(path.name)
    ):
        fields = stat_fields(task / "stat")
        switches = context(task / "status")
        tasks.append({
            "nonvoluntary": switches["nonvoluntary_ctxt_switches"],
            "pid": int(task.name),
            "state": fields[0],
            "ticks": int(fields[11]) + int(fields[12]),
            "voluntary": switches["voluntary_ctxt_switches"],
        })
    if not tasks or tasks[0]["pid"] != pid:
        raise ValueError("gateway main thread is absent")
    io_values = {}
    for line in (process / "io").read_text(encoding="ascii").splitlines():
        key, separator, value = line.partition(":")
        if separator:
            io_values[key] = int(value.strip())
    if "syscr" not in io_values:
        raise ValueError("gateway syscr is absent")
    syscall_path = process / "task" / str(pid) / "syscall"
    return {
        "clock_ticks": os.sysconf("SC_CLK_TCK"),
        "exe": os.readlink(process / "exe"),
        "main_syscall": syscall_path.read_text(encoding="ascii").strip(),
        "main_ticks": tasks[0]["ticks"],
        "nonvoluntary": sum(task["nonvoluntary"] for task in tasks),
        "pgrp": int(process_stat[2]),
        "pid": pid,
        "process_ticks": int(process_stat[11]) + int(process_stat[12]),
        "starttime": int(process_stat[19]),
        "syscr": io_values["syscr"],
        "tasks": tasks,
        "timestamp_ns": time.monotonic_ns(),
        "uid": process.stat().st_uid,
        "voluntary": sum(task["voluntary"] for task in tasks),
    }


if len(sys.argv) < 3 or sys.argv[1] not in {"members", "sample"}:
    raise SystemExit("usage: inspector members PGID | sample PID")
if sys.argv[1] == "members":
    output = members(int(sys.argv[2]))
else:
    output = sample(int(sys.argv[2]))
print(json.dumps(output, sort_keys=True, separators=(",", ":")))
'''


def load_campaign() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "wasm_replacement_campaign_route_only", CAMPAIGN_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load replacement campaign authority")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CAMPAIGN = load_campaign()


def file_signature(metadata: os.stat_result) -> tuple[int, ...]:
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


def source_file(path: Path) -> bytes:
    if not path.is_absolute():
        raise ValueError(f"route-only source path is not absolute: {path}")
    try:
        before = path.lstat()
        resolved = path.resolve(strict=True)
        checked = path.lstat()
    except OSError as error:
        raise ValueError(f"cannot inspect route-only source: {path}") from error
    if (
        resolved != path
        or path.is_symlink()
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or file_signature(checked) != file_signature(before)
        or before.st_size > MAX_SOURCE_BYTES
    ):
        raise ValueError(f"route-only source is not a single-link real file: {path}")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow == 0:
        raise ValueError("route-only source cannot be opened without following links")
    flags = os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"cannot open route-only source: {path}") from error
    data = bytearray()
    with os.fdopen(descriptor, "rb", closefd=True) as stream:
        opened = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or file_signature(opened) != file_signature(before)
        ):
            raise ValueError(f"route-only source changed before opening: {path}")
        while True:
            chunk = stream.read(64 * 1024)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > MAX_SOURCE_BYTES:
                raise ValueError(f"route-only source exceeds byte limit: {path}")
        finished = os.fstat(stream.fileno())
    try:
        after = path.lstat()
    except OSError as error:
        raise ValueError(f"cannot recheck route-only source: {path}") from error
    if (
        len(data) != opened.st_size
        or file_signature(finished) != file_signature(before)
        or file_signature(after) != file_signature(before)
    ):
        raise ValueError(f"route-only source changed while hashing: {path}")
    return bytes(data)


def source_digest() -> str:
    digest = hashlib.sha256(b"wasm-replacement-route-only-sources-v1\0")
    discovered = set(FIXED_SOURCE_PATHS)
    for directory in SOURCE_DIRECTORIES:
        discovered.update(
            path.relative_to(REPOSITORY_ROOT)
            for path in (REPOSITORY_ROOT / directory).rglob("*")
            if path.is_file() and path.suffix in {".lalrpop", ".rs"}
    )
    for relative in sorted(discovered, key=lambda path: path.as_posix()):
        path = REPOSITORY_ROOT / relative
        data = source_file(path)
        digest.update(relative.as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(data).hexdigest().encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def dependency_regular(path: Path) -> dict[str, object]:
    if not path.is_absolute():
        raise ValueError(f"dependency path is not absolute: {path}")
    try:
        before = path.lstat()
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise ValueError(f"cannot inspect dependency: {path}") from error
    if (
        resolved != path
        or path.is_symlink()
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_size > MAX_DEPENDENCY_BYTES
    ):
        raise ValueError(f"dependency is not a bounded single-link real file: {path}")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow == 0:
        raise ValueError("dependencies cannot be opened without following links")
    try:
        descriptor = os.open(
            path, os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0)
        )
    except OSError as error:
        raise ValueError(f"cannot open dependency: {path}") from error
    digest = hashlib.sha256()
    total = 0
    with os.fdopen(descriptor, "rb", closefd=True) as stream:
        opened = os.fstat(stream.fileno())
        if file_signature(opened) != file_signature(before):
            raise ValueError(f"dependency changed before opening: {path}")
        while True:
            chunk = stream.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_DEPENDENCY_BYTES:
                raise ValueError(f"dependency exceeds byte limit: {path}")
            digest.update(chunk)
        finished = os.fstat(stream.fileno())
    try:
        after = path.lstat()
    except OSError as error:
        raise ValueError(f"cannot recheck dependency: {path}") from error
    if (
        total != opened.st_size
        or file_signature(finished) != file_signature(before)
        or file_signature(after) != file_signature(before)
    ):
        raise ValueError(f"dependency changed while hashing: {path}")
    return {"bytes": total, "path": str(path), "sha256": digest.hexdigest()}


def dependency_token_files(path: Path) -> list[Path]:
    if not path.is_absolute():
        raise ValueError(f"dependency token is not absolute: {path}")
    try:
        before = path.lstat()
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise ValueError(f"cannot inspect dependency token: {path}") from error
    if resolved != path or path.is_symlink():
        raise ValueError(f"dependency token is not canonical: {path}")
    if stat.S_ISREG(before.st_mode):
        return [path]
    if not stat.S_ISDIR(before.st_mode):
        raise ValueError(f"dependency token is not a file or directory: {path}")
    directories = {path: file_signature(before)}
    files: list[Path] = []
    for entry in sorted(path.rglob("*"), key=lambda item: item.as_posix()):
        try:
            metadata = entry.lstat()
            entry_resolved = entry.resolve(strict=True)
        except OSError as error:
            raise ValueError(f"cannot inspect dependency subtree: {entry}") from error
        if entry_resolved != entry or entry.is_symlink():
            raise ValueError(f"dependency subtree contains a link: {entry}")
        if stat.S_ISDIR(metadata.st_mode):
            directories[entry] = file_signature(metadata)
        elif stat.S_ISREG(metadata.st_mode):
            files.append(entry)
        else:
            raise ValueError(f"dependency subtree contains a special file: {entry}")
        if len(directories) + len(files) > MAX_DEPENDENCY_COUNT:
            raise ValueError("dependency subtree exceeds entry limit")
    for directory, signature in directories.items():
        try:
            after = directory.lstat()
        except OSError as error:
            raise ValueError(
                f"cannot recheck dependency directory: {directory}"
            ) from error
        if file_signature(after) != signature:
            raise ValueError(f"dependency directory changed while walking: {directory}")
    return files


def dep_info_tokens(path: Path, artifact: Path) -> tuple[bytes, list[Path]]:
    if not artifact.is_absolute() or artifact.resolve(strict=True) != artifact:
        raise ValueError("dependency target artifact is not canonical")
    payload = source_file(path)
    prefix = os.fsencode(artifact) + b": "
    if (
        not payload.startswith(prefix)
        or not payload.endswith(b"\n")
        or payload.count(b"\n") != 1
        or b"\r" in payload
        or b"\0" in payload
    ):
        raise ValueError(f"dependency info is not one exact target rule: {path}")
    raw_tokens = payload[len(prefix):-1].split(b" ")
    if not raw_tokens or any(
        not token or any(byte <= 0x20 or byte == 0x7f for byte in token)
        for token in raw_tokens
    ):
        raise ValueError(f"dependency info has a noncanonical token: {path}")
    tokens: list[Path] = []
    seen: set[Path] = set()
    for raw in raw_tokens:
        token = Path(os.fsdecode(raw))
        if not token.is_absolute():
            raise ValueError(f"dependency token is not absolute: {token}")
        if token not in seen:
            seen.add(token)
            tokens.append(token)
    if len(tokens) > MAX_DEPENDENCY_COUNT:
        raise ValueError("dependency info exceeds token limit")
    return payload, tokens


def dependency_closure(args: argparse.Namespace) -> dict[str, object]:
    specifications = (
        ("client", args.client_dep_info, args.client),
        ("gateway", args.gateway_dep_info, args.polyasm_gateway),
        ("module", args.log_poly_dep_info, args.log_poly),
    )
    union: dict[Path, dict[str, object]] = {}
    roles: dict[str, object] = {}
    aggregate_bytes = 0
    for role, dep_info, artifact in specifications:
        payload, tokens = dep_info_tokens(dep_info, artifact)
        paths: set[Path] = set()
        for token in tokens:
            paths.update(dependency_token_files(token))
        if len(paths) > MAX_DEPENDENCY_COUNT:
            raise ValueError(f"{role} dependency closure exceeds entry limit")
        digest = hashlib.sha256(b"wasm-replacement-route-dependency-role-v1\0")
        for path in sorted(paths, key=lambda item: item.as_posix()):
            authority = union.get(path)
            if authority is None:
                authority = dependency_regular(path)
                union[path] = authority
                aggregate_bytes += int(authority["bytes"])
                if (
                    len(union) > MAX_DEPENDENCY_COUNT
                    or aggregate_bytes > MAX_DEPENDENCY_AGGREGATE_BYTES
                ):
                    raise ValueError("dependency union exceeds authority limits")
            digest.update(os.fsencode(path))
            digest.update(b"\0")
            digest.update(str(authority["sha256"]).encode("ascii"))
            digest.update(b"\n")
        roles[role] = {
            "dep_info_bytes": len(payload),
            "dep_info_path": str(dep_info),
            "dep_info_sha256": hashlib.sha256(payload).hexdigest(),
            "digest": digest.hexdigest(),
            "files": len(paths),
            "tokens": len(tokens),
        }
    combined = hashlib.sha256(b"wasm-replacement-route-dependencies-v1\0")
    for role in sorted(roles):
        combined.update(role.encode("ascii"))
        combined.update(b"\0")
        combined.update(str(roles[role]["dep_info_sha256"]).encode("ascii"))
        combined.update(b"\0")
        combined.update(str(roles[role]["digest"]).encode("ascii"))
        combined.update(b"\n")
    return {
        "bytes": aggregate_bytes,
        "digest": combined.hexdigest(),
        "files": len(union),
        "roles": roles,
        "schema": "wasm-replacement-route-dependencies-v1",
    }


def canonical_sha256(value: str, label: str) -> str:
    if len(value) != 64 or any(byte not in "0123456789abcdef" for byte in value):
        raise ValueError(f"{label} is not canonical SHA-256")
    return value


def real_directory(path: Path, label: str) -> Path:
    if not path.is_absolute():
        raise ValueError(f"{label} must be absolute")
    resolved = path.resolve(strict=True)
    if resolved != path or path.is_symlink() or not path.is_dir():
        raise ValueError(f"{label} must be a canonical real directory")
    return path


def artifact_file(path: Path) -> bytes:
    if not path.is_absolute():
        raise ValueError(f"route-only artifact path is not absolute: {path}")
    try:
        before = path.lstat()
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise ValueError(f"cannot inspect route-only artifact: {path}") from error
    if (
        resolved != path
        or path.is_symlink()
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink < 1
        or before.st_size <= 0
        or before.st_size > MAX_ARTIFACT_BYTES
    ):
        raise ValueError(f"route-only artifact is not a bounded real file: {path}")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow == 0:
        raise ValueError("route-only artifacts cannot be opened without following links")
    try:
        descriptor = os.open(
            path, os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0)
        )
    except OSError as error:
        raise ValueError(f"cannot open route-only artifact: {path}") from error
    data = bytearray()
    with os.fdopen(descriptor, "rb", closefd=True) as stream:
        opened = os.fstat(stream.fileno())
        if file_signature(opened) != file_signature(before):
            raise ValueError(f"route-only artifact changed before opening: {path}")
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > MAX_ARTIFACT_BYTES:
                raise ValueError(f"route-only artifact exceeds byte limit: {path}")
        finished = os.fstat(stream.fileno())
    try:
        after = path.lstat()
    except OSError as error:
        raise ValueError(f"cannot recheck route-only artifact: {path}") from error
    if (
        len(data) != opened.st_size
        or file_signature(finished) != file_signature(before)
        or file_signature(after) != file_signature(before)
    ):
        raise ValueError(f"route-only artifact changed while reading: {path}")
    return bytes(data)


def artifact_authority(path: Path, label: str) -> dict[str, object]:
    if not path.is_absolute():
        raise ValueError(f"{label} path must be absolute")
    data = artifact_file(path)
    metadata = path.lstat()
    return {
        "bytes": len(data),
        "links": metadata.st_nlink,
        "mtime_ns": metadata.st_mtime_ns,
        "path": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def copy_artifact(source: Path, destination: Path, executable: bool) -> bytes:
    data = artifact_file(source)
    source_metadata = source.lstat()
    parent = real_directory(destination.parent, "route-only artifact copy parent")
    parent_metadata = parent.lstat()
    if (
        destination.parent != parent
        or destination != parent / destination.name
        or destination.name in ("", ".", "..")
        or parent_metadata.st_uid != os.getuid()
        or stat.S_IMODE(parent_metadata.st_mode) != 0o700
    ):
        raise ValueError("route-only artifact copy parent is not owned mode 0700")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    if nofollow == 0 or directory == 0:
        raise ValueError("route-only artifact copies cannot bind their parent")
    parent_descriptor = os.open(
        parent, os.O_RDONLY | directory | nofollow | getattr(os, "O_CLOEXEC", 0)
    )
    descriptor: int | None = None
    opened: os.stat_result | None = None
    owned_modes: set[int] = set()
    parent_dirty = False
    primary: BaseException | None = None
    cleanup_errors: list[BaseException] = []
    try:
        if file_signature(os.fstat(parent_descriptor)) != file_signature(parent_metadata):
            raise ValueError("route-only artifact copy parent identity differs")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow
        flags |= getattr(os, "O_CLOEXEC", 0)
        descriptor = os.open(
            destination.name, flags, 0o600, dir_fd=parent_descriptor
        )
        parent_dirty = True
        opened = os.fstat(descriptor)
        owned_modes.add(opened.st_mode)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino)
                == (source_metadata.st_dev, source_metadata.st_ino)
        ):
            raise ValueError("route-only artifact copy inode differs")
        offset = 0
        while offset < len(data):
            written = os.write(descriptor, data[offset:])
            if written <= 0:
                raise OSError("route-only artifact copy write made no progress")
            offset += written
        os.fchmod(descriptor, 0o700 if executable else 0o600)
        os.fsync(descriptor)
        finished = os.fstat(descriptor)
        owned_modes.add(finished.st_mode)
        named = os.stat(
            destination.name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        if (
            not stat.S_ISREG(finished.st_mode)
            or finished.st_nlink != 1
            or file_signature(finished) != file_signature(named)
            or (finished.st_dev, finished.st_ino)
                == (source_metadata.st_dev, source_metadata.st_ino)
        ):
            raise ValueError("route-only artifact copy identity differs")
        reader = os.open(
            destination.name,
            os.O_RDONLY | nofollow | getattr(os, "O_CLOEXEC", 0),
            dir_fd=parent_descriptor,
        )
        try:
            if file_signature(os.fstat(reader)) != file_signature(finished):
                raise ValueError("route-only artifact copy reader identity differs")
            copied = bytearray()
            while True:
                chunk = os.read(reader, 1024 * 1024)
                if not chunk:
                    break
                copied.extend(chunk)
                if len(copied) > MAX_ARTIFACT_BYTES:
                    raise ValueError("route-only artifact copy exceeds byte limit")
            read_finished = os.fstat(reader)
        finally:
            os.close(reader)
        named_after = os.stat(
            destination.name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        if (
            bytes(copied) != data
            or file_signature(read_finished) != file_signature(finished)
            or file_signature(named_after) != file_signature(finished)
        ):
            raise ValueError("route-only artifact copy content differs")
        if (
            file_signature(source.lstat()) != file_signature(source_metadata)
            or artifact_file(source) != data
        ):
            raise ValueError("route-only artifact source changed while copying")
        os.fsync(parent_descriptor)
        parent_dirty = False
    except BaseException as error:
        primary = error
    if primary is not None and opened is not None:
        try:
            current = os.stat(
                destination.name, dir_fd=parent_descriptor, follow_symlinks=False
            )
        except FileNotFoundError:
            pass
        except OSError as error:
            cleanup_errors.append(error)
        else:
            same_inode = (
                current.st_dev == opened.st_dev
                and current.st_ino == opened.st_ino
            )
            owned_identity = (
                same_inode
                and stat.S_ISREG(current.st_mode)
                and current.st_mode in owned_modes
                and current.st_uid == opened.st_uid
                and current.st_gid == opened.st_gid
            )
            if owned_identity:
                try:
                    os.unlink(destination.name, dir_fd=parent_descriptor)
                    parent_dirty = True
                except OSError as error:
                    cleanup_errors.append(error)
            elif same_inode:
                cleanup_errors.append(RuntimeError(
                    "route-only artifact copy owned inode attributes changed"
                ))
    if parent_dirty:
        try:
            os.fsync(parent_descriptor)
        except OSError as error:
            cleanup_errors.append(error)
    if descriptor is not None:
        try:
            os.close(descriptor)
        except OSError as error:
            cleanup_errors.append(error)
    try:
        os.close(parent_descriptor)
    except OSError as error:
        cleanup_errors.append(error)
    if primary is not None:
        if cleanup_errors:
            raise RuntimeError(
                f"route-only artifact copy failed: {primary}; cleanup failed: "
                + "; ".join(str(error) for error in cleanup_errors)
            ) from primary
        raise primary
    if cleanup_errors:
        raise RuntimeError(
            "route-only artifact copy cleanup failed: "
            + "; ".join(str(error) for error in cleanup_errors)
        ) from cleanup_errors[0]
    return data


def privileged_json(
    prefix: tuple[str, ...], mode: str, identity: int
) -> object:
    result = CAMPAIGN.run(
        [sys.executable, "-B", "-c", PRIVILEGED_INSPECTOR, mode, identity],
        prefix=prefix,
        deadline=time.monotonic() + 3.0,
    )
    lines = result.stdout.splitlines()
    if result.stderr or len(lines) != 1:
        raise ValueError("privileged gateway inspection output differs")
    try:
        return json.loads(lines[0])
    except json.JSONDecodeError as error:
        raise ValueError("privileged gateway inspection is not JSON") from error


def group_members(prefix: tuple[str, ...], process_group: int) -> list[dict[str, object]]:
    observed = privileged_json(prefix, "members", process_group)
    if not isinstance(observed, list) or any(
        not isinstance(member, dict)
        or set(member) != {"exe", "pgrp", "pid", "starttime", "uid"}
        or type(member["pid"]) is not int
        or type(member["pgrp"]) is not int
        or member["pgrp"] != process_group
        or type(member["starttime"]) is not int
        or type(member["uid"]) is not int
        or not isinstance(member["exe"], str)
        for member in observed
    ):
        raise ValueError("privileged process-group inventory differs")
    pids = [member["pid"] for member in observed]
    if len(pids) != len(set(pids)):
        raise ValueError("privileged process-group inventory repeats a PID")
    return observed


def gateway_identity(
    prefix: tuple[str, ...], process_group: int, binary: Path
) -> tuple[int, list[dict[str, object]]]:
    members = group_members(prefix, process_group)
    expected = str(binary.resolve(strict=True))
    matching = [
        member for member in members
        if member["uid"] == 0 and member["exe"] == expected
    ]
    if len(matching) != 1:
        raise ValueError("expected exactly one root gateway in its process group")
    return int(matching[0]["pid"]), members


def metric_sample(
    prefix: tuple[str, ...], gateway_pid: int, process_group: int,
    gateway_binary: Path, starttime: int,
) -> dict[str, object]:
    observed = privileged_json(prefix, "sample", gateway_pid)
    expected_keys = {
        "clock_ticks", "exe", "main_syscall", "main_ticks", "nonvoluntary",
        "pgrp", "pid", "process_ticks", "starttime", "syscr", "tasks",
        "timestamp_ns", "uid", "voluntary",
    }
    if (
        not isinstance(observed, dict)
        or set(observed) != expected_keys
        or observed["pid"] != gateway_pid
        or observed["pgrp"] != process_group
        or observed["uid"] != 0
        or observed["starttime"] != starttime
        or observed["exe"] != str(gateway_binary.resolve(strict=True))
        or type(observed["clock_ticks"]) is not int
        or observed["clock_ticks"] <= 0
        or any(
            type(observed[key]) is not int or observed[key] < 0
            for key in (
                "main_ticks", "nonvoluntary", "process_ticks", "syscr",
                "timestamp_ns", "voluntary",
            )
        )
        or not isinstance(observed["main_syscall"], str)
        or not isinstance(observed["tasks"], list)
        or not observed["tasks"]
    ):
        raise ValueError("gateway idle metric schema or identity differs")
    return observed


def idle_authority(
    prefix: tuple[str, ...], gateway_pid: int, process_group: int,
    gateway_binary: Path, starttime: int,
) -> dict[str, object]:
    time.sleep(IDLE_QUIESCENCE_SECONDS)
    samples = [
        metric_sample(
            prefix, gateway_pid, process_group, gateway_binary, starttime
        )
    ]
    for _ in range(IDLE_INTERVALS):
        time.sleep(IDLE_INTERVAL_SECONDS)
        samples.append(metric_sample(
            prefix, gateway_pid, process_group, gateway_binary, starttime
        ))
    intervals = []
    failures = []
    for index, (before, after) in enumerate(zip(samples, samples[1:]), 1):
        if before["clock_ticks"] != after["clock_ticks"]:
            raise ValueError("gateway clock-tick authority changed")
        elapsed_ns = int(after["timestamp_ns"]) - int(before["timestamp_ns"])
        main_ticks = int(after["main_ticks"]) - int(before["main_ticks"])
        process_ticks = int(after["process_ticks"]) - int(before["process_ticks"])
        syscr = int(after["syscr"]) - int(before["syscr"])
        if elapsed_ns <= 0 or main_ticks < 0 or process_ticks < 0 or syscr < 0:
            raise ValueError("gateway idle counters are not monotonic")
        cpu_percent = (
            process_ticks / int(after["clock_ticks"])
            / (elapsed_ns / 1_000_000_000) * 100.0
        )
        interval = {
            "elapsed_ns": elapsed_ns,
            "index": index,
            "main_ticks": main_ticks,
            "nonvoluntary": int(after["nonvoluntary"]) - int(before["nonvoluntary"]),
            "process_cpu_percent": cpu_percent,
            "process_ticks": process_ticks,
            "syscr": syscr,
            "syscr_per_second": syscr / (elapsed_ns / 1_000_000_000),
            "voluntary": int(after["voluntary"]) - int(before["voluntary"]),
        }
        intervals.append(interval)
        if (
            syscr != 0
            or main_ticks > MAX_MAIN_TICKS_PER_INTERVAL
            or cpu_percent >= MAX_PROCESS_CPU_PERCENT
        ):
            failures.append(interval)
    authority = {
        "interval_seconds": IDLE_INTERVAL_SECONDS,
        "intervals": intervals,
        "quiescence_seconds": IDLE_QUIESCENCE_SECONDS,
        "samples": samples,
    }
    if failures:
        raise ValueError(
            "gateway idle slope authority failed: "
            + json.dumps(authority, sort_keys=True, separators=(",", ":"))
        )
    return authority


def verify_gateway_logs(
    logs: str, module_name: str, artifact: str
) -> list[dict[str, str]]:
    prefix = "POLYASM_WORK_EXECUTION"
    if "POLYASM_WORK_EXECUTION_ERROR" in logs:
        raise ValueError("PolyASM gateway reported failed route-only evidence")
    records = []
    for line in logs.splitlines():
        if prefix not in line:
            continue
        records.append(CAMPAIGN.fields(line, prefix))
    if len(records) != 2:
        raise ValueError("route-only gateway did not emit exactly two receipts")
    response_digest = hashlib.sha256(EXPECTED).hexdigest()
    response_identity = CAMPAIGN.response_identity(
        200, len(EXPECTED), response_digest
    )
    expected_cells = ["-", CELL]
    for record, cell in zip(records, expected_cells, strict=True):
        CAMPAIGN.verify_polyasm_gateway_record(record, "route-only PolyASM gateway")
        if (
            record["artifact"] != artifact
            or record["cell"] != cell
            or record["method"] != "POST"
            or record["module"] != module_name
            or record["oracle_identity"] != response_identity
            or record["output_identity"] != response_identity
            or record["response_bytes"] != str(len(EXPECTED))
            or record["response_sha256"] != response_digest
            or record["status"] != "200"
            or record["target"] != TARGET
            or record["workload"] != WORKLOAD
        ):
            raise ValueError("route-only receipt/oracle join differs")
    return records


def report_bytes(report: dict[str, object]) -> bytes:
    if report.get("schema") != "wasm-replacement-route-only-v1":
        raise ValueError("route-only report schema differs")
    try:
        payload = (
            json.dumps(
                report, allow_nan=False, sort_keys=True, separators=(",", ":")
            ) + "\n"
        ).encode("utf-8")
        decoded = json.loads(payload.decode("utf-8", errors="strict"))
    except (UnicodeError, ValueError, TypeError) as error:
        raise ValueError("route-only report is not canonical JSON") from error
    if len(payload) > MAX_REPORT_BYTES or decoded != report:
        raise ValueError("route-only report JSON roundtrip differs")
    return payload


def write_report_stream(stream, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        written = stream.write(payload[offset:])
        if written is None or written <= 0:
            raise OSError("route-only report write made no progress")
        offset += written
    stream.flush()


def owned_report_temp(
    metadata: os.stat_result, opened: os.stat_result
) -> bool:
    return (
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_dev == opened.st_dev
        and metadata.st_ino == opened.st_ino
        and metadata.st_mode == opened.st_mode
        and metadata.st_uid == opened.st_uid
        and metadata.st_gid == opened.st_gid
        and metadata.st_nlink in (1, 2)
    )


def exclusive_report(path: Path, report: dict[str, object]) -> None:
    payload = report_bytes(report)
    parent = real_directory(path.parent, "route-only report parent")
    if (
        not path.is_absolute()
        or path.parent != parent
        or path != parent / path.name
        or path.name in ("", ".", "..")
    ):
        raise ValueError("route-only report path is not canonical")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    if nofollow == 0 or directory == 0:
        raise ValueError("route-only report cannot bind its real parent")
    parent_descriptor = os.open(
        parent, os.O_RDONLY | directory | nofollow | getattr(os, "O_CLOEXEC", 0)
    )
    descriptor: int | None = None
    opened: os.stat_result | None = None
    temp_name = f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(16)}"
    temp_present = False
    parent_dirty = False
    parent_synced = False
    primary: BaseException | None = None
    cleanup_errors: list[BaseException] = []
    try:
        parent_metadata = os.fstat(parent_descriptor)
        if not stat.S_ISDIR(parent_metadata.st_mode):
            raise ValueError("route-only report parent descriptor is not a directory")
        try:
            os.stat(path.name, dir_fd=parent_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("route-only report already exists")
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | nofollow
        flags |= getattr(os, "O_CLOEXEC", 0)
        descriptor = os.open(temp_name, flags, 0o600, dir_fd=parent_descriptor)
        temp_present = True
        parent_dirty = True
        opened = os.fstat(descriptor)
        initial = os.stat(
            temp_name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or file_signature(initial) != file_signature(opened)
        ):
            raise ValueError("route-only report temp identity differs")
        with os.fdopen(descriptor, "w+b", closefd=False) as stream:
            write_report_stream(stream, payload)
        os.fsync(descriptor)
        os.lseek(descriptor, 0, os.SEEK_SET)
        readback = bytearray()
        while len(readback) <= MAX_REPORT_BYTES:
            chunk = os.read(descriptor, 64 * 1024)
            if not chunk:
                break
            readback.extend(chunk)
        finished = os.fstat(descriptor)
        temp_finished = os.stat(
            temp_name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        if (
            bytes(readback) != payload
            or file_signature(finished) != file_signature(temp_finished)
            or not owned_report_temp(temp_finished, opened)
            or report_bytes(json.loads(bytes(readback).decode("utf-8"))) != payload
        ):
            raise ValueError("route-only report temp readback differs")
        try:
            os.link(
                temp_name, path.name,
                src_dir_fd=parent_descriptor,
                dst_dir_fd=parent_descriptor,
                follow_symlinks=False,
            )
        except FileExistsError as error:
            raise ValueError("route-only report already exists") from error
        parent_dirty = True
        linked_temp = os.stat(
            temp_name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        linked_final = os.stat(
            path.name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        linked_descriptor = os.fstat(descriptor)
        if (
            linked_temp.st_nlink != 2
            or file_signature(linked_temp) != file_signature(linked_final)
            or file_signature(linked_temp) != file_signature(linked_descriptor)
        ):
            raise ValueError("route-only report publish identity differs")
        os.unlink(temp_name, dir_fd=parent_descriptor)
        temp_present = False
        final = os.stat(
            path.name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        final_descriptor = os.fstat(descriptor)
        if (
            final.st_nlink != 1
            or file_signature(final) != file_signature(final_descriptor)
            or bytes(readback) != CAMPAIGN.exact_file(path)
        ):
            raise ValueError("route-only published report identity differs")
        os.fsync(parent_descriptor)
        parent_synced = True
    except BaseException as error:
        primary = error
    if temp_present and descriptor is not None and opened is not None:
        try:
            current = os.stat(
                temp_name, dir_fd=parent_descriptor, follow_symlinks=False
            )
        except FileNotFoundError:
            temp_present = False
        except OSError as error:
            cleanup_errors.append(error)
        else:
            if owned_report_temp(current, opened):
                try:
                    os.unlink(temp_name, dir_fd=parent_descriptor)
                    temp_present = False
                    parent_dirty = True
                except OSError as error:
                    cleanup_errors.append(error)
    if parent_dirty and not parent_synced:
        try:
            os.fsync(parent_descriptor)
        except OSError as error:
            cleanup_errors.append(error)
    if descriptor is not None:
        try:
            os.close(descriptor)
        except OSError as error:
            cleanup_errors.append(error)
    try:
        os.close(parent_descriptor)
    except OSError as error:
        cleanup_errors.append(error)
    if primary is not None:
        if cleanup_errors:
            raise RuntimeError(
                f"route-only report failed: {primary}; cleanup failed: "
                + "; ".join(str(error) for error in cleanup_errors)
            ) from primary
        raise primary
    if cleanup_errors:
        raise RuntimeError(
            "route-only report cleanup failed: "
            + "; ".join(str(error) for error in cleanup_errors)
        ) from cleanup_errors[0]


def run_route(args: argparse.Namespace) -> None:
    if os.getuid() != CAMPAIGN.CONTROLLER_UID:
        raise ValueError("route-only controller UID differs")
    evidence_root = real_directory(args.evidence_root, "evidence root")
    if args.report.parent != evidence_root or not args.report.is_absolute():
        raise ValueError("route-only report must be directly in evidence root")
    expected_source = canonical_sha256(
        args.expected_source_digest, "expected source digest"
    )
    if source_digest() != expected_source:
        raise ValueError("route-only source authority changed after build")
    expected_dependencies = canonical_sha256(
        args.expected_dependency_digest, "expected dependency digest"
    )
    dependencies = dependency_closure(args)
    if dependencies["digest"] != expected_dependencies:
        raise ValueError("route-only dependency authority changed after build")
    prefix = CAMPAIGN.parse_runtime_prefix(args.runtime_prefix)
    runtime = CAMPAIGN.runtime_preflight(prefix)
    authorities = {
        "client": artifact_authority(args.client, "client"),
        "gateway": artifact_authority(args.polyasm_gateway, "gateway"),
        "module": artifact_authority(args.log_poly, "module"),
    }
    if args.fresh_after_ns:
        for label, authority in authorities.items():
            if int(authority["mtime_ns"]) < args.fresh_after_ns:
                raise ValueError(f"{label} artifact predates the fresh build")
    copies = evidence_root / "artifacts"
    copies.mkdir(mode=0o700)
    gateway_binary = copies / "wasm-direct-gateway"
    client_binary = copies / "wasm-direct-client"
    module = copies / "wasm_direct_scenario_log_filter_http_server.poly"
    copy_artifact(args.polyasm_gateway, gateway_binary, True)
    copy_artifact(args.client, client_binary, True)
    module_data = copy_artifact(args.log_poly, module, False)
    copied_authorities = {
        "client": artifact_authority(client_binary, "copied client"),
        "gateway": artifact_authority(gateway_binary, "copied gateway"),
        "module": artifact_authority(module, "copied module"),
    }
    if any(
        copied_authorities[label]["sha256"] != authorities[label]["sha256"]
        or copied_authorities[label]["bytes"] != authorities[label]["bytes"]
        for label in authorities
    ):
        raise ValueError("route-only copied artifact identity differs")
    artifact = CAMPAIGN.module_digest(module_data)
    route_root = Path(tempfile.mkdtemp(prefix="runtime-", dir=evidence_root))
    modules = route_root / "polyasm-modules"
    modules.mkdir(mode=0o700)
    runtime_module = modules / module.name
    copy_artifact(module, runtime_module, False)
    input_path = route_root / "input.log"
    expected_path = route_root / "expected.log"
    secret = route_root / "secret"
    input_path.write_bytes(INPUT)
    expected_path.write_bytes(EXPECTED)
    secret.write_text("replacement-secret", encoding="utf-8")
    if (
        CAMPAIGN.exact_file(input_path) != INPUT
        or CAMPAIGN.exact_file(expected_path) != EXPECTED
        or hashlib.sha256(EXPECTED).hexdigest() != EXPECTED_SHA256
        or CAMPAIGN.exact_file(runtime_module) != module_data
    ):
        raise ValueError("route-only input/module copy authority differs")
    if (
        source_digest() != expected_source
        or dependency_closure(args) != dependencies
        or {
            "client": artifact_authority(args.client, "client"),
            "gateway": artifact_authority(args.polyasm_gateway, "gateway"),
            "module": artifact_authority(args.log_poly, "module"),
        } != authorities
    ):
        raise ValueError("route-only source/dependency authority changed before launch")
    invocation = argparse.Namespace(
        client=client_binary, runtime_prefix=prefix, secret=secret
    )
    port = CAMPAIGN.free_ports()["polyasm"]
    process = CAMPAIGN.gateway(
        invocation, gateway_binary, "polyasm", modules, port, route_root
    )
    process_group = process.pid
    logs = ""
    gateway_pid = 0
    members_before: list[dict[str, object]] = []
    readiness_seconds = 0.0
    client_seconds = 0.0
    timing: tuple[int, int, int] | None = None
    idle: dict[str, object] | None = None
    route_error: BaseException | None = None
    try:
        CAMPAIGN.wait_gateway(process, port)
        gateway_pid, members_before = gateway_identity(
            prefix, process_group, gateway_binary
        )
        gateway_starttime = next(
            int(member["starttime"]) for member in members_before
            if member["pid"] == gateway_pid
        )
        started = time.monotonic()
        CAMPAIGN.wait_route(
            process, invocation, "polyasm", port, WORKLOAD,
            input_path, expected_path, TARGET,
        )
        readiness_seconds = time.monotonic() - started
        if readiness_seconds > CAMPAIGN.ROUTE_READY_TIMEOUT_SECONDS + 0.5:
            raise ValueError("route readiness exceeded its 30-second deadline")
        started = time.monotonic()
        timing = CAMPAIGN.client(
            invocation, "polyasm", port, WORKLOAD, CELL,
            input_path, expected_path, TARGET,
        )
        client_seconds = time.monotonic() - started
        if client_seconds > CAMPAIGN.HTTP_CLIENT_TIMEOUT_SECONDS + 0.5:
            raise ValueError("route client exceeded its 30-second deadline")
        idle = idle_authority(
            prefix, gateway_pid, process_group, gateway_binary,
            gateway_starttime,
        )
    except BaseException as error:
        route_error = error
    try:
        stdout, stderr = CAMPAIGN.close_process_group(
            process, prefix, CAMPAIGN.PROCESS_GROUP_TERM_GRACE_SECONDS
        )
        logs = stdout + stderr
    except BaseException as cleanup_error:
        raise RuntimeError("route-only gateway cleanup failed") from cleanup_error
    members_after = group_members(prefix, process_group)
    if CAMPAIGN.process_group_exists(process_group) or members_after:
        raise RuntimeError("route-only gateway process group survived cleanup")
    if route_error is not None:
        raise RuntimeError(
            f"route-only execution failed: {route_error}\n"
            f"route-only gateway logs:\n{logs}"
        ) from route_error
    if timing is None or idle is None or gateway_pid == 0:
        raise RuntimeError("route-only authority is incomplete")
    try:
        records = verify_gateway_logs(logs, runtime_module.name, artifact)
    except ValueError as error:
        raise ValueError(
            f"route-only gateway evidence failed: {error}\n"
            f"route-only gateway logs:\n{logs}"
        ) from error
    report: dict[str, object] = {
        "artifact_copies": copied_authorities,
        "artifacts": authorities,
        "cell": CELL,
        "client_seconds": client_seconds,
        "dependencies": dependencies,
        "gateway_pid": gateway_pid,
        "idle": idle,
        "input_bytes": len(INPUT),
        "members_after": members_after,
        "members_before": members_before,
        "module_identity": artifact,
        "process_group": process_group,
        "readiness_seconds": readiness_seconds,
        "receipts": records,
        "response_bytes": len(EXPECTED),
        "response_sha256": EXPECTED_SHA256,
        "runtime": runtime,
        "schema": "wasm-replacement-route-only-v1",
        "source_digest": expected_source,
        "target": TARGET,
        "timing": list(timing),
        "workload": WORKLOAD,
    }
    exclusive_report(args.report, report)
    print(json.dumps({
        "client_seconds": client_seconds,
        "gateway_pid": gateway_pid,
        "idle_intervals": idle["intervals"],
        "process_group": process_group,
        "readiness_seconds": readiness_seconds,
        "report": str(args.report),
        "schema": report["schema"],
        "source_digest": expected_source,
    }, sort_keys=True, separators=(",", ":")))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("source-digest")
    dependency = subparsers.add_parser("dependency-authority")
    dependency.add_argument("--polyasm-gateway", type=Path, required=True)
    dependency.add_argument("--client", type=Path, required=True)
    dependency.add_argument("--log-poly", type=Path, required=True)
    dependency.add_argument("--gateway-dep-info", type=Path, required=True)
    dependency.add_argument("--client-dep-info", type=Path, required=True)
    dependency.add_argument("--log-poly-dep-info", type=Path, required=True)
    route = subparsers.add_parser("run")
    route.add_argument("--evidence-root", type=Path, required=True)
    route.add_argument("--report", type=Path, required=True)
    route.add_argument("--polyasm-gateway", type=Path, required=True)
    route.add_argument("--client", type=Path, required=True)
    route.add_argument("--log-poly", type=Path, required=True)
    route.add_argument("--gateway-dep-info", type=Path, required=True)
    route.add_argument("--client-dep-info", type=Path, required=True)
    route.add_argument("--log-poly-dep-info", type=Path, required=True)
    route.add_argument("--runtime-prefix", required=True)
    route.add_argument("--expected-source-digest", required=True)
    route.add_argument("--expected-dependency-digest", required=True)
    route.add_argument("--fresh-after-ns", type=int, default=0)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.command == "source-digest":
        print(source_digest())
        return 0
    if args.command == "dependency-authority":
        print(json.dumps(
            dependency_closure(args), sort_keys=True, separators=(",", ":")
        ))
        return 0
    run_route(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
