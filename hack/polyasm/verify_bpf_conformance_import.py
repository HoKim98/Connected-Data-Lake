#!/usr/bin/env python3
"""Verify the pinned bpf_conformance import from its authoritative sources."""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import re
import subprocess
import sys
import tarfile
from pathlib import Path, PurePosixPath


ARCHIVE = Path("hack/polyasm/bpf_conformance-5ec6ba9e-essential.tar.gz.b64")
ARCHIVE_SHA256 = "90ba7e47bb822a93744181eaeea6cbfdca73621a234cb0b8776436fd1d09228e"
COMMIT = "5ec6ba9e02fcecb568e617855578710d1fedad87"
NEGATIVE_TREE = "d5b39122fe03e3d43326dc071e8e14b29d2507fc"
POSITIVE_TREE = "b89766067f4726a519cb8b6c2d06821bff687adf"
POSITIVE = Path("contrib/polyasm-runtime/src/ebpf/conformance/corpus.rs")
NEGATIVE_RAW = Path(
    "contrib/polyasm-runtime/src/ebpf/conformance/negative_corpus.rs"
)
NEGATIVE_SOURCE = Path(
    "contrib/polyasm-runtime/src/ebpf/conformance/negative_source.rs"
)
TOOL_SOURCE_MANIFEST = """
LICENSE|bdc47897c385f73b2a55c5017f68bbdce66d14ae|12486
lib/include/bpf_conformance_core/bpf_assembler.h|ed372366e8bf099158249d64a4b61d2bf58d46b0|430
lib/include/bpf_conformance_core/bpf_test_parser.h|2facc9643d1609429746b565239ef5b86f884b7b|622
lib/include/bpf_conformance_core/ebpf.h|7f7d47366e909c015e328e23d777277299e22b81|795
lib/include/bpf_conformance_core/ebpf_inst.h|cd72cb597e5d3397400fc552c71d63430e68b9fc|11156
lib/src/bpf_assembler.cc|59d52cff05bc27a4530fce9460d9630c647e0ed2|28427
lib/src/bpf_test_parser.cc|cb46c6a6e1e1866062fcf40124cca070221da1e3|4580
"""


class VerificationError(RuntimeError):
    pass


def repository_file(repo: Path, relative: Path) -> Path:
    file = repo
    for component in relative.parts:
        file /= component
        if file.is_symlink():
            raise VerificationError(
                f"authoritative corpus input is not a regular owner: {relative}"
            )
    if not file.is_file():
        raise VerificationError(f"authoritative corpus input is not regular: {relative}")
    return file


def rust_raw_constant(source: str, name: str) -> str:
    pattern = re.compile(
        rf"pub\(super\) const {re.escape(name)}: &str = r#\"\n(.*?)\n\"#;",
        re.DOTALL,
    )
    matches = pattern.findall(source)
    if len(matches) != 1:
        raise VerificationError(f"expected one Rust raw constant named {name}")
    return matches[0]


def rows(source: str) -> list[str]:
    return sorted(
        line
        for line in source.splitlines()
        if line and not line.startswith("#")
    )


def manifest(source: str) -> dict[str, tuple[str, int]]:
    result: dict[str, tuple[str, int]] = {}
    for row in rows(source):
        fields = row.split("|")
        if len(fields) != 3:
            raise VerificationError(f"invalid upstream manifest row: {row}")
        path, blob, size = fields
        if path in result:
            raise VerificationError(f"duplicate upstream manifest path: {path}")
        result[path] = (blob, int(size))
    return result


def git_blob(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode()
    return hashlib.sha1(header + data).hexdigest()


def git_tree(directory: Path) -> str:
    body = b""
    for file in sorted(directory.iterdir(), key=lambda entry: entry.name):
        if not file.is_file():
            raise VerificationError(f"unexpected pinned tree entry: {file}")
        mode = b"100755" if file.stat().st_mode & 0o111 else b"100644"
        entry = bytes.fromhex(git_blob(file.read_bytes()))
        body += mode + b" " + file.name.encode() + b"\0" + entry
    header = f"tree {len(body)}\0".encode()
    return hashlib.sha1(header + body).hexdigest()


def safe_extract(archive: bytes, destination: Path) -> None:
    allowed = {"LICENSE", "lib", "negative", "tests"}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
        members = bundle.getmembers()
        if not members:
            raise VerificationError("the pinned source bundle is empty")
        seen: set[PurePosixPath] = set()
        for member in members:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or not path.parts:
                raise VerificationError(f"unsafe source bundle path: {member.name}")
            if path in seen:
                raise VerificationError(f"duplicate source bundle path: {member.name}")
            seen.add(path)
            if path.parts[0] not in allowed:
                raise VerificationError(f"unexpected source bundle path: {member.name}")
            if not (member.isdir() or member.isfile()):
                raise VerificationError(f"non-regular source bundle member: {member.name}")
            output = destination.joinpath(*path.parts)
            if member.isdir():
                output.mkdir(parents=True, exist_ok=True)
                continue
            output.parent.mkdir(parents=True, exist_ok=True)
            source = bundle.extractfile(member)
            if source is None:
                raise VerificationError(f"cannot read source bundle member: {member.name}")
            output.write_bytes(source.read())
            output.chmod(0o755 if member.mode & 0o111 else 0o644)


def verify_upstream_manifest(
    source_root: Path,
    expected: dict[str, tuple[str, int]],
) -> None:
    actual_paths = {
        file.relative_to(source_root).as_posix()
        for directory in (source_root / "tests", source_root / "negative")
        for file in directory.glob("*.data")
    }
    if actual_paths != set(expected):
        missing = sorted(set(expected) - actual_paths)
        extra = sorted(actual_paths - set(expected))
        raise VerificationError(
            f"pinned source inventory mismatch: missing={missing} extra={extra}"
        )
    for relative, (expected_blob, expected_size) in expected.items():
        data = (source_root / relative).read_bytes()
        if len(data) != expected_size or git_blob(data) != expected_blob:
            raise VerificationError(f"pinned upstream blob mismatch: {relative}")


def verify_upstream_trees(source_root: Path) -> None:
    for directory, expected in (
        ("negative", NEGATIVE_TREE),
        ("tests", POSITIVE_TREE),
    ):
        actual = git_tree(source_root / directory)
        if actual != expected:
            raise VerificationError(
                f"pinned upstream {directory} tree mismatch: "
                f"{actual} is not {expected}"
            )


def verify_tool_source_manifest(source_root: Path) -> None:
    expected = manifest(TOOL_SOURCE_MANIFEST)
    actual = {"LICENSE"}
    actual.update(
        file.relative_to(source_root).as_posix()
        for file in (source_root / "lib").rglob("*")
        if file.is_file()
    )
    if actual != set(expected):
        missing = sorted(set(expected) - actual)
        extra = sorted(actual - set(expected))
        raise VerificationError(
            f"pinned parser source inventory mismatch: missing={missing} extra={extra}"
        )
    for relative, (expected_blob, expected_size) in expected.items():
        data = (source_root / relative).read_bytes()
        if len(data) != expected_size or git_blob(data) != expected_blob:
            raise VerificationError(f"pinned parser source blob mismatch: {relative}")


def compile_importer(repo: Path, source_root: Path, work: Path, cxx: str) -> Path:
    output = work / "bpf_conformance_import"
    command = [
        cxx,
        "-std=c++20",
        "-O2",
        "-Wall",
        "-Wextra",
        "-pedantic",
        f"-I{source_root / 'lib/include'}",
        str(repo / "hack/polyasm/bpf_conformance_import.cc"),
        str(source_root / "lib/src/bpf_assembler.cc"),
        str(source_root / "lib/src/bpf_test_parser.cc"),
        "-o",
        str(output),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise VerificationError(
            "the pinned upstream parser failed to build:\n"
            + completed.stdout
            + completed.stderr
        )
    return output


def canonical_positive(source: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for row in rows(source):
        fields = row.split("|")
        if len(fields) != 4:
            raise VerificationError(f"invalid embedded positive row: {row}")
        name, expected, memory, program = fields
        canonical = f"{name}|0x{int(expected, 0):x}|{memory.lower()}|{program.lower()}"
        if name in result:
            raise VerificationError(f"duplicate embedded positive case: {name}")
        result[name] = canonical
    return result


def verify_positive(importer: Path, source_root: Path, embedded: str) -> None:
    completed = subprocess.run(
        [str(importer), str(source_root / "tests")],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise VerificationError(
            "the official positive import failed:\n"
            + completed.stdout
            + completed.stderr
        )
    imported: dict[str, str] = {}
    for row in completed.stdout.splitlines():
        fields = row.split("|")
        if len(fields) != 4:
            raise VerificationError(f"invalid official positive row: {row}")
        name = fields[0]
        if name in imported:
            raise VerificationError(f"duplicate official positive case: {name}")
        imported[name] = row.lower()
    expected = canonical_positive(embedded)
    if len(imported) != 313 or imported != expected:
        differing = sorted(
            name
            for name in set(imported) | set(expected)
            if imported.get(name) != expected.get(name)
        )
        raise VerificationError(
            f"official positive import differs from embedded bytes: {differing}"
        )


def data_sections(source: str) -> dict[str, list[str]]:
    sections = {name: [] for name in ("asm", "error", "mem", "raw", "result")}
    current: str | None = None
    markers = {f"-- {name}": name for name in sections}
    for original in source.splitlines():
        line = original.split("#", 1)[0].strip()
        if not line:
            continue
        if line in markers:
            current = markers[line]
            continue
        if current is not None:
            sections[current].append(line)
    return sections


def compact_hex(lines: list[str]) -> str:
    tokens = " ".join(lines).split()
    if any(not re.fullmatch(r"[0-9a-fA-F]{2}", token) for token in tokens):
        raise VerificationError(f"invalid byte sequence: {lines}")
    return "".join(tokens).lower()


def classify_assembly_error(stderr: str) -> str:
    if "Immediate out of 32-bit range" in stderr:
        return "immediate-out-of-range"
    if "Invalid label" in stderr:
        return "invalid-label"
    if "Invalid number of operands" in stderr:
        return "invalid-operand-count"
    if "Invalid mnemonic" in stderr:
        return "invalid-mnemonic"
    if "Failed to decode register and offset" in stderr:
        return "invalid-offset"
    if "Offset out of 16-bit range" in stderr:
        return "offset-out-of-range"
    if "Invalid register" in stderr:
        return "invalid-register"
    raise VerificationError(f"unclassified official assembler error: {stderr}")


def parse_hex_text(field: str) -> str:
    try:
        return bytes.fromhex(field).decode()
    except (UnicodeDecodeError, ValueError) as error:
        raise VerificationError("invalid text emitted by the official parser") from error


def official_parse(
    importer: Path,
    file: Path,
) -> tuple[subprocess.CompletedProcess[str], tuple[str, int, str, str, str] | None]:
    completed = subprocess.run(
        [str(importer), "--parse", str(file)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return completed, None
    output = completed.stdout.rstrip("\n")
    fields = output.split("|")
    if len(fields) != 5:
        raise VerificationError(
            f"invalid result from the official parser for {file.name}: {output}"
        )
    memory, expected, error, program, parser_log = fields
    try:
        expected_value = int(expected, 0)
    except ValueError as error_value:
        raise VerificationError(
            f"invalid expected result from the official parser for {file.name}"
        ) from error_value
    return completed, (
        memory.lower(),
        expected_value,
        parse_hex_text(error),
        program.lower(),
        parse_hex_text(parser_log),
    )


def official_assemble(importer: Path, assembly: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(importer), "--assemble"],
        input=assembly.replace(";", "\n") + "\n",
        capture_output=True,
        text=True,
        check=False,
    )


def embedded_raw_negative(source: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for row in rows(source):
        fields = row.split("|")
        if len(fields) != 2 or fields[0] in result:
            raise VerificationError(f"invalid embedded raw-negative row: {row}")
        result[fields[0]] = fields[1].lower()
    return result


def embedded_source_negative(source: str) -> dict[str, tuple[str, str, str, str]]:
    result: dict[str, tuple[str, str, str, str]] = {}
    for row in rows(source):
        fields = row.split("|")
        if len(fields) != 5 or fields[0] in result:
            raise VerificationError(f"invalid embedded source-negative row: {row}")
        result[fields[0]] = tuple(fields[1:])  # type: ignore[assignment]
    return result


def verify_negative(
    importer: Path,
    source_root: Path,
    raw_source: str,
    semantic_source: str,
) -> None:
    raw_expected = embedded_raw_negative(raw_source)
    source_expected = embedded_source_negative(semantic_source)
    raw_actual: dict[str, str] = {}
    source_actual: dict[str, dict[str, list[str]]] = {}
    for file in sorted((source_root / "negative").glob("*.data")):
        sections = data_sections(file.read_text())
        if sections["raw"]:
            raw_actual[file.name] = compact_hex(sections["raw"])
        else:
            source_actual[file.name] = sections
    if len(raw_actual) != 45 or raw_actual != raw_expected:
        differing = sorted(
            name
            for name in set(raw_actual) | set(raw_expected)
            if raw_actual.get(name) != raw_expected.get(name)
        )
        raise VerificationError(f"official raw-negative import differs: {differing}")
    if len(source_actual) != 15 or set(source_actual) != set(source_expected):
        raise VerificationError("official source-negative inventory differs")

    for name, sections in source_actual.items():
        outcome, detail, memory, assembly = source_expected[name]
        actual_assembly = ";".join(sections["asm"])
        actual_memory = compact_hex(sections["mem"])
        if actual_assembly != assembly or actual_memory != memory:
            raise VerificationError(f"official source-negative content differs: {name}")
        completed, parsed = official_parse(importer, source_root / "negative" / name)
        if outcome == "empty-program":
            if completed.returncode != 0 or parsed is None:
                raise VerificationError(f"official parser rejected empty case: {name}")
            parsed_memory, parsed_result, parsed_error, parsed_program, parser_log = parsed
            expected_skip = (
                "Skipping: No instructions"
                if name == "empty_instructions.data"
                else "Skipping: No result or error"
            )
            if (
                parsed_memory
                or parsed_result != 0
                or parsed_error
                or parsed_program
                or expected_skip not in parser_log
                or name not in parser_log
            ):
                raise VerificationError(f"official empty-program boundary differs: {name}")
            if any(sections.values()):
                if name != "empty_instructions.data" or sections["result"] != ["0x0"]:
                    raise VerificationError(f"invalid empty-program source: {name}")
        elif outcome == "verifier-reject":
            if completed.returncode != 0 or parsed is None:
                raise VerificationError(f"official parser rejected verifier case: {name}")
            parsed_memory, parsed_result, parsed_error, parsed_program, parser_log = parsed
            assembled = official_assemble(importer, assembly)
            if (
                sections["error"] != [detail]
                or parsed_memory != memory
                or parsed_result != 0
                or parsed_error != detail
                or not parsed_program
                or parser_log
                or assembled.returncode != 0
                or assembled.stdout.strip().lower() != parsed_program
            ):
                raise VerificationError(f"verifier rejection detail differs: {name}")
        elif outcome == "result-mismatch":
            if completed.returncode != 0 or parsed is None:
                raise VerificationError(f"official parser rejected mismatch case: {name}")
            parsed_memory, parsed_result, parsed_error, parsed_program, parser_log = parsed
            assembled = official_assemble(importer, assembly)
            if (
                sections["result"] != [detail]
                or parsed_memory != memory
                or parsed_result != int(detail, 0)
                or parsed_error
                or not parsed_program
                or parser_log
                or assembled.returncode != 0
                or assembled.stdout.strip().lower() != parsed_program
            ):
                raise VerificationError(f"result-mismatch detail differs: {name}")
        elif outcome == "data-reject":
            if completed.returncode != 0 or parsed is None:
                raise VerificationError(f"official parser process rejected data case: {name}")
            parsed_memory, parsed_result, parsed_error, parsed_program, parser_log = parsed
            if (
                detail != "unknown-directive"
                or assembly != "-- Unknown directive"
                or parsed_memory
                or parsed_result != 0
                or parsed_error
                or parsed_program
                or "Skipping: Unknown directive" not in parser_log
                or name not in parser_log
            ):
                raise VerificationError(f"data rejection detail differs: {name}")
        elif outcome == "assembler-reject":
            if completed.returncode == 0 or parsed is not None:
                raise VerificationError(f"official parser accepted negative case: {name}")
            parser_detail = classify_assembly_error(completed.stderr)
            assembled = official_assemble(importer, assembly)
            if assembled.returncode == 0:
                raise VerificationError(f"official assembler accepted negative case: {name}")
            if parser_detail != detail or classify_assembly_error(assembled.stderr) != detail:
                raise VerificationError(f"assembler rejection detail differs: {name}")
        else:
            raise VerificationError(f"unknown embedded negative outcome: {outcome}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cxx", required=True)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--work-dir", required=True, type=Path)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if sys.byteorder != "little":
        raise VerificationError(
            "the pinned upstream parser's raw-instruction import requires a little-endian host"
        )
    repo = args.repo.resolve()
    work = args.work_dir.resolve()
    if work.exists() and any(work.iterdir()):
        raise VerificationError("the import work directory must be empty")
    work.mkdir(parents=True, exist_ok=True)

    archive_file = repository_file(repo, ARCHIVE)
    positive_file = repository_file(repo, POSITIVE)
    raw_negative_file = repository_file(repo, NEGATIVE_RAW)
    source_negative_file = repository_file(repo, NEGATIVE_SOURCE)
    encoded = b"".join(archive_file.read_bytes().split())
    archive = base64.b64decode(encoded, validate=True)
    if hashlib.sha256(archive).hexdigest() != ARCHIVE_SHA256:
        raise VerificationError("the pinned bpf_conformance source bundle drifted")
    source_root = work / f"bpf_conformance-{COMMIT}"
    source_root.mkdir()
    safe_extract(archive, source_root)

    positive_text = positive_file.read_text()
    raw_negative_text = raw_negative_file.read_text()
    source_negative_text = source_negative_file.read_text()
    expected_manifest = manifest(
        rust_raw_constant(positive_text, "UPSTREAM_MANIFEST")
    ) | manifest(rust_raw_constant(raw_negative_text, "UPSTREAM_MANIFEST"))
    if len(expected_manifest) != 373:
        raise VerificationError("the embedded upstream inventory must contain 373 cases")
    verify_upstream_manifest(source_root, expected_manifest)
    verify_upstream_trees(source_root)
    verify_tool_source_manifest(source_root)

    importer = compile_importer(repo, source_root, work, args.cxx)
    verify_positive(importer, source_root, rust_raw_constant(positive_text, "CORPUS"))
    verify_negative(
        importer,
        source_root,
        rust_raw_constant(raw_negative_text, "CORPUS"),
        rust_raw_constant(source_negative_text, "CORPUS"),
    )
    print(
        "bpf-conformance-source-import-pass "
        "positive=313 raw-negative=45 source-negative=15"
    )


if __name__ == "__main__":
    main()
