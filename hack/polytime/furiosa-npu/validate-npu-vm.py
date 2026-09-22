#!/usr/bin/env python3
"""Run every polytime-machine-npu test target in an x86_64 Linux/QEMU guest.

The runner builds each crate test target once per feature configuration, packs
every resulting harness into an initramfs beside a static busybox, boots a
readable kernel under QEMU TCG and runs the harnesses one at a time. A console
marker brackets each harness, so the host recovers its name, its case count,
its pass count and its exit status from the guest log and writes one row per
harness to contrib/polytime-machine-npu/tests/reference/rngd-linux-vm.json.

Every row carries an outcome. A harness that runs and reports zero failures is
`passed`; one that returns a non-zero status or reports a failing case is
`failed`; one whose guest device is absent is `skipped` with the device named;
one whose configuration fails to compile is `not built` with the compiler
errors; one that leaves no completion marker in the log is `missing`. The run
as a whole passes only when every row is `passed` or `skipped`.

Inputs: a readable --kernel bzImage, a static busybox, cargo, ldd, strip and
qemu-system-x86_64. No NPU, SDK, KVM, root privilege, network or guest disk is
needed. The optional numerical suite emits ARM tasks on the host, runs them
against the bounded device model inside the guest and reports its case counts
through the same rows.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

REPO = Path(__file__).resolve().parents[3]
CRATE = REPO / "contrib/polytime-machine-npu"
SOURCES = CRATE / "tests"
DEFAULT_OUTPUT = SOURCES / "reference/rngd-linux-vm.json"
LIBRARY_TARGET = "polytime_machine_npu"

BEGIN = "POLYTIME_NPU_VM_CASE_BEGIN"
END = "POLYTIME_NPU_VM_CASE_END"
SKIP = "POLYTIME_NPU_VM_CASE_SKIP"
DEVICE = "POLYTIME_NPU_VM_DEVICE"
COMPLETE = "POLYTIME_NPU_VM_RUN_COMPLETE"
BEGIN_PATTERN = re.compile(BEGIN + r" (\d+)")
END_PATTERN = re.compile(END + r" (\d+) (\d+)")
SKIP_PATTERN = re.compile(SKIP + r" (\d+)")
DEVICE_PATTERN = re.compile(DEVICE + r" (\S+) (present|absent)")
RESULT_PATTERN = re.compile(
    r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out")

# Each configuration builds a set of test targets, named by the third field so
# a configuration that fails to compile still yields one row per target it owes.
# "crate" means every contrib/polytime-machine-npu/tests/*.rs source plus the
# library's own unit-test harness. A target that a configuration compiles to an
# empty harness still runs and reports zero cases, which is how the record
# separates "gated out by a feature" from "never executed".
CONFIGURATIONS = [
    ("polytime-machine-npu --no-default-features",
     ["-p", "polytime-machine-npu", "--no-default-features"], "crate"),
    ("polytime-machine-npu --all-features",
     ["-p", "polytime-machine-npu", "--all-features"], "crate"),
    ("wasm-direct-core --features mmap,runtime,std,edma-blocking",
     ["-p", "wasm-direct-core", "--no-default-features", "--features",
      "mmap,runtime,std,edma-blocking", "--test", "mmap"], ["mmap"]),
]

# Devices the guest reports on every boot, so a reader sees what the VM holds.
# The QEMU guest carries no accelerator and every one of these stays absent.
REPORTED_DEVICES = ["/dev/furiosa0", "/dev/rngd0", "/dev/vfio/vfio",
                    "/sys/class/rngd_mgmt", "/sys/class/npu_mgmt"]

# Test target name -> (guest path, reason). Every polytime-machine-npu test
# builds its own fixtures in guest memory through tempfile, so the table is
# empty and the whole suite executes. A harness that starts driving a real BAR
# takes an entry here and becomes a recorded skip instead of a silent pass.
DEVICE_REQUIREMENTS = {}

NUMERICAL_TASKS = ["relu", "bf16", "add", "mul", "affine", "pipeline2",
                   "pipeline3", "polyasm2", "polyasm3", "dot", "mlp"]
NUMERICAL_ARTIFACTS = [
    ("compute", "rngd-compute", "compute.py"),
    ("word", "rngd-word", "compute.py"),
    ("network", "rngd-network-probe", "network.py"),
]
NUMERICAL_ABSENT = ("no --numerical-python supplied: the Unicorn ARM64 "
                    "bounded device model is unavailable in the guest")
PASSING = ("passed", "skipped")


def command(args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def cargo():
    return os.environ.get("CARGO", "cargo")


def sources():
    """Every integration test source the crate owns, by target name."""
    return sorted(path.stem for path in SOURCES.glob("*.rs"))


def expected_targets(specification):
    if specification == "crate":
        return sources() + [LIBRARY_TARGET]
    return list(specification)


def package_name(identifier):
    """Name a package from either cargo package-id spelling."""
    if "#" not in identifier:
        return identifier.split()[0]
    head, _, tail = identifier.partition("#")
    if "@" in tail:
        return tail.split("@")[0]
    return head.rsplit("/", 1)[-1]


def compiler_errors(stream):
    """Collect the distinct compiler errors a JSON message stream reports."""
    messages = []
    for line in stream.splitlines():
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if record.get("reason") != "compiler-message":
            continue
        detail = record["message"]
        if detail.get("level") != "error":
            continue
        primary = [span for span in detail.get("spans", [])
                   if span.get("is_primary")]
        place = (f"{primary[0]['file_name']}:{primary[0]['line_start']}"
                 if primary else "")
        text = f"{detail['message']} @ {place}" if place else detail["message"]
        if text not in messages:
            messages.append(text)
    return messages


def build(configuration, arguments):
    """Return the rows a configuration produced and the reason it fell short."""
    print(f"Building tests: {' '.join(arguments)}", flush=True)
    built = subprocess.run([cargo(), "test", "--offline", *arguments,
                            "--no-run", "--message-format=json"], cwd=REPO,
                           text=True, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
    rows = []
    for line in built.stdout.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message.get("reason") != "compiler-artifact":
            continue
        if not message.get("executable") or not message["profile"]["test"]:
            continue
        target = message["target"]
        source = Path(target["src_path"])
        rows.append(dict(name=target["name"], kind=target["kind"][0],
                         package=package_name(message["package_id"]),
                         configuration=configuration,
                         source=str(source.relative_to(REPO))
                         if source.is_relative_to(REPO) else str(source),
                         executable=Path(message["executable"]),
                         harness="libtest"))
    failure = None
    if built.returncode:
        errors = compiler_errors(built.stdout) or [built.stderr.strip()]
        failure = "; ".join(errors[:8])
    elif not rows:
        failure = "cargo reported success and produced no test executable"
    return sorted(rows, key=lambda row: (row["kind"], row["name"])), failure


def unbuilt_rows(configuration, specification, built, reason):
    """One row per target a configuration owes but did not deliver."""
    delivered = {row["name"] for row in built}
    rows = []
    for name in expected_targets(specification):
        if name in delivered:
            continue
        source = SOURCES / f"{name}.rs"
        rows.append(dict(name=name, kind="test", package="polytime-machine-npu",
                         configuration=configuration, harness="libtest",
                         source=str(source.relative_to(REPO))
                         if source.exists() else "",
                         outcome="not built", exit_status=None, cases=0,
                         passed=0, failed=0, reason=reason))
    return rows


def guest_script(rows, devices):
    """The guest driver: one bracketed run per row, and no early exit."""
    lines = ["#!/bin/sh", "export PATH=/bin:/usr/bin", "export TMPDIR=/tmp",
             "failures=0"]
    for device in devices:
        lines.append(f"if [ -e '{device}' ]; then "
                     f"echo '{DEVICE} {device} present'; else "
                     f"echo '{DEVICE} {device} absent'; fi")
    for index, row in enumerate(rows):
        requirement = row.get("requires")
        lines.append(f"echo {BEGIN} {index}")
        body = [row["command"], "status=$?", f"echo {END} {index} $status",
                '[ "$status" -eq 0 ] || failures=$((failures+1))']
        if requirement is None:
            lines.extend(body)
            continue
        lines.append(f"if [ -e '{requirement}' ]; then")
        lines.extend("    " + line for line in body)
        lines.append("else")
        lines.append(f"    echo {SKIP} {index}")
        lines.append("fi")
    lines.append("exit $failures")
    return "\n".join(lines) + "\n"


def counted(row, text):
    """Case and pass counts: libtest result lines, or the verifier's JSON."""
    if row["harness"] == "libtest":
        passed = failed = ignored = filtered = 0
        for match in RESULT_PATTERN.finditer(text):
            passed += int(match.group(1))
            failed += int(match.group(2))
            ignored += int(match.group(3))
            filtered += int(match.group(5))
        return dict(cases=passed + failed + ignored, passed=passed,
                    failed=failed, ignored=ignored, filtered_out=filtered)
    start = text.find("{")
    empty = dict(cases=0, passed=0, failed=0, ignored=0, filtered_out=0)
    if start < 0:
        return empty
    try:
        report, _ = json.JSONDecoder().raw_decode(text[start:])
    except ValueError:
        return empty
    cases = (int(report.get("cases_passed", 0))
             + len(report.get("rejections", []))
             + len(report.get("failure_cases", [])))
    return dict(cases=cases, passed=cases, failed=0, ignored=0, filtered_out=0)


def parse(log, rows):
    """Recover per-row case counts, pass counts and exit status from the log."""
    segments = {}
    statuses = {}
    skipped = set()
    devices = {}
    current = None
    for raw in log.splitlines():
        line = raw.rstrip("\r")
        begin = BEGIN_PATTERN.search(line)
        end = END_PATTERN.search(line)
        skip = SKIP_PATTERN.search(line)
        device = DEVICE_PATTERN.search(line)
        if begin:
            current = int(begin.group(1))
            segments[current] = []
        elif end:
            statuses[int(end.group(1))] = int(end.group(2))
            current = None
        elif skip:
            skipped.add(int(skip.group(1)))
            current = None
        elif device:
            devices[device.group(1)] = device.group(2) == "present"
        elif current is not None:
            segments[current].append(line)
    for index, row in enumerate(rows):
        if index in skipped:
            requirement = DEVICE_REQUIREMENTS[row["name"]]
            row.update(outcome="skipped", exit_status=None, cases=0, passed=0,
                       failed=0,
                       reason=f"the guest lacks {requirement[0]}: "
                              f"{requirement[1]}")
            continue
        row.update(counted(row, "\n".join(segments.get(index, []))))
        status = statuses.get(index)
        row["exit_status"] = status
        if status is None:
            row["outcome"] = "missing"
            row["reason"] = "the guest log carries no completion marker"
        elif status == 0 and row["failed"] == 0:
            row["outcome"] = "passed"
        else:
            row["outcome"] = "failed"
    return devices


def package_numerical(root, work, python, copy_file, copy_libraries):
    """Pack the Unicorn device model and return one row per verifier run."""
    information = json.loads(command([str(python), "-c",
        "import json,sys,sysconfig,unicorn; from pathlib import Path; "
        "print(json.dumps(dict(executable=str(Path(sys.executable).resolve()), "
        "stdlib=sysconfig.get_path('stdlib'), "
        "unicorn=str(Path(unicorn.__file__).parent))))"],
        stdout=subprocess.PIPE).stdout)
    copy_file(information["executable"], "/usr/bin/python3")
    copy_libraries(information["executable"])
    for source, destination in [
            (Path(information["stdlib"]),
             root / information["stdlib"].lstrip("/")),
            (Path(information["unicorn"]), root / "numerical/unicorn")]:
        shutil.copytree(source, destination, ignore=shutil.ignore_patterns(
            "__pycache__", "site-packages", "dist-packages", "test", "tests",
            "idlelib", "tkinter"))
        for library in destination.rglob("*.so*"):
            if library.is_file():
                copy_libraries(library)
                command(["strip", "--strip-debug", str(library)])
    for source, short in [("verify-rngd-activation-vm.py", "verify.py"),
                          ("verify-rngd-neural-vm.py", "neural.py"),
                          ("verify-rngd-compute-vm.py", "compute.py"),
                          ("verify-rngd-network-vm.py", "network.py")]:
        copy_file(REPO / "hack/polytime/furiosa-npu" / source,
                  f"/numerical/{short}")
    rows = []
    for name in NUMERICAL_TASKS:
        kind = "pipeline" if name.startswith(("pipeline", "polyasm")) else name
        extra = [name[-1]] if kind == "pipeline" else []
        emitter = (["--features", "polyasm,std", "--example", "rngd-polyasm",
                    "--", name[-1]] if name.startswith("polyasm") else
                   ["--features", "std", "--example", "rngd-emit", "--", kind,
                    "c010300000", "c010400000", *extra])
        generated = subprocess.run([cargo(), "run", "--offline", "-q", "-p",
                                    "polytime-machine-npu", *emitter],
                                   cwd=REPO, check=True,
                                   stdout=subprocess.PIPE).stdout
        (root / f"numerical/{name}.bin").write_bytes(generated)
        verifier = "neural.py" if name in ["dot", "mlp"] else "verify.py"
        rows.append(dict(
            name=f"numerical-{name}", kind="numerical",
            package="polytime-machine-npu",
            configuration=f"bounded ARM64 device model, {kind}",
            source=f"hack/polytime/furiosa-npu/{verifier}",
            harness="numerical",
            command=f"PYTHONPATH=/numerical /usr/bin/python3 "
                    f"/numerical/{verifier} --kind {kind} "
                    f"--task /numerical/{name}.bin"))
    for label, example, verifier in NUMERICAL_ARTIFACTS:
        directory = work / f"{label}-artifacts"
        command([cargo(), "run", "--offline", "-q", "-p",
                 "polytime-machine-npu", "--features", "linux", "--example",
                 example, "--", "--emit", str(directory)], cwd=REPO)
        shutil.copytree(directory, root / f"numerical/{label}-artifacts")
        rows.append(dict(
            name=f"numerical-{label}", kind="numerical",
            package="polytime-machine-npu",
            configuration=f"bounded ARM64 device model, {example}",
            source=f"hack/polytime/furiosa-npu/{verifier}",
            harness="numerical",
            command=f"PYTHONPATH=/numerical /usr/bin/python3 "
                    f"/numerical/{verifier} "
                    f"--artifacts /numerical/{label}-artifacts"))
    return rows


def skipped_numerical():
    """One skipped row per numerical case when the Unicorn python is absent."""
    rows = []
    for name in NUMERICAL_TASKS:
        rows.append(dict(name=f"numerical-{name}", kind="numerical",
                         package="polytime-machine-npu",
                         configuration="bounded ARM64 device model",
                         source="hack/polytime/furiosa-npu/"
                                "verify-rngd-activation-vm.py",
                         harness="numerical", outcome="skipped",
                         exit_status=None, cases=0, passed=0, failed=0,
                         reason=NUMERICAL_ABSENT))
    for label, example, verifier in NUMERICAL_ARTIFACTS:
        rows.append(dict(name=f"numerical-{label}", kind="numerical",
                         package="polytime-machine-npu",
                         configuration=f"bounded ARM64 device model, {example}",
                         source=f"hack/polytime/furiosa-npu/{verifier}",
                         harness="numerical", outcome="skipped",
                         exit_status=None, cases=0, passed=0, failed=0,
                         reason=NUMERICAL_ABSENT))
    return rows


def archive_of(root):
    """Pack the guest root as a newc cpio image."""
    archive = bytearray()

    def append(name, mode, contents):
        fields = [1, mode, 0, 0, 1, 0, len(contents), 0, 0, 0, 0,
                  len(name.encode()) + 1, 0]
        archive.extend(b"070701"
                       + "".join(f"{field:08x}" for field in fields).encode())
        archive.extend(name.encode() + b"\0")
        archive.extend(b"\0" * (-len(archive) % 4))
        archive.extend(contents)
        archive.extend(b"\0" * (-len(archive) % 4))

    for path in sorted(root.rglob("*")):
        data = (os.readlink(path).encode() if path.is_symlink()
                else b"" if path.is_dir() else path.read_bytes())
        append(str(path.relative_to(root)), path.lstat().st_mode, data)
    append("TRAILER!!!", 0, b"")
    return bytes(archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--busybox", default="/usr/bin/busybox", type=Path)
    parser.add_argument("--timeout", default=1800, type=int)
    parser.add_argument("--memory", default=0, type=int,
                        help="Guest MiB; 0 sizes the guest from the initramfs")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, type=Path)
    parser.add_argument("--test-binary", action="append", default=[], type=Path,
                        help="Run supplied prebuilt harnesses instead of the "
                             "full suite")
    parser.add_argument("--numerical-python", type=Path,
                        help="Python with Unicorn: also emit and execute "
                             "numerical ARM tasks inside the Linux guest")
    arguments = parser.parse_args()
    if arguments.timeout <= 0:
        parser.error("timeout must be positive")
    kernel = arguments.kernel.resolve(strict=True)
    with kernel.open("rb") as stream:
        stream.read(1)
    kernel_digest = digest(kernel.read_bytes())
    runner_digest = digest(Path(__file__).resolve().read_bytes())

    with tempfile.TemporaryDirectory(prefix="polytime-npu-vm-") as temporary:
        work = Path(temporary)
        root = work / "root"
        root.mkdir()
        copied = set()

        def copy_file(source, destination):
            target = root / destination.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            return target

        # A harness built against the dynamic standard library names it by
        # hash, and that object lives in the toolchain's own target lib
        # directory rather than on the loader's default path. The resolver
        # reads that directory so every dependency the harness names resolves
        # and travels into the initramfs.
        sysroot = subprocess.run(["rustc", "--print", "sysroot"], text=True,
                                 capture_output=True).stdout.strip()
        resolver = dict(os.environ)
        toolchain_lib = (Path(sysroot) / "lib/rustlib"
                         / "x86_64-unknown-linux-gnu/lib") if sysroot else None
        if toolchain_lib is not None and toolchain_lib.is_dir():
            existing = resolver.get("LD_LIBRARY_PATH", "")
            resolver["LD_LIBRARY_PATH"] = (f"{toolchain_lib}:{existing}"
                                           if existing else str(toolchain_lib))

        def copy_libraries(binary):
            result = subprocess.run(["ldd", str(binary)], text=True,
                                    capture_output=True, env=resolver)
            output = result.stdout + result.stderr
            if (result.returncode
                    and "not a dynamic executable" not in output
                    and "statically linked" not in output):
                raise RuntimeError(output)
            if "not found" in output:
                raise RuntimeError(output)
            for library in re.findall(r"(/[^\s()]+)", output):
                if library not in copied:
                    copied.add(library)
                    copy_file(library, library)

        copy_file(arguments.busybox, "/bin/busybox")
        copy_libraries(arguments.busybox)
        for applet in ["sh", "mount", "mkdir", "poweroff", "cat"]:
            (root / "bin" / applet).symlink_to("busybox")

        rows = []
        pending = []
        if arguments.test_binary:
            for binary in arguments.test_binary:
                binary = binary.resolve(strict=True)
                # Cargo names a test harness `<source stem>-<hash>`, and the
                # coverage check reads the source stem, so the row carries the
                # stem a supplied harness was built from.
                stem = binary.name.rsplit("-", 1)
                label = stem[0] if len(stem) == 2 and stem[1].isalnum() \
                    else binary.name
                rows.append(dict(name=label, kind="test",
                                 package="supplied", configuration="prebuilt",
                                 source=str(binary), executable=binary,
                                 harness="libtest"))
        else:
            for configuration, options, specification in CONFIGURATIONS:
                built, failure = build(configuration, options)
                rows.extend(built)
                if failure is not None:
                    print(f"Configuration {configuration} fell short: "
                          f"{failure}", flush=True)
                pending.extend(unbuilt_rows(
                    configuration, specification, built,
                    failure or "cargo built no harness for this target"))

        for index, row in enumerate(rows):
            binary = row.pop("executable")
            path = f"/tests/{index}-{binary.name}"
            target = copy_file(binary, path)
            # Debug symbols make the combined archive exceed guest RAM. Strip
            # only the disposable copy and preserve every host artifact.
            command(["strip", "--strip-debug", str(target)])
            copy_libraries(binary)
            row["binary"] = binary.name
            row["guest_path"] = path
            row["command"] = f"'{path}' --nocapture"
            requirement = DEVICE_REQUIREMENTS.get(row["name"])
            if requirement is not None:
                row["requires"] = requirement[0]

        if arguments.numerical_python:
            rows.extend(package_numerical(root, work,
                                          arguments.numerical_python,
                                          copy_file, copy_libraries))
        else:
            pending.extend(skipped_numerical())

        (root / "run-tests").write_text(guest_script(rows, REPORTED_DEVICES))
        (root / "run-tests").chmod(0o755)
        (root / "init").write_text(f"""#!/bin/sh
export PATH=/bin
mkdir -p /proc /sys /dev /tmp
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
/run-tests
echo {COMPLETE} $?
poweroff -f
""")
        (root / "init").chmod(0o755)

        archive = archive_of(root)
        initrd = work / "initramfs.cpio"
        initrd.write_bytes(archive)
        memory = arguments.memory or max(
            2048, len(archive) // (1024 * 1024) * 3 + 1024)
        print(f"Booting Linux with {len(rows)} NPU test harnesses under QEMU "
              f"TCG: {len(archive) / 1e6:.0f} MB initramfs, {memory} MiB guest",
              flush=True)
        started = time.monotonic()
        result = subprocess.run([
            "qemu-system-x86_64", "-machine", "q35,accel=tcg", "-cpu", "max",
            "-m", str(memory), "-smp", "2", "-nographic", "-no-reboot",
            "-nic", "none", "-kernel", str(kernel), "-initrd", str(initrd),
            "-append", "console=ttyS0 panic=-1 rdinit=/init quiet",
        ], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=arguments.timeout)
        elapsed = time.monotonic() - started
        log = result.stdout
        print(log)

    devices = parse(log, rows)
    rows.extend(pending)
    executed = [row for row in rows if row["outcome"] != "skipped"]
    numerical = [row for row in rows if row["harness"] == "numerical"]
    ran = [row for row in rows if row["outcome"] == "passed"]
    covered = {row["name"] for row in rows if row["outcome"] in PASSING}
    passed = (result.returncode == 0 and f"{COMPLETE} 0" in log and bool(ran)
              and all(row["outcome"] in PASSING for row in rows))
    document = {
        "execution": "x86_64 Linux QEMU TCG guest running every "
                     "polytime-machine-npu test target, one harness at a time, "
                     "with per-harness case counts read from the guest console",
        "scope": "Every crate integration test source and the library unit "
                 "harness, once per feature configuration, plus the bounded "
                 "ARM64 device-model tasks. Accelerator hardware stays outside "
                 "the guest and a harness that needs it records a skip naming "
                 "the device.",
        "kernel": str(kernel),
        "kernel_sha256": kernel_digest,
        "runner": "hack/polytime/furiosa-npu/validate-npu-vm.py",
        "runner_sha256": runner_digest,
        "qemu": shutil.which("qemu-system-x86_64"),
        "guest_memory_mib": memory,
        "guest_seconds": round(elapsed, 3),
        "guest_log_sha256": digest(log.encode()),
        "guest_devices": devices,
        "integration_test_sources": sources(),
        "sources_without_a_passing_harness": [name for name in sources()
                                              if name not in covered],
        "harnesses": len(rows),
        "executed": len(executed),
        "skipped": len(rows) - len(executed),
        "cases": sum(row["cases"] for row in rows),
        "passed_cases": sum(row["passed"] for row in rows),
        "failed_cases": sum(row["failed"] for row in rows),
        "suites": sorted({row["name"] for row in rows}),
        "numerical_tasks_passed": bool(numerical) and all(
            row["outcome"] == "passed" for row in numerical),
        "passed": passed,
        "tests": [{key: value for key, value in row.items()
                   if key not in ("command", "requires")} for row in rows],
    }
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(document, indent=1) + "\n")
    print(json.dumps({"output": str(arguments.output),
                      "harnesses": document["harnesses"],
                      "executed": document["executed"],
                      "skipped": document["skipped"],
                      "cases": document["cases"],
                      "passed_cases": document["passed_cases"],
                      "sources_without_a_passing_harness":
                          document["sources_without_a_passing_harness"],
                      "passed": passed}))
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
