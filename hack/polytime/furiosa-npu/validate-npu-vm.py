#!/usr/bin/env python3
"""Run every NPU integration test in a real x86_64 Linux/QEMU TCG guest.

Requires a readable --kernel, static busybox, cargo, ldd and QEMU.
No NPU, SDK, KVM, root privileges, network or persistent guest disk is needed.
The contract suite checks direct image/transport encoding; inference is a separate requirement.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def command(args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--busybox", default="/usr/bin/busybox", type=Path)
    parser.add_argument("--timeout", default=90, type=int)
    parser.add_argument("--test-binary", action="append", default=[], type=Path,
                        help="Run supplied prebuilt harnesses instead of building the full suite")
    args = parser.parse_args()
    marker = "POLYTIME_NPU_VM_SELECTED_TESTS_PASSED" if args.test_binary else "POLYTIME_NPU_VM_ALL_TESTS_PASSED"
    repo = Path(__file__).resolve().parents[3]
    kernel = args.kernel.resolve(strict=True)
    with kernel.open("rb") as stream:
        stream.read(1)
    if args.timeout <= 0:
        parser.error("timeout must be positive")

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

        def copy_libraries(binary):
            result = subprocess.run(["ldd", str(binary)], text=True, capture_output=True)
            output = result.stdout + result.stderr
            if result.returncode and "not a dynamic executable" not in output and "statically linked" not in output:
                raise RuntimeError(output)
            if "not found" in output:
                raise RuntimeError(output)
            for library in re.findall(r"(/[^\s()]+)", output):
                if library not in copied:
                    copied.add(library)
                    copy_file(library, library)

        copy_file(args.busybox, "/bin/busybox")
        copy_libraries(args.busybox)
        for applet in ["sh", "mount", "mkdir", "poweroff", "cat"]:
            (root / "bin" / applet).symlink_to("busybox")
        tests = []
        configurations = [
            ["-p", "polytime-machine-npu", "--no-default-features"],
            ["-p", "polytime-machine-npu", "--all-features"],
            ["-p", "wasm-direct-core", "--no-default-features", "--features",
             "mmap,runtime,std,edma-blocking", "--test", "mmap"],
        ]
        for binary in args.test_binary:
            binary = binary.resolve(strict=True)
            name = f"/tests/{len(tests)}-{binary.name}"
            copy_file(binary, name)
            copy_libraries(binary)
            tests.append(name)
        for configuration in ([] if args.test_binary else configurations):
            print(f"Building tests: {' '.join(configuration)}", flush=True)
            built = command([os.environ.get("CARGO", "cargo"), "test", "--locked",
                             *configuration, "--no-run", "--message-format=json"],
                            cwd=repo, stdout=subprocess.PIPE)
            artifacts = []
            for line in built.stdout.splitlines():
                message = json.loads(line)
                if message.get("reason") == "compiler-artifact" and message.get("executable") and message["profile"]["test"]:
                    artifacts.append(Path(message["executable"]))
            if not artifacts:
                raise RuntimeError("Cargo produced no test executables")
            for binary in artifacts:
                name = f"/tests/{len(tests)}-{binary.name}"
                copy_file(binary, name)
                copy_libraries(binary)
                tests.append(name)

        # A separate script ensures the pass marker is emitted only after all
        # harnesses succeeded, never by echoing the kernel command line.
        run = "#!/bin/sh\nset -eu\nexport PATH=/bin:/usr/bin\nexport TMPDIR=/tmp\n"
        for test in tests:
            run += f"'{test}' --nocapture\n"
        run += f"echo {marker}\n"
        (root / "run-tests").write_text(run)
        (root / "run-tests").chmod(0o755)
        (root / "init").write_text("""#!/bin/sh
export PATH=/bin
mkdir -p /proc /sys /dev /tmp
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
if /run-tests; then
    echo POLYTIME_NPU_VM_POWER_OFF
else
    echo POLYTIME_NPU_VM_TESTS_FAILED
fi
poweroff -f
""")
        (root / "init").chmod(0o755)

        archive = bytearray()

        def append(name, mode, contents):
            fields = [1, mode, 0, 0, 1, 0, len(contents), 0, 0, 0, 0, len(name.encode()) + 1, 0]
            archive.extend(b"070701" + "".join(f"{field:08x}" for field in fields).encode())
            archive.extend(name.encode() + b"\0")
            archive.extend(b"\0" * (-len(archive) % 4))
            archive.extend(contents)
            archive.extend(b"\0" * (-len(archive) % 4))

        for path in sorted(root.rglob("*")):
            data = os.readlink(path).encode() if path.is_symlink() else b"" if path.is_dir() else path.read_bytes()
            append(str(path.relative_to(root)), path.lstat().st_mode, data)
        append("TRAILER!!!", 0, b"")
        initrd = work / "initramfs.cpio"
        initrd.write_bytes(archive)
        print(f"Booting Linux with {len(tests)} NPU test harnesses under QEMU TCG", flush=True)
        result = subprocess.run([
            "qemu-system-x86_64", "-machine", "q35,accel=tcg", "-cpu", "max",
            "-m", "1024", "-smp", "2", "-nographic", "-no-reboot", "-nic", "none",
            "-kernel", str(kernel), "-initrd", str(initrd),
            "-append", "console=ttyS0 panic=-1 rdinit=/init quiet",
        ], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=args.timeout)
        print(result.stdout)
        if result.returncode or marker not in result.stdout or "POLYTIME_NPU_VM_TESTS_FAILED" in result.stdout:
            raise RuntimeError("NPU VM validation failed")


if __name__ == "__main__":
    main()
