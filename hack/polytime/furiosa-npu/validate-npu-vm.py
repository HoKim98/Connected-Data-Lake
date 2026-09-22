#!/usr/bin/env python3
"""Run every NPU integration test in a real x86_64 Linux/QEMU TCG guest.

Requires a readable --kernel, static busybox, cargo, ldd, strip and QEMU.
No NPU, SDK, KVM, root privileges, network or persistent guest disk is needed.
The optional numerical suite runs emitted ARM tasks with the hardware-matched
bounded device model inside the guest, including the fixed 16x8x8 ReLU MLP.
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
    parser.add_argument("--numerical-python", type=Path,
                        help="Python with Unicorn: also emit and execute numerical ARM tasks inside the Linux guest")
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
        def copy_test(binary, name):
            target = copy_file(binary, name)
            # Debug symbols can make the combined harness archive exceed guest
            # RAM. Strip only the disposable copy; preserve host artifacts.
            command(["strip", "--strip-debug", str(target)])
            copy_libraries(binary)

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
            copy_test(binary, name)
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
                copy_test(binary, name)
                tests.append(name)

        numerical = []
        if args.numerical_python:
            info = json.loads(command([str(args.numerical_python), "-c",
                "import json,sys,sysconfig,unicorn; from pathlib import Path; "
                "print(json.dumps(dict(executable=str(Path(sys.executable).resolve()), "
                "stdlib=sysconfig.get_path('stdlib'), unicorn=str(Path(unicorn.__file__).parent))))"],
                stdout=subprocess.PIPE).stdout)
            copy_file(info["executable"], "/usr/bin/python3")
            copy_libraries(info["executable"])
            for source, destination in [(Path(info["stdlib"]), root / info["stdlib"].lstrip("/")),
                                        (Path(info["unicorn"]), root / "numerical/unicorn")]:
                shutil.copytree(source, destination, ignore=shutil.ignore_patterns(
                    "__pycache__", "site-packages", "dist-packages", "test", "tests", "idlelib", "tkinter"))
                for library in destination.rglob("*.so*"):
                    if library.is_file():
                        copy_libraries(library)
                        command(["strip", "--strip-debug", str(library)])
            copy_file(repo / "hack/polytime/furiosa-npu/verify-rngd-activation-vm.py", "/numerical/verify.py")
            copy_file(repo / "hack/polytime/furiosa-npu/verify-rngd-neural-vm.py", "/numerical/neural.py")
            for name in ["relu", "bf16", "add", "mul", "affine", "pipeline2", "pipeline3", "polyasm2", "polyasm3", "dot", "mlp"]:
                kind = "pipeline" if name.startswith(("pipeline", "polyasm")) else name
                extra = [name[-1]] if kind == "pipeline" else []
                emitter = ["--features", "polyasm,std", "--example", "rngd-polyasm", "--", name[-1]] if name.startswith("polyasm") else [
                    "--features", "std", "--example", "rngd-emit", "--", kind, "c010300000", "c010400000", *extra]
                generated = subprocess.run([os.environ.get("CARGO", "cargo"), "run", "--locked", "-q",
                    "-p", "polytime-machine-npu", *emitter], cwd=repo, check=True, stdout=subprocess.PIPE).stdout
                (root / f"numerical/{name}.bin").write_bytes(generated)
                verifier = "neural.py" if name in ["dot", "mlp"] else "verify.py"
                numerical.append(f"PYTHONPATH=/numerical /usr/bin/python3 /numerical/{verifier} --kind {kind} --task /numerical/{name}.bin")

            copy_file(repo / "hack/polytime/furiosa-npu/verify-rngd-compute-vm.py", "/numerical/compute.py")
            generated_dir = work / "compute-artifacts"
            command([os.environ.get("CARGO", "cargo"), "run", "--locked", "-q",
                     "-p", "polytime-machine-npu", "--features", "linux", "--example",
                     "rngd-compute", "--", "--emit", str(generated_dir)], cwd=repo)
            shutil.copytree(generated_dir, root / "numerical/compute-artifacts")
            numerical.append("PYTHONPATH=/numerical /usr/bin/python3 /numerical/compute.py --artifacts /numerical/compute-artifacts")

            word_dir = work / "word-artifacts"
            command([os.environ.get("CARGO", "cargo"), "run", "--locked", "-q",
                     "-p", "polytime-machine-npu", "--features", "linux", "--example",
                     "rngd-word", "--", "--emit", str(word_dir)], cwd=repo)
            shutil.copytree(word_dir, root / "numerical/word-artifacts")
            numerical.append("PYTHONPATH=/numerical /usr/bin/python3 /numerical/compute.py --artifacts /numerical/word-artifacts")

            copy_file(repo / "hack/polytime/furiosa-npu/verify-rngd-network-vm.py", "/numerical/network.py")
            network_dir = work / "network-artifacts"
            command([os.environ.get("CARGO", "cargo"), "run", "--locked", "-q",
                     "-p", "polytime-machine-npu", "--features", "linux", "--example",
                     "rngd-network-probe", "--", "--emit", str(network_dir)], cwd=repo)
            shutil.copytree(network_dir, root / "numerical/network-artifacts")
            numerical.append("PYTHONPATH=/numerical /usr/bin/python3 /numerical/network.py --artifacts /numerical/network-artifacts")

        # A separate script ensures the pass marker is emitted only after all
        # harnesses succeeded, never by echoing the kernel command line.
        run = "#!/bin/sh\nset -eu\nexport PATH=/bin:/usr/bin\nexport TMPDIR=/tmp\n"
        for test in tests:
            run += f"'{test}' --nocapture\n"
        for test in numerical:
            run += test + "\n"
        if numerical:
            run += "echo POLYTIME_NPU_VM_NUMERICAL_TASKS_PASSED\n"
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
        if (result.returncode or marker not in result.stdout
                or "POLYTIME_NPU_VM_TESTS_FAILED" in result.stdout
                or numerical and "POLYTIME_NPU_VM_NUMERICAL_TASKS_PASSED" not in result.stdout):
            raise RuntimeError("NPU VM validation failed")


if __name__ == "__main__":
    main()
