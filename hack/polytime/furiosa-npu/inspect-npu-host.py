#!/usr/bin/env python3
"""Collect read-only PCI/driver/VM inventory over SSH, without installing tools.

Requires Python 3 on the remote host. Does not open accelerator device nodes,
change driver bindings, invoke compilers, or claim inference validation.
"""

import argparse
import json
import subprocess
import sys


PAYLOAD = r'''
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess

def read(path):
    try:
        return path.read_text().strip()
    except OSError:
        return None

def link(path):
    try:
        return str(path.resolve(strict=True)) if path.is_symlink() else None
    except OSError:
        return None

devices = []
for pci in sorted(Path("/sys/bus/pci/devices").glob("*")):
    if read(pci / "vendor") != "0x1ed2":
        continue
    device = {"bdf": pci.name}
    for field in ("vendor", "device", "subsystem_vendor", "subsystem_device",
                  "class", "revision", "numa_node", "sriov_totalvfs", "sriov_numvfs"):
        device[field] = read(pci / field)
    for field in ("driver", "iommu_group", "physfn"):
        device[field] = link(pci / field)
    devices.append(device)

nodes = []
paths = set(Path("/dev").glob("npu*")) | set(Path("/dev").glob("furiosa*"))
paths |= set(Path("/dev/rngd").glob("*"))
paths |= {Path("/dev/kvm")}
for path in sorted(paths):
    try:
        info = path.stat()
    except OSError:
        continue
    nodes.append({"path": str(path), "mode": stat.filemode(info.st_mode),
                  "uid": info.st_uid, "gid": info.st_gid,
                  "readable": os.access(path, os.R_OK),
                  "writable": os.access(path, os.W_OK)})

tool_names = ("furiosa-smi", "qemu-system-x86_64", "qemu-system-aarch64",
              "cargo", "rustc", "cc", "objdump")
tools = {name: shutil.which(name) for name in tool_names}
smi = None
if tools["furiosa-smi"]:
    try:
        result = subprocess.run([tools["furiosa-smi"], "info"],
                                capture_output=True, text=True, timeout=20)
        smi = {"exit_code": result.returncode,
               "stdout": result.stdout, "stderr": result.stderr}
    except (OSError, subprocess.TimeoutExpired) as error:
        smi = {"error": str(error)}

print(json.dumps({"schema_version": 1, "kernel": platform.release(),
                  "machine": platform.machine(), "uid": os.getuid(),
                  "groups": os.getgroups(), "pci_devices": devices,
                  "device_nodes": nodes, "tools": tools, "smi_info": smi,
                  "native_inference_verified": False}, indent=2))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", nargs="?", default="furiosa-npu-sandbox")
    parser.add_argument("--local", action="store_true", help="inspect this host")
    args = parser.parse_args()
    if not args.host or args.host.startswith("-") or any(c.isspace() for c in args.host):
        parser.error("host must be one SSH destination, not options")
    command = ([sys.executable, "-"] if args.local else
               ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
                args.host, "python3 -"])
    try:
        result = subprocess.run(command, input=PAYLOAD, text=True,
                                capture_output=True, timeout=50)
    except (OSError, subprocess.TimeoutExpired) as error:
        print(str(error), file=sys.stderr)
        return 1
    if result.returncode:
        print(result.stderr.rstrip(), file=sys.stderr)
        return result.returncode if result.returncode > 0 else 1
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        print(f"Invalid inventory JSON: {error}", file=sys.stderr)
        return 1
    report["connection"] = "local" if args.local else args.host
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
