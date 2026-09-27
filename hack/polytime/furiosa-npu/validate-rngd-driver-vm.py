#!/usr/bin/env python3
"""Build the RNGD driver on this host and exercise it inside a QEMU guest.

The driver has two halves. `cargo` builds `examples/furiosa-npu-driver-rngd/
guest/src/*.rs` for `x86_64-unknown-none` as a freestanding archive, `ld -r`
folds the archive into one relocatable object, and Ubuntu's `rustc 1.91.1`
builds `guest/src/kmod/*.rs` against the kernel module tree and links the
folded object beside it. Both halves are built here. Nothing is loaded here.

Every load, every unload, every `/dev` open and every `/sys` read happens
inside the guest, because this host carries real accelerators and other work
and a module load here collides with both. The guest is an initramfs holding
a static shell, the module, the host-built unit-test binaries and one static
helper that opens, maps, locks and drives ioctls on a character device.

The guest prints one delimited record per check. This script reads those
records back, decides each verdict from the captured output, and writes one
JSON document with one entry per check, each carrying its command, its exit
status, its output and a verdict of passed, failed or skipped with a reason.

A check that could not run is recorded as skipped, never as a pass. A run in
which nothing executed is refused rather than reported, so an empty run can
never be read as a passing one.

Every check also states which kind of evidence it rests on. An observation is
an answer the kernel gave because the driver acted: a loader exit status, the
kernel's module list, an errno, a directory a registration created, or the
bytes a sysfs attribute returned to a reader. A self-check is the module's
own word about itself, or a host-written unit test over this tree's own
arithmetic. No check prints the token it is graded on, and no check is scored
until it stands in exactly one of the two classes.

The run's markers carry a token this host draws for the run alone, so a line
that spells a marker without it is read as output. The token says which run a
line belongs to and not who wrote it: every check runs as root and reads
`init`'s memory, which check 56b performs and is graded on. The comment above
[`TOKEN_BYTES`] carries that in full.

Inputs: a readable bzImage whose release matches the module build tree, a
static busybox, cargo, ld, nm, gcc and qemu-system-x86_64. No NPU, no SDK,
no KVM, no root privilege and no guest disk is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[3]
EXAMPLE = REPOSITORY / "examples/furiosa-npu-driver-rngd"
KMOD_SOURCES = ["main.rs", "identity.rs", "node.rs", "transfer.rs",
                "manage.rs", "serve.rs"]
MODULE = "furiosa_rngd"
PACKAGE = "furiosa-npu-driver-rngd-guest"
TARGET = "x86_64-unknown-none"
ARCHIVE = "libfuriosa_npu_driver_rngd_guest.a"

# The flags the freestanding half is built with, and why each one is owed.
#
# The first five are the kernel's own Rust mitigation flags, read from
# arch/x86/Makefile of the build tree: jump tables off, because objtool
# cannot follow a rustc jump table; indirect branches and returns through
# the kernel's own thunks, because the kernel text is built that way and a
# module that is not is a speculation hazard; frame pointers kept, because
# the kernel's unwinder reads them.
#
# The last two answer the module loader rather than the mitigations. The
# loader accepts a small set of relocation types and R_X86_64_GOTPCREL is
# not among it: a module carrying one is refused at insmod with
# `Unknown rela relocation: 9`. x86_64-unknown-none declares
# `plt-by-default: false`, so every call to an external symbol, `memcpy`
# first among them, is emitted through the global offset table. `-Z plt=yes`
# puts those calls back on R_X86_64_PLT32, which the loader accepts.
#
# Every flag reaches `core` and `compiler_builtins` as well as the driver,
# which is why they travel in RUSTFLAGS and the build is a `-Z build-std`
# build. A flag that reaches the driver alone leaves the relocation in the
# dependency that emitted it.
MITIGATIONS = [
    "-C", "jump-tables=n",
    "-Z", "cf-protection=branch",
    "-Z", "retpoline-external-thunk",
    "-Z", "function-return=thunk-extern",
    "-C", "force-frame-pointers=yes",
    "-C", "relocation-model=static",
    "-Z", "plt=yes",
]

# The relocation types this kernel's module loader accepts. Anything else is
# refused at insmod, so the fold is checked for them here rather than in the
# guest.
LOADABLE_RELOCATIONS = {
    "R_X86_64_NONE", "R_X86_64_64", "R_X86_64_PC32", "R_X86_64_PLT32",
    "R_X86_64_32", "R_X86_64_32S", "R_X86_64_PC64",
}

# The PCI identity a real RNGD function carries, captured from the vendor
# host. This QEMU cannot present it; the probe below states so with its own
# refusal rather than assuming it.
RNGD_VENDOR = 0x1ed2
RNGD_DEVICE = 0x0001
RNGD_CLASS = 0x120000

VENDOR_TOOLS = ["furiosa-smi", "furiosa-llm"]
SMI_SUBCOMMANDS = ["info", "status", "ps", "version", "topo"]

# The vendor userspace this run stages into the guest, and the guest paths it
# lands at. The executable is dynamically linked, so its libraries and its
# loader travel with it and the guest names the directory they landed in.
VENDOR_ROOT = Path("/mnt/build/polytime-npu-work/vendor-userspace")
VENDOR_BIN = "/vendor/bin"
VENDOR_LIB = "/vendor/lib"

# One token each subcommand prints, read from the vendor surface captured on
# the live accelerator host. Every token here is printed by the vendor binary
# and by nothing else, so a check that finds one has observed the vendor
# binary rather than its own echo.
SMI_TOKENS = {
    "info": "PCI-BDF",
    "status": "Core Utilization",
    "ps": "NPU core",
    "version": "2026.1.1",
    "topo": "NUMA node",
}

# What a vendor subcommand cannot establish in this guest. The binary finds
# its devices by walking /sys/bus/pci/devices for the RNGD vendor id, so a
# guest carrying no such function answers every table with its header and no
# row, whatever this driver publishes under /dev/rngd and /sys/class.
NO_VENDOR_ROW = (
    "the vendor binary finds a device by walking /sys/bus/pci/devices for "
    "vendor 0x1ed2, and no function in this guest answers it, so every table "
    "it prints carries its header and no row. A QEMU carrying an RNGD device "
    "model must be built before a row can appear.")

BEGIN = "###BEGIN"
END = "###END"

# The line the guest prints once its work is finished.
COMPLETE = "GUEST_RUN_COMPLETE"

# Every marker the guest prints carries one token, drawn from this host's
# random source once per run and written into the image as a file of its
# own. `init` reads that file and removes it before the first check runs,
# keeps the value in a variable it never exports, and never carries it on a
# command line, so no check inherits it in its environment, on its own
# command line, or from a script on disk. Check 56 reads each of those
# places and the host requires the token to stand in none of them. A check
# that printed `###END 42 rc=0` out of its own text therefore prints a line
# the host reads as ordinary output, and the record it tried to forge stays
# missing.
#
# What the token establishes is which run a line belongs to, and nothing
# more. It does not establish that `init` wrote the line. Every check here
# runs as root, as it must to load a module and open a device node, and a
# process of that privilege and that uid reads another process's address
# space through /proc/<pid>/mem. `init` is pid 1 and holds the token in a
# shell variable for the whole run, so a check that sweeps the writable
# regions of /proc/1/maps finds it. Check 56b performs exactly that sweep on
# every run and is graded on the SHA-256 of what it found, so the limit is a
# measured fact of the record rather than a caveat in a comment, and the
# token itself never reaches the console. A check that read the token could
# print `###END <token> 56 rc=0` and `GUEST_RUN_COMPLETE <token>` and end
# the run where it chose; `/mnt/build/polytime-npu-work/09bf-d2-forge/`
# carries a boot of the example runner that did so and was answered with
# exit status 0.
#
# No arrangement of the token inside the guest changes that, because the
# reader has every privilege the holder has. Closing it means taking that
# privilege away from the checks, and the privilege is the one the checks
# exist to exercise. The guest's code is trusted here because this tree
# writes it, not because the guest is contained.
TOKEN_BYTES = 16

# The seconds one check is given inside the guest. Every check here is a
# short read, an open or an arithmetic print, so a check still running after
# three minutes under TCG is a check that will not finish. The unit-test
# harnesses are given longer because they are whole binaries.
CHECK_SECONDS = 180
UNIT_SECONDS = 900

# The status busybox timeout leaves behind when it kills a check that would
# not finish. 137 is the SIGKILL this script asks for; 143 is the SIGTERM a
# different busybox would send first.
KILLED = (124, 137, 143)


def run_token():
    """One run's token, drawn from this host's random source."""
    return os.urandom(TOKEN_BYTES).hex()


def digest(text):
    """The SHA-256 of one text, as `sha256sum` spells it.

    A check that has read the token can print this without printing the
    token, and a check that has not read the token cannot print it at all.
    """
    return hashlib.sha256(text.encode()).hexdigest()


def every(*specs):
    """One expectation that holds when every named expectation holds."""
    return {"kind": "all", "of": list(specs)}


def rc(value=0):
    """The exit status the check owes."""
    return {"kind": "rc", "value": value}


def nonzero():
    """An exit status that states a refusal."""
    return {"kind": "rc-nonzero"}


# Seventeen checks are graded by a judge with no line boundary and no
# whole-answer boundary, which looks for its text or its pattern anywhere
# in the answer: `contains`, `absent`, `regex` and `equal-pair`. Twelve of
# the seventeen stand outside the `furiosa-smi` group and five stand
# inside it, and both halves are counted out of the checks themselves
# rather than remembered:
#
#   $ python3 - <<'EOF'
#   > import importlib.util, pathlib, sys
#   > spec = importlib.util.spec_from_file_location(
#   >     'h', 'hack/polytime/furiosa-npu/validate-rngd-driver-vm.py')
#   > h = importlib.util.module_from_spec(spec); sys.argv = ['h']
#   > spec.loader.exec_module(h)
#   > vendor = pathlib.Path(h.VENDOR_ROOT)
#   > checks = (h.lifecycle_checks('T') + h.identity_checks()
#   >           + h.node_checks() + h.transfer_checks()
#   >           + h.manage_checks() + h.serve_checks() + h.unit_checks()
#   >           + h.vendor_checks(vendor))
#   > loose = {'contains', 'absent', 'regex', 'equal-pair'}
#   > def kinds(spec, found):
#   >     if isinstance(spec, dict):
#   >         found.append(spec.get('kind'))
#   >         for value in spec.values():
#   >             kinds(value, found)
#   >     elif isinstance(spec, list):
#   >         for value in spec:
#   >             kinds(value, found)
#   > out, ins = [], []
#   > for check in checks:
#   >     found = []
#   >     kinds(check.get('expect'), found)
#   >     if not loose.intersection(found):
#   >         continue
#   >     (ins if check['id'].startswith('smi-')
#   >      else out).append(check['id'])
#   > print('outside', len(out), ' '.join(out))
#   > print('inside', len(ins), ' '.join(ins))
#   > EOF
#   outside 12 22 56 56b 43 44 45 46 47 48 80 78 87
#   inside 5 smi-info smi-status smi-ps smi-version smi-topo
#
# The twelve are 22 and 80 on `regex`, 87 on `equal-pair`, and the nine
# absences 43, 44, 45, 46, 47, 48, 56, 56b and 78, each of which is read
# beside the presence that gives it meaning in the same check. The five
# are the `furiosa-smi` subcommands, each graded on a header the vendor
# binary prints and this tree never writes. Every other check compares a
# whole line or the whole answer.
def has(text):
    """Output carrying one exact substring."""
    return {"kind": "contains", "text": text}


def lacks(text):
    """Output carrying no occurrence of one substring."""
    return {"kind": "absent", "text": text}


def same(text):
    """Output equal to one text once both are stripped."""
    return {"kind": "equals", "text": text}


def line(text):
    """Output carrying one whole line equal to this text.

    A whole line is what most of these checks mean, and a substring is not
    it: `NODE_OPEN_OK ch0` stands inside `NODE_OPEN_OK ch0r`, `pe0` inside
    `pe0-1`, and `/dev/rngd` inside `ls: /dev/rngd: No such file or
    directory`, so a substring reads a refusal as the thing it refused.
    """
    return {"kind": "line", "text": text}


def line_like(pattern):
    """Output carrying one whole line this pattern matches end to end.

    The anchoring is the point: `errno=16` as a substring is also carried by
    `errno=161`, while a whole-line match of `... errno=16 ...` is not.
    """
    return {"kind": "line-regex", "pattern": pattern}


def shape(pattern):
    """The whole answer, stripped, matching this pattern end to end."""
    return {"kind": "output-regex", "pattern": pattern}


def ordered(pattern, values):
    """Every match of this pattern, in the order found, equal to these.

    Nothing is folded away before the comparison, which is what makes
    "once" a thing the judge reads: a name printed twice is two matches
    and answers a longer sequence, so it fails rather than counting as
    the one occurrence this list names.
    """
    return {"kind": "ordered", "pattern": pattern, "values": list(values)}


def says(text):
    """A kernel log line whose module text is exactly this.

    `dmesg` writes a timestamp and the module name ahead of everything the
    module prints, so the comparison is made against what the module wrote
    after that prefix, and it is an equality rather than a containment.
    """
    return {"kind": "says", "text": text}


def says_start(text):
    """A kernel log line whose module text begins with this.

    This is for the lines whose tail this file does not spell out. The line
    is still matched whole, from the timestamp to the text, so no longer
    sentence with this one buried inside it answers for it.
    """
    return {"kind": "says-prefix", "text": text}


# Every line `dmesg` prints for this module, split into the prefix the
# kernel wrote and the text the module wrote. `says` reads the second group
# and nothing else.
SPOKEN = re.compile(r"\[\s*\d+\.\d+\]\s+" + MODULE + r":\s(.*)$")


CHANNELS = [
    "temp1_input PEAK", "temp2_input NPU_PE0", "temp3_input NPU_PE1",
    "temp4_input NPU_PE2", "temp5_input NPU_PE3", "temp6_input NPU_PE4",
    "temp7_input NPU_PE5", "temp8_input NPU_PE6", "temp9_input NPU_PE7",
    "temp10_input MEMORY0", "temp11_input MEMORY1", "temp12_input AMBIENT",
    "power1_average RMS_TOTAL", "power1_max RMS_TOTAL",
]

TEMPERATURE_LABELS = [
    "PEAK", "NPU_PE0", "NPU_PE1", "NPU_PE2", "NPU_PE3", "NPU_PE4",
    "NPU_PE5", "NPU_PE6", "NPU_PE7", "MEMORY0", "MEMORY1", "AMBIENT",
]

# The hwmon exports the freestanding half publishes and the kernel half marks,
# in the order `identity::report` prints them. The list is the `extern "C"`
# block of `examples/furiosa-npu-driver-rngd/guest/src/kmod/identity.rs`, which
# declares nine `rngd_hwmon_*` functions and no tenth:
#
#   $ grep -n 'fn rngd_hwmon_' examples/furiosa-npu-driver-rngd/guest/src/\
#   kmod/identity.rs | wc -l
#   9
#
# Check 18 is graded on these names rather than on a count, because a count
# cannot say which of them answered: nine lines of one repeated marker count
# the same as nine distinct markers.
HWMON_FUNCTIONS = [
    "rngd_hwmon_name", "rngd_hwmon_channels", "rngd_hwmon_temperatures",
    "rngd_hwmon_label", "rngd_hwmon_input_name", "rngd_hwmon_label_name",
    "rngd_hwmon_offset", "rngd_hwmon_available", "rngd_hwmon_reading",
]

NODE_NAMES = [
    "npu0bar0", "npu0bar2", "npu0bar4", "npu0ch0", "npu0ch0r", "npu0ch1",
    "npu0ch1r", "npu0ch2", "npu0ch2r", "npu0ch3", "npu0ch3r", "npu0ch4",
    "npu0ch4r", "npu0ch5", "npu0ch5r", "npu0ch6", "npu0ch6r", "npu0ch7",
    "npu0ch7r", "npu0dmar", "npu0mgmt", "npu0p2pmem", "npu0pe0", "npu0pe0-1",
    "npu0pe0-3", "npu0pe1", "npu0pe2", "npu0pe3", "npu0pe4", "npu0pe5",
    "npu0pe6", "npu0pe7",
]

# Which class each of the thirty-two nodes stands in, read from the pinned
# vendor source index rather than decided here.
# `contrib/polytime-machine-npu/tests/reference/rngd-control-source.json`
# carries two registrars and two names. `npu_mgmt_module_init`
# (`npu_mgmt.c:1132`) calls `__class_create(THIS_MODULE, NPU_MGMT_CLASS_NAME)`
# at line 1139 and `alloc_chrdev_region(&mgmt_devt, 0, MGMT_MINOR_MAX_NUM,
# NPU_MGMT_CLASS_NAME)` at line 1146, and `NPU_MGMT_CLASS_NAME` is
# `"rngd_mgmt"` (`npu_mgmt.h:56`). `npu_pdma_init` (`npu_pdma.c:1187`) calls
# the same two with `NPU_PDMA_CLASS_NAME` at lines 1192 and 1206, and that
# name is `"rngd_pdma"` (`npu_pdma.h:51`). One class name and one character
# device name per registrar, and the capture carries no third name at all.
#
# Which nodes each registrar creates is read the same way. Seven functions in
# the capture create character devices, five on the management side and two on
# the channel side. The five that call `npu_mgmt_cdev_create` are
# `npu_bar_ncdev_cdev_new` for the three BAR nodes, `npu_dmar_ncdev_init` for
# `dmar`, `npu_mgmt_ncdev_new` for `mgmt`, `npu_p2pmem_ncdev_init` for
# `p2pmem` and `npu_pe_ncdev_cdev_new` for the eight elements and the two
# fusion nodes, which is sixteen. The two that call `npu_pdma_cdev_create` are
# `npu_pdma_cdev_init` for the eight channels and `npu_pdma_remote_cdev_init`
# for the eight remote channels, which is the other sixteen. So the channels
# are the `chN` and `chNr` names and the management side is everything else.
#
# Five and two are counted out of the index rather than remembered:
#
#   $ INDEX=contrib/polytime-machine-npu/tests/reference/\
#   rngd-control-source.json
#   $ for h in npu_mgmt_cdev_create npu_pdma_cdev_create; do
#   >   jq -r --arg h "$h" '[.function_contracts[]
#   >       | select(any(.ordered_call_expressions[]?; .name == $h))
#   >       | .name] | unique | "\($h) \(length)"' "$INDEX"
#   > done
#   npu_mgmt_cdev_create 5
#   npu_pdma_cdev_create 2
#
# The sixteen checks 40 and 41 stand on is `len(MANAGEMENT_NODES)`, and the
# sixteen beside it is `len(CHANNEL_NODES)`; both are computed below from the
# thirty-two vendor node names, so the two halves can never drift apart, and
# check 40's literal `16\n16` is that pair written out.
CHANNEL_NODES = [name for name in NODE_NAMES if name.startswith("npu0ch")]
MANAGEMENT_NODES = [name for name in NODE_NAMES
                    if not name.startswith("npu0ch")]

# The class the vendor publishes each half into. The vendor has one word per
# registrar and that one word names both the class and the character-device
# region, so `/proc/devices` carries the same two words.
MANAGEMENT_CLASS = "rngd_mgmt"
CHANNEL_CLASS = "rngd_pdma"

# The class this tree publishes the sixteen management-side nodes into, which
# stands in no line of the vendor capture.
#
# The divergence is this module's, and it is deliberate. The vendor puts the
# management character device and the eight management attributes on one
# device, `rngd!npu{N}mgmt` in class `rngd_mgmt`, so one registrar carries
# both. This module publishes the two from two streams: the node stream owns
# the thirty-two character devices and the manage stream owns the attributes
# `contrib/polytime-machine-npu/src/arch/furiosa/rngd.rs` reads through
# `MANAGEMENT_CLASS`. One kernel carries one class of a name, so the two
# streams cannot both ask for `rngd_mgmt`, and the node stream asks for this
# name instead. `guest/src/kmod/node.rs` carries the reason in full.
#
# To publish the vendor's two names and no third, this module would have to
# put the management character device and the eight attributes back on one
# device: the node stream would name its management-side class and chrdev
# region `rngd_mgmt`, create `rngd!npu{N}mgmt` with a real device number, and
# the manage stream would add its eight attributes to that device rather than
# create one of its own. Checks 40, 40b and 41 read the names this module does
# register, so the record carries the split rather than a failure that says
# only that a count came out short, and check 72 reads the one consequence a
# vendor path can see: the device in `rngd_mgmt` carries no `dev`.
TREE_NODE_CLASS = "rngd_ncdev"

# The two words `/proc/devices` carries, one per chrdev region this module
# allocates. The manage stream allocates none: its device is created with
# device number zero, so it names no region.
CHRDEV_NAMES = sorted([TREE_NODE_CLASS, CHANNEL_CLASS])

# Every class this module registers, which is what `/sys/class/rngd*` answers.
# Check 40 reads the whole listing, so a fourth class is a fourth field and
# fails, and a missing one is a missing field and fails.
CLASS_NAMES = sorted([MANAGEMENT_CLASS, CHANNEL_CLASS, TREE_NODE_CLASS])


def sysfs_names(nodes):
    """The sysfs spelling of one class's device names, sorted as `ls` sorts.

    devtmpfs is handed `rngd/npu0…`, so sysfs spells the same device
    `rngd!npu0…`, and the guest's `sort` runs in the C locale, which is byte
    order and is what Python's `sorted` gives.
    """
    return sorted("rngd!" + name for name in nodes)

SERVE_FUNCTIONS = [
    "rngd_serve_card_chip", "rngd_serve_card_elements", "rngd_serve_cards",
    "rngd_serve_channel", "rngd_serve_claim_groups", "rngd_serve_claim_span",
    "rngd_serve_firmware_region", "rngd_serve_forget", "rngd_serve_form_group",
    "rngd_serve_free", "rngd_serve_group_members", "rngd_serve_local_place",
    "rngd_serve_peer_memory", "rngd_serve_peer_place", "rngd_serve_peer_queue",
    "rngd_serve_program_window", "rngd_serve_programmed_mask",
    "rngd_serve_register", "rngd_serve_release_span", "rngd_serve_span_group",
    "rngd_serve_span_groups", "rngd_serve_span_mask", "rngd_serve_span_node",
    "rngd_serve_stage_firmware", "rngd_serve_staged_address",
    "rngd_serve_staged_size", "rngd_serve_staging_address",
    "rngd_serve_transfer_address", "rngd_serve_window_base",
    "rngd_serve_window_kind", "rngd_serve_window_size",
]

# The reason every device-bound check carries. It is one sentence because it
# is one fact: this QEMU offers no device model that answers the RNGD PCI
# identity, and the only model that would, vfio-pci, needs a real function on
# this host, which the guest-only law forbids.
NO_MODEL = ("QEMU 8.2.2 here presents no device model with a settable PCI "
            "vendor or device id, so no function answers 1ed2:0001; the only "
            "model that would, vfio-pci, binds a real host function, which "
            "this workflow forbids. A QEMU carrying an RNGD device model must "
            "be built before this check can run.")


def identity_checks():
    """The checks the identity stream queued, all device-free."""
    rows = [
        ("03", "identity publishes the captured PCI header",
         "dmesg | grep -F 'identity: vendor='",
         says("identity: vendor=0x1ed2 device=0x0001 class=0x120000")),
        ("04", "identity publishes the captured subsystem",
         "dmesg | grep -F 'identity: subsystem='",
         says("identity: subsystem=0x1ed2:0x0001")),
        ("05", "the identity accepts itself and refuses another as a value",
         "dmesg | grep -F 'identity: accepts='",
         says("identity: accepts=1 refuses_other=0")),
        ("06", "the driver names itself as a bound function would link to it",
         "dmesg | grep -F 'identity: driver name'",
         says("identity: driver name furiosa_rngd")),
        ("07", "the hwmon table carries fourteen channels, twelve of them heat",
         "dmesg | grep -F 'identity: hwmon_channels='",
         says("identity: hwmon_channels=14 temperatures=12")),
        ("08", "the first function names its chip rngd0",
         "dmesg | grep -F 'identity: the first function names its chip'",
         says("identity: the first function names its chip rngd0")),
        # The order is read rather than asserted: the fourteen labels are
        # compared to the captured table as one ordered text, so a table
        # that carries the same labels in another order answers a different
        # text and fails. A set of substring tests could not say this.
        ("09", "the fourteen channels stand in the captured order",
         "dmesg | grep -o 'identity: channel [0-9]*: [^ ]* [^ ]*' "
         "| sed 's/^identity: channel [0-9]*: //'",
         same("\n".join(CHANNELS))),
        ("10", "fourteen channel lines carry a doorbell word",
         "dmesg | grep -F 'identity: channel' | grep -c ' doorbell '",
         same("14")),
        ("11", "the five anchor channels read their captured doorbell words",
         "dmesg | grep -F 'identity: channel 0:'; "
         "dmesg | grep -F 'identity: channel 5:'; "
         "dmesg | grep -F 'identity: channel 9:'; "
         "dmesg | grep -F 'identity: channel 12:'; "
         "dmesg | grep -F 'identity: channel 13:'",
         every(says("identity: channel 0: temp1_input PEAK doorbell 0x274"),
               says("identity: channel 5: temp6_input NPU_PE4 "
                    "doorbell 0x298"),
               says("identity: channel 9: temp10_input MEMORY0 "
                    "doorbell 0x2b8"),
               says("identity: channel 12: power1_average RMS_TOTAL "
                    "doorbell 0x2c4"),
               says("identity: channel 13: power1_max RMS_TOTAL "
                    "doorbell 0x31c"))),
        ("12", "the doorbell window and its error word are published",
         "dmesg | grep -F 'identity: doorbell'",
         says("identity: doorbell 0x100000, 0x400 bytes, error 0x3fc")),
        ("13", "the bridge version and link status words are published",
         "dmesg | grep -F 'identity: bridge version'",
         says("identity: bridge version 0x40000000, "
              "link status 0x40000018")),
        ("14", "the host interrupt mask is published as cleared",
         "dmesg | grep -F 'identity: host mask'",
         says("identity: host mask 0x40000188 published as 0x0")),
        ("15", "the coherent DMA mask is the one the bridge states",
         "dmesg | grep -F 'identity: coherent DMA mask'",
         says("identity: coherent DMA mask 47 bits")),
        ("16", "the bring-up publishes nine steps",
         "dmesg | grep -c 'identity: step '", same("9")),
        ("17", "at least sixteen identity marks stand in the kernel log",
         "dmesg | grep -c 'FUNCTION rngd_identity_.* OK'",
         {"kind": "at-least", "value": 16}),
        # The nine hwmon exports are named rather than counted. `grep -c`
        # answers a number, and a number cannot say which of them answered:
        # nine lines of one repeated marker count the same as nine distinct
        # ones. `HWMON_FUNCTIONS` carries the names and the order, read out
        # of the driver's own `extern "C"` block, so this reconstructs.
        #
        # The matches are compared as they stand, which is the "once" of
        # the title: a log carrying `rngd_hwmon_name` twice answers ten
        # matches against these nine names and fails. This check reads one
        # load, the A phase that follows the single `insmod` of A-load, and
        # that load prints each of the nine once.
        ("18", "every hwmon function printed its marker, once and in order",
         "dmesg | grep FUNCTION | grep rngd_hwmon",
         ordered(r"FUNCTION (rngd_hwmon_\w+) OK", HWMON_FUNCTIONS)),
        ("19", "the driver states that no sensor was read here",
         "dmesg | grep -F 'identity: no RNGD function is bound here'",
         says_start("identity: no RNGD function is bound here")),
    ]
    return [{"id": row[0], "title": row[1], "family": "identity",
             "phase": "A", "cmd": row[2], "expect": row[3]} for row in rows]


def node_checks():
    """The checks the node stream queued against /dev/rngd."""
    names = " ".join(NODE_NAMES)
    # The order the opens are performed in, which is also the order the
    # answer is compared in. The whole answer is compared, so a refusal
    # anywhere in it is a refusal of this check: `NODE_OPEN_OK ch0` can no
    # longer be answered by the line `ch0r` prints.
    opened = ["mgmt", "bar0", "bar2", "bar4", "ch0", "ch7", "ch0r", "ch7r",
              "dmar", "p2pmem", "pe0", "pe7", "pe0-1", "pe0-3"]
    opens = ("for n in " + " ".join(opened) + "; do "
             "if : < /dev/rngd/npu0$n; then echo NODE_OPEN_OK $n; "
             "else echo NODE_OPEN_REFUSED $n; fi; done")
    rows = [
        ("37", "the /dev/rngd directory stands while the module is loaded",
         "ls -d /dev/rngd && echo NODE_DIR_OK",
         every(rc(0), line("/dev/rngd"), line("NODE_DIR_OK"))),
        ("38", "the published node count is the vendor's thirty-two",
         "ls /dev/rngd | wc -l", same("32")),
        ("39", "every published name matches the vendor capture",
         "ls /dev/rngd | sort | tr '\\n' ' '; echo", same(names + " ")),
        # The three class directories are read in one answer, because the
        # question is which of them carries the sixteen management-side
        # devices. A count of zero in `rngd_mgmt` says nothing by itself: a
        # module that registered no class at all answers zero too. Read
        # beside the sixteen of `rngd_pdma` and beside the `ls` refusal the
        # vendor's layout owes for a name it never registers, the answer
        # names which registrar holds them.
        # Which registrar holds the sixteen management-side devices, and how
        # many classes stand at all. A count of the management-side class is
        # read beside the sixteen of `rngd_pdma`, so the two halves answer
        # together, and beside the whole `/sys/class/rngd*` listing, so a
        # class that vanished is a missing field rather than a count that
        # came out short. `rngd_mgmt` is read too: it carries no device on
        # the default load, because the manage stream creates one only for a
        # function, and its count of zero means an empty directory rather
        # than a missing one exactly because the listing below names it.
        #
        # The two sixteens are `len(MANAGEMENT_NODES)` and
        # `len(CHANNEL_NODES)`, counted out of the thirty-two vendor node
        # names rather than written here, so this check and checks 38, 39,
        # 41 and 41b can never drift apart.
        ("40", "the two character-device classes hold sixteen each, the "
                "management class holds none, and these three classes are "
                "all that stand",
         "ls /sys/class/%s | wc -l\n"
         "ls /sys/class/%s | wc -l\n"
         "ls /sys/class/%s | wc -l\n"
         "ls -d /sys/class/rngd* | sort | tr '\\n' ' '; echo"
         % (TREE_NODE_CLASS, CHANNEL_CLASS, MANAGEMENT_CLASS),
         same("%d\n%d\n0\n%s "
              % (len(MANAGEMENT_NODES), len(CHANNEL_NODES),
                 " ".join("/sys/class/" + name for name in CLASS_NAMES)))),
        # The sixteen names, not sixteen matches of a prefix: `^rngd!npu0`
        # is carried by every one of the thirty-two names, so a count of it
        # cannot say which sixteen answered. The whole sorted listing can.
        # The names are the vendor's; the class they stand in is this
        # module's, for the reason `TREE_NODE_CLASS` carries.
        ("41", "the sixteen management-side devices carry the vendor's "
                "names, spelled with the exclamation mark",
         "ls /sys/class/%s | sort | tr '\\n' ' '; echo" % TREE_NODE_CLASS,
         same(" ".join(sysfs_names(MANAGEMENT_NODES)) + " ")),
        ("41b", "the sixteen channel devices carry the vendor's names in "
                 "the vendor's class",
         "ls /sys/class/%s | sort | tr '\\n' ' '; echo" % CHANNEL_CLASS,
         same(" ".join(sysfs_names(CHANNEL_NODES)) + " ")),
        # /proc/devices names each chrdev region by the word its registrar
        # passed to alloc_chrdev_region. This module allocates two, one per
        # character-device class, and the manage stream allocates none: its
        # device carries device number zero, so it names no region and this
        # answer is exactly two words. The names are read whole and sorted,
        # so a third name is a third field and fails, and a missing one is a
        # missing field and fails. The channel word is the vendor's; the
        # management-side word is this module's, for the reason
        # `TREE_NODE_CLASS` carries.
        ("40b", "the two character device regions carry one word each, and "
                 "no third region stands",
         "sed -n 's/^ *[0-9][0-9]* \\(rngd.*\\)$/\\1/p' /proc/devices "
         "| sort | tr '\\n' ' '; echo",
         same(" ".join(CHRDEV_NAMES) + " ")),
        ("42", "the fourteen sampled nodes open by the vendor path",
         opens,
         same("\n".join("NODE_OPEN_OK " + name for name in opened))),
        # The second open is attempted by a shell of its own. A redirection
        # a node refuses is fatal to the shell that attempts it, so the
        # shell that reports the refusal must not be the shell that suffers
        # it; the reporting shell also holds the first description open, so
        # a first open that failed leaves no line to read at all.
        ("43", "an element node refuses a second opener",
         "exec 3< /dev/rngd/npu0pe0\n"
         "if sh -c 'exec 4< /dev/rngd/npu0pe0'; "
         "then echo NODE_PE0_SECOND_ADMITTED; "
         "else echo NODE_PE0_SECOND_REFUSED; fi\n"
         "exec 3<&-",
         every(line("NODE_PE0_SECOND_REFUSED"),
               lacks("NODE_PE0_SECOND_ADMITTED"))),
        ("44", "a fusion node covering a held element is refused whole",
         "exec 3< /dev/rngd/npu0pe0\n"
         "if sh -c 'exec 4< /dev/rngd/npu0pe0-1'; "
         "then echo NODE_FUSION_ADMITTED; "
         "else echo NODE_FUSION_REFUSED; fi\n"
         "exec 3<&-",
         every(line("NODE_FUSION_REFUSED"), lacks("NODE_FUSION_ADMITTED"))),
        ("45", "an element outside the held span is still admitted",
         "exec 3< /dev/rngd/npu0pe0\n"
         "if sh -c 'exec 4< /dev/rngd/npu0pe1'; "
         "then echo NODE_PE1_ADMITTED; else echo NODE_PE1_REFUSED; fi\n"
         "exec 3<&-",
         every(line("NODE_PE1_ADMITTED"), lacks("NODE_PE1_REFUSED"))),
        ("46", "an element is freed when its holder exits without closing",
         "sh -c 'exec 3< /dev/rngd/npu0pe0; exit 0'; "
         "if : < /dev/rngd/npu0pe0; then echo NODE_PE0_FREED_ON_EXIT; "
         "else echo NODE_PE0_STILL_HELD; fi",
         every(line("NODE_PE0_FREED_ON_EXIT"),
               lacks("NODE_PE0_STILL_HELD"))),
        # What the vendor does here is a fact of the capture rather than of
        # this judge, which reads one word this guest printed, so the title
        # names the admission and the correspondence is cited instead. The
        # pinned source index carries `npu_dmar_ncdev_open` whole, and its
        # body is a `container_of` and an `atomic_inc` of `open_count`: it
        # counts openers and excludes none, while `npu_pe_ncdev_open` reads
        # `PE(%u) already in use` and refuses the second one, which is the
        # difference checks 43 and 43b read on the element nodes.
        #
        #   $ python3 - <<'EOF'
        #   > import json
        #   > index = ('contrib/polytime-machine-npu/tests/reference/'
        #   >          'rngd-control-source.json')
        #   > for f in json.load(open(index))['function_contracts']:
        #   >     if f['name'] != 'npu_dmar_ncdev_open':
        #   >         continue
        #   >     print(f['file'], f['line'], f['end_line'])
        #   >     print([c['name'] for c in f['ordered_call_expressions']])
        #   > EOF
        #   npu_dmar_ncdev.c 52 60
        #   ['trace_call_enter', 'container_of', 'atomic_inc',
        #    'trace_call_exit']
        ("47", "the mapping node admits a second opener",
         "exec 3< /dev/rngd/npu0dmar\n"
         "if sh -c 'exec 4< /dev/rngd/npu0dmar'; "
         "then echo NODE_DMAR_SECOND_ADMITTED; "
         "else echo NODE_DMAR_SECOND_REFUSED; fi\n"
         "exec 3<&-",
         every(line("NODE_DMAR_SECOND_ADMITTED"),
               lacks("NODE_DMAR_SECOND_REFUSED"))),
        ("48", "the advisory lock on the mapping node still excludes",
         "/bin/opener flocktwice /dev/rngd/npu0dmar",
         every(line("FLOCK_FIRST_TOOK /dev/rngd/npu0dmar"),
               line_like(r"NODE_DMAR_FLOCK_SECOND=1 errno=11 .*"),
               lacks("NODE_DMAR_FLOCK_SECOND_TOOK"))),
        ("43b", "an element node refuses a second opener, stated by errno",
         "/bin/opener opentwice /dev/rngd/npu0pe0 /dev/rngd/npu0pe0",
         every(line_like(r"OPEN2 first=/dev/rngd/npu0pe0 fd=[0-9]+ "
                         r"errno=0 ok"),
               line_like(r"OPEN2 second=/dev/rngd/npu0pe0 fd=-1 "
                         r"errno=16 .*"))),
        ("44b", "a fusion node covering a held element is refused by errno",
         "/bin/opener opentwice /dev/rngd/npu0pe0 /dev/rngd/npu0pe0-1",
         every(line_like(r"OPEN2 first=/dev/rngd/npu0pe0 fd=[0-9]+ "
                         r"errno=0 ok"),
               line_like(r"OPEN2 second=/dev/rngd/npu0pe0-1 fd=-1 "
                         r"errno=16 .*"))),
        ("45b", "an element outside the held span is admitted, stated by errno",
         "/bin/opener opentwice /dev/rngd/npu0pe0 /dev/rngd/npu0pe1",
         every(line_like(r"OPEN2 first=/dev/rngd/npu0pe0 fd=[0-9]+ "
                         r"errno=0 ok"),
               line_like(r"OPEN2 second=/dev/rngd/npu0pe1 fd=[0-9]+ "
                         r"errno=0 ok"))),
        ("47b", "the mapping node admits a second opener, stated by errno",
         "/bin/opener opentwice /dev/rngd/npu0dmar /dev/rngd/npu0dmar",
         every(line_like(r"OPEN2 first=/dev/rngd/npu0dmar fd=[0-9]+ "
                         r"errno=0 ok"),
               line_like(r"OPEN2 second=/dev/rngd/npu0dmar fd=[0-9]+ "
                         r"errno=0 ok"))),
        ("52", "the node stream published its two lines and eight "
                "function marks",
         "dmesg | grep -E 'node: |FUNCTION rngd_node'",
         every(says("node: /dev/rngd nodes=32"),
               says("node: published npu0 detached occupancy=0"),
               {"kind": "count", "pattern": r"FUNCTION rngd_node_\w+ OK",
                "value": 8})),
        ("53", "a channel refuses a non-blocking open and admits a blocking one",
         "/bin/opener /dev/rngd/npu0ch0 nonblock; /bin/opener /dev/rngd/npu0ch0; "
         "/bin/opener /dev/rngd/npu0ch0r nonblock; "
         "/bin/opener /dev/rngd/npu0mgmt nonblock; "
         "/bin/opener /dev/rngd/npu0dmar nonblock",
         every(line_like(r"OPEN /dev/rngd/npu0ch0 flags=nonblock fd=-1 "
                         r"errno=22 .*"),
               line_like(r"OPEN /dev/rngd/npu0ch0r flags=nonblock fd=-1 "
                         r"errno=22 .*"),
               line_like(r"OPEN /dev/rngd/npu0ch0 flags=none fd=[0-9]+ "
                         r"errno=0 ok"),
               line_like(r"OPEN /dev/rngd/npu0mgmt flags=nonblock "
                         r"fd=[0-9]+ errno=0 ok"),
               line_like(r"OPEN /dev/rngd/npu0dmar flags=nonblock "
                         r"fd=[0-9]+ errno=0 ok"))),
        ("54", "a detached BAR node answers ENXIO rather than mapping nothing",
         "/bin/opener mmap /dev/rngd/npu0bar0 4096 0",
         line_like(r"MMAP /dev/rngd/npu0bar0 len=4096 off=0 rc=-1 "
                   r"errno=6 .*")),
        ("55", "the ioctl framing answers each malformed request by its own rule",
         "/bin/opener ioctl /dev/rngd/npu0ch0 0xc0184e02; "
         "/bin/opener ioctl /dev/rngd/npu0ch0 0xc0104e02; "
         "/bin/opener ioctl /dev/rngd/npu0ch0 0xc0184d02; "
         "/bin/opener ioctl /dev/rngd/npu0ch0 0xc0184e09; "
         "/bin/opener ioctl /dev/rngd/npu0dmar 0xc0184e02",
         every(line_like(r"IOCTL /dev/rngd/npu0ch0 request=0xc0184e02 "
                         r"rc=-1 errno=38 .*"),
               line_like(r"IOCTL /dev/rngd/npu0ch0 request=0xc0104e02 "
                         r"rc=-1 errno=22 .*"),
               line_like(r"IOCTL /dev/rngd/npu0ch0 request=0xc0184d02 "
                         r"rc=-1 errno=25 .*"),
               line_like(r"IOCTL /dev/rngd/npu0ch0 request=0xc0184e09 "
                         r"rc=-1 errno=25 .*"),
               line_like(r"IOCTL /dev/rngd/npu0dmar request=0xc0184e02 "
                         r"rc=-1 errno=25 .*"))),
    ]
    return [{"id": row[0], "title": row[1], "family": "node",
             "phase": "A", "cmd": row[2], "expect": row[3]} for row in rows]


def transfer_checks():
    """The checks the transfer stream queued, all device-free arithmetic."""
    rows = [
        ("58", "forty-seven device-free transfer marks stand in the "
                "kernel log",
         "dmesg | grep -c 'FUNCTION rngd_transfer_.* OK'", same("47")),
        # A count of zero mismatches is read beside the count of marks that
        # stand in the same log, because a log carrying nothing at all also
        # carries no mismatch, and that absence establishes nothing.
        ("59", "no transfer check reported a mismatch",
         "dmesg | grep -c 'FUNCTION rngd_transfer_.* OK'\n"
         "dmesg | grep -c 'FUNCTION rngd_transfer_.* MISMATCH'",
         same("47\n0")),
        ("60", "the channel geometry is the one the bridge states",
         "dmesg | grep 'transfer: channels='",
         says("transfer: channels=8 descriptor_bytes=32 alignment=32 "
              "address_bits=47 ring=128")),
        ("61", "the channel register arithmetic lands on the captured words",
         "dmesg | grep 'transfer: channel_offset'; "
         "dmesg | grep 'transfer: register'",
         every(says("transfer: channel_offset 0=0x40000400 7=0x400005c0 "
                    "8=-22"),
               says("transfer: register control=0x400004dc "
                    "status=0x400004e0"))),
        ("62", "the interrupt register offsets are the captured ones",
         "dmesg | grep 'transfer: host_status='",
         says("transfer: host_status=0x4000018c host_mask=0x40000188 "
              "source=0x40022000 clear=0x40022010")),
        ("63", "the MSI-X partition is the derived one",
         "dmesg | grep 'transfer: vector '",
         says("transfer: vector element=0 doorbell=8 channel=24 "
              "highest=31 outside=-22")),
        # The control word is `0x0300_23a9`, which the freestanding half
        # names `COMBINED_START` in `guest/src/transfer.rs`, its own test
        # asserts in `guest/tests/transfer.rs`, and
        # `contrib/polytime-machine-npu/docs/furiosa/rngd/DRIVER_TRANSFER.md`
        # states. The kernel half prints it with `{:#x}`, which pads nothing,
        # so eight hex digits whose first is a zero reach `dmesg` as seven:
        # `0x30023a9`. The literal here is that spelling, not the value with
        # a zero added back.
        ("64", "the start plan carries eight steps and the control word",
         "dmesg | grep 'transfer: start steps='",
         says("transfer: start steps=8 last=7 srcparam=0 destparam=4 "
              "control=0x30023a9")),
        ("65", "the descriptor packs byte for byte",
         "dmesg | grep 'transfer: descriptor'",
         says("transfer: descriptor written=32 control=0x10031 link=0xa "
              "source=0x1000 destination=0x2000")),
        ("66", "the ring bookkeeping answers, claiming no hardware completion",
         "dmesg | grep 'transfer: ring '; dmesg | grep 'transfer: ring drained='",
         every(says("transfer: ring bytes=40 align=8 built=0"),
               says("transfer: ring before=0 pushed=0 after=1 "
                    "drained_empty=0"),
               says("transfer: ring drained=1 settled=0"))),
        ("67", "the refusal vocabulary is named rather than numbered",
         "dmesg | grep 'transfer: refusal'",
         says("transfer: refusal named=37 unknown=-38 cramped=-28")),
    ]
    return [{"id": row[0], "title": row[1], "family": "transfer",
             "phase": "A", "cmd": row[2], "expect": row[3]} for row in rows]


def serve_checks():
    """The checks the serve stream queued for the thirty-two element span."""
    rows = [
        ("82", "thirty-one serve marks stand in the kernel log",
         "dmesg | grep -c 'FUNCTION rngd_serve_[a-z_]* OK'", same("31")),
        # Both counts come out of one reading of one log, so the zero is
        # read beside the thirty-one it must stand with. A log that carries
        # nothing answers 0 and 0 and fails.
        ("83", "no serve contract was refused by the kernel context",
         "dmesg | grep -c 'FUNCTION rngd_serve_[a-z_]* OK'\n"
         "dmesg | grep -c 'FUNCTION rngd_serve_[a-z_]* FAILED'",
         same("31\n0")),
        ("84", "a second caller of a held element takes nothing",
         "dmesg | grep -F 'serve: a second caller answers -16'",
         says("serve: a second caller answers -16")),
        # The vendor refuses the same staging on the same occasion, and the
        # capture carries the occasion rather than the number: inside
        # `npu_pdma_copy_pe_fw` the call at `npu_pdma_ioctl.c:126` is
        # `renegade_npu_pe_data_in_use(npu_handle, desc.pe_ids)` and the line
        # after it is `pr_err_id(..., "PE(0%x) is in use\n", desc.pe_ids)`.
        # The index records calls and not return values, so `-16` is this
        # module's spelling of that refusal and not a captured constant, and
        # the title names the refusal this judge reads.
        #
        #   $ python3 - <<'EOF'
        #   > import json
        #   > index = ('contrib/polytime-machine-npu/tests/reference/'
        #   >          'rngd-control-source.json')
        #   > for f in json.load(open(index))['function_contracts']:
        #   >     if f['name'] != 'npu_pdma_copy_pe_fw':
        #   >         continue
        #   >     print(f['file'], f['line'], f['end_line'])
        #   >     for call in f['ordered_call_expressions']:
        #   >         if call['line'] in (126, 127):
        #   >             print(call['line'], call['name'])
        #   >             print('   ', call['arguments'])
        #   > EOF
        #   npu_pdma_ioctl.c 76 147
        #   126 renegade_npu_pe_data_in_use
        #       npu_handle, desc.pe_ids
        #   127 pr_err_id
        #       pdma->nctrl->npu_id, "PE(0%x) is in use\n", desc.pe_ids
        ("85", "firmware staging is refused while a claim stands on the "
                "element",
         "dmesg | grep -F 'serve: staging under a claim answers -16'",
         says("serve: staging under a claim answers -16")),
        ("86", "one mask and eight masks answer one window",
         "dmesg | grep -F 'serve: one mask and eight masks answer one window'",
         says("serve: one mask and eight masks answer one window: true")),
        ("87", "the card table the check leaves is the table it found",
         "dmesg | grep -o 'serve: cards=[0-9]*'",
         {"kind": "equal-pair"}),
        ("90", "no device-free run marks the two hardware serve functions",
         "dmesg | grep -c 'FUNCTION rngd_serve_[a-z_]* OK'\n"
         "dmesg | grep -c -E 'FUNCTION rngd_serve_(submit|complete) OK'",
         same("31\n0")),
    ]
    rows.append((
        "82b", "the thirty-one marked serve functions are the named ones",
        "dmesg | grep -o 'FUNCTION rngd_serve_[a-z_]* OK' | sed 's/FUNCTION //;"
        "s/ OK//' | sort -u | tr '\\n' ' '; echo",
        same(" ".join(sorted(SERVE_FUNCTIONS)) + " ")))
    return [{"id": row[0], "title": row[1], "family": "serve",
             "phase": "A", "cmd": row[2], "expect": row[3]} for row in rows]


def lifecycle_checks(token):
    """Load, unload and reload, in the order the guest performs them.

    Two of these read `/marker.log`, which `init` writes and no check does.
    The line each one owes carries this run's token, so a check that wrote
    the file itself could only write a line with a token it cannot know.
    """
    # The directories the load creates and the unload takes away, read
    # while the module stands and read again once it is gone. Both readings
    # live in one check and one boot, so a module that creates nothing
    # fails the first reading rather than passing the second.
    leftovers = ("echo NODE_BEFORE_UNLOAD\n"
                 "ls -d /dev/rngd\n"
                 "ls -d /sys/class/rngd_mgmt\n"
                 "ls -d /sys/class/rngd_pdma\n"
                 "rmmod " + MODULE + " && echo NODE_RMMOD_OK\n"
                 "echo NODE_AFTER_UNLOAD\n"
                 "ls -d /dev/rngd 2>&1\n"
                 "ls -d /sys/class/rngd_mgmt 2>&1\n"
                 "ls -d /sys/class/rngd_pdma 2>&1")
    withdrawn = "\n".join([
        "NODE_BEFORE_UNLOAD",
        "/dev/rngd",
        "/sys/class/rngd_mgmt",
        "/sys/class/rngd_pdma",
        "NODE_RMMOD_OK",
        "NODE_AFTER_UNLOAD",
        "ls: /dev/rngd: No such file or directory",
        "ls: /sys/class/rngd_mgmt: No such file or directory",
        "ls: /sys/class/rngd_pdma: No such file or directory",
    ])
    return [
        {"id": "02", "title": "the module loads inside the guest",
         "family": "lifecycle", "phase": "A-load",
         "cmd": "insmod /" + MODULE + ".ko && echo INSMOD_OK",
         "expect": every(rc(0), line("INSMOD_OK"))},
        {"id": "36",
         "title": "the same load stands in the kernel's module list",
         "family": "lifecycle", "phase": "A-load",
         "cmd": "lsmod | grep -c '^" + MODULE + " ' && echo NODE_INSMOD_OK",
         "expect": every(line("1"), line("NODE_INSMOD_OK"))},
        {"id": "57", "title": "the boot log states the module loaded",
         "family": "lifecycle", "phase": "A",
         "cmd": "cat /marker.log",
         "expect": line("MODULE_LOADED " + token)},
        {"id": "21", "title": "the PCI driver record reaches the bus",
         "family": "lifecycle", "phase": "A",
         "cmd": "ls -d /sys/bus/pci/drivers/" + MODULE,
         "expect": every(rc(0),
                         line("/sys/bus/pci/drivers/" + MODULE))},
        # The module list is read on both sides of the refused removal, so
        # a removal refused because no module was there answers 0 twice and
        # fails rather than passing on the refusal alone.
        {"id": "49", "title": "an open node refuses the module's removal",
         "family": "lifecycle", "phase": "A-unload",
         "cmd": "exec 3< /dev/rngd/npu0mgmt\n"
                "lsmod | grep -c '^" + MODULE + " '\n"
                "rmmod " + MODULE + " 2>/dev/null\n"
                "echo NODE_RMMOD_WITH_OPEN=$?\n"
                "lsmod | grep -c '^" + MODULE + " '\n"
                "exec 3<&-",
         "expect": shape(r"1\nNODE_RMMOD_WITH_OPEN=[1-9][0-9]*\n1")},
        {"id": "50", "title": "the module unloads and takes every node with it",
         "family": "lifecycle", "phase": "A-unload", "cmd": leftovers,
         "expect": same(withdrawn)},
        # The unload is observed in the kernel's own module list rather than
        # in a token this check prints. `lsmod` reads /proc/modules, which
        # carries a module until the loader has freed it, so a removal that
        # never returns leaves the count at 1 and this check fails. The oops
        # gate is an exact comparison of the whole answer, because a
        # substring test for "0" is also satisfied by 10, 20 and 100, and it
        # is asked after the blocked-task dump of the A-unload phase rather
        # than before it: `echo w > /proc/sysrq-trigger` prints a `Call
        # Trace:` for every task sleeping uninterruptibly, so a deadlocked
        # removal reaches this count only once the dump has run.
        #
        # A count of zero in the module list is an absence, and a kernel
        # that never carried this module answers it exactly. So the two
        # lines `init` wrote into `/marker.log` are read in front of it, in
        # this same check and this same boot: they carry this run's token,
        # which no check can spell, and they say that this boot loaded the
        # module and then saw it leave the list. The zero is then a
        # withdrawal rather than a silence.
        {"id": "20",
         "title": "this boot loaded the module and the module left the "
                  "kernel's module list, with no oops and no blocked task "
                  "behind it",
         "family": "lifecycle", "phase": "A-after",
         "cmd": "cat /marker.log\n"
                "lsmod | grep -c '^" + MODULE + " '\n"
                "dmesg | grep -c -E 'Oops|BUG:|Call Trace'\n"
                "dmesg | grep -B 5 -A 12 -E 'Oops|BUG:|Call Trace' "
                "| head -n 40",
         "expect": same("MODULE_LOADED %s\nMODULE_UNLOADED %s\n0\n0"
                        % (token, token))},
        {"id": "68",
         "title": "the boot log states the module left the module list",
         "family": "lifecycle", "phase": "A-after",
         "cmd": "cat /marker.log",
         "expect": line("MODULE_UNLOADED " + token)},
        # A withdrawal, not an absence. The record is read while the module
        # is loaded and read again once it is gone, both inside this one
        # check and this one boot, so a record that was never registered
        # fails the first reading instead of passing the second. The removal
        # is started in the background and waited for by polling the module
        # list, because a removal that deadlocks is uninterruptible and would
        # otherwise take this check's shell with it before it could report
        # what it saw.
        {"id": "22",
         "title": "the PCI driver record stands on the bus while the module "
                  "is loaded and is withdrawn when the module goes",
         "family": "lifecycle", "phase": "A-after",
         "cmd": "lsmod | grep -q '^" + MODULE + " ' || "
                "insmod /" + MODULE + ".ko > /insmod-22.out 2>&1\n"
                "cat /insmod-22.out 2>/dev/null\n"
                "echo PCI_RECORD_AFTER_LOAD\n"
                "ls -d /sys/bus/pci/drivers/" + MODULE + " 2>&1\n"
                "rmmod " + MODULE + " > /rmmod-22.out 2>&1 &\n"
                "n=0\n"
                "while [ $n -lt 30 ]; do\n"
                "  lsmod | grep -q '^" + MODULE + " ' || break\n"
                "  sleep 1\n"
                "  n=$((n+1))\n"
                "done\n"
                "cat /rmmod-22.out 2>/dev/null\n"
                "echo MODULE_IN_LIST_AFTER_UNLOAD\n"
                "lsmod | grep -c '^" + MODULE + " '\n"
                "echo PCI_RECORD_AFTER_UNLOAD\n"
                "ls -d /sys/bus/pci/drivers/" + MODULE + " 2>&1",
         "expect": every(
             {"kind": "regex",
              "pattern": r"(?m)^PCI_RECORD_AFTER_LOAD\n/sys/bus/pci/drivers/"
                         + MODULE + r"\s*$"},
             {"kind": "regex",
              "pattern": r"(?m)^MODULE_IN_LIST_AFTER_UNLOAD\n0\s*$"},
             {"kind": "regex",
              "pattern": r"(?m)^PCI_RECORD_AFTER_UNLOAD\n[^\n]*"
                         r"No such file or directory"})},
        {"id": "51", "title": "the module reloads, so the regions were returned",
         "family": "lifecycle", "phase": "A-reload",
         "cmd": "insmod /" + MODULE + ".ko && echo NODE_RELOAD_OK; "
                "ls /dev/rngd | wc -l",
         "expect": every(line("NODE_RELOAD_OK"), line("32"))},
        # The token this run's markers carry is looked for in every place a
        # check inherits: the file it travelled in, the kernel command line,
        # the environment `init` exports, this shell's own parent and `init`
        # itself. Each place is read and printed, so the check fails when it
        # read nothing. What this check does not read is `init`'s address
        # space, where the token stands for the whole run; check 56b reads
        # that and finds it, and the two together are the whole statement.
        {"id": "56", "title": "the run's token stands in none of the places "
                              "a check inherits",
         "family": "harness", "phase": "A",
         "cmd": "echo TOKEN_FILE\n"
                "ls -l /run.token 2>&1\n"
                "echo KERNEL_COMMAND_LINE\n"
                "cat /proc/cmdline\n"
                "echo INIT_ENVIRONMENT\n"
                "cat /proc/1/environ | tr '\\000' '\\n' "
                "| sed 's/^/ENV /'\n"
                "echo PARENT_COMMAND\n"
                "cat /proc/$PPID/cmdline | tr '\\000' ' ' "
                "| sed 's/^/PARENT /'; echo\n"
                "echo INIT_SCRIPT\n"
                "cat /init",
         "expect": every(line("TOKEN_FILE"),
                         line_like(r"ls: /run\.token: No such file "
                                   r"or directory"),
                         line("KERNEL_COMMAND_LINE"),
                         line_like(r"console=ttyS0 .*rdinit=/init.*"),
                         line("INIT_ENVIRONMENT"),
                         line_like(r"ENV [A-Z_]+=.*"),
                         line("PARENT_COMMAND"),
                         line_like(r"PARENT /bin/sh /init ?"),
                         line("INIT_SCRIPT"), line("#!/bin/sh"),
                         lacks(token))},
        # What check 56 cannot say. `init` keeps the token in a shell
        # variable for the whole run, and every check runs as root, so a
        # check sweeps the writable regions named by /proc/1/maps through
        # /proc/1/mem and reads it. This check performs that sweep, writes
        # the thirty-two character candidates it found to a file, and prints
        # the SHA-256 of each one. The host owns the token and owes the
        # digest of it, so the check passes only by having read `init`'s
        # memory, and the token itself never reaches the console: a
        # digest is not the thing it digests. The candidate count is
        # printed beside the digests, so a sweep that read nothing answers
        # zero and fails rather than passing on an empty list.
        {"id": "56b",
         "title": "a check reads the run's token out of init's address "
                  "space, which is what the token cannot defend",
         "family": "harness", "phase": "A",
         "cmd": "echo INIT_MEMORY_CANDIDATES\n"
                "/bin/opener initmem > /init-memory.txt\n"
                "wc -l < /init-memory.txt\n"
                "echo INIT_MEMORY_DIGESTS\n"
                "while read candidate; do\n"
                "  printf '%s' \"$candidate\" | sha256sum | sed 's/ .*//'\n"
                "done < /init-memory.txt",
         "expect": every(line("INIT_MEMORY_CANDIDATES"),
                         line_like(r"[1-9][0-9]*"),
                         line("INIT_MEMORY_DIGESTS"),
                         line(digest(token)),
                         lacks(token))},
        {"id": "52b", "title": "the unload withdrew the directory by its own marker",
         "family": "lifecycle", "phase": "A-reload",
         "cmd": "dmesg | grep -c -F 'node: /dev/rngd withdrawn'",
         "expect": {"kind": "at-least", "value": 1}},
    ]


def manage_checks():
    """The management checks, which need the module loaded with functions=1."""
    attributes = ["busname", "device_state", "device_type", "npu_id",
                  "pe_holders", "pe_occupancy", "platform_type", "version"]
    base = "/sys/class/rngd_mgmt/rngd!npu0mgmt"
    return [
        {"id": "71", "title": "the default load registers nothing and says so",
         "family": "manage", "phase": "A",
         "cmd": "dmesg | grep 'manage:'",
         # The first line is read from its start, so exactly the three
         # fields named here are compared. The module writes two more
         # after them, `health=` and `occupancy_fields=`, and this check
         # grades neither: they are the module's word about itself. The
         # eight fields `occupancy_fields=8` announces are read from the
         # attribute instead, by check 73, which counts them out of the
         # bytes a reader received.
         "expect": every(
             says_start("manage: elements=8 functions=8 device_state=1"),
             says("manage: self-exercise idle=0,0,0,0,0,0,0,0 claim=0 "
                  "held=1,0,0,0,0,0,0,0 release=0"),
             says("manage: no management device, functions=0"),
             {"kind": "count", "pattern": "manage: ", "value": 3})},
        # The attribute names are read one per line and compared one per
        # line. The listing they came from carries eleven names: these
        # eight and the three sysfs adds to every device, `power`,
        # `subsystem` and `uevent`. It carries no `dev`, because this
        # device is created with device number zero. So the eight are
        # asked for by name rather than as one run of text no real listing
        # ever spells, and eight and eleven stay two statements.
        {"id": "72", "title": "the class and the device appear where this tree reads",
         "family": "manage", "phase": "C",
         "cmd": "insmod /" + MODULE + ".ko functions=1; echo rc=$?\n"
                "ls -d /sys/class/rngd_mgmt\n"
                "ls /sys/class/rngd_mgmt | grep -c '^rngd!npu0mgmt$'\n"
                "ls " + base + "/ | sort",
         "expect": every(line("rc=0"), line("/sys/class/rngd_mgmt"),
                         line("1"),
                         *[line(name) for name in attributes])},
        # The bytes, and not the reader they are owed to. The reader stands
        # in this tree and reads this same path: the RNGD runtime refuses an
        # inference session unless the attribute splits into exactly eight
        # whitespace fields that are every one of them `0`.
        #
        #   $ grep -n 'pe_occupancy"$\|split_whitespace' contrib/polytime-\
        #   machine-npu/src/arch/furiosa/rngd/runtime.rs
        #   293:            "/sys/class/rngd_mgmt/rngd!npu{chip}mgmt/pe_occupancy"
        #   297:        if occupied.split_whitespace().count() != 8
        #   298:            || occupied.split_whitespace().any(|v| v != "0")
        #
        # This judge reads the bytes a reader received and not that file, so
        # the title names the bytes: eight fields in sixteen bytes, eight
        # lines, eight words, and no byte outside `0` and the newline. That
        # is the whole of what those three lines require of an idle chip.
        {"id": "73",
         "title": "pe_occupancy answers eight zero fields in sixteen bytes",
         "family": "manage", "phase": "C",
         "cmd": "cat " + base + "/pe_occupancy; "
                "cat " + base + "/pe_occupancy | wc -c; "
                "cat " + base + "/pe_occupancy | wc -l; "
                "cat " + base + "/pe_occupancy | wc -w; "
                "cat " + base + "/pe_occupancy | tr -d '0\\n' | wc -c",
         "expect": same("0\n0\n0\n0\n0\n0\n0\n0\n16\n8\n8\n0")},
        # An empty table is read as an empty table only once the attribute
        # is shown to be there. A missing attribute also answers nothing,
        # and nothing is not an empty table.
        #
        # The table is this driver's holder table and not the vendor's `ps`
        # table. `DRIVER_MANAGEMENT.md` section 6 states that `furiosa-smi`
        # never reads `pe_holders` and resolves a holder from the descriptor
        # graph instead, so the title names the attribute this judge reads.
        {"id": "74", "title": "an idle chip answers an empty holder table",
         "family": "manage", "phase": "C",
         "cmd": "[ -r " + base + "/pe_holders ] && echo HOLDERS_PRESENT\n"
                "cat " + base + "/pe_holders | wc -c",
         "expect": same("HOLDERS_PRESENT\n0")},
        {"id": "75", "title": "the identity attributes answer their stated values",
         "family": "manage", "phase": "C",
         "cmd": "cat " + base + "/device_state; cat " + base + "/npu_id; "
                "cat " + base + "/platform_type; cat " + base + "/device_type; "
                "cat " + base + "/version",
         "expect": same("1\n0\nFuriosaAI\nRNGD\n0.1.0, wasm-direct")},
        # The refusal owed here is ENODEV from a reader the attribute
        # answered, which is a different sentence from the ENOENT of an
        # attribute that was never published, so the attribute is shown to
        # stand before its refusal is read.
        {"id": "76", "title": "busname refuses when no bus device stands behind it",
         "family": "manage", "phase": "C",
         "cmd": "[ -r " + base + "/busname ] && echo BUSNAME_PRESENT\n"
                "cat " + base + "/busname; echo rc=$?",
         "expect": every(line("BUSNAME_PRESENT"),
                         line_like(r"cat: .*: No such device"),
                         line("rc=1"))},
        # The four names in the order the readings above take them, each
        # standing once. That a reader drew them rather than the module is
        # where this check stands, after checks 73 to 76 have read the
        # attributes, and not something this judge can see, so the title
        # names what it does read.
        #
        # Four, and not every manage function. The module links twenty-seven
        # `rngd_manage_` functions, and the count is taken from the `ld -r`
        # command this run's own JSON records rather than remembered:
        #
        #   $ python3 - <<'EOF'
        #   > import json
        #   > run = ('/mnt/build/polytime-npu-work/09bf-t-final/'
        #   >        'rngd-driver-vm.json')
        #   > steps = json.load(open(run))['host_steps']
        #   > fold = [s for s in steps if s['name'].startswith('fold ')][0]
        #   > roots = [w for w in fold['command'].split()
        #   >          if w.startswith('rngd_manage_')]
        #   > print(len(roots))
        #   > EOF
        #   27
        #
        # Six of the twenty-seven carry a marker at all, and
        # `guest/src/kmod/manage.rs` names them `OCCUPANCY_MARKER`,
        # `HOLDERS_MARKER`, `IDENTIFIER_MARKER`, `STATE_MARKER`,
        # `CLAIM_MARKER` and `RELEASE_MARKER`. Four of the six are printed by
        # the attribute readings checks 73 to 75 perform, and those four are
        # the ones this judge reads. The remaining two are printed by a claim
        # and by a release, which check 80 drives after this check has read
        # the log, and the other twenty-one print nothing. Check 18 says
        # "every" because `HWMON_FUNCTIONS` is the whole `extern "C"` block
        # of `guest/src/kmod/identity.rs`; there is no such set here, so this
        # title names the four it reads.
        {"id": "77",
         "title": "the four manage functions a reader reaches printed their "
                  "markers, once and in order",
         "family": "manage", "phase": "C",
         "cmd": "dmesg | grep FUNCTION | grep rngd_manage",
         "expect": ordered(r"FUNCTION (rngd_manage_\w+) OK",
                           ["rngd_manage_occupancy", "rngd_manage_holders",
                            "rngd_manage_device_state",
                            "rngd_manage_identifier"])},
        # The holder row is read while the element is held and the table is
        # read again once its holder is gone, so an attribute that never
        # carried a row cannot pass on the empty reading alone.
        #
        # The caller this check once waited for stands in the node stream
        # now, so the check answers. `node_open` claims every element the
        # node covers before it admits the file, and `node_release` releases
        # exactly those elements. Both calls are cited by their text, which
        # names them wherever they stand in the file:
        #
        #   $ N=examples/furiosa-npu-driver-rngd/guest/src/kmod/node.rs
        #   $ grep -oF 'crate::manage::claim_node(chip, (*device).elements)' \
        #   >   "$N" | sort -u
        #   crate::manage::claim_node(chip, (*device).elements)
        #   $ grep -oF 'crate::manage::release_node((*device).chip,' \
        #   >   "$N" | sort -u
        #   crate::manage::release_node((*device).chip,
        #
        # So `pe_occupancy` follows the process that holds the node, the
        # holder table carries its row, and `reap` frees the element when
        # that process is killed without closing. The three readings below
        # are that sequence: the bitmap and one holder row while `pe0` is
        # held, then the cleared bitmap and the empty table one second after
        # the kernel killed the holder.
        {"id": "80",
         "title": "an open element stands in the occupancy and the holder "
                  "table, and both clear when its holder is killed",
         "family": "manage", "phase": "C",
         "cmd": "sh -c 'exec 9<> /dev/rngd/npu0pe0; "
                "cat " + base + "/pe_occupancy | tr \"\\n\" \",\"; echo; "
                "cat " + base + "/pe_holders; kill -9 $$'; sleep 1; "
                "cat " + base + "/pe_occupancy | tr '\\n' ','; echo; "
                "cat " + base + "/pe_holders | wc -c",
         "expect": every(line("1,0,0,0,0,0,0,0,"),
                         line_like(r"[0-9]+ [0-9]+ .+"),
                         {"kind": "regex",
                          "pattern": r"\n0,0,0,0,0,0,0,0,\n0$"})},
        # The pin this module takes is `fops.owner`, which the node stream
        # writes into every character device it publishes, so the kernel
        # holds a module reference for each open file and returns it when
        # that file closes. The removal is attempted twice: once while a
        # node file is open, which the reference refuses, and once after it
        # is closed, which succeeds. Both halves are read, because a refusal
        # alone is also what a module that can never unload answers, and a
        # success alone says nothing about the reference.
        #
        # No `try_module_get` stands behind this. The manage stream took one
        # at its first attach in an earlier form and removed it, because
        # `stop` returned that reference and the loader runs `stop` only
        # after `rmmod` has already succeeded, so a module that attached
        # could never unload. `guest/src/kmod/manage.rs` carries that in
        # full. A check demanding a refusal from a module with nothing open
        # would be asking for that deadlock back.
        {"id": "78", "title": "an open node pins the module, and its close releases it",
         "family": "manage", "phase": "C-last",
         "cmd": "exec 9< /dev/rngd/npu0mgmt\n"
                "rmmod " + MODULE + " 2>&1; echo held_rc=$?\n"
                "exec 9<&-\n"
                "rmmod " + MODULE + " 2>&1; echo free_rc=$?\n"
                "lsmod | grep -c '^" + MODULE + " ' | sed 's/^/loaded=/'\n"
                "dmesg | grep -c -E 'Oops|BUG:|Call Trace' | sed 's/^/oops=/'\n"
                "dmesg | grep -B 5 -A 12 -E 'Oops|BUG:|Call Trace' "
                "| head -n 40",
         "expect": every(line_like(r"held_rc=[1-9][0-9]*"),
                         lacks("held_rc=0"),
                         line("free_rc=0"),
                         line("loaded=0"),
                         line("oops=0"))},
    ]


SERVE_TESTS = [
    "window_reproduces_the_runtime_request_for_one_element",
    "the_window_field_is_a_mask_and_eight_elements_spell_it_as_255",
    "the_window_covers_the_aperture_above_the_firmware_reservation",
    "a_full_card_answers_five_default_nodes",
    "a_pair_answers_the_observed_fusion_node",
    "a_fused_group_above_element_three_has_no_default_node",
    "one_card_claims_eight_elements_as_five_groups",
    "four_cards_claim_thirty_two_elements_as_twenty_groups",
    "a_span_that_cannot_complete_takes_nothing",
    "a_claim_refuses_a_repeated_card_and_process_zero",
    "firmware_stages_once_for_every_element_its_mask_names",
    "firmware_is_refused_while_an_element_it_names_is_held",
    "a_programmed_window_reads_back_with_its_mask",
    "a_peer_group_sorts_its_members_and_maps_two_regions_each",
    "a_group_refuses_more_peers_than_it_carries",
    "a_device_address_reaches_its_transfer_address",
    "a_span_spreads_its_groups_over_the_channels",
    "submission_refuses_a_group_no_process_holds",
    "submission_refuses_an_address_outside_the_window",
    "the_card_table_holds_every_registered_card",
    "an_unregistered_card_answers_no_contract",
]

IDENTITY_TESTS = [
    "the_header_is_the_one_a_bound_function_publishes",
    "the_driver_name_is_the_one_a_bound_function_links_to",
    "every_other_identity_is_refused_as_a_value",
    "the_kernel_boundary_answers_the_same_match",
    "the_twelve_temperature_labels_stand_in_the_captured_order",
    "every_temperature_reads_the_doorbell_word_its_case_reads",
    "the_power_channel_publishes_an_average_a_maximum_and_one_label",
    "a_channel_beyond_the_table_is_refused_rather_than_answered",
    "a_channel_with_no_register_contract_answers_unavailable",
    "a_reading_carries_the_device_word_through_unchanged",
    "the_kernel_boundary_places_a_reading_or_refuses",
    "the_chip_name_is_rngd_followed_by_the_instance_number",
    "a_chip_name_reaches_the_kernel_half_or_reports_no_room",
    "the_bridge_is_recognized_only_by_its_product_identity",
    "the_link_status_word_splits_where_the_bridge_declares_it",
    "a_boot_failure_is_named_rather_than_ignored",
    "the_control_window_reaches_the_bridge_and_the_doorbell",
    "the_bring_up_order_is_published_and_bounded",
    "a_function_beyond_the_table_is_refused_as_a_value",
]


def unit_checks():
    """The host-built unit tests, executed inside the guest and nowhere else.

    A row that names its cases owes exactly as many cases as it names, so
    the count and the names are one statement rather than two that can
    drift apart.
    """
    rows = [
        ("35", "identity", IDENTITY_TESTS),
        ("69", "transfer", []),
        ("79", "manage", []),
        ("88", "serve", []),
        ("89b", "node", []),
        ("89c", "lib", []),
    ]
    counted = {"69": 40, "79": 15, "88": 21}
    checks = []
    for identifier, name, names in rows:
        count = len(names) or counted.get(identifier, 0)
        expect = [line_like(r"test result: ok\. \d+ passed; 0 failed; .*")]
        if count:
            expect.append(line_like(
                r"test result: ok\. %d passed; 0 failed; .*" % count))
        checks.append({
            "id": identifier,
            "title": "the %s unit tests run inside the guest" % name,
            "family": "unit", "phase": "B", "seconds": UNIT_SECONDS,
            "harness": True,
            "cmd": "/tests/%s --test-threads=1" % name,
            "expect": every(*expect)})
    for identifier, name, names in [("35b", "identity", IDENTITY_TESTS),
                                    ("89", "serve", SERVE_TESTS)]:
        checks.append({
            "id": identifier,
            "title": "the %d %s tests are the named ones" % (len(names), name),
            "family": "unit", "phase": "B", "seconds": UNIT_SECONDS,
            "cmd": "/tests/%s --test-threads=1 | grep ' \\.\\.\\. ok' "
                   "| sed 's/^test //;s/ \\.\\.\\. ok//' | sort "
                   "| tr '\\n' ' '; echo" % name,
            "expect": same(" ".join(sorted(names)) + " ")})
    return checks


# The two kinds of evidence a check can rest on, and the line between them.
#
# An observation is an answer the kernel gave because the driver had already
# done something the kernel can see: an exit status from the module loader,
# the kernel's own module list, an errno from an open, an mmap or an ioctl, a
# directory one of the driver's registrations created, or the bytes a sysfs
# attribute returned when a reader asked for them. The check cannot print the
# token it is graded on unless the driver acted.
#
# A self-check is the module's own word about itself: a line it printed into
# the kernel log unasked, a `FUNCTION rngd_* OK` mark it awards itself after
# running its own arithmetic, or a host-written unit test that exercises this
# tree's own code. A self-check establishes that the code ran and answered
# what this tree expects of it. It never establishes that a vendor contract
# was met, because no vendor part answered.
#
# Every runnable check stands in exactly one of these two sets. A check in
# neither, or in both, stops the run rather than being scored, so a check
# added later cannot quietly enter the record unclassified.
SELF_CHECKS = {
    # The module narrating its own identity, hwmon and bring-up tables.
    "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14",
    "15", "16", "17", "18", "19",
    # The module narrating its node stream, and its own withdrawal marker.
    "52", "52b",
    # The module narrating its transfer arithmetic. Check 66 is the plainest
    # case in the file: the kernel half writes the completion word itself and
    # then reads it back, so the drain it reports is its own write.
    "58", "59", "60", "61", "62", "63", "64", "65", "66", "67",
    # The module narrating its management stream, and the marks the four
    # management functions print about themselves.
    "71", "77",
    # The module narrating its span, firmware and card table.
    "82", "82b", "83", "84", "85", "86", "87", "90",
    # Host-written unit tests over this tree's own arithmetic, executed in
    # the guest. The guest is where they ran; the code they exercise is ours.
    "35", "35b", "69", "79", "88", "89", "89b", "89c",
}

OBSERVATIONS = {
    # The module loader, the kernel's module list and the PCI bus directory.
    "02", "36", "57", "21", "49", "50", "20", "68", "22", "51",
    # The guest's own /proc and the image's own files, answering where this
    # run's token is and is not. Their subject is the harness rather than
    # the driver, and the kernel is still the one that answered: it served
    # /proc/cmdline and /proc/1/environ to one and /proc/1/maps and
    # /proc/1/mem to the other.
    "56", "56b",
    # devtmpfs, sysfs, the device classes the driver registered and the
    # chrdev regions it allocated, read through /proc/devices.
    "37", "38", "39", "40", "40b", "41", "41b",
    # Opens, locks, mappings and ioctls, each answered by the kernel with an
    # errno of its own.
    "42", "43", "44", "45", "46", "47", "48", "43b", "44b", "45b", "47b",
    "53", "54", "55",
    # Sysfs attributes read through the kernel, and a removal the kernel
    # refused while a reference stood.
    "72", "73", "74", "75", "76", "80", "78",
    # The vendor binary run in the guest, whose exit status and printed
    # table are answers a program outside this tree gave.
    "smi-info", "smi-status", "smi-ps", "smi-version", "smi-topo",
}


def evidence_of(check):
    """Which kind of evidence one check rests on, or None when unclassified."""
    if check["phase"] == "skip":
        return "not run"
    in_self = check["id"] in SELF_CHECKS
    in_observation = check["id"] in OBSERVATIONS
    if in_self == in_observation:
        return None
    return "self-check" if in_self else "observation"


RESULT = re.compile(r"test result: \w+\. (\d+) passed; (\d+) failed; "
                    r"(\d+) ignored")


def executed_cases(output):
    """The cases one libtest harness reported, or None when it reported none.

    A harness that printed no result line at all reported nothing, and a
    harness whose result line counts no passed, no failed and no ignored case
    ran nothing. Both answer None, because both establish the same thing:
    nothing.
    """
    counts = [tuple(int(value) for value in match)
              for match in RESULT.findall(output)]
    if not counts:
        return None
    passed = sum(row[0] for row in counts)
    failed = sum(row[1] for row in counts)
    ignored = sum(row[2] for row in counts)
    if passed + failed + ignored == 0:
        return None
    return passed, failed, ignored


def vendor_checks(root):
    """The vendor subcommands this run performs inside the guest.

    The binary is the staged vendor executable, run in the guest against the
    loaded driver. Each check owns one subcommand, carries the exit status
    and the output the guest captured, and is graded on a token the vendor
    binary prints. Nothing is simulated and no check prints what it is graded
    on. A run whose host carries no staged vendor tree answers no check here,
    and [`vendor_tool_entries`] records each subcommand as skipped instead.
    """
    if root is None:
        return []
    checks = []
    for subcommand in SMI_SUBCOMMANDS:
        checks.append({
            "id": "smi-%s" % subcommand,
            "title": "furiosa-smi %s runs in the guest and prints its own "
                     "header" % subcommand,
            "family": "vendor-tooling",
            "phase": "A",
            "cmd": "%s/furiosa-smi %s" % (VENDOR_BIN, subcommand),
            "expect": every(rc(0), has(SMI_TOKENS[subcommand])),
        })
    return checks


def vendor_row_checks(root):
    """The vendor answers a bound function owes, which this guest cannot."""
    if root is None:
        return []
    return [{
        "id": "smi-%s-row" % subcommand,
        "title": "furiosa-smi %s lists this driver's function" % subcommand,
        "family": "vendor-tooling",
        "phase": "skip",
        "cmd": "%s/furiosa-smi %s" % (VENDOR_BIN, subcommand),
        "expect": None,
        "reason": NO_VENDOR_ROW,
    } for subcommand in SMI_SUBCOMMANDS]


def skipped_checks():
    """Every check whose precondition this host cannot meet, with its reason."""
    rows = [
        ("23", "a bound function resolves its driver link to ours"),
        ("24", "the bind publishes instance zero as rngd0"),
        ("25", "the bound function's hwmon chip is named rngd0"),
        ("26", "the twelve temperature labels stand in the captured order"),
        ("27", "the power channel is labelled RMS_TOTAL"),
        ("28", "the hwmon directory carries no attribute beyond the contract"),
        ("29", "a known doorbell word reads back unchanged"),
        ("30", "0xffffffff reads back as -1, proving the sign rule"),
        ("31", "removal withdraws the instance and its hwmon directory"),
        ("32", "device 0x0002 is refused and stays unbound"),
        ("33", "a bridge without product 0x511 refuses probe with -ENODEV"),
        ("34", "a latched PLL failure refuses probe with -EIO"),
        ("70", "the four bridge functions reach real registers"),
        ("91", "pe_occupancy and rngd_serve_span_mask agree on one bitmap"),
    ]
    return [{"id": row[0], "title": row[1], "family": "device-bound",
             "phase": "skip", "cmd": "", "expect": None,
             "reason": NO_MODEL} for row in rows]


HELPER = r"""
/* A static helper that opens, maps, locks and drives ioctls on one node.
 * busybox here carries no flock applet, and no applet issues an ioctl with a
 * chosen request number, so the guest carries this instead. Every answer is
 * printed with its errno so the host decides the verdict from the number the
 * kernel returned rather than from a shell's exit status alone. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

static int opened(int argc, char **argv)
{
    int flags = O_RDWR;
    const char *spelling = argc > 2 ? argv[2] : "none";
    int fd;

    if (argc > 2 && strcmp(argv[2], "nonblock") == 0)
        flags |= O_NONBLOCK;
    fd = open(argv[1], flags);
    printf("OPEN %s flags=%s fd=%d errno=%d %s\n", argv[1], spelling, fd,
           fd < 0 ? errno : 0, fd < 0 ? strerror(errno) : "ok");
    if (fd >= 0)
        close(fd);
    return fd < 0;
}

static int mapped(char **argv)
{
    size_t length = (size_t)strtoull(argv[3], NULL, 0);
    off_t offset = (off_t)strtoull(argv[4], NULL, 0);
    int fd = open(argv[2], O_RDWR);
    void *where;

    if (fd < 0) {
        printf("MMAP %s open=-1 errno=%d %s\n", argv[2], errno,
               strerror(errno));
        return 1;
    }
    errno = 0;
    where = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                 offset);
    printf("MMAP %s len=%zu off=%lld rc=%d errno=%d %s\n", argv[2], length,
           (long long)offset, where == MAP_FAILED ? -1 : 0,
           where == MAP_FAILED ? errno : 0,
           where == MAP_FAILED ? strerror(errno) : "ok");
    if (where != MAP_FAILED)
        munmap(where, length);
    close(fd);
    return where == MAP_FAILED;
}

static int driven(char **argv)
{
    unsigned long request = strtoul(argv[3], NULL, 0);
    unsigned char payload[256];
    int fd = open(argv[2], O_RDWR);
    int answer;

    if (fd < 0) {
        printf("IOCTL %s open=-1 errno=%d %s\n", argv[2], errno,
               strerror(errno));
        return 1;
    }
    memset(payload, 0, sizeof(payload));
    errno = 0;
    answer = ioctl(fd, request, payload);
    printf("IOCTL %s request=%s rc=%d errno=%d %s\n", argv[2], argv[3],
           answer < 0 ? -1 : answer, answer < 0 ? errno : 0,
           answer < 0 ? strerror(errno) : "ok");
    close(fd);
    return answer < 0;
}

/* Two opens, the first still held when the second is asked for. A shell
 * cannot express this: POSIX makes a redirection failure on `exec` fatal to a
 * non-interactive shell, so a refused second open kills the shell before it
 * can report the refusal it was measuring. Here each open answers with its
 * own errno and neither one ends the process. */
static int opened_twice(char **argv)
{
    int first = open(argv[2], O_RDWR);
    int second;

    if (first < 0) {
        printf("OPEN2 first=%s fd=-1 errno=%d %s\n", argv[2], errno,
               strerror(errno));
        return 1;
    }
    printf("OPEN2 first=%s fd=%d errno=0 ok\n", argv[2], first);
    errno = 0;
    second = open(argv[3], O_RDWR);
    printf("OPEN2 second=%s fd=%d errno=%d %s\n", argv[3],
           second < 0 ? -1 : second, second < 0 ? errno : 0,
           second < 0 ? strerror(errno) : "ok");
    if (second >= 0)
        close(second);
    close(first);
    return 0;
}

/* Two independent descriptions of one file. flock treats them separately, so
 * the second request is refused by the lock the first one placed. */
static int locked_twice(char **argv)
{
    int first = open(argv[2], O_RDWR);
    int second;
    int answer;

    if (first < 0) {
        printf("FLOCK %s open=-1 errno=%d %s\n", argv[2], errno,
               strerror(errno));
        return 1;
    }
    if (flock(first, LOCK_EX | LOCK_NB) != 0) {
        printf("FLOCK_FIRST_REFUSED errno=%d %s\n", errno, strerror(errno));
        close(first);
        return 1;
    }
    printf("FLOCK_FIRST_TOOK %s\n", argv[2]);
    second = open(argv[2], O_RDWR);
    if (second < 0) {
        printf("FLOCK_SECOND_OPEN_REFUSED errno=%d %s\n", errno,
               strerror(errno));
        close(first);
        return 1;
    }
    errno = 0;
    answer = flock(second, LOCK_EX | LOCK_NB);
    if (answer == 0)
        printf("NODE_DMAR_FLOCK_SECOND_TOOK\n");
    printf("NODE_DMAR_FLOCK_SECOND=%d errno=%d %s\n", answer == 0 ? 0 : 1,
           answer == 0 ? 0 : errno, answer == 0 ? "ok" : strerror(errno));
    close(second);
    close(first);
    return 0;
}

/* Whether one byte is a lowercase hexadecimal digit, which is what the run
 * token is thirty-two of. */
static int hex_digit(int c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

static char candidates[256][33];
static int candidate_count;

static void remember_candidate(const char *found)
{
    int i;

    for (i = 0; i < candidate_count; i++)
        if (strcmp(candidates[i], found) == 0)
            return;
    if (candidate_count >= 256)
        return;
    strcpy(candidates[candidate_count++], found);
    printf("%s\n", found);
}

/* Sweeps one writable region of pid 1 for thirty-two character runs of
 * lowercase hexadecimal, bounded on both sides by something that is not
 * one, which is the shape of this run's token. */
static void sweep_region(int mem, unsigned long long from,
                         unsigned long long to)
{
    static char window[1 << 20];
    unsigned long long at = from;

    while (at < to) {
        unsigned long long want = to - at;
        ssize_t got;
        size_t i;

        if (want > sizeof(window))
            want = sizeof(window);
        got = pread(mem, window, (size_t)want, (off_t)at);
        if (got <= 0) {
            at += want ? want : 4096;
            continue;
        }
        for (i = 0; i + 32 <= (size_t)got; i++) {
            size_t j;
            char found[33];

            if (i && hex_digit((unsigned char)window[i - 1]))
                continue;
            for (j = 0; j < 32; j++)
                if (!hex_digit((unsigned char)window[i + j]))
                    break;
            if (j != 32)
                continue;
            if (i + 32 < (size_t)got
                && hex_digit((unsigned char)window[i + 32]))
                continue;
            memcpy(found, window + i, 32);
            found[32] = '\0';
            remember_candidate(found);
        }
        at += (unsigned long long)got;
    }
}

/* Reads the writable memory of pid 1 and prints every token-shaped string
 * it carries, one per line. Nothing here is given the token: /proc/1/maps
 * names the regions and /proc/1/mem hands their bytes to a reader of the
 * same uid, which every check in this guest is, because every check runs as
 * root. */
static int init_memory(void)
{
    FILE *maps = fopen("/proc/1/maps", "r");
    int mem = open("/proc/1/mem", O_RDONLY);
    char row[512];

    if (!maps || mem < 0) {
        fprintf(stderr, "INIT_MEMORY_UNREADABLE errno=%d %s\n", errno,
                strerror(errno));
        return 1;
    }
    while (fgets(row, sizeof(row), maps)) {
        unsigned long long from, to;
        char permissions[8];

        if (sscanf(row, "%llx-%llx %7s", &from, &to, permissions) != 3)
            continue;
        if (permissions[1] != 'w')
            continue;
        sweep_region(mem, from, to);
    }
    close(mem);
    fclose(maps);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        printf("OPENER_USAGE\n");
        return 2;
    }
    if (strcmp(argv[1], "initmem") == 0 && argc == 2)
        return init_memory();
    if (strcmp(argv[1], "mmap") == 0 && argc == 5)
        return mapped(argv);
    if (strcmp(argv[1], "ioctl") == 0 && argc == 4)
        return driven(argv);
    if (strcmp(argv[1], "flocktwice") == 0 && argc == 3)
        return locked_twice(argv);
    if (strcmp(argv[1], "opentwice") == 0 && argc == 4)
        return opened_twice(argv);
    return opened(argc, argv);
}
"""


class Step:
    """One host command with everything it printed."""

    def __init__(self, command, status, output):
        self.command = command
        self.status = status
        self.output = output

    def record(self):
        """The step as the JSON document carries it."""
        return {"command": self.command, "status": self.status,
                "output": self.output}


def execute(arguments, cwd=None, environment=None, timeout=3600):
    """Runs one host command and answers a step, never raising on failure."""
    line = " ".join(str(item) for item in arguments)
    variables = dict(os.environ)
    if environment:
        variables.update(environment)
        line = " ".join("%s=%s" % pair for pair in sorted(environment.items())
                        ) + " " + line
    try:
        finished = subprocess.run(
            [str(item) for item in arguments], cwd=cwd, env=variables,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=timeout)
    except FileNotFoundError as absent:
        return Step(line, None, "%s" % absent)
    except subprocess.TimeoutExpired as late:
        text = late.output.decode("utf-8", "replace") if late.output else ""
        return Step(line, None, text + "\ntimed out after %s s" % timeout)
    return Step(line, finished.returncode,
                finished.stdout.decode("utf-8", "replace"))


def symbols(archive, roots):
    """Every driver symbol the archive defines in its text."""
    listing = execute(["nm", "--defined-only", "-g", str(archive)])
    if listing.status != 0:
        return None, listing
    found = []
    for line in listing.output.splitlines():
        fields = line.split()
        if len(fields) != 3 or fields[1] != "T":
            continue
        if any(fields[2].startswith(prefix) for prefix in roots):
            found.append(fields[2])
    return sorted(set(found)), listing


def build_driver(paths, steps):
    """Builds both halves of the driver on this host and answers the module.

    Nothing here loads anything. The freestanding half is built with the
    kernel's own Rust mitigation flags, because the folded object and the
    module text must agree on jump tables, indirect branches and returns.
    `core` is rebuilt for the same reason: the flags reach every crate the
    fold carries, not only the driver's own.
    """
    work = paths["work"]
    module_dir = work / "module"
    module_dir.mkdir(parents=True, exist_ok=True)

    built = execute(
        ["cargo", "rustc", "--offline", "--release", "-p", PACKAGE,
         "--target", TARGET, "-Z", "build-std=core,compiler_builtins",
         "--crate-type", "staticlib", "--", "-C", "panic=abort",
         "-C", "relocation-model=static"],
        cwd=REPOSITORY,
        environment={"CARGO_TARGET_DIR": str(work / "target"),
                     "RUSTFLAGS": " ".join(MITIGATIONS)})
    steps.append(("freestanding half", built))
    if built.status != 0:
        return None

    archive = work / "target" / TARGET / "release" / ARCHIVE
    if not archive.is_file():
        steps.append(("freestanding archive",
                      Step("stat %s" % archive, None, "cargo wrote no archive")))
        return None

    roots, listing = symbols(archive, ("rngd_", "wasm-direct::runtime"))
    steps.append(("archive symbols", listing))
    if not roots:
        return None

    folded = module_dir / "wdcshim.o"
    arguments = ["ld", "-r", "--gc-sections"]
    for symbol in roots:
        arguments += ["-u", symbol]
    arguments += [str(archive), "-o", str(folded)]
    fold = execute(arguments)
    steps.append(("fold %d roots" % len(roots), fold))
    if fold.status != 0:
        return None

    undefined = execute(["nm", "-u", str(folded)])
    steps.append(("undefined symbols after the fold", undefined))
    for line in undefined.output.splitlines():
        name = line.split()[-1] if line.split() else ""
        # The kernel defines its own thunks; every other undefined symbol
        # would be a hole the module cannot fill.
        if name and not name.startswith("__x86_"):
            steps.append(("fold", Step("nm -u %s" % folded, 1,
                                       "unresolved: %s" % name)))
            return None

    relocations = execute(["readelf", "-r", str(folded)])
    unsupported = {}
    for line in relocations.output.splitlines():
        fields = line.split()
        if len(fields) < 3 or not fields[2].startswith("R_X86_64_"):
            continue
        if fields[2] not in LOADABLE_RELOCATIONS:
            unsupported[fields[2]] = unsupported.get(fields[2], 0) + 1
    steps.append(("relocation types in the fold", Step(
        "readelf -r %s" % folded, relocations.status,
        "unsupported: %s" % (unsupported or "none"))))
    if unsupported:
        steps.append(("fold", Step("readelf -r %s" % folded, 1,
                                   "this kernel's module loader refuses %s"
                                   % sorted(unsupported))))
        return None

    kept, _ = symbols(folded, ("rngd_", "wasm-direct::runtime"))
    missing = [name for name in roots if name not in set(kept or [])]
    if missing:
        steps.append(("fold", Step("nm %s" % folded, 1,
                                   "dropped: %s" % " ".join(missing))))
        return None

    for name in KMOD_SOURCES:
        source = EXAMPLE / "guest/src/kmod" / name
        if not source.is_file():
            steps.append(("kernel half", Step("cp %s" % source, None,
                                              "absent")))
            return None
        shutil.copy2(source, module_dir / name)
    (module_dir / "Makefile").write_text(
        "obj-m += %s.o\n%s-y := main.o wdcshim.o\n" % (MODULE, MODULE))
    (module_dir / ".wdcshim.o.cmd").write_text(
        "savedcmd_wdcshim.o := %s\n" % fold.command)

    mirror = paths["mirror"]
    compiler = paths["rustc"]
    libraries = ":".join(str(item) for item in paths["rustc_libraries"])
    module = execute(
        ["make", "-C", str(mirror), "M=%s" % module_dir,
         "RUSTC=%s" % compiler, "modules"],
        environment={"LD_LIBRARY_PATH": libraries})
    steps.append(("kernel half and link", module))
    object_file = module_dir / ("%s.ko" % MODULE)
    if module.status != 0 or not object_file.is_file():
        return None
    steps.append(("module information", execute(["modinfo", str(object_file)])))
    return object_file


def build_tests(paths, steps):
    """Builds the unit tests here and answers where each executable landed.

    They are built here and run nowhere here. Each one is copied into the
    guest root and executed there, because the guest is the only place this
    workflow runs a test.
    """
    built = execute(
        ["cargo", "test", "--offline", "--no-run", "-p", PACKAGE,
         "--message-format=json"],
        cwd=REPOSITORY,
        environment={"CARGO_TARGET_DIR": str(paths["target"])})
    steps.append(("unit test build", Step(built.command, built.status,
                                          "%d JSON lines" % len(
                                              built.output.splitlines()))))
    if built.status != 0:
        return {}
    found = {}
    for line in built.output.splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if message.get("reason") != "compiler-artifact":
            continue
        if PACKAGE not in message.get("package_id", ""):
            continue
        executable = message.get("executable")
        if not executable:
            continue
        target = message.get("target", {})
        name = target.get("name", "")
        if "test" in target.get("kind", []):
            found[name] = Path(executable)
        elif "lib" in " ".join(target.get("kind", [])):
            found["lib"] = Path(executable)
    steps.append(("unit test executables", Step(
        "cargo test --no-run", 0,
        "\n".join("%s %s" % (name, path) for name, path
                  in sorted(found.items())))))
    return found


def build_helper(work, steps):
    """Compiles the static guest helper and answers it."""
    source = work / "opener.c"
    source.write_text(HELPER)
    binary = work / "opener"
    built = execute(["gcc", "-static", "-O2", "-o", str(binary), str(source)])
    steps.append(("guest helper", built))
    return binary if built.status == 0 and binary.is_file() else None


def probe_presentation(steps):
    """Measures what PCI identity this QEMU can present, rather than assuming.

    The answer decides whether the device-bound checks run or are recorded as
    skipped. It is measured on every run because a QEMU carrying an RNGD
    device model would change it.
    """
    attempt = execute(
        ["qemu-system-x86_64", "-machine", "q35,accel=tcg", "-display", "none",
         "-nodefaults", "-S", "-device",
         "pci-testdev,vendor-id=0x%04x,device-id=0x%04x,class=0x%06x"
         % (RNGD_VENDOR, RNGD_DEVICE, RNGD_CLASS)], timeout=120)
    steps.append(("present the RNGD identity", attempt))
    refused = "not found" in attempt.output or attempt.status not in (0, None)
    models = execute(["qemu-system-x86_64", "-device", "help"], timeout=120)
    settable = []
    for line in models.output.splitlines():
        match = re.match(r'^name "([^"]+)"', line)
        if not match:
            continue
        name = match.group(1)
        listing = execute(["qemu-system-x86_64", "-device", "%s,help" % name],
                          timeout=60)
        if re.search(r"^\s+(vendor-id|device-id)=", listing.output,
                     re.MULTILINE):
            settable.append(name)
    steps.append(("device models with a settable vendor or device id", Step(
        "qemu-system-x86_64 -device <each>,help", 0,
        "\n".join(settable) if settable else "none")))
    return (not refused) and bool(settable), settable


def guest_check(check):
    """One check as the guest performs, delimits and bounds it.

    The body is a file run by its own shell rather than a subshell of init.
    A redirection a node refuses is fatal to the shell that attempts it, and
    init must survive every refusal it is measuring. A bound is placed on
    that shell as well, because an open a driver never returns from would
    otherwise stop init and take every later check with it. An expired bound
    answers as a status, and a status is a result: the check is recorded as
    failed with the seconds it was given, never as a pass and never as a
    silent absence.

    Both markers carry this run's token, which `init` holds and the body
    does not: the body is run with no argument and nothing exported, so it
    can neither read the token nor spell a marker the host will read.
    """
    seconds = check.get("seconds", CHECK_SECONDS)
    return ("printf '%s %%s %s\\n' \"$token\"\n"
            "/bin/timeout -s KILL %d /bin/sh /checks/%s.sh 2>&1\n"
            "printf '%s %%s %s rc=%%d\\n' \"$token\" $?\n"
            % (BEGIN, check["id"], seconds, check["id"], END, check["id"]))


def check_bodies(checks):
    """The body of every check, keyed by the file the guest runs it from."""
    return {check["id"]: check["cmd"] + "\n" for check in checks}


# The phases of the first boot, in the order it performs them, and of the
# second. The management phase boots on its own because it reads attributes
# that a load must publish, and it reads them on a kernel that has never
# held this module: the first boot loads, unloads and reloads three times
# over, and an attribute read there would stand on whichever of those loads
# happened to be current. A kernel of its own costs one boot and owes
# nothing to the phase before it.
#
# `A-after` stands between the unload and the reload because the A-unload
# phase ends by writing the unload marker and triggering the blocked-task
# dump. A check that reads either one has to run after both, and check 68
# read the marker one phase too early: the file it counted was still empty
# when it counted it.
FIRST_PHASES = ["A-load", "A", "A-unload", "A-after", "A-reload", "B"]
SECOND_PHASES = ["C", "C-last"]

# The token the guest reads off its own command line to tell the two boots
# apart. One initramfs carries both scripts and `init` chooses between them.
PHASE_TOKEN = "RNGDPHASE=manage"


def guest_script(checks, phases):
    """One boot's checks, in the order that boot performs them."""
    lines = []
    for phase in phases:
        for check in checks:
            if check["phase"] != phase:
                continue
            lines.append(guest_check(check))
        if phase == "A-load":
            lines.append("/bin/lsmod | /bin/grep -q '^%s ' && "
                         "echo \"MODULE_LOADED $token\" >> /marker.log"
                         % MODULE)
            lines.append("echo GUEST_DRIVER_DMESG_BEGIN")
            lines.append("/bin/dmesg | /bin/grep %s" % MODULE)
            lines.append("echo GUEST_DRIVER_DMESG_END")
        if phase == "A-unload":
            lines.append("/bin/lsmod | /bin/grep -q '^%s ' || "
                         "echo \"MODULE_UNLOADED $token\" >> /marker.log"
                         % MODULE)
            # Whatever the unload left behind is named here rather than
            # guessed at: sysrq prints the stack of every task that is
            # sleeping uninterruptibly, so a removal that never returns
            # reports the call it is sleeping in.
            lines.append("echo GUEST_BLOCKED_TASKS_BEGIN")
            lines.append("echo 1 > /proc/sys/kernel/sysrq")
            lines.append("echo w > /proc/sysrq-trigger")
            lines.append("/bin/dmesg | /bin/tail -n 60")
            lines.append("echo GUEST_BLOCKED_TASKS_END")
        if phase == "A-reload":
            lines.append("/bin/rmmod %s 2>/dev/null" % MODULE)
        if phase == "C-last":
            lines.append("echo GUEST_DRIVER_DMESG_BEGIN")
            lines.append("/bin/dmesg | /bin/grep %s" % MODULE)
            lines.append("echo GUEST_DRIVER_DMESG_END")
    return "\n".join(lines) + "\n"


def guest_init(main_script, manage_script):
    """The guest's first process, which picks the boot it was asked for.

    Both phase scripts stand inside this one file and this one shell. They
    are not separate files, because a file a check could read is a file a
    check could read the token out of; they are not arguments either, for
    the same reason /proc carries a process's command line. The token is
    read from a file that is removed before any check runs, and it is never
    exported, so a check's own shell inherits nothing of it.
    """
    return "\n".join([
        "#!/bin/sh",
        "PATH=/bin:/tests:%s" % VENDOR_BIN,
        "LD_LIBRARY_PATH=%s:/lib64:/usr/lib/x86_64-linux-gnu:"
        "/lib/x86_64-linux-gnu" % VENDOR_LIB,
        "export PATH LD_LIBRARY_PATH",
        "/bin/mount -t proc proc /proc",
        "/bin/mount -t sysfs sysfs /sys",
        "/bin/mount -t devtmpfs devtmpfs /dev",
        "token=$(/bin/cat /run.token)",
        "/bin/rm -f /run.token",
        ": > /marker.log",
        "echo GUEST_KERNEL $(/bin/cat /proc/version)",
        "echo GUEST_BUS_BEGIN",
        "for d in /sys/bus/pci/devices/*; do "
        "echo \"PCI $(basename $d) vendor=$(cat $d/vendor) "
        "device=$(cat $d/device) class=$(cat $d/class)\"; done",
        "echo GUEST_BUS_END",
        "if /bin/grep -q %s /proc/cmdline; then" % PHASE_TOKEN,
        "echo GUEST_PHASE manage",
        manage_script,
        "else",
        "echo GUEST_PHASE main",
        main_script,
        "fi",
        "echo %s $token" % COMPLETE,
        "/bin/poweroff -f",
    ]) + "\n"


APPLETS = ["sh", "mount", "mkdir", "poweroff", "cat", "ls", "echo", "insmod",
           "rmmod", "lsmod", "dmesg", "sleep", "grep", "sed", "sort", "tr",
           "wc", "basename", "kill", "printf", "true", "env", "cp",
           "chmod", "tail", "head", "timeout", "readlink", "stat", "rm",
           "sha256sum"]


def place_vendor(root, vendor, steps):
    """Copies the staged vendor tree into the guest with its libraries.

    The executable and the library it names are copied with their symbolic
    links kept, so the `SONAME` link reaches the guest beside the file it
    names. Every library `ldd` resolves for a copied ELF file is copied too,
    with its loader, at the absolute path the host carries it at, which is
    the path the guest's `LD_LIBRARY_PATH` names.
    """
    if vendor is None:
        return
    placed = []
    for source, inside in [(vendor / "bin", VENDOR_BIN),
                           (vendor / "lib", VENDOR_LIB)]:
        if not source.is_dir():
            continue
        target = root / inside.lstrip("/")
        shutil.copytree(source, target, symlinks=True, dirs_exist_ok=True)
        for entry in sorted(source.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            (target / entry.name).chmod(entry.stat().st_mode | 0o444)
            placed.append("%s/%s <- %s" % (inside, entry.name, entry))
            for library in shared_libraries(entry, [str(vendor / "lib")]):
                destination = root / library.lstrip("/")
                if destination.exists():
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(library, destination)
                placed.append("%s <- %s" % (library, library))
    for name in ["furiosa-smi"]:
        target = root / VENDOR_BIN.lstrip("/") / name
        if target.exists():
            target.chmod(0o755)
    steps.append(("vendor userspace placed in the guest", Step(
        "cp -a %s %s%s" % (vendor, root, VENDOR_BIN), 0, "\n".join(placed))))


def initramfs(paths, module, tests, helper, scripts, bodies, steps,
              vendor=None, token=""):
    """Assembles the guest root and answers the packed image.

    The token lands as a file of its own, which `init` reads and removes
    before the first check runs.
    """
    root = paths["work"] / "root"
    if root.exists():
        shutil.rmtree(root)
    for name in ["bin", "proc", "sys", "dev", "tests", "checks"]:
        (root / name).mkdir(parents=True, exist_ok=True)
    for identifier, body in sorted(bodies.items()):
        (root / "checks" / ("%s.sh" % identifier)).write_text(body)
    shutil.copy2(paths["busybox"], root / "bin/busybox")
    for applet in APPLETS:
        link = root / "bin" / applet
        if not link.exists():
            os.symlink("busybox", link)
    for library in shared_libraries(paths["busybox"]):
        destination = root / library.lstrip("/")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(library, destination)
    shutil.copy2(module, root / ("%s.ko" % MODULE))
    if helper:
        shutil.copy2(helper, root / "bin/opener")
    placed = []
    for name, executable in sorted(tests.items()):
        if not Path(executable).is_file():
            continue
        shutil.copy2(executable, root / "tests" / name)
        placed.append("%s <- %s" % (name, executable))
        for library in shared_libraries(executable):
            destination = root / library.lstrip("/")
            destination.parent.mkdir(parents=True, exist_ok=True)
            if not destination.exists():
                shutil.copy2(library, destination)
    steps.append(("unit tests placed in the guest", Step(
        "cp <executables> %s/tests" % root, 0, "\n".join(placed))))
    place_vendor(root, vendor, steps)
    for name, contents in sorted(scripts.items()):
        (root / name).write_text(contents)
    (root / "run.token").write_text(token + "\n")
    for name in ["init", "bin/busybox", "bin/opener"]:
        target = root / name
        if target.exists():
            target.chmod(0o755)
    for name in sorted(tests):
        target = root / "tests" / name
        if target.exists():
            target.chmod(0o755)
    image = paths["work"] / "initramfs.cpio"
    packed = pack(root)
    image.write_bytes(packed)
    steps.append(("initramfs", Step("cpio %s" % image, 0,
                                    "%d bytes" % len(packed))))
    return image, len(packed)


def shared_libraries(binary, search=()):
    """Every shared library one binary loads, empty for a static one.

    `search` names host directories a staged binary's own libraries sit in,
    which reach `ldd` as `LD_LIBRARY_PATH`. A library `ldd` cannot resolve is
    left out here and the guest answers for it, because this function reports
    what the host could see rather than deciding a run.
    """
    environment = None
    if search:
        environment = dict(os.environ)
        environment["LD_LIBRARY_PATH"] = ":".join(search)
    listing = execute(["ldd", str(binary)], environment=environment)
    if listing.status != 0:
        return []
    found = []
    for line in listing.output.splitlines():
        for field in line.split():
            if field.startswith("/") and Path(field).is_file():
                found.append(field)
    return sorted(set(found))


def pack(root):
    """Packs a directory as a newc cpio image."""
    archive = bytearray()
    entries = sorted(path for path in root.rglob("*"))
    for path in entries:
        name = str(path.relative_to(root))
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            contents = os.readlink(path).encode()
        elif stat.S_ISDIR(info.st_mode):
            contents = b""
        else:
            contents = path.read_bytes()
        append_entry(archive, name, info.st_mode, contents)
    append_entry(archive, "TRAILER!!!", 0, b"")
    return bytes(archive)


def append_entry(archive, name, mode, contents):
    """Appends one newc entry."""
    fields = [1, mode, 0, 0, 1, 0, len(contents), 0, 0, 0, 0, len(name) + 1, 0]
    archive += b"070701"
    for field in fields:
        archive += b"%08x" % field
    archive += name.encode() + b"\0"
    while len(archive) % 4:
        archive += b"\0"
    archive += contents
    while len(archive) % 4:
        archive += b"\0"


def boot(paths, image, size, steps, tag="main", phase=""):
    """Boots the guest and answers its console log.

    The class of a Processing Accelerator is the one identity field this QEMU
    can set, so a function carrying it is presented. Its vendor and device
    stay the model's own, which is exactly why every device-bound check is
    recorded as skipped rather than run against it.
    """
    memory = max(2048, 1024 + size // (1024 * 1024) * 3)
    blank = paths["work"] / ("blank-%s.img" % tag)
    if not blank.is_file():
        blank.write_bytes(b"\0" * (1024 * 1024))
    arguments = [
        "timeout", str(paths["timeout"]), "qemu-system-x86_64",
        "-machine", "q35,accel=tcg", "-cpu", "max", "-m", str(memory),
        "-smp", "2", "-nographic", "-no-reboot", "-nic", "none",
        "-drive", "file=%s,if=none,id=rngdstand,format=raw" % blank,
        "-device", "virtio-blk-pci,drive=rngdstand,class=0x1200",
        "-kernel", str(paths["kernel"]), "-initrd", str(image),
        # The phase word travels here and the run's token does not: every
        # process in the guest can read /proc/cmdline.
        "-append", "console=ttyS0 panic=-1 rdinit=/init quiet "
                   "log_buf_len=16M " + phase,
    ]
    started = time.time()
    run = execute(arguments, cwd=paths["work"], timeout=paths["timeout"] + 120)
    run.output += "\nGUEST_WALL_SECONDS %.1f" % (time.time() - started)
    steps.append(("guest boot %s" % tag, Step(run.command, run.status,
                                              "%d console lines" % len(
                                                  run.output.splitlines()))))
    log = paths["work"] / ("boot-%s.log" % tag)
    log.write_text(run.output)
    return run, log


def parse(log, token):
    """Reads one record per check back out of the console log.

    A marker is a marker only when it carries this run's token. A line that
    spells one without it is ordinary output and is collected as such, so a
    check that prints `###END 42 rc=0` closes no record and opens none.
    """
    records = {}
    current = None
    collected = []
    opens = "%s %s " % (BEGIN, token)
    closes = "%s %s " % (END, token)
    for row in log.splitlines():
        stripped = row.strip()
        if stripped.startswith(opens):
            current = stripped.split()[2]
            collected = []
            continue
        if stripped.startswith(closes) and current is not None:
            fields = stripped.split()
            status = None
            for field in fields:
                if field.startswith("rc="):
                    try:
                        status = int(field[3:])
                    except ValueError:
                        status = None
            records[fields[2]] = (status, "\n".join(collected))
            current = None
            continue
        if current is not None:
            collected.append(row.rstrip("\r"))
    return records


def completed(log, token):
    """Whether the guest's own completion line stands in this log."""
    owed = "%s %s" % (COMPLETE, token)
    return any(row.strip() == owed for row in log.splitlines())


def holds(spec, status, output):
    """Whether one expectation holds, and what failed when it does not."""
    kind = spec.get("kind")
    text = output.strip()
    if kind == "all":
        for inner in spec["of"]:
            held, why = holds(inner, status, output)
            if not held:
                return False, why
        return True, ""
    if kind == "rc":
        return status == spec["value"], "exit status %s, owed %s" % (
            status, spec["value"])
    if kind == "rc-nonzero":
        return status not in (0, None), "exit status %s, owed a refusal" % status
    if kind == "contains":
        return spec["text"] in output, "absent: %r" % spec["text"]
    if kind == "line":
        owed = spec["text"].strip()
        for row in output.splitlines():
            if row.strip() == owed:
                return True, ""
        return False, "no whole line reads %r" % owed
    if kind == "line-regex":
        for row in output.splitlines():
            if re.fullmatch(spec["pattern"], row.strip()):
                return True, ""
        return False, "no whole line matched %r" % spec["pattern"]
    if kind == "output-regex":
        return (re.fullmatch(spec["pattern"], text) is not None,
                "the whole answer %r does not match %r" % (
                    text, spec["pattern"]))
    if kind in ("says", "says-prefix"):
        owed = spec["text"]
        for row in output.splitlines():
            spoken = SPOKEN.search(row.strip())
            if spoken is None:
                continue
            said = spoken.group(1).strip()
            if kind == "says" and said == owed:
                return True, ""
            if kind == "says-prefix" and said.startswith(owed):
                return True, ""
        return False, "the module printed no line %s %r" % (
            "reading" if kind == "says" else "beginning", owed)
    if kind == "absent":
        return spec["text"] not in output, "present: %r" % spec["text"]
    if kind == "equals":
        return text == spec["text"].strip(), "answered %r, owed %r" % (
            text, spec["text"].strip())
    if kind == "at-least":
        try:
            value = int(text.splitlines()[0]) if text else -1
        except ValueError:
            return False, "answered %r, owed a count" % text
        return value >= spec["value"], "answered %d, owed %d or more" % (
            value, spec["value"])
    if kind == "count":
        found = len(re.findall(spec["pattern"], output))
        return found == spec["value"], "matched %d, owed %d" % (
            found, spec["value"])
    if kind == "regex":
        return (re.search(spec["pattern"], output) is not None,
                "no line matched %r" % spec["pattern"])
    if kind == "equal-pair":
        values = re.findall(r"cards=(\d+)", output)
        if len(values) != 2:
            return False, "answered %d card counts, owed 2" % len(values)
        return values[0] == values[1], "answered %s then %s" % (
            values[0], values[1])
    if kind == "ordered":
        found = re.findall(spec["pattern"], output)
        return found == spec["values"], "answered %s, owed %s" % (
            found, spec["values"])
    return False, "unknown expectation %r" % kind


def vendor_survey(root, steps):
    """Where each vendor tool stands on this host, looked for rather than
    assumed.

    Each tool is looked for at the path a staged tree carries it at, and
    then on the search path. Both answers are recorded as commands with
    their output, so every sentence this file writes about a tool is one
    the run can show. A tool that is found is named with its digest; a tool
    that is not is named with the two places that were read.
    """
    found = {}
    for tool in VENDOR_TOOLS:
        staged = (root / "bin" / tool) if root is not None else None
        listed = execute(["ls", "-l", str(staged)]) if staged else Step(
            "ls -l <no staged tree>", 1, "no vendor tree was named")
        steps.append(("vendor tool %s, where a staged tree carries it"
                      % tool, listed))
        on_path = execute(["sh", "-c",
                           "command -v %s || echo NOT-ON-PATH" % tool])
        steps.append(("vendor tool %s, on the search path" % tool, on_path))
        where = None
        if staged is not None and staged.is_file():
            where = str(staged)
        elif on_path.status == 0 and "NOT-ON-PATH" not in on_path.output:
            where = on_path.output.strip().splitlines()[0]
        if where:
            digest = execute(["sha256sum", where])
            steps.append(("vendor tool %s, its digest" % tool, digest))
            found[tool] = {
                "path": where,
                "digest": digest.output.split()[0] if digest.output else "",
            }
        else:
            found[tool] = None
    return found


def vendor_tool_entries(survey, staged):
    """One entry per vendor-tool invocation this run did not perform.

    The `furiosa-smi` subcommands run in the guest as checks of their own
    whenever a tree is staged, so they are named here only when no tree
    was. `furiosa-llm` is named here in every run, because this host
    carries none, and the two commands that establish that are recorded
    above as host steps. Nothing here is simulated and no entry carries
    invented output. Every sentence is drawn from the survey, so no entry
    can state an absence this same document contradicts.
    """
    need = ("A row needs a bound RNGD function, so that /dev/rngd and "
            "/sys/class/rngd_mgmt/rngd!npuNmgmt carry a device the tool "
            "can walk /sys/bus/pci/devices for.")
    entries = []
    if not staged:
        smi = survey.get("furiosa-smi")
        if smi:
            reason = ("no vendor tree was staged for this run, though "
                      "furiosa-smi stands at %s, sha256 %s"
                      % (smi["path"], smi["digest"]))
        else:
            reason = ("furiosa-smi stands neither in a staged vendor tree "
                      "nor on the search path of this host")
        for subcommand in SMI_SUBCOMMANDS:
            entries.append({
                "id": "smi-%s" % subcommand,
                "title": "furiosa-smi %s runs and prints its own header"
                         % subcommand,
                "family": "vendor-tooling",
                "command": "furiosa-smi %s" % subcommand,
                "status": None, "output": "",
                "verdict": "skipped",
                "reason": reason + ". " + need,
            })
    llm = survey.get("furiosa-llm")
    if llm:
        where = ("furiosa-llm stands at %s, sha256 %s, and this run did not "
                 "invoke it" % (llm["path"], llm["digest"]))
    else:
        where = ("furiosa-llm stands neither in the staged vendor tree nor "
                 "on the search path: `ls -l` named no file and `command -v "
                 "furiosa-llm` answered NOT-ON-PATH, both recorded as host "
                 "steps of this run")
    entries.append({
        "id": "llm-serve",
        "title": "furiosa-llm serves furiosa-ai/gpt-oss-120b against our driver",
        "family": "vendor-tooling",
        "command": "furiosa-llm serve furiosa-ai/gpt-oss-120b",
        "status": None, "output": "",
        "verdict": "skipped",
        "reason": (where + ". It also needs four bound RNGD functions for "
                   "its thirty-two element tensor-parallel span and the "
                   "70 GB checkpoint at "
                   "/mnt/build/models/furiosa-ai/gpt-oss-120b. " + need),
    })
    return entries


def resolve(paths, steps):
    """Finds the kernel toolchain the module build needs."""
    release = paths["release"]
    candidates = [
        paths["work"].parent / "furiosa-npu-driver-rngd/toolchain"
        / ("kbuild-%s" % release),
        paths["work"] / "toolchain" / ("kbuild-%s" % release),
    ]
    mirror = next((item for item in candidates if item.is_dir()), None)
    if mirror is None:
        steps.append(("objtree mirror", Step(
            "ls %s" % " ".join(str(item) for item in candidates), None,
            "no private objtree mirror; run the example runner's `toolchain` "
            "step first, because /usr/src/linux-headers-%s/rust is a dangling "
            "symlink in this kernel's headers package" % release)))
        return None
    root = mirror.parent
    paths["mirror"] = mirror
    paths["rustc"] = root / "rustc191/usr/lib/rust-1.91/bin/rustc"
    paths["rustc_libraries"] = [
        root / "rustc191/usr/lib/rust-1.91/lib",
        root / "rustc191/usr/lib/x86_64-linux-gnu",
    ]
    version = execute([str(paths["rustc"]), "--version"], environment={
        "LD_LIBRARY_PATH": ":".join(str(item) for item
                                    in paths["rustc_libraries"])})
    steps.append(("kernel rustc", version))
    if version.status != 0:
        return None
    return mirror


def refuse(message, steps, output):
    """Writes a document that carries a refusal and no verdict at all."""
    document = {
        "refused": message,
        "host_steps": [{"name": name, **step.record()} for name, step in steps],
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=1) + "\n")
    print(json.dumps({"refused": message, "output": str(output)}, indent=1))
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, default=Path(
        "/mnt/build/polytime-npu-work/vmlinuz-7.0.0-30-generic"),
        help="The bzImage the guest boots")
    parser.add_argument("--kernel-release", default="7.0.0-30-generic")
    parser.add_argument("--busybox", type=Path, default=Path("/usr/bin/busybox"))
    parser.add_argument("--work", type=Path, default=Path(
        "/mnt/build/polytime-npu-work/driver-vm-run"))
    parser.add_argument("--output", type=Path, default=None,
                        help="Where the JSON document lands")
    parser.add_argument("--timeout", type=int, default=2400,
                        help="Seconds the guest is given before it is stopped")
    parser.add_argument("--module", type=Path, default=None,
                        help="A prebuilt module to boot instead of building one")
    parser.add_argument("--vendor", type=Path, default=VENDOR_ROOT,
                        help="The staged vendor userspace the guest carries")
    arguments = parser.parse_args()

    work = arguments.work
    work.mkdir(parents=True, exist_ok=True)
    output = arguments.output or (work / "rngd-driver-vm.json")
    paths = {"work": work, "kernel": arguments.kernel,
             "busybox": arguments.busybox, "release": arguments.kernel_release,
             "target": work / "test-target", "timeout": arguments.timeout}
    steps = []
    token = run_token()
    for stale in sorted(work.glob("boot-*.log")):
        stale.unlink()

    if not arguments.kernel.is_file():
        return refuse("%s: no readable kernel image" % arguments.kernel,
                      steps, output)
    steps.append(("guest kernel image", execute(["file", str(arguments.kernel)])))

    module = arguments.module
    if module is None:
        if resolve(paths, steps) is None:
            return refuse("the kernel module toolchain is not prepared", steps,
                          output)
        module = build_driver(paths, steps)
    if module is None or not Path(module).is_file():
        return refuse("the module was not built, so no check can run against "
                      "it; a check run against a stale module is void",
                      steps, output)
    steps.append(("module built for the guest",
                  execute(["modinfo", str(module)])))

    tests = build_tests(paths, steps)
    helper = build_helper(work, steps)
    presentable, settable = probe_presentation(steps)

    vendor = arguments.vendor
    survey = vendor_survey(vendor, steps)
    if survey.get("furiosa-smi") is None:
        vendor = None

    checks = (lifecycle_checks(token) + identity_checks() + node_checks()
              + transfer_checks() + manage_checks() + serve_checks()
              + unit_checks() + vendor_checks(vendor)
              + vendor_row_checks(vendor))
    if not presentable:
        checks += skipped_checks()
    runnable = [check for check in checks if check["phase"] != "skip"]
    if not runnable:
        return refuse("no check is runnable, so this run proves nothing",
                      steps, output)
    for check in checks:
        check["evidence"] = evidence_of(check)
    unclassified = [check["id"] for check in checks
                    if check["evidence"] is None]
    if unclassified:
        return refuse("every check states whether it rests on an observation "
                      "or on the module's own word, and these state neither "
                      "or both: %s" % " ".join(unclassified), steps, output)

    # The phase scripts stand inside `init` in the guest and beside it on
    # this host, where they are artifacts to read rather than files a check
    # could read the token out of.
    phases = {
        "run-main.sh": guest_script(runnable, FIRST_PHASES),
        "run-manage.sh": guest_script(runnable, SECOND_PHASES),
    }
    scripts = {"init": guest_init(phases["run-main.sh"],
                                  phases["run-manage.sh"])}
    bodies = check_bodies(runnable)
    for name, contents in sorted({**scripts, **phases}.items()):
        (work / ("%s.txt" % name)).write_text(contents)
    image, size = initramfs(paths, module, tests, helper, scripts, bodies,
                            steps, vendor, token)

    # Two boots of one image. The first carries the load, the streams, the
    # unload and the unit tests. The second carries the management phase,
    # which needs a kernel with no module loaded and cannot have one from the
    # first boot.
    records = {}
    logs = []
    for tag, phase, owed_phases in [("main", "", FIRST_PHASES),
                                    ("manage", PHASE_TOKEN, SECOND_PHASES)]:
        owed = [check["id"] for check in runnable
                if check["phase"] in owed_phases]
        if not owed:
            continue
        run, log = boot(paths, image, size, steps, tag, phase)
        logs.append(str(log))
        if not completed(run.output, token):
            return refuse("%s: no completion line carries this run's token, "
                          "so the guest did not finish and every record in "
                          "it is partial" % log, steps, output)
        found = parse(run.output, token)
        if not found:
            return refuse("%s: the guest executed no check; an empty run is "
                          "never a pass" % log, steps, output)
        records.update(found)

    if not records:
        return refuse("no guest executed a check; an empty run is never a "
                      "pass", steps, output)

    entries = []
    for check in checks:
        entry = {"id": check["id"], "title": check["title"],
                 "family": check["family"], "evidence": check["evidence"],
                 "command": check["cmd"]}
        if check["phase"] == "skip":
            entry.update({"status": None, "output": "", "verdict": "skipped",
                          "reason": check["reason"]})
            entries.append(entry)
            continue
        if check["id"] not in records:
            entry.update({"status": None, "output": "", "verdict": "skipped",
                          "reason": "the guest recorded no result for this "
                                    "check, so it did not run"})
            entries.append(entry)
            continue
        status, captured = records[check["id"]]
        if check.get("harness") and status == 0:
            counted = executed_cases(captured)
            if counted is None:
                entry.update({
                    "status": status, "output": captured,
                    "verdict": "skipped",
                    "reason": "the harness ran to exit status 0 and executed "
                              "no case, so it establishes nothing; an empty "
                              "run is never a pass"})
                entries.append(entry)
                continue
        if status in KILLED:
            entry.update({"status": status, "output": captured,
                          "verdict": "failed",
                          "reason": "the check was still running after %d "
                                    "seconds inside the guest and was killed"
                                    % check.get("seconds", CHECK_SECONDS)})
            entries.append(entry)
            continue
        held, why = holds(check["expect"], status, captured)
        entry.update({"status": status, "output": captured,
                      "verdict": "passed" if held else "failed"})
        if not held:
            entry["reason"] = why
        entries.append(entry)
    for entry in vendor_tool_entries(survey, vendor is not None):
        entry["evidence"] = "not run"
        entries.append(entry)

    executed = [entry for entry in entries if entry["verdict"] != "skipped"]
    if not executed:
        return refuse("every check was skipped, so this run proves nothing",
                      steps, output)

    document = {
        "kernel": str(arguments.kernel),
        "module": str(module),
        "run_token": token,
        "guest_logs": logs,
        "pci_identity_presentable": presentable,
        "device_models_with_a_settable_identity": settable,
        "host_steps": [{"name": name, **step.record()} for name, step in steps],
        "counts": {
            "checks": len(entries),
            "passed": sum(1 for e in entries if e["verdict"] == "passed"),
            "failed": sum(1 for e in entries if e["verdict"] == "failed"),
            "skipped": sum(1 for e in entries if e["verdict"] == "skipped"),
            "executed": len(executed),
            "observations": sum(1 for e in entries
                                if e["evidence"] == "observation"),
            "self_checks": sum(1 for e in entries
                               if e["evidence"] == "self-check"),
            "passed_observation": sum(
                1 for e in entries if e["verdict"] == "passed"
                and e["evidence"] == "observation"),
            "passed_self_check": sum(
                1 for e in entries if e["verdict"] == "passed"
                and e["evidence"] == "self-check"),
            "failed_observation": sum(
                1 for e in entries if e["verdict"] == "failed"
                and e["evidence"] == "observation"),
            "failed_self_check": sum(
                1 for e in entries if e["verdict"] == "failed"
                and e["evidence"] == "self-check"),
        },
        "evidence_classes": {
            "observation": "An answer the kernel gave because the driver had "
                           "done something the kernel can see: a loader exit "
                           "status, the module list, an errno, a directory a "
                           "registration created, or the bytes a sysfs "
                           "attribute returned to a reader.",
            "self-check": "The module's own word about itself: a line it "
                          "printed into the kernel log, a FUNCTION mark it "
                          "awards itself, or a host-written unit test over "
                          "this tree's own arithmetic.",
            "not run": "The check was skipped, so it rests on nothing.",
        },
        "checks": entries,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=1) + "\n")
    print(json.dumps({"output": str(output), "guest_logs": logs,
                      **document["counts"]}, indent=1))
    return 0 if document["counts"]["failed"] == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
