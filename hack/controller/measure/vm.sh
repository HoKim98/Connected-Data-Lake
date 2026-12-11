#!/bin/sh
# Run one command in a controller VM over its SSH forward.
# usage: CDL_VM_ROOT=DIR CDL_VM_USER=NAME vm.sh VM-FOLDER COMMAND
# The caller reads the root, the account and the folder (the identity column
# of fleet.tsv) from MEMORY through site.sh; no VM, port, account or path is
# written here (master 2026-12-11T06:49:50Z). The folder holds the key and
# the qemu.pid of the running VM, whose command line names its SSH forward.
set -eu
V=${CDL_VM_ROOT:?}
U=${CDL_VM_USER:?}
case "$1" in ''|*/*|.*) exit 2 ;; esac
D=$V/$1
[ -z "${CDL_VM_TMP:-}" ] || export TMPDIR="$CDL_VM_TMP"
K=$D/identity
P=$(tr '\0' '\n' < "/proc/$(cat "$D/qemu.pid")/cmdline" |
    sed -n 's/.*hostfwd=tcp:127\.0\.0\.1:\([0-9][0-9]*\)-:22.*/\1/p' | head -n 1)
[ -n "$P" ] && [ -r "$K" ] || exit 2
shift
exec ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=15 -i "$K" -p "$P" "$U@127.0.0.1" "$@"
