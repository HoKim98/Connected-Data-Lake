#!/bin/sh
export TMPDIR=/mnt/build/connected-data-lake/target/conductor/tmp
# Run one command in a controller VM over its SSH forward.
# usage: vm.sh ubuntu|windows|macos|windows-arm64|ubuntu-arm64 COMMAND
set -eu
V=/mnt/build/connected-data-lake/target/controller-vm
case "$1" in
    ubuntu) P=22260 K=$V/ubuntu26.04/identity ;;
    windows) P=22261 K=$V/windows11/identity ;;
    macos) P=22262 K=$V/macos15/identity ;;
    windows-arm64) P=22263 K=$V/windows11-arm64/identity ;;
    ubuntu-arm64) P=22264 K=$V/ubuntu26.04-arm64/identity ;;
    *) exit 2 ;;
esac
shift
exec ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=15 -i "$K" -p "$P" controller@127.0.0.1 "$@"
