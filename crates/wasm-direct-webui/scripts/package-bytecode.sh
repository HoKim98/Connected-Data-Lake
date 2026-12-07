#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 2 ]]; then
  printf 'Usage: %s BYTECODE BUILD_CONTEXT\n' "$0" >&2
  exit 2
fi
root=$(git rev-parse --show-toplevel)
install -m 0644 -D -- "$1" "$2/modules/wasm_direct_webui.poly"
install -m 0644 -- "$root/deploy/Containerfile.console-bytecode" "$2/Containerfile"
