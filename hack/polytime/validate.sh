#!/bin/sh

# One ordered facade for every active PolyASM and Polytime contract. Compiler
# evidence is the admission boundary for every later target, so it must pass
# before target integrations or the standalone Wasmtime boundary are tried.

set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

"$SCRIPT_DIR/validate-auto-traits.sh"
"$SCRIPT_DIR/validate-targets.sh"
"$SCRIPT_DIR/validate-wasm-direct.sh"
