#!/usr/bin/env bash
set -Eeuo pipefail

: "${KDIR:?Set KDIR to the 7.0.0-30-generic kernel build tree}"
: "${RUSTC:?Set RUSTC to the kernel-compatible Rust 1.91 compiler}"

profile_dir=$(cd "$(dirname "$0")" && pwd)
(cd "$profile_dir" && sha256sum -c profile-source-sha256.txt && sha256sum -c build-metadata-sha256.txt)
make -C "$KDIR" M="$profile_dir/module" RUSTC="$RUSTC" modules
sha256sum "$profile_dir/module/furiosa_rngd.ko"
