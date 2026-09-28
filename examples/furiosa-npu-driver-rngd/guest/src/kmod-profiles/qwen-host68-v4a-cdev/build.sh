#!/usr/bin/env bash
set -Eeuo pipefail
: "${KDIR:?Set KDIR to the Linux 6.8.0-136-generic build tree}"
profile_dir=$(cd "$(dirname "$0")" && pwd)
(cd "$profile_dir" && sha256sum -c profile-source-sha256.txt)
make -C "$KDIR" M="$profile_dir/module" RUSTC="$profile_dir/rustc175-compat.sh" modules
sha256sum "$profile_dir/module/furiosa_rngd.ko"
