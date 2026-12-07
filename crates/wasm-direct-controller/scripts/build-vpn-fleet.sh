#!/usr/bin/env bash
set -euo pipefail

# Reuse the fleet gate's prepared SDKs and cargo caches. Build in an isolated
# copy of the prepared source, with the requested tree changes overlaid.
base=${1:?Pass the prepared tree revision}
revision=${2:?Pass the controller revision}
seed=${3:?Pass the prepared fleet build directory on the build host}
host=datax-u2-1-b
[[ $seed =~ ^/mnt/build/connected-data-lake/target/conductor/[[:alnum:]._-]+$ ]]
controller=crates/wasm-direct-controller
git diff --quiet "$base" "$revision" -- Cargo.toml Cargo.lock
git archive --prefix=source/ "$revision" -- "$controller/src" "$controller/Cargo.toml" contrib/wasm-direct-x11/src/desktop.rs |
  ssh -o BatchMode=yes "$host" "set -eu
    work=\$(mktemp -d /mnt/build/connected-data-lake/target/conductor/vpn-fleet.XXXXXX)
    printf '%s\\n' \"\$work\"
    cp -a --reflink=auto '$seed/source' \"\$work/source\"
    mkdir \"\$work/logs\" \"\$work/binaries\"
    find \"\$work/source/$controller/src\" -depth -delete
    tar -xf - -C \"\$work\"
    find \"\$work/source/$controller/src\" -type f -exec touch -- {} +
    touch -- \"\$work/source/$controller/Cargo.toml\"
    sh '$seed/build-cross.sh' \"\$work\"
    for arch in x86_64 aarch64; do
      for target in apple-darwin unknown-linux-gnu pc-windows-msvc.exe; do
        test -s \"\$work/binaries/\$arch-\$target\"
        spec=\$arch-\${target%.exe}
        if ! grep -Fq 'Compiling wasm-direct-controller ' \"\$work/logs/\$spec.log\"; then
          printf '%s\\n' \"Expected a fresh controller compile for \$spec\" >&2
          tail -n 10 \"\$work/logs/\$spec.log\" >&2
          exit 1
        fi
      done
      test -s \"\$work/binaries/installer-\$arch-pc-windows-msvc.exe\"
    done
    sha256sum \"\$work\"/binaries/*"
