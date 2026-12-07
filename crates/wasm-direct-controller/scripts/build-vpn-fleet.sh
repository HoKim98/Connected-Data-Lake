#!/usr/bin/env bash
set -euo pipefail

# Reuse the fleet gate's prepared SDKs and cargo caches. Build in an isolated
# copy of the prepared source, with the requested tree changes overlaid.
base=${1:?Pass the prepared tree revision}
revision=${2:?Pass the controller revision}
seed=${3:?Pass the prepared fleet build directory on the build host}
host=datax-u2-1-b
[[ $seed =~ ^/mnt/build/connected-data-lake/target/conductor/[[:alnum:]._-]+$ ]]
mapfile -d '' -t changed < <(
  git diff --name-only -z "$base" "$revision" -- crates/wasm-direct-controller/src/
)
(( ${#changed[@]} > 0 ))
git archive --prefix=source/ "$revision" -- "${changed[@]}" |
  ssh -o BatchMode=yes "$host" "set -eu
    work=\$(mktemp -d /mnt/build/connected-data-lake/target/conductor/vpn-fleet.XXXXXX)
    printf '%s\\n' \"\$work\"
    cp -a --reflink=auto '$seed/source' \"\$work/source\"
    mkdir \"\$work/logs\" \"\$work/binaries\"
    tar -xf - -C \"\$work\"
    sh '$seed/build-cross.sh' \"\$work\"
    for arch in x86_64 aarch64; do
      for target in apple-darwin unknown-linux-gnu pc-windows-msvc.exe; do
        test -s \"\$work/binaries/\$arch-\$target\"
      done
      test -s \"\$work/binaries/installer-\$arch-pc-windows-msvc.exe\"
    done
    sha256sum \"\$work\"/binaries/*"
