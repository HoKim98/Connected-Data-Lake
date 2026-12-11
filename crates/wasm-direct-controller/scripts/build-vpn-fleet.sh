#!/usr/bin/env bash
set -euo pipefail

# Reuse the fleet gate's prepared SDKs and cargo caches. Build in an isolated
# copy of the prepared source, with the requested tree changes overlaid.
base=${1:?Pass the prepared tree revision}
revision=${2:?Pass the controller revision}
seed=${3:?Pass the prepared fleet build directory on the build host}
scope=${4:-fleet}
case "$scope" in fleet|measure) ;; *) exit 2 ;; esac
# The builder and its paths come from MEMORY (site.sh).
. "$(git rev-parse --show-toplevel)/hack/controller/measure/site.sh"
trap cdl_site_close EXIT
host=${CDL_BUILDER:?}
[[ $seed =~ ^${CDL_BUILD_ROOT:?}/conductor/[[:alnum:]._-]+$ ]]
controller=crates/wasm-direct-controller
# The Windows installers deploy the package of each update, so their source
# comes from the revision as the controller does (0753f53d4 and 629 reached
# no published installer while the seed held their source).
installer=crates/wasm-direct-installer
darwin_fuse=crates/wasm-direct-fs-driver/src/fuse/darwin.rs
git diff --quiet "$base" "$revision" -- Cargo.toml Cargo.lock
# The macOS mount worker and its FUSE readiness API must come from one revision.
git archive --prefix=source/ "$revision" -- "$controller/src" "$controller/Cargo.toml" "$installer/src" "$darwin_fuse" contrib/wasm-direct-x11/src/desktop.rs contrib/staging/wasm-direct-dns/src deploy/controller/linux |
  ssh -o BatchMode=yes "$host" "set -eu
    export CDL_BUILD_ROOT='$CDL_BUILD_ROOT' CDL_CONTROLLER_TARGET='${CDL_CONTROLLER_TARGET:?}'
    work=\$(mktemp -d \"\$CDL_BUILD_ROOT/conductor/vpn-fleet.XXXXXX\")
    printf '%s\\n' \"\$work\"
    cp -a --reflink=auto '$seed/source' \"\$work/source\"
    mkdir \"\$work/logs\" \"\$work/binaries\"
    find \"\$work/source/$controller/src\" \"\$work/source/$installer/src\" -depth -delete
    tar -xf - -C \"\$work\"
    find \"\$work/source/$controller/src\" \"\$work/source/$installer/src\" -type f -exec touch -- {} +
    touch -- \"\$work/source/$controller/Cargo.toml\" \"\$work/source/$darwin_fuse\"
    if test '$scope' = measure; then
      sed -e 's/for arch in x86_64 aarch64/for arch in x86_64/' \
        -e 's/^  for spec in [^ ]*-apple-darwin[^ ]* /  for spec in /' \
        '$seed/build-cross.sh' > \"\$work/build-measure.sh\"
      sh \"\$work/build-measure.sh\" \"\$work\"
    else
      sh '$seed/build-cross.sh' \"\$work\"
    fi
    for arch in x86_64 aarch64; do
      if test '$scope' = measure && test \"\$arch\" != x86_64; then continue; fi
      for target in apple-darwin unknown-linux-gnu pc-windows-msvc.exe; do
        if test '$scope' = measure && test \"\$target\" = apple-darwin; then continue; fi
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
