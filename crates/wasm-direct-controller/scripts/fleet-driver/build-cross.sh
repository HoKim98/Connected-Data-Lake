set -eu
lane=$1
cd "$lane/source"
export PATH=/home/h/.cargo/bin:/usr/bin:/bin
root=/mnt/build/connected-data-lake/target
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
for arch in x86_64 aarch64; do
  case "$arch" in
    x86_64) sdk=windows-sdk; winarch=x64; apple=x86_64-apple-macos10.12; min=10.12 ;;
    aarch64) sdk=windows-sdk-arm64; winarch=arm64; apple=arm64-apple-macos11; min=11.0 ;;
  esac
  upper=$(printf '%s' "$arch" | tr '[:lower:]' '[:upper:]')
  win=$root/$sdk
  inc=$win/sdk/Include/10.0.26100.0
  lib=$win/sdk/Lib/10.0.26100.0
  mac=$root/controller-macos-package/apple-sdk/MacOSX15.5.sdk
  export "CC_${arch}_pc_windows_msvc=/usr/bin/clang-cl-21" "AR_${arch}_pc_windows_msvc=/usr/bin/llvm-lib-21"
  export "CFLAGS_${arch}_pc_windows_msvc=--target=$arch-pc-windows-msvc -imsvc$win/msvc/include -imsvc$inc/ucrt -imsvc$inc/shared -imsvc$inc/um"
  export "CARGO_TARGET_${upper}_PC_WINDOWS_MSVC_LINKER=/usr/bin/lld-link-21"
  export "CARGO_TARGET_${upper}_PC_WINDOWS_MSVC_RUSTFLAGS=-Ctarget-feature=+crt-static -Clink-arg=/STACK:16777216 -Lnative=$win/msvc/lib/$winarch -Lnative=$lib/um/$winarch -Lnative=$lib/ucrt/$winarch"
  export "CC_${arch}_apple_darwin=clang-21" "AR_${arch}_apple_darwin=llvm-ar-21"
  export "CFLAGS_${arch}_apple_darwin=--target=$apple -isysroot $mac" "MACOSX_DEPLOYMENT_TARGET=$min"
  export "CARGO_TARGET_${upper}_APPLE_DARWIN_LINKER=clang-21"
  export "CARGO_TARGET_${upper}_APPLE_DARWIN_RUSTFLAGS=-Clink-arg=--target=$apple -Clink-arg=-isysroot -Clink-arg=$mac -Clink-arg=-fuse-ld=lld"
  for spec in "$arch-apple-darwin" "$arch-pc-windows-msvc" "$arch-unknown-linux-gnu"; do
    case "$spec" in
      *apple*) target=/mnt/build/cdl-controller-target/rebuild; suffix=;;
      x86_64-pc-windows-msvc) target=/mnt/build/cdl-controller-target/rebuild; suffix=.exe;;
      *windows*) target=/mnt/build/cdl-controller-target/rebuild-windows; suffix=.exe;;
      x86_64-unknown-linux-gnu) target=/mnt/build/cdl-controller-target/rebuild; suffix=;;
      *) target=/mnt/build/cdl-controller-target/rebuild-windows; suffix=;;
    esac
    (
      status=0
      cargo build --offline --release --locked -p wasm-direct-controller --features account,desktop,filesystem,http,mount,relay,share,tray,update,vpn,workspace --bin wasm-direct-controller -j3 --target "$spec" -Zbuild-std=std,panic_abort --target-dir "$target" > "$lane/logs/$spec.log" 2>&1 || status=$?
      if test "$status" = 0; then install -m 755 "$target/$spec/release/wasm-direct-controller$suffix" "$lane/binaries/$spec$suffix"; fi
      if test "$status" = 0 && test "$suffix" = .exe; then
        cargo build --offline --release --locked -p wasm-direct-installer --bin wasm-direct-installer -j3 --target "$spec" -Zbuild-std=std,panic_abort --target-dir "$target" > "$lane/logs/installer-$spec.log" 2>&1 || status=$?
        if test "$status" = 0; then install -m 755 "$target/$spec/release/wasm-direct-installer.exe" "$lane/binaries/installer-$spec.exe"; fi
      fi
      printf '%s\n' "$status" > "$lane/logs/$spec.status"
      printf '%s %s\n' "$spec" "$status"
    ) &
  done
  wait
done
