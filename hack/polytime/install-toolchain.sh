set -ux

REPO_ROOT="${REPO_ROOT:-/home/h/Library/Connected-Data-Lake}"
RUST_ROOT="$REPO_ROOT/3rd/contrib/rust"
# Bootstrap writes its artefacts under the repository root, not under the
# vendored compiler tree; the toolchain has to be linked to where they land.
BUILD_ROOT="$REPO_ROOT/build/x86_64-unknown-linux-gnu"
STAGE_ROOT="$BUILD_ROOT/stage1"
TOOLCHAIN="${POLYASM_TOOLCHAIN:-polyasm-stage1}"
TARGET="${POLYASM_TARGET:-polyasm-unknown-unknown}"

printf '=== 1/5 clearing the stage1 compiler fingerprint ===\n'
timeout 300 rm -rf "$BUILD_ROOT/stage1-rustc/x86_64-unknown-linux-gnu/release/.fingerprint"
printf 'fingerprint_cleared\t%s\n' "$?"

printf '\n=== 2/5 building the stage1 compiler ===\n'
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 compiler
printf 'compiler_exit\t%s\n' "$?"

printf '\n=== 3/5 building the cranelift codegen backend ===\n'
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 rustc_codegen_cranelift
printf 'backend_exit\t%s\n' "$?"

printf '\n=== 4/5 building the host and %s sysroots ===\n' "$TARGET"
# Both targets go in one invocation: every sysroot-building step recreates the
# stage's sysroot before it installs into it, so a second invocation would
# remove what the first one put there.
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 --target "x86_64-unknown-linux-gnu,$TARGET" library
printf 'sysroot_exit\t%s\n' "$?"

printf '\n=== 5/5 linking and verifying the %s toolchain ===\n' "$TOOLCHAIN"
timeout 300 rustup toolchain link "$TOOLCHAIN" "$STAGE_ROOT"
printf 'link_exit\t%s\n' "$?"
printf 'installed_rustc\t'
timeout 60 ls -la --time-style=+%m-%d.%H:%M "$STAGE_ROOT/bin/rustc"
printf 'host_libs\t%s\n' "$(timeout 60 ls "$STAGE_ROOT/lib/rustlib/x86_64-unknown-linux-gnu/lib" | wc -l)"
printf 'sysroot_libs\t%s\n' "$(timeout 60 ls "$STAGE_ROOT/lib/rustlib/$TARGET/lib" | wc -l)"
timeout 300 "$STAGE_ROOT/bin/rustc" --target "$TARGET" --print cfg | grep -E '^target_(arch|abi)='
printf 'verify_exit\t%s\n' "$?"
