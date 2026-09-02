set -ux

REPO_ROOT="${REPO_ROOT:-/home/h/Library/Connected-Data-Lake}"
RUST_ROOT="$REPO_ROOT/3rd/contrib/rust"
# Bootstrap writes its artefacts under the repository root, not under the
# vendored compiler tree; the toolchain has to be linked to where they land.
BUILD_ROOT="$REPO_ROOT/build/x86_64-unknown-linux-gnu"
STAGE_ROOT="$BUILD_ROOT/stage1"
HOST='x86_64-unknown-linux-gnu'
TOOLCHAIN="${POLYASM_TOOLCHAIN:-polyasm-stage1}"

# Which lowering lane this run installs a sysroot for. The two lanes compile
# the target library with different codegen backends, so they cannot share one
# stage sysroot; each is snapshotted to a stage root of its own below.
LANE="${POLYASM_LANE:-cranelift}"

# Both lanes compile for the PolyASM triple itself, because both backends emit
# `.poly` bytecode and `rustc_interface` now admits either. They differ only in
# which backend builds the target library, so their sysroots are the same
# triple's and cannot share a stage root; the snapshot below is what keeps them
# apart.
LANE_TARGET_cranelift="${POLYASM_TARGET:-polyasm-unknown-unknown}"
LANE_TARGET_llvm="${POLYASM_LLVM_TARGET:-polyasm-unknown-unknown}"
LANE_FLAGS_cranelift=''
LANE_FLAGS_llvm='-Zcodegen-backend=llvm'
LANE_SUFFIX_cranelift=''
LANE_SUFFIX_llvm='-llvm'

# An unknown lane name leaves these unset, and `set -u` ends the run rather
# than installing something nobody asked for.
eval "LANE_TARGET=\"\$LANE_TARGET_$LANE\""
eval "LANE_FLAGS=\"\$LANE_FLAGS_$LANE\""
eval "LANE_SUFFIX=\"\$LANE_SUFFIX_$LANE\""

LANE_ROOT="$BUILD_ROOT/lane-$LANE"
LANE_TOOLCHAIN="$TOOLCHAIN$LANE_SUFFIX"

# Bootstrap appends the environment's rustflags after its own, on purpose, so
# a target-scoped variable is what overrides the backend it pins for a target.
# Scoping it to this lane's target leaves every other target alone.
LANE_ENV="CARGO_TARGET_$(printf '%s' "$LANE_TARGET" | tr 'a-z.-' 'A-Z__')_RUSTFLAGS"
export "$LANE_ENV=$LANE_FLAGS"

# What bootstrap consults to decide a step is already done. Cargo's own
# fingerprints do not survive a bootstrap run, so removing them proves
# nothing; these stamps are the lever, and each one's presence is reported
# before it goes so that a clear which cleared nothing is visible rather than
# silent.
COMPILER_STAMP="$BUILD_ROOT/stage1-rustc/$HOST/release/.librustc-stamp"
BACKEND_STAMP="$BUILD_ROOT/stage1-codegen/$HOST/release/.librustc_codegen_cranelift-stamp"
HOST_LIB_STAMP="$BUILD_ROOT/stage1-std/$HOST/dist/.libstd-stamp"
LANE_LIB_STAMP="$BUILD_ROOT/stage1-std/$LANE_TARGET/dist/.libstd-stamp"

printf '=== 0/6 lane ===\n'
printf 'lane\t%s\n' "$LANE"
printf 'lane_target\t%s\n' "$LANE_TARGET"
printf 'lane_toolchain\t%s\n' "$LANE_TOOLCHAIN"
printf 'lane_stage_root\t%s\n' "$LANE_ROOT"
printf 'lane_rustflags\t%s=%s\n' "$LANE_ENV" "$LANE_FLAGS"

printf '\n=== 1/6 clearing the stage1 build stamps ===\n'
printf 'compiler_stamp_present\t%s\n' "$(timeout 60 ls "$COMPILER_STAMP" 2>/dev/null | wc -l)"
printf 'backend_stamp_present\t%s\n' "$(timeout 60 ls "$BACKEND_STAMP" 2>/dev/null | wc -l)"
printf 'host_lib_stamp_present\t%s\n' "$(timeout 60 ls "$HOST_LIB_STAMP" 2>/dev/null | wc -l)"
printf 'lane_lib_stamp_present\t%s\n' "$(timeout 60 ls "$LANE_LIB_STAMP" 2>/dev/null | wc -l)"
timeout 300 rm -rf "$BUILD_ROOT/stage1-rustc/$HOST/release/.fingerprint" "$COMPILER_STAMP" "$BACKEND_STAMP" "$HOST_LIB_STAMP" "$LANE_LIB_STAMP"
printf 'stamps_cleared\t%s\n' "$?"

printf '\n=== 2/6 building the stage1 compiler ===\n'
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 compiler
COMPILER_EXIT="$?"; printf 'compiler_exit\t%s\n' "$COMPILER_EXIT"; test "$COMPILER_EXIT" -eq 0 || exit "$COMPILER_EXIT"

printf '\n=== 3/6 building the cranelift codegen backend ===\n'
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 rustc_codegen_cranelift
BACKEND_EXIT="$?"; printf 'backend_exit\t%s\n' "$BACKEND_EXIT"; test "$BACKEND_EXIT" -eq 0 || exit "$BACKEND_EXIT"

printf '\n=== 4/6 building the host and %s sysroots ===\n' "$LANE_TARGET"
# Both targets go in one invocation: every sysroot-building step recreates the
# stage's sysroot before it installs into it, so a second invocation would
# remove what the first one put there.
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 --target "$HOST,$LANE_TARGET" library
printf 'sysroot_exit\t%s\n' "$?"

printf '\n=== 5/6 snapshotting the stage into the %s lane root ===\n' "$LANE"
# The shared stage root is the one bootstrap recreates, so a lane that wants
# to survive the other lane's next run cannot be linked to it. Bootstrap
# removes and rebuilds those trees rather than writing through them, so a
# hardlink snapshot is a private copy that costs no space.
timeout 900 rm -rf "$LANE_ROOT"
printf 'lane_root_cleared\t%s\n' "$?"
timeout 900 cp -al "$STAGE_ROOT" "$LANE_ROOT"
printf 'lane_root_populated\t%s\n' "$?"

printf '\n=== 6/7 linking and verifying the %s toolchain ===\n' "$LANE_TOOLCHAIN"
timeout 300 rustup toolchain link "$LANE_TOOLCHAIN" "$LANE_ROOT"
printf 'link_exit\t%s\n' "$?"
printf 'installed_rustc\t'
timeout 60 ls -la --time-style=+%m-%d.%H:%M "$LANE_ROOT/bin/rustc"
printf 'host_libs\t%s\n' "$(timeout 60 ls "$LANE_ROOT/lib/rustlib/$HOST/lib" | wc -l)"
printf 'lane_libs\t%s\n' "$(timeout 60 ls "$LANE_ROOT/lib/rustlib/$LANE_TARGET/lib" | wc -l)"
printf 'lane_backends\t%s\n' "$(timeout 60 ls "$LANE_ROOT/lib/rustlib/$HOST/codegen-backends" | wc -l)"
printf 'sibling_lanes\t%s\n' "$(timeout 60 ls -d "$BUILD_ROOT"/lane-* 2>/dev/null | wc -l)"
timeout 300 "$LANE_ROOT/bin/rustc" --target "$LANE_TARGET" --print cfg | grep -E '^target_(arch|abi)='
printf 'verify_exit\t%s\n' "$?"
# The LLVM lane reaches the PolyASM lowering through a program, because rustc
# links its own LLVM statically and the frontend links the system one, and two
# of them in one address space abort on the first duplicate
# system's, and two of them in one address space abort on the first duplicate
# option registration. `rustc_codegen_llvm` therefore runs this binary, and it
# has to sit in the same sysroot as the rustc that runs it so a lane is one
# thing that can be copied and linked rather than two.
printf '\n=== 7/7 installing the PolyASM LLVM emitter ===\n'
EMITTER_TARGET="$BUILD_ROOT/emitter"
timeout 3600 env CARGO_TARGET_DIR="$EMITTER_TARGET" RUSTC_BOOTSTRAP=1 cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" -p polytime-frontend-llvm --bin polyasm-llvm-emit --features std
printf 'emitter_build_exit\t%s\n' "$?"
timeout 300 install -m 0755 "$EMITTER_TARGET/release/polyasm-llvm-emit" "$LANE_ROOT/bin/polyasm-llvm-emit"
printf 'emitter_installed\t%s\n' "$?"
printf 'emitter\t'
timeout 60 ls -la --time-style=+%m-%d.%H:%M "$LANE_ROOT/bin/polyasm-llvm-emit"
