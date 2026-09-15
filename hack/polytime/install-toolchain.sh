set -ux

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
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

# The three PolyASM tuples are one architecture at three pointer widths, and a
# sysroot is per tuple, so a lane that installed one of them would leave two
# targets with no library to compile against. All three are built in the one
# invocation below and all three are verified before the lane is linked.
POLYASM_TARGETS="${POLYASM_TARGETS:-polyasm-unknown-unknown polyasm32-unknown-unknown polyasm64-unknown-unknown}"

# Both lanes compile for the PolyASM triples themselves, because both backends
# emit `.poly` bytecode and `rustc_interface` now admits either. They differ
# only in which backend builds the target library, so their sysroots are the
# same triples' and cannot share a stage root; the snapshot below is what keeps
# them apart.
LANE_FLAGS_cranelift=''
LANE_FLAGS_llvm='-Zcodegen-backend=llvm'
LANE_SUFFIX_cranelift=''
LANE_SUFFIX_llvm='-llvm'

# An unknown lane name leaves these unset, and `set -u` ends the run rather
# than installing something nobody asked for.
eval "LANE_FLAGS=\"\$LANE_FLAGS_$LANE\""
eval "LANE_SUFFIX=\"\$LANE_SUFFIX_$LANE\""

LANE_ROOT="$BUILD_ROOT/lane-$LANE"
LANE_TOOLCHAIN="$TOOLCHAIN$LANE_SUFFIX"

# Bootstrap appends the environment's rustflags after its own, on purpose, so
# a target-scoped variable is what overrides the backend it pins for a target.
# Scoping it to this lane's targets leaves every other target alone.
for LANE_TARGET in $POLYASM_TARGETS; do
    LANE_ENV="CARGO_TARGET_$(printf '%s' "$LANE_TARGET" | tr 'a-z.-' 'A-Z__')_RUSTFLAGS"
    export "$LANE_ENV=$LANE_FLAGS"
    printf 'lane_rustflags\t%s=%s\n' "$LANE_ENV" "$LANE_FLAGS"
done

# The comma-joined spelling `x.py --target` wants.
BUILD_TARGETS="$HOST"
for LANE_TARGET in $POLYASM_TARGETS; do
    BUILD_TARGETS="$BUILD_TARGETS,$LANE_TARGET"
done

# What bootstrap consults to decide a step is already done. Cargo's own
# fingerprints do not survive a bootstrap run, so removing them proves
# nothing; these stamps are the lever, and each one's presence is reported
# before it goes so that a clear which cleared nothing is visible rather than
# silent.
COMPILER_STAMP="$BUILD_ROOT/stage1-rustc/$HOST/release/.librustc-stamp"
BACKEND_STAMP="$BUILD_ROOT/stage1-codegen/$HOST/release/.librustc_codegen_cranelift-stamp"
HOST_LIB_STAMP="$BUILD_ROOT/stage1-std/$HOST/dist/.libstd-stamp"

printf '=== 0/7 lane ===\n'
printf 'lane\t%s\n' "$LANE"
printf 'lane_targets\t%s\n' "$POLYASM_TARGETS"
printf 'lane_toolchain\t%s\n' "$LANE_TOOLCHAIN"
printf 'lane_stage_root\t%s\n' "$LANE_ROOT"
printf 'build_targets\t%s\n' "$BUILD_TARGETS"

printf '\n=== 1/7 clearing the stage1 build stamps ===\n'
printf 'compiler_stamp_present\t%s\n' "$(timeout 60 ls "$COMPILER_STAMP" 2>/dev/null | wc -l)"
printf 'backend_stamp_present\t%s\n' "$(timeout 60 ls "$BACKEND_STAMP" 2>/dev/null | wc -l)"
printf 'host_lib_stamp_present\t%s\n' "$(timeout 60 ls "$HOST_LIB_STAMP" 2>/dev/null | wc -l)"
LANE_LIB_STAMPS=''
for LANE_TARGET in $POLYASM_TARGETS; do
    LANE_LIB_STAMP="$BUILD_ROOT/stage1-std/$LANE_TARGET/dist/.libstd-stamp"
    printf 'lane_lib_stamp_present\t%s\t%s\n' "$LANE_TARGET" "$(timeout 60 ls "$LANE_LIB_STAMP" 2>/dev/null | wc -l)"
    LANE_LIB_STAMPS="$LANE_LIB_STAMPS $LANE_LIB_STAMP"
done
timeout 300 rm -rf "$BUILD_ROOT/stage1-rustc/$HOST/release/.fingerprint" "$COMPILER_STAMP" "$BACKEND_STAMP" "$HOST_LIB_STAMP" $LANE_LIB_STAMPS
printf 'stamps_cleared\t%s\n' "$?"

printf '\n=== 2/7 building the stage1 compiler ===\n'
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 compiler
COMPILER_EXIT="$?"; printf 'compiler_exit\t%s\n' "$COMPILER_EXIT"; test "$COMPILER_EXIT" -eq 0 || exit "$COMPILER_EXIT"

printf '\n=== 3/7 building the cranelift codegen backend ===\n'
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 rustc_codegen_cranelift
BACKEND_EXIT="$?"; printf 'backend_exit\t%s\n' "$BACKEND_EXIT"; test "$BACKEND_EXIT" -eq 0 || exit "$BACKEND_EXIT"

printf '\n=== 4/7 building the host and PolyASM sysroots ===\n'
# Every target goes in one invocation: every sysroot-building step recreates
# the stage's sysroot before it installs into it, so a second invocation would
# remove what the first one put there.
timeout 9000 python3 "$RUST_ROOT/x.py" build --stage 1 --target "$BUILD_TARGETS" library
SYSROOT_EXIT="$?"; printf 'sysroot_exit\t%s\n' "$SYSROOT_EXIT"; test "$SYSROOT_EXIT" -eq 0 || exit "$SYSROOT_EXIT"

# A failed sysroot build used to fall through to the `rm -rf` below and take
# the previous lane's installed toolchain with it. Nothing past this point runs
# unless every build above reported zero, and the snapshot source is confirmed
# to exist before anything is removed.
test -x "$STAGE_ROOT/bin/rustc"
STAGE_PRESENT="$?"; printf 'stage_rustc_present\t%s\n' "$STAGE_PRESENT"; test "$STAGE_PRESENT" -eq 0 || exit "$STAGE_PRESENT"
for LANE_TARGET in $POLYASM_TARGETS; do
    test -d "$STAGE_ROOT/lib/rustlib/$LANE_TARGET/lib"
    STAGE_LIB_PRESENT="$?"
    printf 'stage_lib_present\t%s\t%s\n' "$LANE_TARGET" "$STAGE_LIB_PRESENT"
    test "$STAGE_LIB_PRESENT" -eq 0 || exit "$STAGE_LIB_PRESENT"
done

printf '\n=== 5/7 snapshotting the stage into the %s lane root ===\n' "$LANE"
# The shared stage root is the one bootstrap recreates, so a lane that wants
# to survive the other lane's next run cannot be linked to it. Bootstrap
# removes and rebuilds those trees rather than writing through them, so a
# hardlink snapshot is a private copy that costs no space.
#
# The path is printed before it is removed. This tree has lost a sysroot to an
# unread path once already.
printf 'lane_root_to_clear\t%s\n' "$LANE_ROOT"
case "$LANE_ROOT" in
    "$BUILD_ROOT"/lane-*) ;;
    *) printf 'lane_root_refused\t%s\n' "$LANE_ROOT"; exit 1 ;;
esac
timeout 900 rm -rf "$LANE_ROOT"
printf 'lane_root_cleared\t%s\n' "$?"
timeout 900 cp -al "$STAGE_ROOT" "$LANE_ROOT"
LANE_COPY_EXIT="$?"; printf 'lane_root_populated\t%s\n' "$LANE_COPY_EXIT"; test "$LANE_COPY_EXIT" -eq 0 || exit "$LANE_COPY_EXIT"

printf '\n=== 6/7 linking and verifying the %s toolchain ===\n' "$LANE_TOOLCHAIN"
timeout 300 rustup toolchain link "$LANE_TOOLCHAIN" "$LANE_ROOT"
printf 'link_exit\t%s\n' "$?"
printf 'installed_rustc\t'
timeout 60 ls -la --time-style=+%m-%d.%H:%M "$LANE_ROOT/bin/rustc"
printf 'host_libs\t%s\n' "$(timeout 60 ls "$LANE_ROOT/lib/rustlib/$HOST/lib" | wc -l)"
printf 'lane_backends\t%s\n' "$(timeout 60 ls "$LANE_ROOT/lib/rustlib/$HOST/codegen-backends" | wc -l)"
printf 'sibling_lanes\t%s\n' "$(timeout 60 ls -d "$BUILD_ROOT"/lane-* 2>/dev/null | wc -l)"
for LANE_TARGET in $POLYASM_TARGETS; do
    printf 'lane_libs\t%s\t%s\n' "$LANE_TARGET" "$(timeout 60 ls "$LANE_ROOT/lib/rustlib/$LANE_TARGET/lib" | wc -l)"
    LANE_CFG="$(timeout 300 "$LANE_ROOT/bin/rustc" --target "$LANE_TARGET" --print cfg)" && VERIFY_EXIT=0 || VERIFY_EXIT=$?
    printf 'lane_cfg\t%s\t%s\n' "$LANE_TARGET" "$(printf '%s\n' "$LANE_CFG" | grep -E '^target_(arch|abi|pointer_width)=' | tr '\n' ' ')"
    printf 'verify_exit\t%s\t%s\n' "$LANE_TARGET" "$VERIFY_EXIT"
    test "$VERIFY_EXIT" -eq 0 || exit "$VERIFY_EXIT"
done

# The LLVM lane reaches the PolyASM lowering through a program, because rustc
# links its own LLVM statically and the frontend links the system one, and two
# of them in one address space abort on the first duplicate option
# registration. `rustc_codegen_llvm` therefore runs this binary, and it has to
# sit in the same sysroot as the rustc that runs it so a lane is one thing that
# can be copied and linked rather than two.
printf '\n=== 7/7 installing the PolyASM LLVM emitter ===\n'
EMITTER_TARGET="$BUILD_ROOT/emitter"
# `tracing` is what carries a refusal's words. Without it every record the
# lowering cannot spell is stubbed with nothing said but its kind, and a
# stubbed record is a `trap` the guest reaches at run time, so a build that
# says "unsupported" two hundred and thirty-seven times names none of the two
# hundred and thirty-seven absent things. The emitter is a program a compiler
# runs and its error stream is where a person is looking.
timeout 3600 env CARGO_TARGET_DIR="$EMITTER_TARGET" RUSTC_BOOTSTRAP=1 cargo build --release --manifest-path "$REPO_ROOT/Cargo.toml" -p polytime-frontend-llvm --bin polyasm-llvm-emit --features std,tracing
EMITTER_EXIT="$?"; printf 'emitter_build_exit\t%s\n' "$EMITTER_EXIT"; test "$EMITTER_EXIT" -eq 0 || exit "$EMITTER_EXIT"
timeout 300 install -m 0755 "$EMITTER_TARGET/release/polyasm-llvm-emit" "$LANE_ROOT/bin/polyasm-llvm-emit"
printf 'emitter_installed\t%s\n' "$?"
printf 'emitter\t'
timeout 60 ls -la --time-style=+%m-%d.%H:%M "$LANE_ROOT/bin/polyasm-llvm-emit"
