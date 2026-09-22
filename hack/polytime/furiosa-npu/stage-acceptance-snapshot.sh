#!/usr/bin/env bash
# Stage a frozen snapshot of the RNGD acceptance inputs under /mnt/build.
#
# The whole-task acceptance run hashes its own sources at the start and fails
# when any of them changes while it runs. Concurrent editing in the working
# tree therefore needs a snapshot that keeps the crate and the entry-point
# scripts fixed for the whole run. Heavy shared trees stay as symlinks so the
# snapshot costs megabytes, and the crate plus the entry-point scripts copy in
# full so the run holds one version of them.
#
# Usage: stage-acceptance-snapshot.sh [destination]
set -e -o pipefail
set -u

SOURCE=/home/h/Library/Connected-Data-Lake
DESTINATION=${1:-/mnt/build/rngd-accept}
TARGET=/mnt/build/connected-data-lake/target

rm -rf "$DESTINATION"
mkdir -p "$DESTINATION"

# Heavy trees the run reads and never edits.
for name in 3rd assets benchmarks charts crates data ebpf envs examples \
    filter_plugins kubecon_jp_2026 models roles samples scenarios services sql; do
    ln -s "$SOURCE/$name" "$DESTINATION/$name"
done

# Workspace files the snapshot holds by value.
for name in bootstrap.toml Cargo.ci.toml Cargo.lock Cargo.toml Containerfile \
    inventory.yaml Justfile LICENSE LICENSE-MIT playbook.yaml README.md \
    rust-toolchain.toml _typos.toml; do
    cp "$SOURCE/$name" "$DESTINATION/$name"
done

# Every contrib crate stays shared except the one under test.
mkdir -p "$DESTINATION/contrib"
for path in "$SOURCE"/contrib/*/; do
    name=$(basename "$path")
    if [ "$name" = polytime-machine-npu ]; then
        cp -r "$path" "$DESTINATION/contrib/$name"
    else
        ln -s "$path" "$DESTINATION/contrib/$name"
    fi
done

# Every hack tree stays shared except the entry-point scripts.
mkdir -p "$DESTINATION/hack/polytime"
for path in "$SOURCE"/hack/*; do
    name=$(basename "$path")
    if [ "$name" = polytime ]; then
        continue
    fi
    ln -s "$path" "$DESTINATION/hack/$name"
done
for path in "$SOURCE"/hack/polytime/*; do
    name=$(basename "$path")
    if [ "$name" = furiosa-npu ]; then
        cp -r "$path" "$DESTINATION/hack/polytime/$name"
    else
        ln -s "$path" "$DESTINATION/hack/polytime/$name"
    fi
done

# Build artifacts belong under /mnt/build.
ln -s "$TARGET" "$DESTINATION/target"

printf 'snapshot\t%s\n' "$DESTINATION"
du -sh "$DESTINATION" 2>/dev/null | tail -1
