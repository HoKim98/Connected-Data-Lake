#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
  echo "Usage: $0 PUBLIC_ROOT PUBLISHED_IMAGE_AT_DIGEST RELEASE_VALUES" >&2
  exit 2
fi
chart=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
public=$(CDPATH= cd -- "$1" && pwd)
image=$2
values=$3
case "$image" in
  *@sha256:*) ;;
  *) echo "The published public image must be pinned by digest" >&2; exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
node --experimental-vm-modules "$chart/check-console-imports.mjs" "$public/assets"
(
  cd "$public"
  find . -type f -print0 > "$work/assets"
  sort -z "$work/assets" > "$work/assets.sorted"
  xargs -0 -r sha256sum < "$work/assets.sorted" > "$work/assets.sha256"
)

helm template conductor-apps "$chart" --namespace hoya -f "$values" \
  --set-string "consolePublicImage=$image" \
  --set-file "consolePublicChecksums=$work/assets.sha256" > "$work/candidate.yaml"
helm upgrade conductor-apps "$chart" --namespace hoya --reset-values --atomic \
  --timeout 5m -f "$values" --set-string "consolePublicImage=$image" \
  --set-file "consolePublicChecksums=$work/assets.sha256"
