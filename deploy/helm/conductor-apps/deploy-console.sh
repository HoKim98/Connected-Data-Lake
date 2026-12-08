#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
  echo "Usage: $0 PUBLIC_ROOT PUBLISHED_IMAGE_AT_DIGEST RELEASE_VALUES" >&2
  echo "Set CONSOLE_ORIGIN and CONSOLE_WORKSPACE_URL to the production console and authenticated controller workspace API." >&2
  echo "Set CONSOLE_PRODUCTION_DEBUG_URL and CONSOLE_CANDIDATE_DEBUG_URL to separate signed-in Chrome profiles." >&2
  echo "Optional CONSOLE_WORKSPACE_CURL_CONFIG supplies curl credentials for the workspace API." >&2
  exit 2
fi
: "${CONSOLE_ORIGIN:?Set the production console origin}"
: "${CONSOLE_WORKSPACE_URL:?Set the authenticated controller workspace API URL}"
: "${CONSOLE_PRODUCTION_DEBUG_URL:?Set the production measurement browser debugger}"
: "${CONSOLE_CANDIDATE_DEBUG_URL:?Set the candidate measurement browser debugger}"
if [ "$CONSOLE_PRODUCTION_DEBUG_URL" = "$CONSOLE_CANDIDATE_DEBUG_URL" ]; then
  echo "Use separate browser profiles for production and candidate measurement" >&2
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
preflight="conductor-console-check-${work##*.}"
preflight=$(printf '%s' "$preflight" | tr '[:upper:]' '[:lower:]')
probe_started=false
cleanup() {
  status=$?
  if [ "$probe_started" = true ]; then
    helm uninstall "$preflight" --namespace vine --ignore-not-found --wait --timeout 2m || status=1
  fi
  rm -rf -- "$work"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

release_revision() {
  helm status conductor-apps --namespace hoya -o json > "$work/release.json" &&
    jq -er 'select(.info.status == "deployed") | .version' "$work/release.json"
}

workspace_sample() {
  set -- --fail --silent --show-error --max-time 30
  if [ -n "${CONSOLE_WORKSPACE_CURL_CONFIG:-}" ]; then
    set -- "$@" --config "$CONSOLE_WORKSPACE_CURL_CONFIG"
  fi
  curl "$@" --url "$CONSOLE_WORKSPACE_URL"
}

measure() {
  phase=$1
  browser=$2
  shift 2
  workspace_sample > "$work/workspace.json" &&
    node "$chart/read-console-topology.mjs" "$browser" "$CONSOLE_ORIGIN" "$@" > "$work/graph.json" &&
    node "$chart/check-console-topology.mjs" observe "$work/workspace.json" "$work/graph.json" > "$work/$phase.json" &&
    cat "$work/$phase.json"
}

compare() {
  node "$chart/check-console-topology.mjs" compare "$work/$1.json" "$work/$2.json"
}

production_model() {
  curl --fail --silent --show-error --max-time 30 --header 'Cache-Control: no-cache' \
    "${CONSOLE_ORIGIN%/}/assets/presentation.js" > "$work/$1.mjs"
}

node --experimental-vm-modules "$chart/check-console-imports.mjs" "$public/assets"
(
  cd "$public"
  find . -type f -print0 > "$work/assets"
  sort -z "$work/assets" > "$work/assets.sorted"
  xargs -0 -r sha256sum < "$work/assets.sorted" > "$work/assets.sha256"
)

set -- -f "$values" --set-string "consolePublicImage=$image" \
  --set-file "consolePublicChecksums=$work/assets.sha256"
before=$(release_revision)
production_model baseline
measure baseline "$CONSOLE_PRODUCTION_DEBUG_URL"

probe_started=true
helm upgrade --install "$preflight" "$chart" --namespace vine --wait --timeout 5m \
  "$@" --set consolePreflight=true
kubectl get --raw "/api/v1/namespaces/vine/pods/$preflight:9000/proxy/assets/presentation.js" > "$work/candidate.mjs"
cmp "$public/assets/presentation.js" "$work/candidate.mjs"
measure candidate "$CONSOLE_CANDIDATE_DEBUG_URL" "$preflight"
compare baseline candidate

if [ "$(release_revision)" != "$before" ]; then
  echo "conductor-apps changed during candidate verification" >&2
  exit 1
fi
helm upgrade conductor-apps "$chart" --namespace hoya --reset-values --atomic \
  --timeout 5m "$@" --set consolePreflight=false
deployed=$((before + 1))
if production_model production &&
   cmp "$work/candidate.mjs" "$work/production.mjs" &&
   measure production "$CONSOLE_PRODUCTION_DEBUG_URL" &&
   compare baseline production &&
   compare candidate production; then
  exit 0
fi

if [ "$(release_revision)" != "$deployed" ]; then
  echo "conductor-apps changed after this upgrade. Refusing to roll back another upgrade." >&2
  exit 1
fi
helm rollback conductor-apps "$before" --namespace hoya --wait --timeout 5m
exit 1
