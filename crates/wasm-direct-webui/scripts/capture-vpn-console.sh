#!/usr/bin/env bash
set -euo pipefail
driver=${1:?Pass the prepared KVM capture driver}
out=${2:?Pass a new capture directory inside the checkout}
mode=${3:?Pass production or staging}
device=${4:-desktop-h-preview}
root=$(git rev-parse --show-toplevel)
out=$(realpath -m "$out")
[[ $out == "$root/"* ]]
[[ $mode == production || $mode == staging ]]
mkdir -- "$out"
export VPN_CAPTURE_OUTPUT="$out"
export VPN_CAPTURE_MODE="$mode"
# Use the existing KVM lifecycle, including the browser and task cleanup.
# Enable the canary route through CDP before the topology navigation.
awk '
  /^d=\/tmp\/conductor-/ { print "d=${VPN_CAPTURE_OUTPUT:?}"; next }
  /^request Page.navigate/ {
    print "request Network.enable '\''{}'\'' >/dev/null"
    print "request Network.setCacheDisabled '\''{\"cacheDisabled\":true}'\'' >/dev/null"
    print "if [[ $VPN_CAPTURE_MODE == staging ]]; then"
    print "  request Network.setExtraHTTPHeaders '\''{\"headers\":{\"X-Data-Pond-Staging\":\"rebuild\"}}'\'' >/dev/null"
    print "fi"
    print
    print "assets=$(evaluate \047fetch(\"/assets/presentation.js\").then(r=>r.text()).then(s=>s.includes(\"vpnLinkLabels\"))\047 || true)"
    print "[[ $VPN_CAPTURE_MODE == staging && $assets == true || $VPN_CAPTURE_MODE == production && $assets == false ]]"
    next
  }
  { print }
' "$driver" >"$out/driver.sh"
bash -n "$out/driver.sh"
bash "$out/driver.sh" "$device" "$mode"
