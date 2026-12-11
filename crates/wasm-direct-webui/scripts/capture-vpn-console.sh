#!/usr/bin/env bash
set -euo pipefail
driver=${1:?Pass the prepared KVM capture driver}
out=${2:?Pass a new capture directory inside the checkout}
mode=${3:?Pass production or staging}
root=$(git rev-parse --show-toplevel)
# The physical device of the fleet comes from MEMORY (site.sh).
. "$root/hack/controller/measure/site.sh"
trap cdl_site_close EXIT
device=${4:-$(cdl_fleet_where kind physical)}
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
    print "expected=false; [[ $VPN_CAPTURE_MODE != staging ]] || expected=true"
    print "for attempt in {1..10}; do"
    print "  assets=$(evaluate \047fetch(\"/assets/presentation.js\").then(r=>r.ok && r.text()).then(s=>typeof s===\"string\" ? s.includes(\"vpnLinkLabels\") : null)\047 || true)"
    print "  [[ $assets != \"$expected\" ]] || break"
    print "  sleep 1"
    print "done"
    print "[[ $assets == \"$expected\" ]]"
    next
  }
  /^ *request Page.captureScreenshot/ {
    print " evaluate \047Array.from(document.querySelectorAll(\"svg.topology path.graph-link.vpn\"),p=>({state:p.classList[2],stroke:getComputedStyle(p).stroke}))\047 > \"$out/$size-vpn-links.json\""
  }
  { print }
' "$driver" >"$out/driver.sh"
bash -n "$out/driver.sh"
bash "$out/driver.sh" "$device" "$mode"
