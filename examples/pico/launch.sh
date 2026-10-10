#!/bin/sh
# Runs beside wasm-direct, pico-http.poly and assets and serves the board page
# on port 8080 of the eth0 address, which the guest reads on standard input.
set -eu
demo_dir=$(cd "$(dirname "$0")" && pwd)
address=$(ifconfig eth0 | sed -n 's/.*inet addr:\([0-9.]*\).*/\1/p')
if [ -z "$address" ]; then echo 'Connect eth0 to an IPv4 network first.' >&2; exit 1; fi
echo "Open http://$address:8080/ in the PC browser. Press Ctrl+C to stop."
cd "$demo_dir"
if [ -w /proc/sys/vm/min_free_kbytes ] && [ "$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)" -lt 65536 ]; then
    if [ -w /proc/sys/vm/watermark_boost_factor ]; then
        printf '0\n' > /proc/sys/vm/watermark_boost_factor
    fi
    printf '512\n' > /proc/sys/vm/min_free_kbytes
fi
ulimit -s 256
exec ./wasm-direct --edma-kind io-uring --io-uring-capacity 64 run pico-http.poly --name serve --namespace env --polytime-mode interpret --polytime-interpreter <<EOF
$address:8080
EOF
