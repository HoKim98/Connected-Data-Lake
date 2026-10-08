#!/bin/sh
# Run beside wasm-direct, pico-http.poly and assets, or set PICO_POLYASM_DIR.
set -eu
port="${1:-8080}"
case "$port" in *[!0-9]*|'') echo 'Port must be a number.' >&2; exit 1 ;; esac
if [ "$port" -lt 1024 ] || [ "$port" -gt 65535 ]; then
    echo 'Use a port from 1024 to 65535.' >&2
    exit 1
fi
demo_dir="${PICO_POLYASM_DIR:-$(cd "$(dirname "$0")" && pwd)}"
server="$demo_dir/wasm-direct"
if [ ! -x "$server" ]; then
    echo 'Set PICO_POLYASM_DIR to the directory containing wasm-direct and pico-http.poly.' >&2
    exit 1
fi
address="${PICO_BOARD_ADDRESS:-$(ifconfig eth0 | sed -n 's/.*inet addr:\([0-9.]*\).*/\1/p')}"
if [ -z "$address" ]; then echo 'No board Ethernet address was found.' >&2; exit 1; fi
echo "Open http://$address:$port/ in the PC browser. Press Ctrl+C to stop."
cd "$demo_dir"
printf '%s:%s\n' "$address" "$port" > assets/listen
if [ -w /proc/sys/vm/min_free_kbytes ] && [ "$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)" -lt 65536 ]; then
    if [ -w /proc/sys/vm/watermark_boost_factor ]; then
        printf '0\n' > /proc/sys/vm/watermark_boost_factor
    fi
    printf '512\n' > /proc/sys/vm/min_free_kbytes
fi
ulimit -s 256
exec "$server" --edma-kind io-uring --io-uring-capacity 64 run pico-http.poly --name serve --namespace env --polytime-mode jit --polytime-interpreter
