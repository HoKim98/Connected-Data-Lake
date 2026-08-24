#!/usr/bin/env bash
# Replace fixed sleeps with readiness/termination checks; timed Warp work is untouched.
set -euo pipefail

if [ "$#" -ne 1 ] || [ "$1" != 3 ]; then
    exec /usr/bin/sleep "$@"
fi
: "${POLYASM_PAPER_STATE:?}"
COUNTER_FILE="${POLYASM_PAPER_STATE}/sleep-counter"
if [ -e "${COUNTER_FILE}" ]; then
    IFS= read -r CALL <"${COUNTER_FILE}"
else
    CALL=0
fi
if ! [[ "${CALL}" =~ ^(0|[1-9][0-9]*)$ ]]; then
    echo 'Error: invalid S3 paper sleep counter.' >&2
    exit 1
fi
CALL=$((CALL + 1))
printf '%s\n' "${CALL}" >"${COUNTER_FILE}"
PHASE=$((CALL % 3))
if [ "${PHASE}" -eq 0 ]; then
    exit 0
fi

INTERFACE="$(ip route show | awk '/^default / {print $5; exit}')"
if ! [[ "${INTERFACE}" =~ ^[A-Za-z0-9_.:-]+$ ]]; then
    echo 'Error: S3 paper shard has no benchmark interface.' >&2
    exit 1
fi
ADDRESS="$(ip -o -4 addr show dev "${INTERFACE}" | awk '{print $4; exit}' | sed 's,/.*,,')"
if ! [[ "${ADDRESS}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    echo 'Error: S3 paper shard has no benchmark address.' >&2
    exit 1
fi
function port_open() {
    (: </dev/tcp/"${ADDRESS}"/9000) >/dev/null 2>&1
}
DEADLINE=$((SECONDS + 60))
if [ "${PHASE}" -eq 2 ]; then
    until port_open; do
        if [ "${SECONDS}" -ge "${DEADLINE}" ]; then
            echo 'Error: S3 paper object store did not become ready.' >&2
            exit 1
        fi
        /usr/bin/sleep 0.05
    done
else
    while port_open; do
        if [ "${SECONDS}" -ge "${DEADLINE}" ]; then
            echo 'Error: S3 paper object store did not terminate.' >&2
            exit 1
        fi
        /usr/bin/sleep 0.05
    done
fi
