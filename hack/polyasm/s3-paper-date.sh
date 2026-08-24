#!/usr/bin/env bash
# Give every synchronized shard the same real UTC epoch directory.
set -euo pipefail

if [ "$#" -ne 2 ] || [ "$1" != --utc ] || [ "$2" != --rfc-3339=seconds ]; then
    exec /usr/bin/date "$@"
fi
: "${POLYASM_PAPER_CONTROL:?}"
: "${POLYASM_PAPER_STATE:?}"
: "${POLYASM_PAPER_WORKER:?}"
: "${POLYASM_PAPER_WORKERS:?}"
if ! [[ "${POLYASM_PAPER_WORKER}" =~ ^(0|[1-9][0-9]*)$ ]] ||
    ! [[ "${POLYASM_PAPER_WORKERS}" =~ ^[1-9][0-9]*$ ]] ||
    [ "${POLYASM_PAPER_WORKER}" -ge "${POLYASM_PAPER_WORKERS}" ]; then
    echo 'Error: invalid S3 paper barrier identity.' >&2
    exit 64
fi

COUNTER_FILE="${POLYASM_PAPER_STATE}/date-counter"
if [ -e "${COUNTER_FILE}" ]; then
    IFS= read -r EPOCH <"${COUNTER_FILE}"
else
    EPOCH=0
fi
if ! [[ "${EPOCH}" =~ ^([0-9]|[1-9][0-9])$ ]]; then
    echo 'Error: invalid S3 paper epoch counter.' >&2
    exit 1
fi
printf '%s\n' "$((EPOCH + 1))" >"${COUNTER_FILE}"

BARRIER="${POLYASM_PAPER_CONTROL}/epoch-$(printf '%03d' "${EPOCH}")"
mkdir -p "${BARRIER}"
: >"${BARRIER}/ready-${POLYASM_PAPER_WORKER}"
DEADLINE=$((SECONDS + 120))
while :; do
    READY=("${BARRIER}"/ready-*)
    if [ -e "${READY[0]}" ] && [ "${#READY[@]}" -eq "${POLYASM_PAPER_WORKERS}" ]; then
        VALID=true
        for ((WORKER = 0; WORKER < POLYASM_PAPER_WORKERS; WORKER++)); do
            if [ ! -f "${BARRIER}/ready-${WORKER}" ] || \
                [ -L "${BARRIER}/ready-${WORKER}" ]; then
                VALID=false
                break
            fi
        done
        if [ "${VALID}" = true ]; then
            break
        fi
    fi
    if [ "${SECONDS}" -ge "${DEADLINE}" ]; then
        echo "Error: S3 paper epoch ${EPOCH} barrier timed out." >&2
        exit 1
    fi
    /usr/bin/sleep 0.05
done
if [ "${POLYASM_PAPER_WORKER}" -eq 0 ]; then
    /usr/bin/date --utc --rfc-3339=seconds >"${BARRIER}/timestamp.tmp"
    mv -- "${BARRIER}/timestamp.tmp" "${BARRIER}/timestamp"
fi
while [ ! -s "${BARRIER}/timestamp" ]; do
    if [ "${SECONDS}" -ge "${DEADLINE}" ]; then
        echo "Error: S3 paper epoch ${EPOCH} timestamp timed out." >&2
        exit 1
    fi
    /usr/bin/sleep 0.05
done
IFS= read -r TIMESTAMP <"${BARRIER}/timestamp"
if ! [[ "${TIMESTAMP}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}[[:space:]][0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00$ ]]; then
    echo 'Error: malformed synchronized S3 paper timestamp.' >&2
    exit 1
fi
printf '%s\n' "${TIMESTAMP}"
