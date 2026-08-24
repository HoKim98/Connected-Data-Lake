#!/usr/bin/env bash
# Select one protected S3 document while leaving the 100-epoch loop intact.
set -euo pipefail

if [ "$#" -eq 2 ] && [ "$1" = 0 ] && [ "$2" = 27 ]; then
    if ! [[ "${POLYASM_PAPER_CELL:?}" =~ ^([0-9]|1[0-9]|2[0-7])$ ]]; then
        echo 'Error: invalid S3 paper cell shard.' >&2
        exit 64
    fi
    printf '%s\n' "${POLYASM_PAPER_CELL}"
    exit 0
fi
exec /usr/bin/seq "$@"
