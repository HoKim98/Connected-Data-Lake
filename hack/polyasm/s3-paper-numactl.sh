#!/usr/bin/env bash
# Refine the protected benchmark's node0 request to its paired engine CPU pool.
set -euo pipefail

if [ "$#" -lt 3 ] || [ "$1" != -N ] || [ "$2" != 0 ]; then
    echo 'Error: the S3 paper affinity adapter accepts only: numactl -N 0 COMMAND.' >&2
    exit 64
fi
: "${POLYASM_PAPER_CPUSET:?}"
if ! [[ "${POLYASM_PAPER_CPUSET}" =~ ^(0|[1-9][0-9]*)(,(0|[1-9][0-9]*))*$ ]]; then
    echo 'Error: malformed canonical S3 paper CPU pool.' >&2
    exit 64
fi
shift 2
exec /usr/bin/taskset --cpu-list "${POLYASM_PAPER_CPUSET}" "$@"
