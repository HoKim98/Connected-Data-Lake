#!/usr/bin/env bash
set -euo pipefail

# This gate's fleet drivers point at the production-account 621 fleet,
# including desktop-h-preview. Block before any build, staging, or SSH.
# A replacement gate needs a separate test account and staging-only devices.
printf '%s\n' 'Gate blocked: use a separate test account and staging-only devices.' >&2
exit 2
