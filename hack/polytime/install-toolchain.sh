#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
exec python3 "$REPO_ROOT/contrib/polyasm-rust/build.py" all "$@"
