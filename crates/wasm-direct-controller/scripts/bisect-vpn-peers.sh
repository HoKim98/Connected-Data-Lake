#!/usr/bin/env bash
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
fleet=crates/wasm-direct-controller/scripts
good=$(git rev-parse --verify "${1:?Pass the verified 637 commit}^{commit}")
bad=$(git rev-parse --verify "${2:?Pass the verified 647 commit}^{commit}")
[[ $# == 2 && $good != "$bad" ]]
git merge-base --is-ancestor "$good" "$bad"

host=datax-u2-1-b
seed=${VPN_FLEET_SEED:-$root/$fleet/fleet-driver}
remote_seed=${VPN_FLEET_REMOTE_SEED:-/mnt/build/connected-data-lake/target/conductor/lane633.6M0eEY}
[[ $remote_seed =~ ^/mnt/build/connected-data-lake/target/conductor/[[:alnum:]._-]+$ ]]
memory=${VPN_MEMORY_ORIGIN:-http://memory.hoya.svc.ops.openark}
destination=memory/live/conductor/files/20261207-conductor-vpn-paths/bisect-peers.tsv

exec 9>"$(git rev-parse --git-common-dir)/vpn-fleet.lock"
flock -n 9
# The prepared cross-build driver must use a toolchain configuration without std.
if ! ssh -o BatchMode=yes "$host" "test -r '$remote_seed/build-cross.sh' && awk '
  /(^|[^[:alnum:]_])std([^[:alnum:]_]|$)/ {
    line = \$0
    gsub(/-Z[[:space:]]*build-std/, \"build\", line)
    if (line ~ /(^|[^[:alnum:]_])std([^[:alnum:]_]|$)/) bad=1
  }
  END { exit bad }
' '$remote_seed/build-cross.sh'"; then
  printf '%s\n' 'Fleet preflight requires a prepared build-cross.sh without the std crate.' >&2
  exit 2
fi

scratch=$(mktemp -d "$root/.vpn-bisect-peers.XXXXXX")
output=$scratch/bisect-peers.tsv
worktree=$scratch/bisect
remote_work=
revision=$good
publish() {
  curl -fsS --max-time 30 -X PUT -H 'X-Player: conductor' -H 'Content-Type: text/plain' \
    --data-binary @"$output" "$memory/api/v2/$destination" >/dev/null &&
    curl -fsS --max-time 30 "$memory/raw/$destination" -o "$scratch/readback.tsv" &&
    cmp -s "$output" "$scratch/readback.tsv"
}
cleanup() {
  local status=$?
  trap - EXIT
  if (( status )); then
    printf '%s\tFAILED\t-\t-\t%s\n' "$revision" "$status" >>"$output"
    for log in "$scratch"/{build,stage}.log; do
      [[ ! -s $log ]] || tail -n 20 "$log" >&2
    done
  fi
  if [[ -n $remote_work ]]; then
    ssh -o BatchMode=yes "$host" "rm -rf -- '$remote_work'" || status=1
  fi
  if [[ -d $worktree ]]; then
    git worktree remove --force "$worktree" || status=1
  fi
  if publish && [[ ! -d $worktree ]]; then
    rm -rf -- "$scratch"
  else
    printf 'MEMORY readback failed for %s\n' "$output" >&2
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'commit\tdevice\thttp\tseconds\tconnected\n' >"$output"

trial() {
  local version=$1 dir=$scratch/$revision status=0
  printf '%s build %s as %s\n' "$(TZ=Asia/Seoul date +'%F %T KST')" "$revision" "$version"
  bash "$fleet/build-fleet.sh" "$revision" "$version" "$dir-build" >"$scratch/build.log" 2>&1 || status=$?
  remote_work=$(head -n 1 "$scratch/build.log")
  if [[ ! $remote_work =~ ^/mnt/build/connected-data-lake/target/conductor/vpn-fleet\.[[:alnum:]]+$ ]]; then
    remote_work=
    return 1
  fi
  (( status == 0 )) || return "$status"

  # The staging driver switches all six devices, calls the three-minute
  # measurement, and returns them to 621 in its EXIT trap.
  VPN_GATE_BISECT_SAMPLE_BASELINE=0 VPN_GATE_BISECT_REVISION="$revision" \
    VPN_GATE_BISECT_OUTPUT="$output" \
    bash "$fleet/stage-vpn-fleet.sh" "$seed" "$remote_work" "$version" "$dir" >"$scratch/stage.log" 2>&1
  ssh -o BatchMode=yes "$host" "rm -rf -- '$remote_work'"
  remote_work=
  total=$(awk -F '\t' -v rev="$revision" '$1==rev && $2=="TOTAL" {print $5}' "$output")
  [[ $total =~ ^[0-9]+$ ]]
  publish
  printf '621 restored after %s, connected=%s\n' "$revision" "$total"
}

trial 637
threshold=$total
revision=$bad
trial 647
if (( total >= threshold )); then
  printf '%s\tREGRESSION_NOT_REPRODUCED\t-\t-\t%s\n' "$bad" "$total" >>"$output"
  exit 1
fi
printf '%s\tGOOD_THRESHOLD\t-\t-\t%s\n' "$good" "$threshold" >>"$output"
publish

# Use Git's bisect state in an isolated, checkout-free worktree.
git worktree add --detach --no-checkout "$worktree" "$bad"
LC_ALL=C git -C "$worktree" bisect start --no-checkout "$bad" "$good" >"$scratch/bisect.log"
release=647
while ! grep -Fq ' is the first bad commit' "$scratch/bisect.log"; do
  revision=$(git -C "$worktree" rev-parse --verify BISECT_HEAD)
  release=$((release + 1))
  trial "$release"
  verdict=good
  if (( total < threshold )); then verdict=bad; fi
  LC_ALL=C git -C "$worktree" bisect "$verdict" "$revision" >"$scratch/bisect.log"
done
first_bad=$(awk '/ is the first bad commit/ {print $1; exit}' "$scratch/bisect.log")
git rev-parse --verify "$first_bad^{commit}" >/dev/null
printf '%s\tFIRST_BAD\t-\t-\t-\n' "$first_bad" >>"$output"
git show -s --format=%s "$first_bad" |
  awk -v rev="$first_bad" '{print rev "\tSUBJECT\t-\t-\t" $0}' >>"$output"
git diff-tree --root --no-commit-id --name-status -r "$first_bad" -- \
  crates/wasm-direct-controller crates/wasm-direct-webui contrib/wasm-direct-x11 |
  awk -v rev="$first_bad" '{gsub(/\t/, " "); print rev "\tDIFF\t-\t-\t" $0}' >>"$output"
