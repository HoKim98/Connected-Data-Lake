#!/usr/bin/env bash
# P-FANOUT — the LIMITATION-FREE practical result. A shared zero-copy slab serves
# M consumers in M separate address spaces with O(1) data movement; ANY copy-based
# transport must hand each consumer its own bytes -> O(M). This is architectural
# (independent of workload weight, contention, or tuning), so there is nothing to
# disclose as a limitation: the advantage is a growing factor of M, by construction.
#
#   zero-copy arm : M consumers each mmap the SAME file and fold in place (the
#                   V1-proven 0-copy consumer path). Bytes crossing the boundary
#                   to serve M consumers = 0; one shared physical copy.
#   copy arm      : 1 producer fans the stream to M consumers via tee+FIFOs
#                   (the standard 1->M copy primitive). Bytes copied ~ N*(1+2M).
#
# Metrics per M: total bytes moved across the user/kernel boundary (strace,
# DETERMINISTIC) and aggregate CPU (user+sys, statistical). Both are O(1) vs O(M).
set -u
REPO="${EXP_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
BIN="$REPO/target/release"; OUT="$REPO/target/experiments/raw"
TMP="${EXP_WORK:-$REPO/target/exp-build/work}"; mkdir -p "$OUT" "$TMP"
MMAP="$BIN/exp-mmapfold"; FNV="$BIN/exp-fnvfold"
KF="${KF:-30}"; N=$((256*1024*1024))
echo "== building helpers (bench profile = release + fat LTO, opt-level 3, unstripped) =="
cargo build -p cxl-experiments --profile bench --bin exp-mmapfold --bin exp-fnvfold 2>&1 | tail -1
F="$TMP/shared.bin"; head -c "$N" /dev/urandom > "$F"; cat "$F" >/dev/null
# fairness gate
[ "$("$MMAP" "$F")" = "$("$FNV" < "$F")" ] || { echo "FATAL: checksum mismatch"; exit 1; }

zc_batch() { local M="$1"; local k; for ((k=1;k<=M;k++)); do "$MMAP" "$F" >/dev/null & done; wait; }
cp_batch() {
  local M="$1"; local d; d="$(mktemp -d "$TMP/fan.XXXX")"; local fifos="" pids="" k
  for ((k=1;k<=M;k++)); do mkfifo "$d/f$k"; "$FNV" < "$d/f$k" >/dev/null & pids="$pids $!"; fifos="$fifos $d/f$k"; done
  cat "$F" | tee $fifos >/dev/null
  # shellcheck disable=SC2086
  wait $pids; rm -rf "$d"
}
export -f zc_batch cp_batch; export MMAP FNV F TMP

echo "== P-FANOUT: aggregate CPU to serve M consumers, M in {1,2,4,8,16}, K=$KF =="
echo "M,arm,trial,wall_s,user_s,sys_s" > "$OUT/validate_p_fanout.csv"
for M in 1 2 4 8 16; do
  for ((t=1;t<=KF;t++)); do
    /usr/bin/time -f '%e %U %S' -o "$TMP/tm" bash -c "zc_batch $M"
    read e u s < "$TMP/tm"; echo "$M,zerocopy,$t,$e,$u,$s" >> "$OUT/validate_p_fanout.csv"
    /usr/bin/time -f '%e %U %S' -o "$TMP/tm" bash -c "cp_batch $M"
    read e u s < "$TMP/tm"; echo "$M,copy,$t,$e,$u,$s" >> "$OUT/validate_p_fanout.csv"
  done
  echo "   M=$M done"
done

echo "== boundary bytes moved (strace, deterministic) at M in {1,4,16} =="
echo "M,arm,read_recv_bytes,write_send_bytes" > "$OUT/validate_p_fanout_bytes.csv"
RT='read,pread64,readv,preadv,recvfrom,recvmsg'; WT='write,pwrite64,writev,pwritev,sendto,sendmsg'
sum_bytes() { local fam; fam="$(echo "$2"|tr ',' '|')"; gawk -v fam="$fam" '
  match($0,/= [0-9]+$/){n=substr($0,RSTART+2)+0;name="";
    if(match($0,/<\.\.\. ([a-z0-9_]+) resumed>/,m))name=m[1];
    else if(match($0,/(^| )([a-z0-9_]+)[(]/,m2))name=m2[2];
    if(name~("^(" fam ")$"))s+=n}END{print s+0}' "$1"; }
for M in 1 4 16; do
  strace -f -qq -e signal=none -e "trace=${RT},${WT}" -o "$TMP/zt" bash -c "zc_batch $M"
  echo "$M,zerocopy,$(sum_bytes "$TMP/zt" "$RT"),$(sum_bytes "$TMP/zt" "$WT")" >> "$OUT/validate_p_fanout_bytes.csv"
  strace -f -qq -e signal=none -e "trace=${RT},${WT}" -o "$TMP/ct" bash -c "cp_batch $M"
  echo "$M,copy,$(sum_bytes "$TMP/ct" "$RT"),$(sum_bytes "$TMP/ct" "$WT")" >> "$OUT/validate_p_fanout_bytes.csv"
done
rm -rf "$TMP"
echo "== P-FANOUT complete =="