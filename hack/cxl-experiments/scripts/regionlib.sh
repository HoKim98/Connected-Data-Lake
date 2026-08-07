# regionlib.sh — region provider for the experiment scripts. Source after
# REPO/TMP are set.
#
# Default (EXP_DAX unset): a region is a fresh sized regular file under $TMP —
# exactly the suite's original behavior.
#
# With EXP_DAX=<char device> (e.g. EXP_DAX=/dev/dax0.0): every region lands on
# that one device at a distinct byte offset, expressed through the runner's
# `<path>@<offset>` syntax, so the entire suite runs over real Device-DAX
# mappings. Offsets are handed out behind a flock'd cursor (workers run under
# `xargs -P`), each sized to the window the runner actually maps (next power
# of two of the requested size, then rounded to a 2 MiB boundary so any dax
# alignment is satisfied), and recycled through a size-keyed free list by
# region_free so thousands of short-lived trial regions fit one device.
#
# poke replaces `dd of=<region> seek=<off> conv=notrunc`: devdax has no
# write(2) path, only mmap(2), so byte corruption goes through the regionpoke
# helper (a MAP_SHARED store). For a regular file the two are equivalent; the
# suite uses the one mechanism on both substrates.

REGION_STATE="${REGION_STATE:-$TMP/.regions.$$}"
REGIONPOKE="${REGIONPOKE:-$REPO/target/production/regionpoke}"

if [ -n "${EXP_DAX:-}" ]; then
  [ -c "$EXP_DAX" ] || { echo "FATAL: EXP_DAX=$EXP_DAX is not a character device" >&2; exit 1; }
  _dax_name="$(basename "$EXP_DAX")"
  EXP_DAX_SIZE="$( { cat "/sys/bus/dax/devices/$_dax_name/size" 2>/dev/null \
                  || cat "/sys/class/dax/$_dax_name/size" 2>/dev/null; } )"
  [ -n "$EXP_DAX_SIZE" ] || { echo "FATAL: cannot determine size of $EXP_DAX" >&2; exit 1; }
  : > "$REGION_STATE.lock"
fi

# iec size -> bytes the runner will map: next power of two, 2 MiB-aligned.
_region_bytes() {
  local b p a
  b=$(numfmt --from=iec "$1")
  p=1; while [ "$p" -lt "$b" ]; do p=$((p * 2)); done
  a=$((2 * 1024 * 1024))
  echo $(( (p + a - 1) / a * a ))
}

# Caller holds the lock. stdout: the allocated offset.
_region_alloc_locked() {
  local name="$1" bytes="$2"
  local map="$REGION_STATE.map" free="$REGION_STATE.free" cur="$REGION_STATE.cursor"
  local have line off
  # Same name, same window size -> the same slot (regions named per trial are
  # reformatted in place). A size change frees the old slot first.
  have=$(awk -v n="$name" '$1==n{print $2" "$3; exit}' "$map" 2>/dev/null)
  if [ -n "$have" ]; then
    if [ "${have#* }" = "$bytes" ]; then echo "${have%% *}"; return 0; fi
    awk -v n="$name" '$1!=n' "$map" > "$map.tmp" && mv "$map.tmp" "$map"
    echo "$have" >> "$free"
  fi
  line=$(awk -v b="$bytes" '($2+0)==(b+0){print NR" "$1; exit}' "$free" 2>/dev/null)
  if [ -n "$line" ]; then
    off="${line#* }"
    sed -i "${line%% *}d" "$free"
  else
    off=$(cat "$cur" 2>/dev/null || echo 0)
    if [ $((off + bytes)) -gt "$EXP_DAX_SIZE" ]; then
      echo "FATAL: $EXP_DAX exhausted allocating ${bytes}B for region '$name'" >&2
      return 1
    fi
    echo $((off + bytes)) > "$cur"
  fi
  echo "$name $off $bytes" >> "$map"
  echo "$off"
}

# region <name> <iec-size> -> prints the --path value to use. Every call
# hands back a FRESH region: the file branch recreates the file, and the
# device branch zeroes the window, so a re-attaching consumer can never
# accept the previous trial's completed stream (the deleted-file semantics
# the original scripts relied on).
region() {
  local name="$1" size="$2"
  if [ -z "${EXP_DAX:-}" ]; then
    local f="$TMP/$name.raw"
    rm -f "$f"; truncate -s "$size" "$f"
    echo "$f"; return 0
  fi
  local bytes off
  bytes=$(_region_bytes "$size")
  off=$(
    exec 200>"$REGION_STATE.lock"
    flock -x 200
    _region_alloc_locked "$name" "$bytes"
  ) || return 1
  "$REGIONPOKE" --zero "$bytes" "$EXP_DAX" "$off" || return 1
  echo "$EXP_DAX@$off"
}

# region_free <path-returned-by-region> — recycle the slot. No-op for files.
region_free() {
  [ -n "${EXP_DAX:-}" ] || return 0
  case "$1" in "$EXP_DAX@"*) ;; *) return 0 ;; esac
  local off="${1##*@}"
  (
    exec 200>"$REGION_STATE.lock"
    flock -x 200
    map="$REGION_STATE.map"
    rec=$(awk -v o="$off" '($2+0)==(o+0){print $2" "$3; exit}' "$map" 2>/dev/null)
    [ -n "$rec" ] || exit 0
    awk -v o="$off" '($2+0)!=(o+0)' "$map" > "$map.tmp" && mv "$map.tmp" "$map"
    echo "$rec" >> "$REGION_STATE.free"
  )
}

# poke <region-path> <byte-offset>  — bytes on stdin, written into the region.
poke() {
  local p="$1" off="$2" base extra
  case "$p" in
    *@*)
      base="${p%@*}"; extra="${p##*@}"
      if [ -e "$base" ] && [ "$extra" -eq "$extra" ] 2>/dev/null; then
        "$REGIONPOKE" "$base" $((extra + off)); return
      fi ;;
  esac
  "$REGIONPOKE" "$p" "$off"
}

# Workers may run in fresh bash processes (xargs -P ... bash -c).
export REGION_STATE REGIONPOKE
[ -n "${EXP_DAX:-}" ] && export EXP_DAX EXP_DAX_SIZE
export -f _region_bytes _region_alloc_locked region region_free poke
