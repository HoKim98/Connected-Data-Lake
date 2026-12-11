# Sourced by the fleet, measure and release scripts: every host, path, origin,
# device and account of the site comes from MEMORY or the OS, never from a
# script (master 2026-12-11T06:49:50Z, 06:56:26Z: no hardcoding at all).
#
# The MEMORY origin comes from CDL_MEMORY_ORIGIN or from the service address
# Kubernetes gives every pod (MEMORY_SERVICE_HOST, MEMORY_SERVICE_PORT).
# memory/live/<player>/site.env holds CDL_<NAME>=<value> lines and
# memory/live/<player>/fleet.tsv one device a line:
#   alias label platform arch kind user port identity id
# A variable set in the environment wins over site.env.

cdl_site_player=${CDL_PLAYER:-conductor}
if [ -z "${CDL_MEMORY_ORIGIN:-}" ]; then
    [ -n "${MEMORY_SERVICE_HOST:-}" ] && [ -n "${MEMORY_SERVICE_PORT:-}" ] || {
        echo 'site.sh: set CDL_MEMORY_ORIGIN or run where MEMORY_SERVICE_HOST is given' >&2
        return 1 2>/dev/null || exit 1
    }
    CDL_MEMORY_ORIGIN=http://$MEMORY_SERVICE_HOST:$MEMORY_SERVICE_PORT
fi
export CDL_MEMORY_ORIGIN

cdl_site_get() {
    curl -fsS --max-time 20 -H "X-Player: $cdl_site_player" \
        "$CDL_MEMORY_ORIGIN/api/v2/memory/live/$cdl_site_player/$1" -o "$2"
}
# A child of a script that sourced this file inherits the exported values and
# the fleet copy, so it reads MEMORY once a run.
if [ -z "${CDL_FLEET:-}" ] || [ ! -r "$CDL_FLEET" ]; then
cdl_site_dir=$(mktemp -d "${TMPDIR:-/dev/shm}/cdl-site.XXXXXX") || { return 1 2>/dev/null || exit 1; }
export cdl_site_dir
cdl_site_get site.env "$cdl_site_dir/site.env" &&
    cdl_site_get fleet.tsv "$cdl_site_dir/fleet.tsv" || {
    echo 'site.sh: MEMORY site.env or fleet.tsv unreadable' >&2
    rm -rf -- "$cdl_site_dir"
    return 1 2>/dev/null || exit 1
}
while IFS= read -r cdl_site_line || [ -n "$cdl_site_line" ]; do
    case "$cdl_site_line" in
        ''|'#'*) continue ;;
        *[\`\$\;\|\&\<\>\(\)\"\'\\]*) echo "site.sh: refused line of site.env" >&2; continue ;;
        CDL_[A-Z]*=*)
            cdl_site_key=${cdl_site_line%%=*}
            case "$cdl_site_key" in *[!A-Z0-9_]*) continue ;; esac
            if eval "[ -z \"\${$cdl_site_key+set}\" ]"; then
                export "$cdl_site_key=${cdl_site_line#*=}"
            fi
            ;;
    esac
done < "$cdl_site_dir/site.env"
CDL_FLEET=$cdl_site_dir/fleet.tsv
export CDL_FLEET
cdl_site_owner=$$
fi

# cdl_site_close: drops the copies of site.env and fleet.tsv, from the shell
# that read them alone.
cdl_site_close() {
    if [ "${cdl_site_owner:-}" = "$$" ]; then
        rm -rf -- "${cdl_site_dir:?}"
    fi
}

# cdl_fleet <column> [<alias>]: the column of one device, or of every device
# a line when no alias is given. Columns: alias label platform arch kind user
# port identity id.
cdl_fleet() {
    awk -v want="$1" -v alias="${2-}" '
        BEGIN { split("alias label platform arch kind user port identity id", names, " ")
                for (i in names) column[names[i]] = i }
        /^#/ || NF < 9 { next }
        alias == "" || $1 == alias { print $(column[want]) }
    ' "$CDL_FLEET"
}

# cdl_fleet_where <column> <value>: the aliases whose column holds the value.
cdl_fleet_where() {
    awk -v want="$1" -v value="$2" '
        BEGIN { split("alias label platform arch kind user port identity id", names, " ")
                for (i in names) column[names[i]] = i }
        /^#/ || NF < 9 { next }
        $(column[want]) == value { print $1 }
    ' "$CDL_FLEET"
}
