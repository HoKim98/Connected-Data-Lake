#!/bin/sh
# Usage: verify-http-379.sh DEVICE OUTPUT.tsv
# VM_HOST selects the build host that runs the existing VM SSH helper.
# VERIFY_JOIN_ONLY=1 repeats the production invitation route after deployment.
set -eu

device=${1:?Supply a device name}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
vm_host=${VM_HOST-datax-u2-1-b}

guest() {
    if [ "$device" = desktop-h-preview ]; then
        ssh -o BatchMode=yes -o ConnectTimeout=15 "$device" "$1"
    elif [ "$device" = windows-arm64 ] && [ -n "$vm_host" ]; then
        ssh -o BatchMode=yes -o ConnectTimeout=15 "$vm_host" \
            "ssh -o BatchMode=yes -o ConnectTimeout=75 -i /mnt/build/connected-data-lake/target/controller-vm/windows11-arm64/identity -p 22263 controller@127.0.0.1 '$1'"
    elif [ -n "$vm_host" ]; then
        escaped=$(printf '%s' "$1" | sed "s/'/'\\\\''/g")
        ssh -o BatchMode=yes -o ConnectTimeout=15 "$vm_host" \
            "sh /mnt/build/worktrees/conductor/hack/controller/measure/vm.sh '$device' '$escaped'"
    else
        sh "$here/vm.sh" "$device" "$1"
    fi
}

case "$device" in
    ubuntu|ubuntu-arm64|macos) client='curl --config -'; root=%2F; sample_dir=%2Fetc; sample_file=services; slash=%2F ;;
    windows|windows-arm64|desktop-h-preview) client='curl.exe --config -'; root=C%3A%5C; sample_dir=C%3A%5CWindows; sample_file=win.ini; slash=%5C ;;
    *) exit 2 ;;
esac
output=${2:?Supply an output TSV path}
umask 077
plan=$(mktemp)
raw=$(mktemp)
body=$(mktemp)
reference=$(mktemp)
trap 'rm -f "$plan" "$raw" "$body" "$reference"' 0
trap 'exit 1' HUP INT TERM

local_url=http://127.0.0.1:17832
site=https://console.mobilex.kr
release=https://get.mobilex.kr
cat > "$plan" <<EOF
account $local_url/v1/account account
links $local_url/v1/account/links array
providers $local_url/v1/account/providers array
dashboards $local_url/v1/dashboards .pages
files $local_url/v1/files?path=$root files
file-content $local_url/v1/files/content?path=$sample_dir$slash$sample_file file-content
file-part $local_url/v1/files/part?path=$sample_dir$slash$sample_file&offset=0&length=16 part
file-export $local_url/v1/files/export/$sample_file?path=$sample_dir export
info $local_url/v1/info info
mounts $local_url/v1/mounts array
notifications $local_url/v1/notifications notifications
routing $local_url/v1/routing .routes
telemetry $local_url/v1/telemetry telemetry
workspace $local_url/v1/workspace workspace
vpn-pairs $local_url/v1/vpn/pairs count
vpn-state $local_url/v1/vpn/state vpn-state
console $site/ html
assets $site/assets/style.css css
join $site/join html
callback $site/auth/callback?probe=conductor379 callback
config $site/config.json config
manifest $release/downloads/manifest.json manifest
installers $release/downloads/installers.tsv redirect
blob $release/downloads/blobs/714088595f9fb7456cba61fa53e9070bbc46bf6f0fcac4347847587c49bbf24d.blob blob
winget-info $release/winget/information winget
winget-search $release/winget/manifestSearch winget-search
winget-package $release/winget/packageManifests/HoKim.DataPond winget-package
EOF
if [ "${VERIFY_JOIN_ONLY:-0}" = 1 ]; then
    printf 'join %s/join html\n' "$site" > "$plan"
fi

curl_config() {
    separator=
    while read -r id url check; do
        printf '%s' "$separator"
        separator='next
'
        printf 'silent\nshow-error\nconnect-timeout = 4\nmax-time = 10\n'
        printf 'url = "%s"\nwrite-out = "\\n@@@@ %s %%{http_code} %%{size_download} %%{exitcode}\\n"\n' "$url" "$id"
        case "$url" in
            "$release"/*)
                if [ -n "${VERIFY_RELEASE_IP-}" ]; then
                    case "$VERIFY_RELEASE_IP" in *[!0-9.]*|'') exit 2 ;; esac
                    printf 'resolve = "get.mobilex.kr:443:%s"\n' "$VERIFY_RELEASE_IP"
                fi ;;
        esac
        case "$check" in
            redirect|callback) printf 'include\n' ;;
            blob) printf 'range = "0-0"\noutput = "-"\n' ;;
            winget-search)
                printf '%s\n' 'header = "Content-Type: application/json"' \
                    'data = "{\"Filters\":[{\"PackageMatchField\":\"PackageIdentifier\",\"RequestMatch\":{\"KeyWord\":\"HoKim.DataPond\",\"MatchType\":\"Exact\"}}]}"' ;;
        esac
    done < "$plan"
}

json() {
    jq -e "$1" "$body" >/dev/null 2>&1
}

valid() {
    case "$check" in
        redirect) [ "$code" = 307 ] && grep -Ei '^location: .*downloads/blobs/[0-9a-f]{64}\.blob' "$body" >/dev/null ;;
        callback) [ "$code" = 303 ] && tr -d '\r' < "$body" | grep -Eiq '^location: /\?probe=conductor379$' ;;
        blob) { [ "$code" = 206 ] || [ "$code" = 200 ]; } && [ "$bytes" -gt 0 ] ;;
        *)
            [ "$code" = 200 ] || return 1
            case "$check" in
                account) json 'type == "null" or (type == "object" and (.key | type == "string"))' ;;
                info) json '.controller == true and (.platform | type == "string") and (.arch | type == "string")' ;;
                telemetry) json '(.cpuCount > 0) and (.totalMemoryBytes > 0) and (.disks | type == "array") and (.networks | type == "array")' ;;
                workspace) json '(.generation | type == "number") and (.controllers | length > 0)' ;;
                vpn-state) json '(.address | type == "string") and (.peers | type == "array")' ;;
                count) json 'type == "number" and . >= 0' ;;
                array) json 'type == "array"' ;;
                files) json 'if type == "array" then length > 0 else (.entries | length > 0) end' ;;
                file-content)
                    case "$device" in
                        ubuntu|ubuntu-arm64|macos) grep -Eq '^https?[[:space:]]+[0-9]+/tcp' "$body" || return 1 ;;
                        *) grep -Fiq '[fonts]' "$body" || return 1 ;;
                    esac
                    cp "$body" "$reference" ;;
                part) [ "$bytes" = 16 ] && [ -s "$reference" ] && cmp -n 16 "$body" "$reference" ;;
                export) [ -s "$reference" ] && cmp -s "$body" "$reference" ;;
                notifications) json '(.entries | type == "array") and (.total | type == "number")' ;;
                html) grep -Eiq '<(html|!doctype html)' "$body" && grep -Fq 'Connected Data Lake' "$body" ;;
                css) grep -Eq ':[[:space:]]*[^;]+;' "$body" ;;
                config) json 'type == "object" and length > 0' ;;
                manifest) json 'type == "array" and length > 0 and all(.[]; (.version | type == "string") and (.sha256 | test("^[a-f0-9]{64}$")))' ;;
                winget) json '.Data.SourceIdentifier | length > 0' ;;
                winget-search) json 'any(.Data[]; .PackageIdentifier == "HoKim.DataPond")' ;;
                winget-package) json '.Data.PackageIdentifier == "HoKim.DataPond" and (.Data.Versions | length > 0)' ;;
                .*) json "$check | type == \"array\"" ;;
            esac ;;
    esac
}

transport=0
curl_config | guest "$client" > "$raw" || transport=$?
printf 'device\tcheck\turl\tstatus\tbytes\tcurl_exit\tresult\n' > "$output"
listed=0
while read -r id url check; do
    : > "$body"
    sample=$(awk -v id="$id" -v body="$body" '
        /^@@@@ / {
            sub(/\r$/, "")
            if ($2 == id) { printf "%s %s %s", $3, $4, $5; found=1; exit }
            count=0
            next
        }
        { lines[++count]=$0 }
        END { if (found) for (i=1; i<=count; i++) print lines[i] > body }
    ' "$raw")
    if [ -z "$sample" ]; then
        printf '%s\t%s\t%s\t-\t-\t-\tblocked (SSH/curl %s)\n' "$device" "$id" "$url" "$transport" >> "$output"
        continue
    fi
    listed=$((listed + 1))
    read -r code bytes rc <<EOF
$sample
EOF
    verdict=fail
    if [ "$rc" = 0 ] && valid; then
        verdict=pass
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$device" "$id" "$url" "$code" "$bytes" "$rc" "$verdict" >> "$output"
done < "$plan"
[ "$listed" -eq "$(wc -l < "$plan")" ]
