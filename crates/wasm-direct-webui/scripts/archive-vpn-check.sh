#!/usr/bin/env bash
set -euo pipefail
# The MEMORY origin comes from site.sh and the folder from the caller.
. "$(git rev-parse --show-toplevel)/hack/controller/measure/site.sh"
trap cdl_site_close EXIT
origin=$CDL_MEMORY_ORIGIN
folder=memory/live/conductor/files/${VPN_ARCHIVE_FOLDER:?Set VPN_ARCHIVE_FOLDER to the dataset folder}
(( $# > 0 ))
for path in "$@"; do
  name=${path##*/}
  [[ $name =~ ^[[:alnum:]_.-]+$ ]]
  content_sha=$(sha256sum "$path" | cut -d ' ' -f1)
  curl -fsS --max-time 60 -X PUT -H 'X-Player: conductor' --data-binary @"$path" "$origin/api/v2/$folder/$name" >/dev/null
  stored_sha=$(curl -fsS --max-time 60 "$origin/raw/$folder/$name" | sha256sum | cut -d ' ' -f1)
  [[ $content_sha == "$stored_sha" ]]
  printf '%s  %s\n' "$stored_sha" "$name"
done
