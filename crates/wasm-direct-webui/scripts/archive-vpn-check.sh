#!/usr/bin/env bash
set -euo pipefail
origin=http://memory.hoya.svc.ops.openark
folder=memory/live/conductor/files/${VPN_ARCHIVE_FOLDER:-20261207-conductor-kumho-register}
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
