#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Enrollment finishes once the controller's own durable channel is registered.
# No access token is stored in the node's configuration or command arguments.
set -eu
umask 077
attempt=0
until curl -fsS --max-time 3 "$CONTROLLER_URL/healthz" >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 120 ] || exit 1
    sleep 2
done
if [ -r /run/controller-identity/access-token ]; then
    token=$(cat /run/controller-identity/access-token)
elif [ -r /run/controller-identity/client-secret ]; then
    token=$(curl -fsS --retry 5 --retry-all-errors --retry-delay 3 --max-time 30 \
        --data-urlencode 'grant_type=client_credentials' \
        --data-urlencode "client_id=$KEYCLOAK_CLIENT_ID" \
        --data-urlencode 'client_secret@/run/controller-identity/client-secret' \
        "$KEYCLOAK_ISSUER/protocol/openid-connect/token" | jq -er .access_token)
else
    printf '%s\n' 'Controller enrollment credentials are missing.' >&2
    exit 1
fi
authorize() {
    printf 'header = "Authorization: Bearer %s"\n' "$token" |
        curl -fsS --max-time 180 --config - -H 'Content-Type: application/json' "$@"
}
enrollment=$(authorize -d '{}' "$CONTROLLER_URL/v1/login")
printf '%s' "$enrollment" | jq -e '.remoteRegistered == true' >/dev/null
if [ "$REGISTER_CLUSTER" = true ]; then
    if ! printf '%s' "$enrollment" | jq -e --arg context "$CLUSTER_CONTEXT" \
        --arg namespace "$CLUSTER_NAMESPACE" \
        '.document.clusters[] | select(.context == $context and .namespace == $namespace)' >/dev/null; then
        body=$(jq -cn --arg context "$CLUSTER_CONTEXT" --arg namespace "$CLUSTER_NAMESPACE" \
            '{context:$context,namespace:$namespace}')
        authorize -d "$body" "$CONTROLLER_URL/v1/clusters" >/dev/null
    fi
fi
unset token enrollment
