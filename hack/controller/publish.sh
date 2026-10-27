#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -eu
umask 077

###########################################################
#   Configure Package Publication                         #
###########################################################

CDL_ORIGIN=${WASM_DIRECT_RELEASE_ORIGIN:-}
CDL_OUT=
CDL_SOURCE=
CDL_RELEASES=
CDL_IMPORTER=
CDL_DIRECTORY=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CDL_ENV_FILE=$CDL_DIRECTORY/../../.env
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || { printf 'Missing value: %s\n' "$1" >&2; exit 2; }
    case "$1" in
        --origin) CDL_ORIGIN=$2; shift 2 ;;
        --out) CDL_OUT=$2; shift 2 ;;
        --source) CDL_SOURCE=$2; shift 2 ;;
        --releases) CDL_RELEASES=$2; shift 2 ;;
        --importer) CDL_IMPORTER=$2; shift 2 ;;
        --env-file) CDL_ENV_FILE=$2; shift 2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
done

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

if [ -f "$CDL_ENV_FILE" ]; then
    CDL_ENV_FILE=$(CDPATH= cd -- "$(dirname -- "$CDL_ENV_FILE")" && pwd)/$(basename -- "$CDL_ENV_FILE")
    . "$CDL_ENV_FILE"
fi
CDL_ORIGIN=${CDL_ORIGIN:-${WASM_DIRECT_RELEASE_ORIGIN:-}}

case "$CDL_ORIGIN" in
    https://*) ;;
    *) fail 'Required: --origin HTTPS_ORIGIN --out PATH --releases PATH --importer PROGRAM [--source PATH]' ;;
esac
CDL_HOST=${CDL_ORIGIN#https://}
case "$CDL_HOST" in
    ''|*[!a-zA-Z0-9.:-]*) fail 'Use an HTTPS origin without a path.' ;;
esac
[ -n "$CDL_OUT" ] || fail 'An output directory is required.'
[ -d "$CDL_RELEASES" ] || fail 'A release directory is required: --releases PATH'
[ -x "$CDL_IMPORTER" ] || fail 'A native controller store importer is required: --importer PROGRAM'
CDL_RELEASES=$(CDPATH= cd -- "$CDL_RELEASES" && pwd)
mkdir -p "$CDL_OUT"
CDL_OUT=$(CDPATH= cd -- "$CDL_OUT" && pwd)
CDL_SOURCE=${CDL_SOURCE:-$CDL_OUT/installers}
CDL_DOWNLOADS=$CDL_OUT/downloads
CDL_INSTALL=$CDL_OUT/public/install
mkdir -p "$CDL_DOWNLOADS" "$CDL_INSTALL"
CDL_STAGE=$(mktemp -d "$CDL_OUT/.publish.XXXXXX")
trap 'rm -rf "$CDL_STAGE"' 0
trap 'exit 1' 1 2 3 15
: > "$CDL_STAGE/installers.tsv"

digest() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 -r "$1"
    else
        fail 'Cannot find a SHA-256 utility.'
    fi
}

publish() {
    case "$2" in
        ''|.*|*[!a-zA-Z0-9._-]*) fail "Invalid published file name: $2" ;;
    esac
    [ "${#2}" -le 128 ] || fail 'Published file name exceeds 128 bytes.'
    CDL_FILE_SHA=$(digest "$1")
    CDL_FILE_SHA=${CDL_FILE_SHA%% *}
    if [ -e "$CDL_DOWNLOADS/$2" ] && [ "$CDL_PLATFORM" != windows ]; then
        cmp -s "$1" "$CDL_DOWNLOADS/$2" || fail "Immutable file differs: $2"
    fi
    cp "$1" "$CDL_DOWNLOADS/$2"
    chmod 644 "$CDL_DOWNLOADS/$2"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$CDL_PLATFORM" "$CDL_DISTRIBUTION" "$CDL_RELEASE" \
        "$CDL_ARCH" "$CDL_FORMAT" "$CDL_FILE_SHA" "$2" \
        >> "$CDL_STAGE/installers.tsv"
}

###########################################################
#   Include the Controller Release                        #
###########################################################

for CDL_FILE in "$CDL_RELEASES"/*; do
    [ -f "$CDL_FILE" ] || continue
    cp -f "$CDL_FILE" "$CDL_DOWNLOADS/${CDL_FILE##*/}"
    chmod 644 "$CDL_DOWNLOADS/${CDL_FILE##*/}"
done

###########################################################
#   Publish Existing Native Packages                      #
###########################################################

for CDL_GROUP in "$CDL_SOURCE"/*/*/*/*/*; do
    [ -d "$CDL_GROUP" ] || continue
    CDL_PARTS=${CDL_GROUP#"$CDL_SOURCE"/}
    CDL_PLATFORM=${CDL_PARTS%%/*}; CDL_PARTS=${CDL_PARTS#*/}
    CDL_DISTRIBUTION=${CDL_PARTS%%/*}; CDL_PARTS=${CDL_PARTS#*/}
    CDL_RELEASE=${CDL_PARTS%%/*}; CDL_PARTS=${CDL_PARTS#*/}
    CDL_ARCH=${CDL_PARTS%%/*}; CDL_FORMAT=${CDL_PARTS#*/}
    for CDL_COMPONENT in "$CDL_DISTRIBUTION" "$CDL_RELEASE" "$CDL_ARCH"; do
        case "$CDL_COMPONENT" in
            ''|.*|*[!a-zA-Z0-9._-]*) fail "Invalid target: $CDL_GROUP" ;;
        esac
    done
    case "$CDL_PLATFORM:$CDL_FORMAT" in
        linux:deb) CDL_EXTENSION=.deb; CDL_MAGIC=213c6172 ;;
        linux:rpm) CDL_EXTENSION=.rpm; CDL_MAGIC=edabeedb ;;
        linux:pacman) CDL_EXTENSION=.pkg.tar.zst; CDL_MAGIC=28b52ffd ;;
        linux:apk) CDL_EXTENSION=.apk; CDL_MAGIC=1f8b ;;
        macos:pkg) CDL_EXTENSION=.pkg; CDL_MAGIC=78617221 ;;
        windows:msix|windows:msix-submission) CDL_EXTENSION=.msix; CDL_MAGIC=504b0304 ;;
        *) fail "Invalid native package target: $CDL_GROUP" ;;
    esac
    set -- "$CDL_GROUP"/*"$CDL_EXTENSION"
    [ "$#" = 1 ] && [ -s "$1" ] || fail "Expected one native package: $CDL_GROUP"
    CDL_PACKAGE=$1
    CDL_ACTUAL=$(od -An -N 4 -tx1 "$CDL_PACKAGE" | tr -d ' \n')
    case "$CDL_ACTUAL" in
        "$CDL_MAGIC"*) ;;
        *) fail "Invalid native package content: $CDL_PACKAGE" ;;
    esac
    if [ "$CDL_FORMAT" = msix ]; then
        unzip -Z1 "$CDL_PACKAGE" | grep -Fx AppxSignature.p7x >/dev/null \
            || fail 'The Windows installation catalog requires the Microsoft-signed package.'
    fi
    if [ "$CDL_FORMAT" = msix-submission ]; then
        if unzip -Z1 "$CDL_PACKAGE" | grep -Fx AppxSignature.p7x >/dev/null; then
            fail 'The Store submission catalog requires the unsigned package.'
        fi
    fi
    CDL_PACKAGE_SHA=$(digest "$CDL_PACKAGE")
    CDL_PACKAGE_SHA=${CDL_PACKAGE_SHA%% *}
    CDL_FILENAME=data-pond-$CDL_PACKAGE_SHA$CDL_EXTENSION
    if [ "$CDL_PLATFORM" = windows ]; then
        CDL_FILENAME=wasm-direct-installer-windows-$CDL_RELEASE-$CDL_ARCH$CDL_EXTENSION
        if [ "$CDL_FORMAT" = msix-submission ] \
            && [ -d "$CDL_SOURCE/windows/$CDL_DISTRIBUTION/$CDL_RELEASE/$CDL_ARCH/msix" ]; then
            fail 'Select one Windows MSIX publication role.'
        fi
    fi
    publish "$CDL_PACKAGE" "$CDL_FILENAME"
    CDL_PUBLIC_NAME=wasm-direct-installer-$CDL_PLATFORM-$CDL_DISTRIBUTION-$CDL_RELEASE-$CDL_ARCH$CDL_EXTENSION
    if [ "$CDL_PLATFORM" = windows ]; then
        CDL_PUBLIC_NAME=$CDL_FILENAME
    fi
    install -m 644 "$CDL_PACKAGE" "$CDL_DOWNLOADS/$CDL_PUBLIC_NAME"
done

###########################################################
#   Publish Unified Installer                             #
###########################################################

while IFS= read -r CDL_LINE || [ -n "$CDL_LINE" ]; do
    case "$CDL_LINE" in
        "CDL_INDEX='__INSTALLER_INDEX__'")
            printf "CDL_INDEX='%s/downloads/installers.tsv'\n" "$CDL_ORIGIN"
            ;;
        *) printf '%s\n' "$CDL_LINE" ;;
    esac
done < "$CDL_DIRECTORY/install.sh" > "$CDL_STAGE/controller.sh"
install -m 644 "$CDL_STAGE/controller.sh" "$CDL_INSTALL/controller.sh"
install -m 644 "$CDL_STAGE/installers.tsv" "$CDL_DOWNLOADS/installers.tsv"

###########################################################
#   Assemble the Release Image Volume                     #
###########################################################

for CDL_FILE in "$CDL_DOWNLOADS"/*; do
    [ -f "$CDL_FILE" ] || continue
    "$CDL_IMPORTER" store-import \
        --root "$CDL_OUT/public/releases" \
        --source "$CDL_FILE" \
        --name "downloads/${CDL_FILE##*/}"
done
printf 'Prepared installer: %s\n' "$CDL_INSTALL/controller.sh"
printf 'Prepared package catalog: %s\n' "$CDL_DOWNLOADS/installers.tsv"
printf 'Prepared release image volume: %s\n' "$CDL_OUT/public"
