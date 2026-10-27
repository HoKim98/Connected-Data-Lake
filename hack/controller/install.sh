#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -eu
set -f
umask 077

###########################################################
#   Configure Installer                                   #
###########################################################

CDL_INDEX='__INSTALLER_INDEX__'
CDL_TAB=$(printf '\t')

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

###########################################################
#   Check OS / Dist                                       #
###########################################################

case "$(uname -s)" in
    Linux)
        CDL_PLATFORM=linux
        if [ -r /etc/os-release ]; then
            . /etc/os-release
        elif [ -r /usr/lib/os-release ]; then
            . /usr/lib/os-release
        else
            fail 'Cannot find the Linux distribution information.'
        fi
        CDL_DISTRIBUTIONS="${ID:-} ${ID_LIKE:-}"
        CDL_RELEASE=${VERSION_ID:-rolling}
        CDL_FORMAT=
        for CDL_DISTRIBUTION in $CDL_DISTRIBUTIONS; do
            case "$CDL_DISTRIBUTION" in
                debian|ubuntu|linuxmint|pop|elementary|raspbian|kali)
                    CDL_FORMAT=deb; CDL_FAMILY=debian; break ;;
                fedora|rhel|centos|rocky|almalinux|ol|amzn)
                    CDL_FORMAT=rpm; CDL_FAMILY=rhel; break ;;
                opensuse*|sles|sled|suse)
                    CDL_FORMAT=rpm; CDL_FAMILY=suse; break ;;
                arch|manjaro|endeavouros|artix)
                    CDL_FORMAT=pacman; CDL_FAMILY=arch; break ;;
                alpine)
                    CDL_FORMAT=apk; CDL_FAMILY=alpine; break ;;
            esac
        done
        [ -n "$CDL_FORMAT" ] || fail "No installer is published for ${ID:-Linux}."
        CDL_DISTRIBUTIONS="$CDL_DISTRIBUTIONS $CDL_FAMILY"
        ;;
    Darwin)
        CDL_PLATFORM=macos
        CDL_DISTRIBUTIONS=macos
        CDL_RELEASE=$(/usr/bin/sw_vers -productVersion)
        CDL_FORMAT=pkg
        ;;
    MINGW*|MSYS*|CYGWIN*|Windows*)
        if ! winget.exe source list --name DataPond >/dev/null 2>&1; then
            winget.exe source add --name DataPond \
                --arg "${CDL_INDEX%/downloads/*}/winget" --type Microsoft.Rest \
                --accept-source-agreements --disable-interactivity
        fi
        exec winget.exe install --id HoKim.DataPond --exact --source DataPond \
            --silent --accept-package-agreements --accept-source-agreements \
            --disable-interactivity --force
        ;;
    *) fail 'No installer is published for this operating system.' ;;
esac

case "$(uname -m)" in
    x86_64|amd64) CDL_ARCH=x86_64 ;;
    aarch64|arm64) CDL_ARCH=aarch64 ;;
    armv7l|armv7*) CDL_ARCH=armv7 ;;
    i386|i486|i586|i686) CDL_ARCH=x86 ;;
    *) fail 'No installer is published for this CPU architecture.' ;;
esac

###########################################################
#   Download Native Package                               #
###########################################################

download() {
    if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' --proto-redir '=https' --location --fail \
            --silent --show-error --connect-timeout 15 --retry 3 \
            "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O - "$1"
    else
        fail 'Install curl or wget before running this installer.'
    fi
}

digest() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 -r "$1"
    else
        fail 'Cannot find a SHA-256 utility.'
    fi
}

as_root() {
    if [ "$(id -u)" = 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    elif command -v doas >/dev/null 2>&1; then
        doas "$@"
    else
        fail 'Run this installer as root, or install sudo or doas.'
    fi
}

CDL_CATALOG=$(download "$CDL_INDEX")

CDL_SELECTED=
for CDL_DISTRIBUTION in $CDL_DISTRIBUTIONS; do
    for CDL_VERSION in "$CDL_RELEASE" "${CDL_RELEASE%%.*}" any; do
        CDL_SELECTED=$(
            printf '%s\n' "$CDL_CATALOG" |
                while IFS="$CDL_TAB" read -r CDL_OS CDL_DIST CDL_ROW_VERSION CDL_CPU CDL_KIND CDL_SHA CDL_FILE; do
                    if [ "$CDL_OS" = "$CDL_PLATFORM" ] \
                        && [ "$CDL_DIST" = "$CDL_DISTRIBUTION" ] \
                        && [ "$CDL_ROW_VERSION" = "$CDL_VERSION" ] \
                        && [ "$CDL_CPU" = "$CDL_ARCH" ] \
                        && [ "$CDL_KIND" = "$CDL_FORMAT" ]; then
                        printf '%s\t%s\n' "$CDL_SHA" "$CDL_FILE"
                    fi
                done
        )
        if [ -n "$CDL_SELECTED" ]; then
            break
        fi
    done
    [ -z "$CDL_SELECTED" ] || break
done
[ -n "$CDL_SELECTED" ] || fail "No installer is published for $CDL_PLATFORM/$CDL_RELEASE/$CDL_ARCH."

CDL_SHA=${CDL_SELECTED%%"$CDL_TAB"*}
CDL_FILE=${CDL_SELECTED#*"$CDL_TAB"}
case "$CDL_FILE" in
    ''|.*|*[!a-zA-Z0-9._-]*) fail 'Invalid installer file name.' ;;
esac
case "$CDL_SHA" in *[!a-f0-9]*) fail 'Invalid installer SHA-256.' ;; esac
[ "${#CDL_SHA}" = 64 ] || fail 'Invalid installer SHA-256.'
case "$CDL_FORMAT:$CDL_FILE" in
    deb:*.deb|rpm:*.rpm|pacman:*.pkg.tar.zst|apk:*.apk|pkg:*.pkg) ;;
    *) fail 'Invalid package format for this distribution.' ;;
esac
CDL_ATTEMPT=0
while :; do
    CDL_PACKAGE=${TMPDIR:-/tmp}/data-pond-$$-$CDL_ATTEMPT-$CDL_FILE
    if (set -C; : > "$CDL_PACKAGE") 2>/dev/null; then
        break
    fi
    CDL_ATTEMPT=$((CDL_ATTEMPT + 1))
    [ "$CDL_ATTEMPT" -lt 100 ] || fail 'Cannot create the downloaded package file.'
done
trap 'rm -f "$CDL_PACKAGE"' 0
trap 'exit 1' 1 2 3 15
download "${CDL_INDEX%/*}/$CDL_FILE" > "$CDL_PACKAGE"
CDL_ACTUAL=$(digest "$CDL_PACKAGE")
[ "${CDL_ACTUAL%% *}" = "$CDL_SHA" ] || fail "SHA-256 mismatch: $CDL_FILE."

###########################################################
#   Install Native Package                                #
###########################################################

case "$CDL_FORMAT" in
    deb)
        as_root apt-get update
        as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y "$CDL_PACKAGE"
        ;;
    rpm)
        if [ "$CDL_FAMILY" = suse ]; then
            as_root zypper --non-interactive install "$CDL_PACKAGE"
        elif command -v dnf >/dev/null 2>&1; then
            as_root dnf install -y "$CDL_PACKAGE"
        elif command -v yum >/dev/null 2>&1; then
            as_root yum install -y "$CDL_PACKAGE"
        else
            fail 'Cannot find the native RPM package manager.'
        fi
        ;;
    pacman)
        as_root pacman --upgrade --noconfirm "$CDL_PACKAGE"
        ;;
    apk)
        as_root apk add --allow-untrusted "$CDL_PACKAGE"
        ;;
    pkg)
        /usr/bin/open -W -a Installer "$CDL_PACKAGE"
        ;;
esac
