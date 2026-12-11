#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며,
# 이 파일들은 당연하겠지만 별도의 컨테이너 이미지 volume mount 로 제공한다."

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
    cp "$1" "$CDL_DOWNLOADS/$2"
    chmod 644 "$CDL_DOWNLOADS/$2"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$CDL_PLATFORM" "$CDL_DISTRIBUTION" "$CDL_RELEASE" \
        "$CDL_ARCH" "$CDL_FORMAT" "$CDL_FILE_SHA" "$2" \
        >> "$CDL_STAGE/installers.tsv"
}

# 교시: "모든 작업에 파이썬을 절대로 사용할 수 없다. 완전 금기 행위다. 스크립트는 모두 본쉘로 하고"
# Prints the installer object of one architecture from a WinGet REST
# manifest in the deploy/controller/windows/winget-rest.json layout.
installer() {
    sed -n "/^        \"Architecture\": \"$2\",\$/,/^      }/p" "$1" | sed -e '$d'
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
        macos:cask) CDL_EXTENSION=.rb; CDL_MAGIC= ;;
        windows:msix) CDL_EXTENSION=.msix; CDL_MAGIC=504b0304 ;;
        windows:exe) CDL_EXTENSION=.exe; CDL_MAGIC=4d5a ;;
        windows:winget) CDL_EXTENSION=.winget; CDL_MAGIC= ;;
        *) fail "Invalid native package target: $CDL_GROUP" ;;
    esac
    # 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른 설치 과정이 일절 없어야 한다."
    if [ "$CDL_PLATFORM:$CDL_FORMAT" = macos:cask ]; then
        [ -s "$CDL_RELEASES/Homebrew.pkg" ] \
            || fail 'The macOS cask requires its official Homebrew.pkg bootstrap package.'
    fi
    set -- "$CDL_GROUP"/*"$CDL_EXTENSION"
    [ "$#" = 1 ] && [ -s "$1" ] || fail "Expected one native package: $CDL_GROUP"
    CDL_PACKAGE=$1
    if [ -n "$CDL_MAGIC" ]; then
        CDL_ACTUAL=$(od -An -N 4 -tx1 "$CDL_PACKAGE" | tr -d ' \n')
        case "$CDL_ACTUAL" in
            "$CDL_MAGIC"*) ;;
            *) fail "Invalid native package content: $CDL_PACKAGE" ;;
        esac
    fi
    CDL_PUBLIC_ARCH=$CDL_ARCH
    case "$CDL_PLATFORM:$CDL_FORMAT:$CDL_ARCH" in
        linux:deb:x86_64) CDL_PUBLIC_ARCH=amd64 ;;
        linux:deb:aarch64) CDL_PUBLIC_ARCH=arm64 ;;
        linux:deb:armv7) CDL_PUBLIC_ARCH=armhf ;;
        linux:deb:x86) CDL_PUBLIC_ARCH=i386 ;;
    esac
    CDL_FILENAME=wasm-direct-installer-$CDL_PLATFORM-$CDL_DISTRIBUTION-$CDL_RELEASE-$CDL_PUBLIC_ARCH$CDL_EXTENSION
    if [ "$CDL_PLATFORM" = windows ]; then
        CDL_FILENAME=wasm-direct-installer-windows-$CDL_RELEASE-$CDL_ARCH$CDL_EXTENSION
    fi
    # 교시: "맥OS 의 경우 brew cask 를 사용한다."
    if [ "$CDL_PLATFORM" = macos ]; then
        CDL_FILENAME=wasm-direct-installer-macos-$CDL_ARCH$CDL_EXTENSION
    fi
    publish "$CDL_PACKAGE" "$CDL_FILENAME"
    if [ "$CDL_PLATFORM:$CDL_FORMAT" = windows:exe ]; then
        [ -s "$CDL_GROUP/winget.json" ] || fail "WinGet metadata is missing: $CDL_GROUP"
        # 교시: "운영체제의 경우, x86_64, aarch64(Mac M1+ 포함) 의 두 주요 아키텍처를 반드시 지원한다."
        # One WinGet package version lists the installer of every architecture.
        if [ -s "$CDL_STAGE/winget.json" ]; then
            {
                sed -n '1,/^      "Installers": \[{$/p' "$CDL_STAGE/winget.json"
                CDL_SEPARATOR=
                for CDL_INSTALLER_ARCH in arm64 x64; do
                    CDL_INSTALLER=$(installer "$CDL_GROUP/winget.json" "$CDL_INSTALLER_ARCH")
                    [ -n "$CDL_INSTALLER" ] \
                        || CDL_INSTALLER=$(installer "$CDL_STAGE/winget.json" "$CDL_INSTALLER_ARCH")
                    [ -n "$CDL_INSTALLER" ] || continue
                    printf '%s%s\n' "$CDL_SEPARATOR" "$CDL_INSTALLER"
                    CDL_SEPARATOR='      }, {
'
                done
                sed -n '/^      }]$/,$p' "$CDL_STAGE/winget.json"
            } > "$CDL_STAGE/winget.next.json"
            cp -f "$CDL_STAGE/winget.next.json" "$CDL_STAGE/winget.json"
        else
            cp -f "$CDL_GROUP/winget.json" "$CDL_STAGE/winget.json"
        fi
        install -m 644 "$CDL_STAGE/winget.json" "$CDL_DOWNLOADS/winget.json"
        # package-winget.sh emits the matching manifest beside its EXE.
        if [ ! -d "${CDL_GROUP%/exe}/winget" ]; then
            CDL_MANIFEST=${CDL_PACKAGE%.exe}.winget
            [ -s "$CDL_MANIFEST" ] || fail "WinGet manifest is missing: $CDL_MANIFEST"
            CDL_FORMAT=winget
            publish "$CDL_MANIFEST" "${CDL_FILENAME%.exe}.winget"
            CDL_FORMAT=exe
        fi
    fi
done

###########################################################
#   Publish Unified Installer                             #
###########################################################

while IFS= read -r CDL_LINE || [ -n "$CDL_LINE" ]; do
    case "$CDL_LINE" in
        "CDL_INDEX='__INSTALLER_INDEX__'")
            printf "CDL_INDEX='%s/downloads/installers.tsv'\n" "$CDL_ORIGIN"
            ;;
        "CDL_ORIGIN='__RELEASE_ORIGIN__'")
            printf "CDL_ORIGIN='%s'\n" "$CDL_ORIGIN"
            ;;
        *) printf '%s\n' "$CDL_LINE" ;;
    esac
done < "$CDL_DIRECTORY/install.sh" > "$CDL_STAGE/controller.sh"
install -m 644 "$CDL_STAGE/controller.sh" "$CDL_INSTALL/controller.sh"
install -m 644 "$CDL_STAGE/installers.tsv" "$CDL_DOWNLOADS/installers.tsv"

# 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를 무중단 배포하라."
# Each controller row of the manifest names the blob of its binary, so the
# update owner of every release reads its successor in one 200 answer, the
# owners of 2026.11.433 to 442 that take the 307 place as a path included;
# the named links keep their 307 for the people who download them. The
# installer rows (exe and msix) name their blob too: the update owner of the
# earlier controllers (2026.11.390) reads every row and wants the SHA-256 in
# the url of each ("driver metadata requires HTTPS and SHA-256"), so with the
# blob in every row it crosses to this release by its own update.
if [ -f "$CDL_DOWNLOADS/manifest.json" ]; then
    sed -e '/"format":"binary"/s#"url":"\([^"]*\)/downloads/[^"]*","sha256":"\([0-9a-f]*\)"#"url":"\1/downloads/blobs/\2.blob","sha256":"\2"#' \
        -e '/"format":"exe"/s#"sha256":"\([0-9a-f]*\)","url":"\([^"]*\)/downloads/[^"]*"#"sha256":"\1","url":"\2/downloads/blobs/\1.blob"#' \
        -e '/"format":"msix"/s#"sha256":"\([0-9a-f]*\)","url":"\([^"]*\)/downloads/[^"]*"#"sha256":"\1","url":"\2/downloads/blobs/\1.blob"#' \
        "$CDL_DOWNLOADS/manifest.json" > "$CDL_STAGE/manifest.json"
    install -m 644 "$CDL_STAGE/manifest.json" "$CDL_DOWNLOADS/manifest.json"
    # The installer reads its rows from installer.json, a JSON document of
    # their own, so the release after this one leaves them out of the
    # manifest that the update owners of 2026.11.390 read in whole.
    {
        printf '[\n'
        grep '^{"kind":"wasm-direct-installer",' "$CDL_STAGE/manifest.json" | sed '$s/,$//'
        printf ']\n'
    } > "$CDL_STAGE/installer.json"
    install -m 644 "$CDL_STAGE/installer.json" "$CDL_DOWNLOADS/installer.json"
fi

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
# 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈 SCRATCH 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image volume 형태로 마운트해 서빙해야 한다."
chmod -R a+rX "$CDL_OUT/public"
printf 'Prepared installer: %s\n' "$CDL_INSTALL/controller.sh"
printf 'Prepared package catalog: %s\n' "$CDL_DOWNLOADS/installers.tsv"
printf 'Prepared release image volume: %s\n' "$CDL_OUT/public"
