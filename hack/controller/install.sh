#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -eu
set -f
umask 077

# The one-line entry a user runs as `curl -fL https://get.mobilex.kr | sh`.
# publish.sh writes the release origin it publishes under in place of this mark.
CDL_ORIGIN='__RELEASE_ORIGIN__'

CDL_RELEASE=
CDL_DISTRIBUTION=
CDL_FAMILY=
CDL_WINGET=

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

###########################################################
#   Detect Operating System and Distribution             #
###########################################################

case "$(uname -s)" in
    Linux)
        # WSL reports Linux, so it installs with the plain Linux packages.
        CDL_PLATFORM=linux
        if [ -r /etc/os-release ]; then
            . /etc/os-release
        elif [ -r /usr/lib/os-release ]; then
            . /usr/lib/os-release
        else
            fail 'Cannot read the Linux distribution from /etc/os-release.'
        fi
        CDL_RELEASE=${VERSION_ID:-rolling}
        CDL_FORMAT=
        for CDL_ID in ${ID:-} ${ID_LIKE:-}; do
            case "$CDL_ID" in
                ubuntu) CDL_FORMAT=deb; CDL_DISTRIBUTION=ubuntu; CDL_FAMILY=debian; break ;;
                debian) CDL_FORMAT=deb; CDL_DISTRIBUTION=debian; CDL_FAMILY=debian; break ;;
                fedora) CDL_FORMAT=rpm; CDL_DISTRIBUTION=fedora; CDL_FAMILY=fedora; break ;;
                rhel|centos) CDL_FORMAT=rpm; CDL_DISTRIBUTION=rhel; CDL_FAMILY=fedora; break ;;
                opensuse) CDL_FORMAT=rpm; CDL_DISTRIBUTION=opensuse; CDL_FAMILY=suse; break ;;
                suse) CDL_FORMAT=rpm; CDL_DISTRIBUTION=suse; CDL_FAMILY=suse; break ;;
                # Arch Linux is one rolling release; the VERSION_ID that its
                # container image writes names the build of that image.
                arch) CDL_FORMAT=pacman; CDL_DISTRIBUTION=arch; CDL_FAMILY=arch; CDL_RELEASE=rolling; break ;;
                alpine) CDL_FORMAT=apk; CDL_DISTRIBUTION=alpine; CDL_FAMILY=alpine; break ;;
            esac
        done
        [ -n "$CDL_FORMAT" ] \
            || fail "No installer is published for the ${ID:-unknown} Linux distribution."
        ;;
    Darwin)
        CDL_PLATFORM=macos
        CDL_FORMAT=cask
        # A root run installs the native package that the cask names.
        [ "$(id -u)" != 0 ] || CDL_FORMAT=pkg
        PATH=$PATH:/opt/homebrew/bin:/usr/local/bin
        export PATH
        ;;
    MINGW*|MSYS*|CYGWIN*)
        CDL_PLATFORM=windows
        CDL_FORMAT=winget
        CDL_RELEASE=11
        for CDL_CANDIDATE in winget.exe winget; do
            if command -v "$CDL_CANDIDATE" >/dev/null 2>&1; then
                CDL_WINGET=$CDL_CANDIDATE
                break
            fi
        done
        [ -n "$CDL_WINGET" ] \
            || fail 'The winget package manager is required to install on Windows.'
        ;;
    *)
        fail 'No installer is published for this operating system.'
        ;;
esac

###########################################################
#   Detect CPU Architecture                              #
###########################################################

case "$(uname -m)" in
    x86_64|amd64) CDL_BASEARCH=x86_64 ;;
    aarch64|arm64) CDL_BASEARCH=aarch64 ;;
    armv7l|armv7*) CDL_BASEARCH=armv7 ;;
    i386|i486|i586|i686) CDL_BASEARCH=x86 ;;
    *) fail 'No installer is published for this CPU architecture.' ;;
esac

case "$CDL_FORMAT:$CDL_BASEARCH" in
    deb:x86_64) CDL_ARCH=amd64; CDL_EXTENSION=.deb ;;
    deb:aarch64) CDL_ARCH=arm64; CDL_EXTENSION=.deb ;;
    deb:armv7) CDL_ARCH=armhf; CDL_EXTENSION=.deb ;;
    deb:x86) CDL_ARCH=i386; CDL_EXTENSION=.deb ;;
    rpm:x86_64) CDL_ARCH=x86_64; CDL_EXTENSION=.rpm ;;
    rpm:aarch64) CDL_ARCH=aarch64; CDL_EXTENSION=.rpm ;;
    rpm:armv7) CDL_ARCH=armv7hl; CDL_EXTENSION=.rpm ;;
    rpm:x86) CDL_ARCH=i686; CDL_EXTENSION=.rpm ;;
    pacman:x86_64) CDL_ARCH=x86_64; CDL_EXTENSION=.pkg.tar.zst ;;
    pacman:aarch64) CDL_ARCH=aarch64; CDL_EXTENSION=.pkg.tar.zst ;;
    pacman:armv7) CDL_ARCH=armv7h; CDL_EXTENSION=.pkg.tar.zst ;;
    pacman:x86) CDL_ARCH=i686; CDL_EXTENSION=.pkg.tar.zst ;;
    apk:x86_64) CDL_ARCH=x86_64; CDL_EXTENSION=.apk ;;
    apk:aarch64) CDL_ARCH=aarch64; CDL_EXTENSION=.apk ;;
    apk:armv7) CDL_ARCH=armv7; CDL_EXTENSION=.apk ;;
    apk:x86) CDL_ARCH=x86; CDL_EXTENSION=.apk ;;
    cask:x86_64) CDL_ARCH=x86_64; CDL_EXTENSION=.rb ;;
    cask:aarch64) CDL_ARCH=aarch64; CDL_EXTENSION=.rb ;;
    pkg:x86_64) CDL_ARCH=x86_64; CDL_EXTENSION=.pkg ;;
    pkg:aarch64) CDL_ARCH=aarch64; CDL_EXTENSION=.pkg ;;
    winget:x86_64) CDL_ARCH=x86_64; CDL_EXTENSION=.winget ;;
    winget:aarch64) CDL_ARCH=aarch64; CDL_EXTENSION=.winget ;;
    *) fail 'No installer is published for this CPU architecture.' ;;
esac

###########################################################
#   Resolve the Published Package                        #
###########################################################

case "$CDL_PLATFORM" in
    linux) CDL_NAME=wasm-direct-installer-linux-$CDL_DISTRIBUTION-$CDL_RELEASE-$CDL_ARCH$CDL_EXTENSION ;;
    macos) CDL_NAME=wasm-direct-installer-macos-$CDL_ARCH$CDL_EXTENSION ;;
    windows) CDL_NAME=wasm-direct-installer-windows-$CDL_RELEASE-$CDL_ARCH$CDL_EXTENSION ;;
    *) fail 'No installer is published for this platform.' ;;
esac
case "$CDL_NAME" in
    ''|.*|*[!a-zA-Z0-9._-]*) fail 'The resolved package name is invalid.' ;;
esac
CDL_URL=$CDL_ORIGIN/downloads/$CDL_NAME

###########################################################
#   Download the Published Package                       #
###########################################################

download() {
    # get.mobilex.kr answers a public download with a redirect to its stored
    # blob; -fL follows that redirect and keeps the public file name.
    if command -v curl >/dev/null 2>&1; then
        curl -fL --proto '=https' --proto-redir '=https' \
            --connect-timeout 15 --retry 3 --silent --show-error \
            --output "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        fail 'Install curl or wget before running this installer.'
    fi
}

case "$CDL_FORMAT" in
    deb|rpm|pacman|apk|cask|pkg)
        CDL_WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/wasm-direct-install.XXXXXX") \
            || fail 'Cannot create a temporary download directory.'
        trap 'rm -rf "$CDL_WORKDIR"' 0
        trap 'exit 1' 1 2 3 15
        CDL_PACKAGE=$CDL_WORKDIR/$CDL_NAME
        download "$CDL_URL" "$CDL_PACKAGE" \
            || fail "Could not download $CDL_NAME from $CDL_URL."
        [ -s "$CDL_PACKAGE" ] || fail "The downloaded package $CDL_NAME is empty."
        ;;
    winget)
        # WinGet downloads the package from the DataPond source.
        ;;
    *)
        fail 'No installer is published for this platform.'
        ;;
esac

###########################################################
#   Install the Published Package                        #
###########################################################

as_root() {
    if [ "$(id -u)" = 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo ${SUDO_ASKPASS:+-A} "$@"
    elif command -v doas >/dev/null 2>&1; then
        doas "$@"
    else
        fail 'Run this installer as root, or install sudo or doas.'
    fi
}

case "$CDL_FORMAT" in
    deb)
        # apt-get update ends with code 100 on one stale source of the
        # machine while it updates every other list, so the install goes on
        # and apt-get install names any dependency the lists still lack.
        as_root apt-get update || :
        as_root env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install -y --reinstall "$CDL_PACKAGE"
        ;;
    rpm)
        if [ "$CDL_FAMILY" = suse ]; then
            as_root zypper --non-interactive install --allow-unsigned-rpm "$CDL_PACKAGE"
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
    cask)
        # 교시: "의사를 확인한 경우에 강제 설치하며" A run without a terminal,
        # as the install command of VS Code starts it, has sudo ask the
        # password of an administrator through a dialog of macOS, the consent
        # UAC asks on Windows; Homebrew passes -A to sudo once SUDO_ASKPASS
        # names the program that asks.
        if [ -z "${SUDO_ASKPASS:-}" ] && ! sudo -n true 2>/dev/null \
            && ! (: < /dev/tty) 2>/dev/null; then
            SUDO_ASKPASS=$CDL_WORKDIR/askpass
            cat > "$SUDO_ASKPASS" <<'EOF'
#!/bin/sh
exec /usr/bin/osascript -e 'text returned of (display dialog "Data Pond would like to install its controller on this Mac. Enter the password of an administrator to allow this." default answer "" with hidden answer with title "Data Pond" with icon caution buttons {"Cancel", "OK"} default button "OK")'
EOF
            chmod 700 "$SUDO_ASKPASS"
            export SUDO_ASKPASS
        fi
        # The official native package installs Homebrew for Intel and Apple Silicon.
        if ! command -v brew >/dev/null 2>&1; then
            CDL_HOMEBREW_PACKAGE=$CDL_WORKDIR/Homebrew.pkg
            download "$CDL_ORIGIN/downloads/Homebrew.pkg" "$CDL_HOMEBREW_PACKAGE"
            as_root /usr/sbin/installer -pkg "$CDL_HOMEBREW_PACKAGE" -target /
        fi
        NONINTERACTIVE=1 HOMEBREW_NO_ASK=1 brew update
        # Homebrew installs a cask by its name in a tap alone, so the cask
        # joins the local tap of Data Pond under the name of its file.
        brew tap-new --no-git data-pond/local >/dev/null 2>&1 || :
        CDL_TAP=$(brew --repository data-pond/local)
        mkdir -p "$CDL_TAP/Casks"
        cp "$CDL_PACKAGE" "$CDL_TAP/Casks/$CDL_NAME"
        # Homebrew loads a cask of a tap only once it is trusted, so the
        # install trusts this one cask of the local tap.
        brew trust --cask "data-pond/local/${CDL_NAME%.rb}" >/dev/null 2>&1 || :
        NONINTERACTIVE=1 HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ASK=1 \
            brew reinstall --cask "data-pond/local/${CDL_NAME%.rb}"
        ;;
    pkg)
        # The macOS installer writes its progress to stderr beside every message.
        /usr/sbin/installer -pkg "$CDL_PACKAGE" -target / >&2
        ;;
    winget)
        # WinGet answers 0x8A150019 for a DataPond source that stands
        # already, so the install of the package answers the install.
        "$CDL_WINGET" source add --name DataPond --arg "$CDL_ORIGIN/winget" \
            --type Microsoft.Rest --trust-level trusted \
            --accept-source-agreements --disable-interactivity || :
        "$CDL_WINGET" install --id HoKim.DataPond --exact --source DataPond \
            --silent --accept-package-agreements --accept-source-agreements \
            --disable-interactivity
        ;;
    *)
        fail 'No installer is published for this platform.'
        ;;
esac
