#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# 교시: "설치는 winget, deb, yum 등 패키징 방식만 허용한다. 예외는 없다."

# Prohibit errors
set -eu
umask 022

###########################################################
#   Configure Native Package                              #
###########################################################

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

CDL_PAYLOAD=
CDL_OUT=
CDL_FORMAT=
CDL_DISTRIBUTION=
CDL_RELEASE=
CDL_ARCH=
CDL_VERSION=
CDL_DEPENDENCIES=
CDL_EXECUTABLE=opt/wasm-direct/bin/wasm-direct-controller
CDL_APK_KEY=
CDL_GSTREAMER_RUNTIME=
CDL_MACOS_IDENTIFIER=${WASM_DIRECT_MACOS_IDENTIFIER:-}
CDL_MAINTAINER=${WASM_DIRECT_PACKAGE_MAINTAINER:-}
CDL_ORIGIN=${WASM_DIRECT_CONSOLE_ORIGIN:-}
CDL_RELEASE_ORIGIN=${WASM_DIRECT_RELEASE_ORIGIN:-}
CDL_DIRECTORY=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CDL_ENV_FILE=$CDL_DIRECTORY/../../.env
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || fail "Missing value: $1"
    case "$1" in
        --payload) CDL_PAYLOAD=$2 ;;
        --out) CDL_OUT=$2 ;;
        --format) CDL_FORMAT=$2 ;;
        --distribution) CDL_DISTRIBUTION=$2 ;;
        --release) CDL_RELEASE=$2 ;;
        --arch) CDL_ARCH=$2 ;;
        --version) CDL_VERSION=$2 ;;
        --depends) CDL_DEPENDENCIES=$2 ;;
        --executable) CDL_EXECUTABLE=$2 ;;
        --apk-signing-key) CDL_APK_KEY=$2 ;;
        --gstreamer-runtime) CDL_GSTREAMER_RUNTIME=$2 ;;
        --env-file) CDL_ENV_FILE=$2 ;;
        *) fail "Unknown argument: $1" ;;
    esac
    shift 2
done

if [ -f "$CDL_ENV_FILE" ]; then
    CDL_ENV_FILE=$(CDPATH= cd -- "$(dirname -- "$CDL_ENV_FILE")" && pwd)/$(basename -- "$CDL_ENV_FILE")
    . "$CDL_ENV_FILE"
fi
CDL_MACOS_IDENTIFIER=${CDL_MACOS_IDENTIFIER:-${WASM_DIRECT_MACOS_IDENTIFIER:-}}
CDL_MAINTAINER=${CDL_MAINTAINER:-${WASM_DIRECT_PACKAGE_MAINTAINER:-}}
CDL_ORIGIN=${CDL_ORIGIN:-${WASM_DIRECT_CONSOLE_ORIGIN:-}}
CDL_RELEASE_ORIGIN=${CDL_RELEASE_ORIGIN:-${WASM_DIRECT_RELEASE_ORIGIN:-}}
[ -n "$CDL_MAINTAINER" ] || fail 'WASM_DIRECT_PACKAGE_MAINTAINER is required in the environment or .env.'
case "$CDL_ORIGIN" in
    https://*) ;;
    *) fail 'WASM_DIRECT_CONSOLE_ORIGIN must be an HTTPS origin in the environment or .env.' ;;
esac

for CDL_COMPONENT in "$CDL_DISTRIBUTION" "$CDL_RELEASE" "$CDL_ARCH" "$CDL_VERSION"; do
    case "$CDL_COMPONENT" in
        ''|.*|*[!a-zA-Z0-9._+-]*) fail 'Invalid native package target.' ;;
    esac
done
case "$CDL_EXECUTABLE" in
    ''|/*|../*|*/../*|*/..) fail 'The executable must be inside the payload.' ;;
esac
CDL_LF='
'
case "$CDL_DEPENDENCIES" in
    *"$CDL_LF"*|*'%'*) fail 'Invalid dependency metadata.' ;;
esac
[ -n "$CDL_OUT" ] || fail 'An output directory is required.'
[ -d "$CDL_PAYLOAD" ] || fail 'A complete native installation payload is required.'
[ -s "$CDL_PAYLOAD/$CDL_EXECUTABLE" ] || fail 'The native controller is missing from the payload.'
CDL_PAYLOAD=$(CDPATH= cd -- "$CDL_PAYLOAD" && pwd)
mkdir -p "$CDL_OUT"
CDL_OUT=$(CDPATH= cd -- "$CDL_OUT" && pwd)
CDL_NAME=wasm-direct-controller
CDL_DESCRIPTION='Data Pond local resource controller'
CDL_LICENSE='GPL-3.0-or-later WITH Classpath-exception-2.0'
CDL_PLATFORM=linux

case "$CDL_FORMAT:$CDL_ARCH" in
    deb:x86_64) CDL_NATIVE_ARCH=amd64 ;;
    deb:aarch64) CDL_NATIVE_ARCH=arm64 ;;
    deb:armv7) CDL_NATIVE_ARCH=armhf ;;
    deb:x86) CDL_NATIVE_ARCH=i386 ;;
    rpm:armv7) CDL_NATIVE_ARCH=armv7hl ;;
    rpm:x86|pacman:x86) CDL_NATIVE_ARCH=i686 ;;
    pacman:armv7) CDL_NATIVE_ARCH=armv7h ;;
    rpm:x86_64|rpm:aarch64|pacman:x86_64|pacman:aarch64|apk:x86_64|apk:aarch64|apk:armv7|apk:x86)
        CDL_NATIVE_ARCH=$CDL_ARCH ;;
    pkg:x86_64|pkg:aarch64) CDL_NATIVE_ARCH=$CDL_ARCH; CDL_PLATFORM=macos ;;
    *) fail 'Invalid package format or CPU architecture.' ;;
esac
case "$CDL_FORMAT" in
    deb) CDL_EXTENSION=.deb ;;
    rpm) CDL_EXTENSION=.rpm ;;
    pacman) CDL_EXTENSION=.pkg.tar.zst ;;
    apk) CDL_EXTENSION=.apk ;;
    pkg) CDL_EXTENSION=.pkg ;;
esac
CDL_MAGIC=$(od -An -N 4 -tx1 "$CDL_PAYLOAD/$CDL_EXECUTABLE" | tr -d ' \n')
case "$CDL_PLATFORM:$CDL_MAGIC" in
    linux:7f454c46|macos:cffaedfe|macos:feedfacf|macos:cafebabe|macos:bebafeca|macos:cafebabf|macos:bfbafeca) ;;
    *) fail 'The payload must contain a native executable for its target OS.' ;;
esac
CDL_DESTINATION=$CDL_OUT/installers/$CDL_PLATFORM/$CDL_DISTRIBUTION/$CDL_RELEASE/$CDL_ARCH/$CDL_FORMAT
mkdir -p "$CDL_DESTINATION"
CDL_STAGE=$(mktemp -d "$CDL_OUT/.native-package.XXXXXX")
trap 'rm -rf "$CDL_STAGE"' 0
trap 'exit 1' 1 2 3 15
CDL_ROOT=$CDL_STAGE/root
CDL_PACKAGE=$CDL_STAGE/data-pond$CDL_EXTENSION
cp -a "$CDL_PAYLOAD" "$CDL_ROOT"
chmod 755 "$CDL_ROOT"
CDL_SIZE=$(du -sk "$CDL_ROOT")
CDL_SIZE=${CDL_SIZE%%[!0-9]*}
find "$CDL_ROOT" -type f -print > "$CDL_STAGE/files"

###########################################################
#   Build Native Package                                  #
###########################################################

case "$CDL_FORMAT" in
    deb)
        mkdir -p "$CDL_STAGE/debian" "$CDL_ROOT/DEBIAN"
        cat > "$CDL_STAGE/debian/control" <<EOF
Source: $CDL_NAME
Section: admin
Priority: optional
Maintainer: $CDL_MAINTAINER

Package: $CDL_NAME
Architecture: $CDL_NATIVE_ARCH
Description: $CDL_DESCRIPTION
EOF
        set -- "-x$CDL_NAME" "-l$CDL_ROOT/opt/wasm-direct/lib"
        : > "$CDL_STAGE/debian/shlibs.local"
        CDL_ELFS=0
        while IFS= read -r CDL_FILE; do
            CDL_FILE_MAGIC=$(od -An -N 4 -tx1 "$CDL_FILE" | tr -d ' \n')
            if [ "$CDL_FILE_MAGIC" = 7f454c46 ]; then
                set -- "$@" "-e$CDL_FILE"
                CDL_ELFS=$((CDL_ELFS + 1))
                CDL_SONAME=$(readelf -d "$CDL_FILE" | sed -n 's/.*(SONAME).*\[\(.*\)\].*/\1/p')
                case "$CDL_SONAME" in
                    *.so.*)
                        printf '%s %s %s (= %s)\n' "${CDL_SONAME%%.so.*}" \
                            "${CDL_SONAME#*.so.}" "$CDL_NAME" "$CDL_VERSION" \
                            >> "$CDL_STAGE/debian/shlibs.local"
                        ;;
                esac
            fi
        done < "$CDL_STAGE/files"
        [ "$CDL_ELFS" -gt 0 ] || fail 'No ELF executable is available for dependency discovery.'
        CDL_SHLIBS=$(CDPATH= cd -- "$CDL_STAGE" && dpkg-shlibdeps -O "$@")
        case "$CDL_SHLIBS" in
            shlibs:Depends=*) CDL_SHLIBS=${CDL_SHLIBS#shlibs:Depends=} ;;
            *) fail 'dpkg-shlibdeps did not produce dependency metadata.' ;;
        esac
        if [ -n "$CDL_DEPENDENCIES" ]; then
            CDL_SHLIBS="$CDL_SHLIBS, $CDL_DEPENDENCIES"
        fi
        cat > "$CDL_ROOT/DEBIAN/control" <<EOF
Package: $CDL_NAME
Version: $CDL_VERSION
Architecture: $CDL_NATIVE_ARCH
Maintainer: $CDL_MAINTAINER
Section: admin
Priority: optional
Installed-Size: $CDL_SIZE
Depends: $CDL_SHLIBS
Homepage: $CDL_ORIGIN
Description: $CDL_DESCRIPTION
EOF
        chmod 755 "$CDL_ROOT/DEBIAN"
        chmod 644 "$CDL_ROOT/DEBIAN/control"
        for CDL_HOOK in postinst prerm postrm; do
            install -m 755 "$CDL_DIRECTORY/debian/$CDL_HOOK" "$CDL_ROOT/DEBIAN/$CDL_HOOK"
        done
        if [ -f "$CDL_ROOT/etc/wasm-direct/controller.json" ]; then
            printf '%s\n' /etc/wasm-direct/controller.json > "$CDL_ROOT/DEBIAN/conffiles"
        fi
        dpkg-deb --root-owner-group --build "$CDL_ROOT" "$CDL_PACKAGE"
        ;;
    rpm)
        [ -n "$CDL_DEPENDENCIES" ] || fail 'RPM runtime dependencies are required.'
        find "$CDL_ROOT" \( -type f -o -type l \) -print > "$CDL_STAGE/rpm-paths"
        printf '%s\n' '%defattr(-,root,root,-)' > "$CDL_STAGE/controller.files"
        while IFS= read -r CDL_FILE; do
            CDL_FILE=${CDL_FILE#"$CDL_ROOT"}
            case "$CDL_FILE" in *'%'*|*'"'*|*"$CDL_LF"*) fail 'Invalid RPM payload path.' ;; esac
            if [ "$CDL_FILE" = /etc/wasm-direct/controller.json ]; then
                printf '%%config(noreplace) ' >> "$CDL_STAGE/controller.files"
            fi
            printf '"%s"\n' "$CDL_FILE" >> "$CDL_STAGE/controller.files"
        done < "$CDL_STAGE/rpm-paths"
        cat > "$CDL_STAGE/controller.spec" <<EOF
Name: $CDL_NAME
Version: $CDL_VERSION
Release: 1
Summary: $CDL_DESCRIPTION
License: $CDL_LICENSE
URL: $CDL_ORIGIN
Requires: $CDL_DEPENDENCIES

%description
$CDL_DESCRIPTION

%post -f $CDL_DIRECTORY/rpm/post

%preun -f $CDL_DIRECTORY/rpm/preun

%postun -f $CDL_DIRECTORY/rpm/postun

%files -f $CDL_STAGE/controller.files
EOF
        # --target names the payload arch, so a build host of another
        # arch packs it.
        rpmbuild -bb --target "$CDL_NATIVE_ARCH" --buildroot "$CDL_ROOT" \
            --define "_topdir $CDL_STAGE" --define "_rpmdir $CDL_STAGE" \
            --define '_rpmfilename data-pond.rpm' \
            --define '_build_id_links none' --define 'debug_package %{nil}' \
            --define '__os_install_post %{nil}' "$CDL_STAGE/controller.spec"
        ;;
    pacman)
        [ -n "$CDL_DEPENDENCIES" ] || fail 'ALPM runtime dependencies are required.'
        cat > "$CDL_ROOT/.PKGINFO" <<EOF
pkgname = $CDL_NAME
pkgbase = $CDL_NAME
xdata = pkgtype=pkg
pkgver = $CDL_VERSION-1
pkgdesc = $CDL_DESCRIPTION
url = $CDL_ORIGIN
builddate = $(date +%s)
packager = $CDL_MAINTAINER
size = $((CDL_SIZE * 1024))
arch = $CDL_NATIVE_ARCH
license = $CDL_LICENSE
EOF
        CDL_OLD_IFS=$IFS
        IFS=' '
        set -f
        for CDL_DEPENDENCY in $CDL_DEPENDENCIES; do
            printf 'depend = %s\n' "$CDL_DEPENDENCY" >> "$CDL_ROOT/.PKGINFO"
        done
        set +f
        IFS=$CDL_OLD_IFS
        if [ -f "$CDL_ROOT/etc/wasm-direct/controller.json" ]; then
            printf 'backup = etc/wasm-direct/controller.json\n' >> "$CDL_ROOT/.PKGINFO"
        fi
        install -m 644 "$CDL_DIRECTORY/arch/install" "$CDL_ROOT/.INSTALL"
        bsdtar -cf "$CDL_STAGE/mtree" --format=mtree \
            --options='!all,use-set,type,uid,gid,mode,time,size,sha256' \
            -C "$CDL_ROOT" .
        gzip -n "$CDL_STAGE/mtree"
        mv "$CDL_STAGE/mtree.gz" "$CDL_ROOT/.MTREE"
        (
            CDPATH= cd -- "$CDL_ROOT"
            bsdtar --uid 0 --gid 0 --zstd -cf "$CDL_PACKAGE" \
                .PKGINFO .MTREE .INSTALL *
        )
        ;;
    apk)
        [ -s "$CDL_APK_KEY" ] || fail 'An Alpine package signing key is required.'
        [ -n "$CDL_DEPENDENCIES" ] || fail 'APK runtime dependencies are required.'
        mkdir -p "$CDL_STAGE/src" "$CDL_STAGE/pkg" "$CDL_STAGE/tmp" "$CDL_STAGE/repository"
        env CDL_PACKAGE_VERSION="$CDL_VERSION" \
            CDL_PACKAGE_ORIGIN="$CDL_ORIGIN" \
            PACKAGER="$CDL_MAINTAINER" \
            CDL_PACKAGE_ARCH="$CDL_NATIVE_ARCH" \
            CDL_PACKAGE_DEPENDENCIES="$CDL_DEPENDENCIES" \
            CDL_PACKAGE_PAYLOAD="$CDL_ROOT" PACKAGER_PRIVKEY="$CDL_APK_KEY" \
            SOURCE_DATE_EPOCH="$(date +%s)" \
            srcdir="$CDL_STAGE/src" pkgbasedir="$CDL_STAGE/pkg" tmpdir="$CDL_STAGE/tmp" \
            abuild -F -d -C "$CDL_DIRECTORY/alpine" \
            -P "$CDL_STAGE/repository" -s "$CDL_STAGE/src" \
            -D "$CDL_DESCRIPTION" rootpkg
        mv "$CDL_STAGE/repository/controller/$CDL_NATIVE_ARCH/$CDL_NAME-$CDL_VERSION-r0.apk" "$CDL_PACKAGE"
        ;;
    pkg)
        # 교시: "맥OS 의 경우 brew cask 를 사용한다."
        # 교시: "서명은 추후 교시할 때까지 사용하지 않는다."
        case "$CDL_MACOS_IDENTIFIER" in
            ''|.*|*[!a-zA-Z0-9.-]*) fail 'WASM_DIRECT_MACOS_IDENTIFIER is required in the environment or .env.' ;;
        esac
        case "$CDL_RELEASE_ORIGIN" in
            https://*) ;;
            *) fail 'WASM_DIRECT_RELEASE_ORIGIN must be an HTTPS origin in the environment or .env.' ;;
        esac
        [ -z "$CDL_DEPENDENCIES" ] || fail 'The macOS product includes its native package dependencies.'
        [ -s "$CDL_GSTREAMER_RUNTIME" ] || fail 'The complete official GStreamer runtime package is required.'
        [ "$CDL_EXECUTABLE" = 'Library/Application Support/Data Pond/bin/wasm-direct-controller' ] \
            || fail 'The macOS executable must use the Data Pond application support directory.'
        CDL_MACOS_ASSETS=$CDL_DIRECTORY/../../deploy/controller/macos
        mkdir -p "$CDL_ROOT/Library/LaunchAgents" "$CDL_ROOT/Library/LaunchDaemons" "$CDL_STAGE/scripts"
        sed "s/@IDENTIFIER@/$CDL_MACOS_IDENTIFIER/g" \
            "$CDL_MACOS_ASSETS/launchd.plist" \
            > "$CDL_ROOT/Library/LaunchDaemons/DataPond.plist"
        chmod 644 "$CDL_ROOT/Library/LaunchDaemons/DataPond.plist"
        # 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."
        sed "s/@IDENTIFIER@/$CDL_MACOS_IDENTIFIER/g" \
            "$CDL_MACOS_ASSETS/launchagent.plist" \
            > "$CDL_ROOT/Library/LaunchAgents/DataPond.plist"
        chmod 644 "$CDL_ROOT/Library/LaunchAgents/DataPond.plist"
        sed "s/@IDENTIFIER@/$CDL_MACOS_IDENTIFIER/g" \
            "$CDL_MACOS_ASSETS/takeover.plist" \
            > "$CDL_ROOT/Library/LaunchDaemons/DataPondTakeover.plist"
        chmod 644 "$CDL_ROOT/Library/LaunchDaemons/DataPondTakeover.plist"
        install -m 755 "$CDL_DIRECTORY/macos/postinstall" "$CDL_STAGE/scripts/postinstall"
        mkdir -p "$CDL_STAGE/packages"
        pkgbuild --root "$CDL_ROOT" --identifier "$CDL_MACOS_IDENTIFIER" \
            --version "$CDL_VERSION" --install-location / --ownership recommended \
            --scripts "$CDL_STAGE/scripts" "$CDL_STAGE/packages/data-pond.pkg"
        # 교시: "gstreamer 가 설치하는 의존성을 왜 니 좆대로 쳐 없애지? 의존성이 뭔지 몰라?"
        set --
        CDL_GSTREAMER_ROOT=$CDL_STAGE/gstreamer-runtime
        pkgutil --expand "$CDL_GSTREAMER_RUNTIME" "$CDL_GSTREAMER_ROOT"
        for CDL_COMPONENT in "$CDL_GSTREAMER_ROOT"/*.pkg; do
            [ -d "$CDL_COMPONENT" ] || fail 'The official GStreamer component package is missing.'
            CDL_COMPONENT_PACKAGE=$CDL_STAGE/packages/${CDL_COMPONENT##*/}
            pkgutil --flatten "$CDL_COMPONENT" "$CDL_COMPONENT_PACKAGE"
            set -- "$@" --package "$CDL_COMPONENT_PACKAGE"
        done
        set -- "$@" --package "$CDL_STAGE/packages/data-pond.pkg"
        productbuild --synthesize "$@" "$CDL_STAGE/Distribution.in"
        # 교시: 앱 이름은 "Data Pond"로 한다.
        sed '/<installer-gui-script/a\
    <title>Data Pond</title>
' "$CDL_STAGE/Distribution.in" > "$CDL_STAGE/Distribution"
        productbuild --distribution "$CDL_STAGE/Distribution" \
            --package-path "$CDL_STAGE/packages" "$CDL_PACKAGE"
        CDL_HOST_ARCH=$CDL_ARCH
        if [ "$CDL_HOST_ARCH" = aarch64 ]; then
            CDL_HOST_ARCH=arm64
        fi
        CDL_PACKAGE_SHA=$(openssl dgst -sha256 -r "$CDL_PACKAGE")
        CDL_PACKAGE_SHA=${CDL_PACKAGE_SHA%% *}
        CDL_CASK=${CDL_DESTINATION%/pkg}/cask
        mkdir -p "$CDL_CASK"
        sed -e "s/@IDENTIFIER@/$CDL_MACOS_IDENTIFIER/g" \
            -e "s/@VERSION@/$CDL_VERSION/g" \
            -e "s/@ARCH@/$CDL_ARCH/g" \
            -e "s/@ARCHITECTURE@/$CDL_HOST_ARCH/g" \
            -e "s/@SHA256@/$CDL_PACKAGE_SHA/g" \
            -e "s|@ORIGIN@|${CDL_ORIGIN%/}|g" \
            -e "s|@RELEASE_ORIGIN@|${CDL_RELEASE_ORIGIN%/}|g" \
            "$CDL_MACOS_ASSETS/cask.rb.in" \
            > "$CDL_CASK/wasm-direct-installer-macos-$CDL_ARCH.rb"
        ;;
esac

###########################################################
#   Publish Completed Package                             #
###########################################################

[ -s "$CDL_PACKAGE" ] || fail 'The native package builder produced no package.'
install -m 644 "$CDL_PACKAGE" "$CDL_DESTINATION/data-pond$CDL_EXTENSION"
printf 'Prepared native package: %s\n' "$CDL_DESTINATION/data-pond$CDL_EXTENSION"
