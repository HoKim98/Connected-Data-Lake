#!/bin/sh
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

set -eu
umask 022

CDL_PROGRAM=
CDL_VERSION=
CDL_TARGET=
CDL_OUTPUT=
CDL_DIRECTORY=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || { printf 'Missing value: %s\n' "$1" >&2; exit 2; }
    case "$1" in
        --program) CDL_PROGRAM=$2 ;;
        --version) CDL_VERSION=$2 ;;
        --target) CDL_TARGET=$2 ;;
        --output) CDL_OUTPUT=$2 ;;
        *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift 2
done

[ -s "$CDL_PROGRAM" ] && [ -n "$CDL_VERSION" ] && [ -n "$CDL_TARGET" ] \
    && [ -n "$CDL_OUTPUT" ] \
    || { printf 'Required: --program --version --target --output\n' >&2; exit 2; }

# 교시: "vscode 지원을 추가한다. 즉, vscode extension 형태로도 컨트롤러를
# 설치하고, 콘솔 제어가 가능하게 한다."
# The VSIX of one platform: the extension entry, its manifest with the
# version of the release and the program of that platform beside them.
CDL_SOURCE=$CDL_DIRECTORY/../../crates/wasm-direct-vscode
mkdir -p "$(dirname -- "$CDL_OUTPUT")"
CDL_OUTPUT=$(CDPATH= cd -- "$(dirname -- "$CDL_OUTPUT")" && pwd)/$(basename -- "$CDL_OUTPUT")
CDL_STAGE=$CDL_OUTPUT.stage
rm -rf "$CDL_STAGE" "$CDL_OUTPUT"
mkdir -p "$CDL_STAGE/extension/bin"
field() {
    sed -n "s/^ *\"$1\": \"\\([^\"]*\\)\",*\$/\\1/p" "$CDL_SOURCE/package.json"
}
sed -e "s/^  \"version\": \"[^\"]*\"/  \"version\": \"$CDL_VERSION\"/" \
    "$CDL_SOURCE/package.json" > "$CDL_STAGE/extension/package.json"
cp "$CDL_SOURCE/extension.js" "$CDL_STAGE/extension/extension.js"
cp "$CDL_PROGRAM" "$CDL_STAGE/extension/bin/$(basename -- "$CDL_PROGRAM")"
chmod 755 "$CDL_STAGE/extension/bin/$(basename -- "$CDL_PROGRAM")"
cat > "$CDL_STAGE/extension.vsixmanifest" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">
  <Metadata>
    <Identity Language="en-US" Id="$(field name)" Version="$CDL_VERSION" Publisher="$(field publisher)" TargetPlatform="$CDL_TARGET"/>
    <DisplayName>$(field displayName)</DisplayName>
    <Description xml:space="preserve">$(field description)</Description>
    <Categories>Other</Categories>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="$(field vscode)"/>
    </Properties>
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Code"/>
  </Installation>
  <Dependencies/>
  <Assets>
    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/>
  </Assets>
</PackageManifest>
EOF
cat > "$CDL_STAGE/[Content_Types].xml" <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension=".js" ContentType="application/javascript"/><Default Extension=".json" ContentType="application/json"/><Default Extension=".vsixmanifest" ContentType="text/xml"/></Types>
EOF
(cd "$CDL_STAGE" && zip -q -X -nw -r "$CDL_OUTPUT" '[Content_Types].xml' \
    extension.vsixmanifest extension)
rm -rf "$CDL_STAGE"
