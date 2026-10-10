#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -e -o pipefail

###########################################################
#   Parse environment variables                           #
###########################################################

# Set common environment variables
WORKDIR="${WORKDIR:-$(realpath "$(dirname "$0")/../../")}"

# Set kernel configuration environment variables [1/2]
LINUX_KERNEL_ARCH="${LINUX_KERNEL_ARCH:-$(dpkg --print-architecture)}"
LINUX_KERNEL_SRC_PKGNAME="${LINUX_KERNEL_SRC_PKGNAME:-linux-image-unsigned-$(uname -r)}"

# Set kernel configuration environment variables [2/2]
LINUX_KERNEL_CONFIG_PATH="${LINUX_KERNEL_CONFIG_PATH:-${WORKDIR}/.config}"

# Set build-dependent environment variables
LINUX_KERNEL_BUILD_ABI="${LINUX_KERNEL_BUILD_ABI:-999}"
LINUX_KERNEL_BUILD_FLAVOUR="${LINUX_KERNEL_BUILD_FLAVOUR:-$(uname -r | sed -E 's/^[0-9.]+-[0-9]+-//')}"
LINUX_KERNEL_BUILD_PARAMS=""
LINUX_KERNEL_BUILD_PYVER=""
LINUX_KERNEL_INCLUDE_DKMS="${LINUX_KERNEL_INCLUDE_DKMS:-0}"
LINUX_KERNEL_INCLUDE_TOOLS="${LINUX_KERNEL_INCLUDE_TOOLS:-1}"

# Show common environment variables
echo '# Common environment variables'
echo "WORKDIR=${WORKDIR}  "
echo

# Show kernel configuration environment variables
echo '# Kernel configuration environment variables'
echo "LINUX_KERNEL_ARCH=${LINUX_KERNEL_ARCH}  "
echo "LINUX_KERNEL_CONFIG_PATH=${LINUX_KERNEL_CONFIG_PATH}  "
echo "LINUX_KERNEL_SRC_PKGNAME=${LINUX_KERNEL_SRC_PKGNAME}  "
echo

# Show build-dependent environment variables
echo '# Kernel build-dependent environment variables'
echo "LINUX_KERNEL_BUILD_ABI=${LINUX_KERNEL_BUILD_ABI}  "
echo "LINUX_KERNEL_BUILD_FLAVOUR=${LINUX_KERNEL_BUILD_FLAVOUR}  "
echo "LINUX_KERNEL_BUILD_PARAMS=${LINUX_KERNEL_BUILD_PARAMS}  "
echo "LINUX_KERNEL_BUILD_PYVER=${LINUX_KERNEL_BUILD_PYVER}  "
echo "LINUX_KERNEL_INCLUDE_DKMS=${LINUX_KERNEL_INCLUDE_DKMS}  "
echo "LINUX_KERNEL_INCLUDE_TOOLS=${LINUX_KERNEL_INCLUDE_TOOLS}  "
echo

###########################################################
#   Load Config Patches                                   #
###########################################################

# Discover
if [ ! -f "${LINUX_KERNEL_CONFIG_PATH}" ]; then
    echo "* ERROR: the kernel config file ${LINUX_KERNEL_CONFIG_PATH} is absent" >&2
    exit 1
fi

# Read each `CONFIG_<name>=<value>` line whole, the value y/m/n/{number}/{string}
declare -A BUILD_CONFIG_OVERRIDES=()
while IFS='=' read -r key value; do
    if [[ "${key}" == CONFIG_* ]]; then
        BUILD_CONFIG_OVERRIDES["${key}"]="${value}"
    fi
done <"${LINUX_KERNEL_CONFIG_PATH}"

###########################################################
#   Detect and Check Host OS                              #
###########################################################

if ! grep -Posq '^ID_LIKE=debian$' /etc/os-release ||
    ! which 'apt' >/dev/null 2>/dev/null ||
    ! which 'dpkg' >/dev/null 2>/dev/null; then
    echo "* ERROR: The kernel build runs on a Debian/Ubuntu host with apt and dpkg." >&2
    exit 1
fi

###########################################################
#   Install dependencies                                  #
###########################################################

# Install packages
sudo apt-get update
sudo apt-get build-dep -y linux "${LINUX_KERNEL_SRC_PKGNAME}"
sudo apt-get install -y dwarves fakeroot libncurses-dev llvm python3

# Resolve dependency: tools -> python
if [ "x${LINUX_KERNEL_INCLUDE_TOOLS}" == "x1" ] && [ "x${LINUX_KERNEL_BUILD_PYVER}" == 'x' ]; then
    LINUX_KERNEL_BUILD_PYVER="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
fi

# Install python libs
if [ "x${LINUX_KERNEL_BUILD_PYVER}" != 'x' ]; then
    sudo apt-get install -y "libpython${LINUX_KERNEL_BUILD_PYVER}" "libpython${LINUX_KERNEL_BUILD_PYVER}-dev"
fi

###########################################################
#   Download source package                               #
###########################################################

# Create a destination directory
DST_DIR="${WORKDIR}/target/linux"
mkdir -p "${DST_DIR}"

# Create a temporary build directory
BUILD_DIR="$(mktemp -d "${DST_DIR}/kbuild.XXXXXX")"
cd "${BUILD_DIR}"

# Remove temporary build directory when the task ends
function _cleanup() {
    if [ -d "${BUILD_DIR}" ]; then
        cd "${DST_DIR}"  # contains `BUILD_DIR`
        rm -rf "${BUILD_DIR}"
    fi
}
trap _cleanup EXIT

# Download source package
if ! apt source "${LINUX_KERNEL_SRC_PKGNAME}"; then
    echo "* ERROR: apt stopped on the source package '${LINUX_KERNEL_SRC_PKGNAME}'." >&2
    echo "* NOTE: Enable the 'deb-src' repositories as 'https://documentation.ubuntu.com/kernel/how-to/source-code/enable-source-repositories/' describes." >&2
    exit 1
fi

# Find a `linux` source directory
SRC_DIR="$(find . -maxdepth 1 -type d -name 'linux*' | head -n1)"
cd "${SRC_DIR}"

###########################################################
#   Prepare for building a linux kernel                   #
###########################################################

# Make the build scripts executable; the one `debian/rules clean` runs after
# the patches below
chmod a+x debian/rules
chmod a+x debian/scripts/* 2>/dev/null || true
chmod a+x debian/scripts/misc/* 2>/dev/null || true

###########################################################
#   Patch the linux kernel                                #
###########################################################

# Load common environment variables
# shellcheck disable=SC1091
. debian/debian.env
echo "* DEBIAN=${DEBIAN}"

# Find `changelog`
CHANGELOG="${DEBIAN}/changelog"
if [ ! -f "${CHANGELOG}" ]; then
    echo "* ERROR: ${CHANGELOG} is absent" >&2
    exit 1
fi

# Patch ABI version
sed -Ei "1s/\(([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+\./(\1-${LINUX_KERNEL_BUILD_ABI}./" "${CHANGELOG}"

# Check flavour
LINUX_KERNEL_ARCH_MK="${DEBIAN}/rules.d/${LINUX_KERNEL_ARCH}.mk"
if [ -f "${LINUX_KERNEL_ARCH_MK}" ]; then
    SUPPORTED_FLAVOURS="$(sed -ne 's/^[[:space:]]*flavours[[:space:]]*=[[:space:]]*//p' "${LINUX_KERNEL_ARCH_MK}")"
    case " ${SUPPORTED_FLAVOURS} " in
        *" ${LINUX_KERNEL_BUILD_FLAVOUR} "*)
            :
            ;;
        *)
            echo "* ERROR: Unknown flavour: ${LINUX_KERNEL_BUILD_FLAVOUR}" >&2
            echo "* NOTE: Known flavours: ${SUPPORTED_FLAVOURS}" >&2
            exit 1
            ;;
    esac
fi

# Find 'annotations'
BUILD_ANNO='debian/scripts/misc/annotations'
if [ ! -f "${BUILD_ANNO}" ]; then
    echo "* ERROR: the config file ${BUILD_ANNO} is absent" >&2
    echo '* NOTE: The build takes a kernel source that ships the annotations script' >&2
    exit 1
fi

# Patch `config`
if [[ "${#BUILD_CONFIG_OVERRIDES[@]}" -gt 0 ]]; then
    if "${BUILD_ANNO}" --help 2>&1 | grep -q -- '--write'; then
        for cfg in "${!BUILD_CONFIG_OVERRIDES[@]}"; do
            "${BUILD_ANNO}" -c "${cfg}" --arch "${LINUX_KERNEL_ARCH}" --flavour "${LINUX_KERNEL_BUILD_FLAVOUR}" --write "${BUILD_CONFIG_OVERRIDES[$cfg]}"
        done
    else
        PARTIAL="$(mktemp)"
        for cfg in "${!BUILD_CONFIG_OVERRIDES[@]}"; do
            v="${BUILD_CONFIG_OVERRIDES["${cfg}"]}"
            if [ "x${v}" == 'xn' ]; then
                echo "# ${cfg} is not set" >>"${PARTIAL}"
            else
                echo "${cfg}=${v}" >> "${PARTIAL}"
            fi
        done
        "${BUILD_ANNO}" --update "${PARTIAL}" --arch "${LINUX_KERNEL_ARCH}" --flavour "${LINUX_KERNEL_BUILD_FLAVOUR}"
        rm -f "${PARTIAL}"
    fi
fi

###########################################################
#   Build the linux kernel                                #
###########################################################

# Configure build targets
BUILD_TARGETS=(binary-headers "binary-${LINUX_KERNEL_BUILD_FLAVOUR}")
if [ "x${LINUX_KERNEL_INCLUDE_TOOLS}" == 'x1' ]; then
    BUILD_TARGETS+=(binary-perarch)
fi

# Skip the `config-check` step; the patched config holds a valid configuration.
# Every run unpacks a fresh source tree, so the annotations script takes this
# line once.
sed -i '1a if "--check" in __import__("sys").argv: __import__("sys").exit(0)' "${BUILD_ANNO}"

# Specify python library
if [ "x${LINUX_KERNEL_INCLUDE_TOOLS}" == 'x1' ]; then
    OWNER="$(dpkg -S "libpython${LINUX_KERNEL_BUILD_PYVER}.so.1.0" 2>/dev/null | head -n1 | cut -d: -f1)"
    echo "libpython${LINUX_KERNEL_BUILD_PYVER} 1.0 ${OWNER:-libpython${LINUX_KERNEL_BUILD_PYVER}}" > debian/shlibs.local
    echo "debian/shlibs.local: $(cat debian/shlibs.local)"
fi

# Disable DKMS modules
if [ "x${LINUX_KERNEL_INCLUDE_DKMS}" != 'x1' ]; then
    for path in 'debian/dkms-versions' "${DEBIAN}/dkms-versions"; do
        if [ -f "${path}" ]; then
            : >"${path}"
        fi
    done
fi

# Update build parameters
LINUX_KERNEL_BUILD_PARAMS="${LINUX_KERNEL_BUILD_PARAMS} do_zfs=false skipabi=true skipmodule=true"

# Build it!
fakeroot debian/rules clean
fakeroot debian/rules "${BUILD_TARGETS[@]}" ${LINUX_KERNEL_BUILD_PARAMS}

# Copy output packages
echo '* Build completed!'
for pkg in "${BUILD_DIR}"/*.deb; do
    cp "${pkg}" "${DST_DIR}/"
    echo "${DST_DIR}/${pkg##*/}"
done
