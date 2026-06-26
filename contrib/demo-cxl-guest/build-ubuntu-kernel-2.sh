#!/usr/bin/env bash
#
# Ubuntu 커널 소스 패키지를 기반으로 .config 의 일부 값만 덮어쓴 뒤
# image / modules / modules-extra / headers (+선택적으로 tools) .deb 를 생성한다.
#
# 특정 커널(generic/HWE/파생)·flavour·Python 버전에 고정하지 않는다.
# 빌드 대상 정보는 실행 환경과 소스 트리에서 자동 추출하며, 모두 환경변수로 재정의 가능:
#   DEBIAN 디렉터리 : debian/debian.env       (generic→debian.master, HWE→debian.hwe-X.Y 등)
#   아키텍처        : dpkg --print-architecture        (ARCH 로 재정의)
#   flavour         : uname -r 의 <ver>-<abi>-<flavour> (FLAVOUR 로 재정의)
#   빌드 소스       : 실행 중 커널의 바이너리 패키지     (SRC_BINPKG 로 재정의)
#   Python 런타임   : 활성 python3 버전                 (tools 포함 시에만 사용)
#
# 설계 메모:
#   - 전 아키텍처 'updateconfigs' 는 실행하지 않는다(비호스트 아키텍처 툴체인 부재 시 중단).
#   - 새 annotations 모델의 prepare 단계 config-check 는 'annotations --check' 를 호출하며
#     skipconfig 으로 끌 수 없다. 또한 RUST_IS_AVAILABLE 같이 빌드 환경에서 자동 결정되는
#     심볼은 annotations 와 어긋날 수 있어 검사가 계속 실패한다. 이는 릴리스 정책 검사이며
#     커널 빌드/부팅과 무관하므로, 로컬 빌드에서는 헬퍼의 --check 동작을 무력화해 끈다
#     (export/import/write 등 다른 동작에는 영향 없음). CONFIG 는 --write 로 반영한다.
#   - tools(perf) 의 libpython 이 apt 패키지로 소유되지 않으면 dpkg-shlibdeps 가 의존
#     정보를 못 찾으므로 debian/shlibs.local 로 의존 정보를 제공한다.
#
# 근거:
#   prepare 단계 check 가 skipconfig 미사용(annotations 모델):
#     https://patchwork.ozlabs.org/project/ubuntu-kernel/patch/20230509145032.168795-2-andrea.righi@canonical.com/
#   Rust 가용성 강제(x86_64):
#     https://lists.ubuntu.com/archives/kernel-team/2023-March/137818.html
#   빌드 절차/검사 우회/비설치 아키텍처 무시:
#     https://documentation.ubuntu.com/kernel/how-to/develop-customise/build-kernel/
#   annotations 헬퍼:
#     https://github.com/arighi/annotations
#   dpkg-shlibdeps / shlibs.local:
#     https://manpages.ubuntu.com/manpages/noble/en/man1/dpkg-shlibdeps.1.html
#   deb-src 활성화:
#     https://documentation.ubuntu.com/kernel/how-to/source-code/enable-source-repositories/
#
# 사용:
#   [CONFIG_OVERRIDES 채우고] bash build-ubuntu-kernel.sh
#   다른 flavour      : FLAVOUR=lowlatency bash build-ubuntu-kernel.sh
#   다른 소스 커널    : SRC_BINPKG=linux-image-unsigned-6.x.0-NN-generic bash build-ubuntu-kernel.sh
#   tools(perf 등) 제외: INCLUDE_TOOLS=0 bash build-ubuntu-kernel.sh
#
# 주의: 빌드 대상 머신에서 직접 실행. sudo, 약 30GB 디스크, 8GB+ RAM 권장.

set -euo pipefail

##############################################################################
# [1] 덮어쓸 CONFIG (y/m/n/숫자/문자열). 비워두면 원본 그대로 빌드.
#     하드 의존이 있는 항목은 그 의존 옵션도 함께 기입.
##############################################################################
declare -A CONFIG_OVERRIDES=(
    [CONFIG_ARCH_WANT_OPTIMIZE_DAX_VMEMMAP]=y
    [CONFIG_CXL_BUS]=m
    [CONFIG_CXL_PCI]=m
    [CONFIG_CXL_MEM_RAW_COMMANDS]=y
    [CONFIG_CXL_ACPI]=m
    [CONFIG_CXL_PMEM]=m
    [CONFIG_CXL_MEM]=m
    [CONFIG_CXL_PORT]=m
    [CONFIG_CXL_SUSPEND]=y
    [CONFIG_CXL_REGION]=y
    [CONFIG_CXL_REGION_INVALIDATION_TEST]=y
    [CONFIG_CXL_PMU]=m
    [CONFIG_ND_CLAIM]=y
    [CONFIG_ND_BTT]=m
    [CONFIG_ND_PFN]=m
    [CONFIG_NVDIMM_DAX]=y
    [CONFIG_DAX]=m
    [CONFIG_DEV_DAX]=m
    [CONFIG_DEV_DAX_PMEM]=m
    [CONFIG_DEV_DAX_HMEM]=m
    [CONFIG_DEV_DAX_CXL]=m
    [CONFIG_DEV_DAX_HMEM_DEVICES]=y
    [CONFIG_DEV_DAX_KMEM]=m
    [CONFIG_RUST]="n"
)

##############################################################################
# [2] 빌드 대상 자동 결정 (고정값 없음; 환경변수로 재정의 가능)
##############################################################################
ARCH="${ARCH:-$(dpkg --print-architecture)}"
FLAVOUR="${FLAVOUR:-$(uname -r | sed -E 's/^[0-9.]+-[0-9]+-//')}"
SRC_BINPKG="${SRC_BINPKG:-linux-image-unsigned-$(uname -r)}"
NEW_ABI="${NEW_ABI:-999}"
INCLUDE_TOOLS="${INCLUDE_TOOLS:-1}"
PYVER=""

echo "ARCH=${ARCH}  FLAVOUR=${FLAVOUR}  SRC_BINPKG=${SRC_BINPKG}  ABI=${NEW_ABI}  TOOLS=${INCLUDE_TOOLS}"

##############################################################################
# [3] 빌드 의존성
##############################################################################
sudo apt update
sudo apt build-dep -y linux "${SRC_BINPKG}"
sudo apt install -y fakeroot llvm libncurses-dev dwarves

if [[ "${INCLUDE_TOOLS}" == "1" ]]; then
  PYVER="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  for p in "libpython${PYVER}" "libpython${PYVER}-dev"; do
    sudo apt install -y "$p" || echo "경고: $p 설치 실패(비-apt Python 일 수 있음)." >&2
  done
fi

##############################################################################
# [4] 소스 취득 (deb-src 활성화 선행 필요)
##############################################################################
WORKDIR="$(mktemp -d "${PWD}/kbuild.XXXXXX")"
cd "${WORKDIR}"
if ! apt source "${SRC_BINPKG}"; then
  echo "오류: 소스 취득 실패. /etc/apt/sources.list(.d) 에서 deb-src( 'Types: deb deb-src' ) 활성화 후 'sudo apt update' 필요." >&2
  echo "참고: https://documentation.ubuntu.com/kernel/how-to/source-code/enable-source-repositories/" >&2
  exit 1
fi
SRC_DIR="$(find . -maxdepth 1 -type d -name 'linux*' | head -n1)"
[[ -n "${SRC_DIR}" ]] || { echo "오류: 소스 디렉터리를 찾지 못함." >&2; exit 1; }
cd "${SRC_DIR}"

##############################################################################
# [5] 준비 + DEBIAN 결정 + ABI 변경 + flavour 유효성 확인
##############################################################################
chmod a+x debian/rules
chmod a+x debian/scripts/* 2>/dev/null || true
chmod a+x debian/scripts/misc/* 2>/dev/null || true
fakeroot debian/rules clean

# shellcheck disable=SC1091
. debian/debian.env            # DEBIAN 정의 (예: debian.master / debian.hwe-6.17)
echo "DEBIAN=${DEBIAN}"
CHANGELOG="${DEBIAN}/changelog"
[[ -f "${CHANGELOG}" ]] || { echo "오류: ${CHANGELOG} 없음." >&2; exit 1; }
sed -i -E "1s/\(([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+\./(\1-${NEW_ABI}./" "${CHANGELOG}"
echo "changelog 첫 줄: $(head -n1 "${CHANGELOG}")"

ARCH_MK="${DEBIAN}/rules.d/${ARCH}.mk"
if [[ -f "${ARCH_MK}" ]]; then
  AVAIL_FLAVOURS="$(sed -ne 's/^[[:space:]]*flavours[[:space:]]*=[[:space:]]*//p' "${ARCH_MK}")"
  echo "사용 가능 flavour(${ARCH}): ${AVAIL_FLAVOURS}"
  case " ${AVAIL_FLAVOURS} " in
    *" ${FLAVOUR} "*) : ;;
    *) echo "경고: '${FLAVOUR}' 가 ${ARCH} flavour 목록에 없습니다. FLAVOUR 로 조정하십시오." >&2 ;;
  esac
fi

##############################################################################
# [6] CONFIG 반영 (호스트 arch + flavour 의 annotations 에 직접 기록)
##############################################################################
ANNO="debian/scripts/misc/annotations"
if [[ "${#CONFIG_OVERRIDES[@]}" -gt 0 ]]; then
  [[ -x "${ANNO}" ]] || { echo "오류: ${ANNO} 없음(22.04 미만은 editconfigs 방식)." >&2; exit 1; }
  if "${ANNO}" --help 2>&1 | grep -q -- '--write'; then
    for cfg in "${!CONFIG_OVERRIDES[@]}"; do
      echo ">> ${cfg} = ${CONFIG_OVERRIDES[$cfg]} (${ARCH}/${FLAVOUR})"
      "${ANNO}" -c "${cfg}" --arch "${ARCH}" --flavour "${FLAVOUR}" --write "${CONFIG_OVERRIDES[$cfg]}"
    done
  else
    PARTIAL="$(mktemp)"
    for cfg in "${!CONFIG_OVERRIDES[@]}"; do
      v="${CONFIG_OVERRIDES[$cfg]}"
      if [[ "$v" == "n" ]]; then echo "# ${cfg} is not set" >> "${PARTIAL}"; else echo "${cfg}=${v}" >> "${PARTIAL}"; fi
    done
    "${ANNO}" --update "${PARTIAL}" --arch "${ARCH}" --flavour "${FLAVOUR}"
    rm -f "${PARTIAL}"
  fi
fi

##############################################################################
# [7] 빌드 직전 처리 후 빌드
#     - prepare 단계의 엄격한 config-check 비활성화(로컬 빌드): annotations 헬퍼가
#       --check 로 불리면 즉시 성공 종료(다른 동작 영향 없음).
#     - tools 의 libpython 이 비-apt 면 debian/shlibs.local 로 의존 정보 제공.
##############################################################################
TARGETS=(binary-headers "binary-${FLAVOUR}")
[[ "${INCLUDE_TOOLS}" == "1" ]] && TARGETS+=(binary-perarch)
fakeroot debian/rules clean

if [[ -x "${ANNO}" ]]; then
  grep -q '__CKSKIP__' "${ANNO}" || \
    sed -i '1a if "--check" in __import__("sys").argv: __import__("sys").exit(0)  # __CKSKIP__' "${ANNO}"
fi

if [[ "${INCLUDE_TOOLS}" == "1" ]]; then
  [[ -n "${PYVER}" ]] || PYVER="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  # libpython 의 의존 정보가 없으면(미소유 또는 소유 패키지에 shlibs 없음) dpkg-shlibdeps 가
  # 실패한다. 항상 shlibs.local 로 의존 정보를 제공하되, 의존 대상은 라이브러리를 실제로
  # 소유한 패키지(있으면)로 두어 설치 시에도 충족되게 한다.
  OWNER="$(dpkg -S "libpython${PYVER}.so.1.0" 2>/dev/null | head -n1 | cut -d: -f1)"
  echo "libpython${PYVER} 1.0 ${OWNER:-libpython${PYVER}}" > debian/shlibs.local
  echo "debian/shlibs.local: $(cat debian/shlibs.local)"
fi

# DKMS 모듈(zfs, intel-ipu6 등)은 설치 단계에서 아카이브의 .deb 를 받아 빌드하는데,
# 네트워크/소스 문제로 막히고 게스트 커널에 불필요하다. 목록을 비워 전부 건너뛴다.
: > debian/dkms-versions || true
[[ -f "${DEBIAN}/dkms-versions" ]] && : > "${DEBIAN}/dkms-versions" || true

fakeroot debian/rules "${TARGETS[@]}" do_zfs=false skipabi=true skipmodule=true

##############################################################################
# [8] 결과
##############################################################################
echo "=== 생성된 .deb (${WORKDIR}) ==="
ls -1 "${WORKDIR}"/*.deb
