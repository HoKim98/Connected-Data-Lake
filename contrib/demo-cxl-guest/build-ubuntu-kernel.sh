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
#   - 전 아키텍처 'updateconfigs' 는 실행하지 않는다(비호스트 아키텍처 툴체인 부재 시
#     중단). 대신 호스트 아키텍처에 한해 config 를 풀어 annotations 에 반영한다.
#   - 새 annotations 모델의 prepare 단계 config-check 는 'annotations --check' 를
#     skipconfig 인자 없이 호출하므로 skipconfig 로 끌 수 없다. 따라서 빌드가
#     syncconfig 로 만들 config 와 annotations 가 일치해야 통과한다. select/의존으로
#     승격되는 옵션까지 포함하도록, 호스트에서 'make olddefconfig' 로 해석한 결과를
#     annotations 에 import 한다.
#   - tools(perf) 의 libpython 이 apt 패키지로 소유되지 않으면 dpkg-shlibdeps 가
#     의존 정보를 못 찾으므로 debian/shlibs.local 로 의존 정보를 제공한다.
#
# 근거:
#   prepare 단계 check 가 skipconfig 미사용(annotations 모델):
#     https://patchwork.ozlabs.org/project/ubuntu-kernel/patch/20230509145032.168795-2-andrea.righi@canonical.com/
#   check-config 실패 시 config 조정:
#     https://answers.launchpad.net/ubuntu/+question/701481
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
##############################################################################
declare -A CONFIG_OVERRIDES=(
  # [CONFIG_CXL_BUS]="m"
  # [CONFIG_CXL_MEM]="m"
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

# 서드파티 DKMS 모듈(zfs 등) 빌드를 끈다. install 단계가 dkms-versions 의 항목마다
# zfs-dkms 같은 소스 .deb 를 apt 저장소에서 받아 빌드하는데, 호스트에 등록된 저장소
# (예: apt.llvm.org)에 그 패키지가 없으면 404 로 'stamp-install' 이 실패한다.
# CXL 게스트엔 zfs 가 불필요하고 in-tree CXL/DAX 모듈은 영향받지 않으므로, 목록을
# 비워 DKMS 빌드를 통째로 생략한다.
DKMS_VERSIONS="${DEBIAN}/dkms-versions"
[[ -f "${DKMS_VERSIONS}" ]] && { : > "${DKMS_VERSIONS}"; echo "DKMS 모듈 비활성화: ${DKMS_VERSIONS} 비움"; }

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
# [6] CONFIG 반영 + annotations 재조정 (호스트 arch + flavour, 단일 아키텍처)
#     annotations 에서 호스트 config 를 뽑아 지정 옵션을 적용하고, olddefconfig 로
#     select/의존을 해석한 결과를 annotations 에 import → prepare 검사와 일치.
##############################################################################
ANNO="debian/scripts/misc/annotations"
if [[ "${#CONFIG_OVERRIDES[@]}" -gt 0 ]]; then
  [[ -x "${ANNO}" ]] || { echo "오류: ${ANNO} 없음(22.04 미만은 editconfigs 방식)." >&2; exit 1; }

  "${ANNO}" --export --arch "${ARCH}" --flavour "${FLAVOUR}" > .config

  for cfg in "${!CONFIG_OVERRIDES[@]}"; do
    val="${CONFIG_OVERRIDES[$cfg]}"; opt="${cfg#CONFIG_}"
    case "${val}" in
      y) bash scripts/config --file .config --enable  "${opt}" ;;
      m) bash scripts/config --file .config --module  "${opt}" ;;
      n) bash scripts/config --file .config --disable "${opt}" ;;
      *) if [[ "${val}" =~ ^(0x[0-9A-Fa-f]+|-?[0-9]+)$ ]]; then
           bash scripts/config --file .config --set-val "${opt}" "${val}"
         else
           bash scripts/config --file .config --set-str "${opt}" "${val}"
         fi ;;
    esac
    echo ">> ${cfg} = ${val} 적용"
  done

  make olddefconfig
  "${ANNO}" --import .config --arch "${ARCH}" --flavour "${FLAVOUR}"
  # olddefconfig 가 소스 트리에 남긴 .config / include/config / include/generated 등을
  # 모두 제거한다. 남겨두면 [7] 의 out-of-tree(O=) 빌드가 "source tree is not clean"
  # 으로 거부한다(kernel Makefile 의 outputmakefile 검사).
  make mrproper
fi

##############################################################################
# [7] 빌드: headers + 해당 flavour (+tools). 검사 우회(ABI/module).
##############################################################################
TARGETS=(binary-headers "binary-${FLAVOUR}")
[[ "${INCLUDE_TOOLS}" == "1" ]] && TARGETS+=(binary-perarch)
fakeroot debian/rules clean

if [[ "${INCLUDE_TOOLS}" == "1" ]]; then
  [[ -n "${PYVER}" ]] || PYVER="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  # perf 가 링크하는 libpython 에 dpkg-shlibdeps 가 쓸 의존정보를 제공한다.
  # 주의: 소유 여부로 판단하면 안 된다. noble 의 libpython3.x 패키지는 .so.1.0 를
  # 담고도 shlibs 파일을 제공하지 않으므로, dpkg -S 가 성공(소유)해도 dpkg-shlibdeps
  # 는 의존정보를 못 찾아 binary-perarch 가 Error 25 로 실패한다. 따라서 소유 여부와
  # 무관하게 항상 shlibs.local 로 매핑(libpython<X.Y>.so.1.0 → libpython<X.Y>)을 준다.
  echo "libpython${PYVER} 1.0 libpython${PYVER}" > debian/shlibs.local
  echo "debian/shlibs.local 작성: libpython${PYVER}.so.1.0 → libpython${PYVER}"
fi

# do_skip_checks=true: prepare 단계의 config-prepare-check(annotations --check) 와
# module-signature-check 를 건너뛴다. 이 빌드 호스트엔 rust 툴체인이 있어
# olddefconfig 가 CONFIG_RUST_IS_AVAILABLE 를 자동으로 y 로 올리는데, Ubuntu amd64
# annotation 은 이를 '-' 로 두므로 검사가 어긋난다(자동 감지 심볼이라 annotations
# import 로도 수렴시키기 어렵다). CXL 오버라이드는 이미 annotations 에 반영되어
# 빌드 config 에 들어가므로, 깨지기 쉬운 정합성 검사만 끈다.
fakeroot debian/rules "${TARGETS[@]}" skipabi=true skipmodule=true do_skip_checks=true

##############################################################################
# [8] 결과
##############################################################################
echo "=== 생성된 .deb (${WORKDIR}) ==="
ls -1 "${WORKDIR}"/*.deb
