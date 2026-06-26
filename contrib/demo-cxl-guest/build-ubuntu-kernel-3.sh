#!/usr/bin/env bash
# build-ubuntu-kernel-3.sh — build-ubuntu-kernel.sh 를 감싸, build-guest-image-3.sh 가
# 곧바로 소비할 수 있는 위치(kernel-debs/)에 CXL 커널 .deb 만 모아 두는 "연결용" 스크립트.
#
# 왜 필요한가:
#   build-ubuntu-kernel.sh 는 .deb 를 자신의 $PWD/kbuild.XXXX/ 에 흩뿌리고 30GB 짜리
#   소스 트리도 같이 남긴다. 반면 build-guest-image(-3).sh 는 한 디렉터리(DEBS)에서
#   linux-image/modules/modules-extra .deb 를 찾는다. 이 스크립트가 그 간극을 메운다:
#     1) 레포 밖 스크래치($BUILD_ROOT)에서 커널을 빌드하고(레포를 더럽히지 않음),
#     2) 게스트 이미지가 설치하는 .deb 만 kernel-debs/ 로 수확하고,
#     3) 거대한 소스 트리를 제거한다.
#
# 연결 흐름:
#   bash build-ubuntu-kernel-3.sh        # → demo-cxl-guest/kernel-debs/*.deb 생성
#   sudo bash build-guest-image-3.sh     # → 위 .deb 로 부팅 가능한 게스트 이미지 생성
#
# 환경변수(모두 선택):
#   SRC_BINPKG  빌드할 커널 바이너리 패키지. 미지정 시 실행 커널을 쓰고, 그 소스가
#               아카이브에 없으면 최신 noble 6.8 generic 으로 폴백한다.
#   FLAVOUR     커널 flavour (기본 generic).
#   DEBS_OUT    수확 위치 (기본 <이 스크립트 디렉터리>/kernel-debs).
#   BUILD_ROOT  소스 트리를 푸는 스크래치 루트 (기본 /var/tmp/cxl-kbuild). 레포 밖.
#   KEEP_TREE=1 빌드 후 소스 트리를 지우지 않고 남긴다(디버그용).
#
# 주의: build-ubuntu-kernel.sh 와 동일하게 sudo·약 30GB 디스크·8GB+ RAM 이 필요하다.
#       deb-src 활성화 선행 필요(미활성 시 build-ubuntu-kernel.sh 가 안내 후 중단).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KERNEL_BUILDER="${KERNEL_BUILDER:-${HERE}/build-ubuntu-kernel.sh}"
[[ -x "${KERNEL_BUILDER}" || -f "${KERNEL_BUILDER}" ]] || {
  echo "오류: ${KERNEL_BUILDER} 가 없습니다." >&2; exit 1; }

FLAVOUR="${FLAVOUR:-generic}"
DEBS_OUT="${DEBS_OUT:-${HERE}/kernel-debs}"
BUILD_ROOT="${BUILD_ROOT:-/var/tmp/cxl-kbuild}"

##############################################################################
# [1] SRC_BINPKG 결정: 미지정 시 실행 커널 → 소스 없으면 최신 6.8 generic 폴백
##############################################################################
has_source() { apt-get source -q --print-uris "$1" 2>/dev/null | grep -q '\.dsc'; }

if [[ -z "${SRC_BINPKG:-}" ]]; then
  running="linux-image-unsigned-$(uname -r)"
  if has_source "${running}"; then
    SRC_BINPKG="${running}"
  else
    echo "실행 커널 소스 없음(${running}) → 아카이브 최신 6.8 generic 으로 폴백" >&2
    for c in $(apt-cache search --names-only '^linux-image-unsigned-6\.8\.0-[0-9]+-generic$' 2>/dev/null \
                 | awk '{print $1}' | sort -t- -k5 -V -r); do
      if has_source "$c"; then SRC_BINPKG="$c"; break; fi
    done
  fi
fi
[[ -n "${SRC_BINPKG:-}" ]] || {
  echo "오류: 빌드 가능한 커널 소스를 찾지 못했습니다. SRC_BINPKG 로 직접 지정하십시오." >&2
  exit 1; }
echo "커널 소스 패키지: ${SRC_BINPKG}   flavour=${FLAVOUR}"

##############################################################################
# [2] 레포 밖 스크래치에서 빌드 (build-ubuntu-kernel.sh 는 $PWD 에 kbuild.XXXX 생성)
##############################################################################
mkdir -p "${BUILD_ROOT}"
WORK="$(mktemp -d "${BUILD_ROOT}/run.XXXXXX")"
echo "빌드 스크래치: ${WORK}"
( cd "${WORK}" && SRC_BINPKG="${SRC_BINPKG}" FLAVOUR="${FLAVOUR}" bash "${KERNEL_BUILDER}" )

KB="$(find "${WORK}" -maxdepth 1 -type d -name 'kbuild.*' | head -n1)"
[[ -n "${KB}" ]] || { echo "오류: 빌드 산출물(kbuild.*) 을 찾지 못했습니다." >&2; exit 1; }

##############################################################################
# [3] 게스트 이미지가 소비하는 .deb 만 수확 (KVER 은 image 패키지에서 도출)
##############################################################################
IMG="$(find "${KB}" -maxdepth 1 -name "linux-image-unsigned-*-${FLAVOUR}_*.deb" | head -n1)"
[[ -n "${IMG}" ]] || { echo "오류: ${KB} 에서 linux-image-unsigned-*-${FLAVOUR} .deb 를 찾지 못했습니다." >&2; exit 1; }
KVER="$(basename "${IMG}" | sed -E "s/^linux-image-unsigned-(.+-${FLAVOUR})_.*/\1/")"
echo "수확 대상 커널: ${KVER}"

mkdir -p "${DEBS_OUT}"
# 같은 커널의 묵은 .deb 제거(혼선 방지)
rm -f "${DEBS_OUT}"/linux-image-unsigned-"${KVER}"_*.deb \
      "${DEBS_OUT}"/linux-modules-"${KVER}"_*.deb \
      "${DEBS_OUT}"/linux-modules-extra-"${KVER}"_*.deb \
      "${DEBS_OUT}"/linux-headers-"${KVER}"_*.deb

shopt -s nullglob
copied=0
copy_glob() {  # 패턴에 맞는 .deb 를 DEBS_OUT 으로 복사
  local label="$1"; shift
  local f hit=0
  for f in "$@"; do cp -f "$f" "${DEBS_OUT}/"; echo "  + $(basename "$f")"; hit=1; copied=1; done
  [[ "$hit" == 1 ]] || echo "  - (없음) ${label}"
}
# 부팅에 필수: image + modules(+modules-extra: CXL/DAX 모듈이 여기 있다)
copy_glob "linux-image-unsigned-${KVER}" "${KB}"/linux-image-unsigned-"${KVER}"_*.deb
copy_glob "linux-modules-${KVER}"        "${KB}"/linux-modules-"${KVER}"_*.deb
copy_glob "linux-modules-extra-${KVER}"  "${KB}"/linux-modules-extra-"${KVER}"_*.deb
# 선택(게스트 내 모듈 빌드용): headers
copy_glob "linux-headers-${KVER}"        "${KB}"/linux-headers-"${KVER}"_*.deb
copy_glob "linux-headers (all)"          "${KB}"/linux-headers-*_all.deb

[[ "${copied}" == 1 ]] || { echo "오류: 수확할 .deb 가 없습니다(빌드 실패?)." >&2; exit 1; }

##############################################################################
# [4] 소스 트리 정리
##############################################################################
if [[ "${KEEP_TREE:-0}" == 1 ]]; then
  echo "KEEP_TREE=1 → 소스 트리 유지: ${WORK}"
else
  rm -rf "${WORK}"; echo "소스 트리 제거: ${WORK}"
fi

##############################################################################
# [5] 결과
##############################################################################
echo
echo "=== kernel-debs 준비 완료: ${DEBS_OUT} ==="
ls -1sh "${DEBS_OUT}"/*.deb | sed "s#${DEBS_OUT}/##"
echo
echo "다음 단계:  sudo bash ${HERE}/build-guest-image-3.sh"
