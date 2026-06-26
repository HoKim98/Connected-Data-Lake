#!/usr/bin/env bash
# build-guest-image-3.sh — build-ubuntu-kernel-3.sh 가 만든 kernel-debs/ 를 입력으로
# 받아 부팅 가능한 CXL 게스트 이미지 번들을 만드는 "연결용" 스크립트.
#
# build-ubuntu-kernel-3.sh 와 같은 디렉터리 규약(kernel-debs/)을 공유하므로, 아래
# 두 줄이면 커널 빌드 → 게스트 이미지가 끊김 없이 이어진다:
#
#   bash      build-ubuntu-kernel-3.sh    # → demo-cxl-guest/kernel-debs/*.deb
#   sudo bash build-guest-image-3.sh      # → ../images/ 에 부팅 번들 생성
#
# 실제 이미지 구성은 검증된 build-guest-image.sh 가 수행한다. 이 래퍼는 입력 .deb
# 위치(DEBS)를 kernel-debs/ 로 고정하고, 누락 시 무엇을 먼저 돌려야 하는지 안내한다.
#
# 환경변수(선택):
#   DEBS  커널 .deb 디렉터리 (기본 <이 스크립트 디렉터리>/kernel-debs).
#   그 외 SUITE / MIRROR / OUT / GUEST_PW 등은 build-guest-image.sh 로 그대로 전달된다.
#
# 주의: amd64 Debian/Ubuntu 호스트에서 root 로 실행. debootstrap/parted/qemu-img 등 필요.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_BUILDER="${HERE}/build-guest-image.sh"
[[ -f "${IMAGE_BUILDER}" ]] || { echo "오류: ${IMAGE_BUILDER} 가 없습니다." >&2; exit 1; }

DEBS="${DEBS:-${HERE}/kernel-debs}"

# 친절한 사전 점검: kernel-debs/ 에 커널 image .deb 가 있어야 한다.
if ! ls "${DEBS}"/linux-image-unsigned-*-generic_*.deb >/dev/null 2>&1; then
  echo "오류: ${DEBS} 에 커널 .deb 가 없습니다." >&2
  echo "      먼저 커널을 빌드·수확하십시오:  bash ${HERE}/build-ubuntu-kernel-3.sh" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "오류: root 로 실행해야 합니다.  예:  sudo bash ${HERE}/build-guest-image-3.sh" >&2
  exit 1
fi

echo "커널 .deb 입력: ${DEBS}"
ls -1 "${DEBS}"/linux-image-unsigned-*-generic_*.deb | sed "s#${DEBS}/##; s/^/  /"

# 검증된 이미지 빌더에 DEBS 만 고정해 위임(나머지 환경변수는 그대로 상속).
exec env DEBS="${DEBS}" bash "${IMAGE_BUILDER}" "$@"
