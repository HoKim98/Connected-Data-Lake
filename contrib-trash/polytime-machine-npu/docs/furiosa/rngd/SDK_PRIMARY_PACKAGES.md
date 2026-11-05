# 원형 SDK와 드라이버 소스의 입력 위치

원형 파일은 NPU host `furiosa-npu-sandbox`의 설치 디렉터리에서 읽는다.
SDK native ELF의 상대 경로는 `lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so`다.

| 설치 root                                 | 문서 표기 | `PyInit_llm_native` ELF VA |
| ----------------------------------------- | --------- | -------------------------: |
| `/mnt/build/venvs/furiosa-llm-2026.3.0`   | SDK3      | `0x275fc40`                |
| `/mnt/build/venvs/furiosa-llm-2026.4.0b7` | b7        | `0x2966a60`                |

각 설치의 `*.dist-info/METADATA`는 package 식별자와 Python 의존성을 제공한다.
`furiosa_llm` Python 본문은 모델·요청·서빙 설정의 원형 입력이다.
ELF의 정적 명령과 자료 배치는 컴파일러 필드와 PE callback의 원형 입력이다.

드라이버 원형 root는 `/usr/src/furiosa-driver-rngd-2026.3.1`이다.
DKMS package가 소스·Makefile·UAPI header를 제공한다.
자체 드라이버 source root는 `examples/furiosa-npu-driver-rngd/guest/src/kmod`다.

| 원형 파일                               | 기술 입력                          |
| --------------------------------------- | ---------------------------------- |
| `src/npu_pdma_pci.c`, `src/plda_regs.h` | PLDA register·방향·STATUS·HOST     |
| `src/npu_pdma.c`                        | 요청 pin·SG descriptor·완료 소유권 |
| `src/npu_pdma_uring_cmd.c`              | 채널 io_uring opcode와 포인터 ABI  |
| `src/npu_pe_ncdev.c`, `src/pe_ipc.c`    | PE node·SQ/CQ·callback             |
| `src/npu_mgmt_ncdev.c`                  | 관리 ioctl과 SQE/CQE               |

```sh
ssh furiosa-npu-sandbox 'nm -D /mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so | grep PyInit_llm_native'
ssh furiosa-npu-sandbox 'find /mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages -path "*/furiosa_*.dist-info/METADATA"'
ssh furiosa-npu-sandbox 'ls /usr/src/furiosa-driver-rngd-2026.3.1/src'
```

자체 모듈 빌드는 [OWN_MODULE_KERNEL7.md](OWN_MODULE_KERNEL7.md),
