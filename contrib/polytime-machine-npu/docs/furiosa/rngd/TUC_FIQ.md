# PE 실행 중 TUC 완료 처리

Qwen decode attention은 PE 함수가 실행되는 동안 완료 FIQ를 처리한다.
자체 `runtime/pe_bootstrap.rs`가 vector, register 보관, 완료 callback과 복귀를 생성한다.

## 원형 좌표

원형 PEOS 직접 바이트는 `/mnt/build/polytime-own-runtime/primary-peos-image.bin`이다.
추출 입력과 offset은 [PE_CALLBACK_ABI.md](PE_CALLBACK_ABI.md)에 있다.
Qwen decode attention task의 실제 HBM 바이트는
`/mnt/build/polytime-own-runtime/root-qwen-decode-task.bin`에 저장했다.
이 task의 진입 PC는 `0x115d8`, 완료 callback은 `0x129e4`다.

```sh
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x880 --stop-address=0xb30 /mnt/build/polytime-own-runtime/primary-peos-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x18820 --stop-address=0x189c4 /mnt/build/polytime-own-runtime/primary-peos-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x12744 --stop-address=0x128d4 /mnt/build/polytime-own-runtime/root-qwen-decode-task.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x129e4 --stop-address=0x12ad8 /mnt/build/polytime-own-runtime/root-qwen-decode-task.bin
```

## SFR 및 vector

| 주소 | 직접 동작 |
| --- | --- |
| PEC `0x800c38` | PEOS18834가 `0x10` 게시 |
| PEC `0x800c30` | PEOS1883c가 `0xffffffef` 게시; source4 선택 |
| PEC `0x800c0c` | PEOS18840이 `0xf` 게시 |
| TUC `0x0c000040` | PEOS18994가1 게시 |
| TUC `0x0c000050/58` | 완료 head/tail; 차이의 low4bit가 callback 회수 |
| VBAR+`0x100` | EL1 SP0 FIQ; 원형900→b00 |
| VBAR+`0x300` | EL1 SPx FIQ; 원형b00→footer targetfc0 |

원형b00은 ELR_EL1/SPSR_EL1을 보관하고 `0xfa0` pointer를 호출한다.
원형fa0의 값은fc0이며, 이 함수는 TUC 완료 callback을 처리하고 head를 게시한다.
자체 vector2/6은 같은 FIQ 경로를 `tuc_interrupt`로 연결한다.
PEC source4와 FIQ 연결은 이 초기화열·vector·callback의 직접 연결로 도출했다.

## task 의존 counter

ELF embedded C의 `shared_field_t`는 `base_timestamp`, `tuc_timestamp`를 선언한다.
실제 주소는 `0xfc800`, `0xfc808`이며 task 간 단조 증가하는 논리 순서를 담는다.
task12624..12638은 base에 실행 단계 수를 더한다.
callback12a54..12a74는 완료 record의 순서와 현재 tuc 값을 비교해 큰 값을 저장한다.
task12744는 command batch queue의 blocker3을 처리하면서 이 값을 읽는다.
해당 blocker를 기다리는 동안 PE는 task 내부 순환을 계속한다.

| SRAM | 역할 |
| --- | --- |
| `0xffe98/9c` | core wait operand queue head/tail, u32 |
| `0xffea0/a4` | command batch queue head/tail, u32 |
| `0xffd98` | command batch32개의 시작; 각8B, tail u32와 blocker u8 |
| `0xff998` | core wait operand128개의 시작; 각u64 |
| `0xff120/128` | 완료 block head/tail, u64 |

직접 실행에서 task20의 block head/tail=6/8, command batch head/tail=1/2,
TUC command head/tail=5/5, 완료 head/tail=2/4를 읽었다.
이 상태가 task 실행 중 FIQ 소비 경로의 필요성을 보여 준다.

## 자체 연결

부팅은 두 논리 순서 word를0으로 초기화한다. task 진입은 DAIF.F를 해제한다.
task 종료는 DAIF.F를 설정한다. `tuc_events`는 원래 DAIF를 보관하고 FIQ를
잠근 동안 callback을 처리한 뒤 원래 값을 복원한다.
FIQ frame800B는 X0..X30, ELR/SPSR, FPCR/FPSR, Q0..Q31을 보관한다.
완료 head 게시 후 모든 register를 복원하고 ERET으로 중단 지점에서 실행을 잇는다.

2026-09-29 실행에서 FIQ 경로는2토큰 `1,` 생성을 완료했다.
기존 task20 대기는 완료됐으며, 후속 decode 입력·출력 배치는 별도 연결을 진행한다.
