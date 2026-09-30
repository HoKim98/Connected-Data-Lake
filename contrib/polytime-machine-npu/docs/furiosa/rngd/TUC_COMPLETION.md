# K leaf의 TUC 완료·양보와 DPE→VPU 전환

2026-09-28. 현재 공유 compiler와 licensed first PE를 직접 연결한다.
PE는 `/mnt/build/polytime-goal2-qwen/official-first-primary.bin`이다.
first EDF entry·ELF 위치는 `LTW_RUNTIME.md`,unit bitmap은 `EXEC_FIELDS.md`를 따른다.

## 원형 callback·양보

PE entry PC`0x16d0`은 초기화 함수`0x50c4`를 호출한다.
`0x50dc..50f8`은 TUC head/tail `0x0c000020/28`을 읽어 자체 cursor를 구성한다.
`0x51c4..51d4`는 callback 주소`0x4524`를`0xffff8`에 기록한다.
callback의 `0x4608..4610`은 완료 counter`0xff120`을1 증가시킨다.
대기 경로`0x52fc..5348`은 제출 counter·완료 counter를 읽는다.
`0x5324`는`0xfffc0`의 trampoline을 읽고`0x5334`는 `(0x200,0,0)`으로 호출한다.
복귀 뒤`0x5338`은`0xff120`을 다시 읽어 완료 경계를 전진시킨다.
원형은 callback을 PE 초기화에서 한 번 설치하고 여러 명령 묶음의 완료를 순서대로 처리한다.
`0x4818/0x4824`의 제출 mode2는`0x4a8c..4a9c`에서`0xfff88` callback을 현재 tail 인자로 호출한다.
다른 mode는 동일 함수의 tail·Interrupt 기록 경로를 따른다.

## 자체 완료 helper

`src/isa.rs:708 submit_tuc_batch_with_completion`은 다음 순서를 생성한다.
ring drain→16B state 확보→이전`0xffff8` 보관→state.count=0→새 callback 설치→batch+Interrupt 제출.
callback은 state.count를1 증가시키고 DSB 뒤 반환한다.
pending은 기대 Interrupt 수를 읽고`yield_tuc_completion`으로 `(0x200,0,0)`을 호출한다.
yield frame160B는 X0..18·X30을 보관하며 X19..29는 AArch64 callee 보존 규약을 유지한다.
완료 뒤 ring drain→이전 callback 복원→다음 device batch 순서가 이어진다.
batch builder는 register operand마다 고유 cell을 배정하고 tail을 한 번 공개한다.
ring capacity는64commands·64operandcells며 현재 helper는 최대63commands를 생성한다.
queue drain의 poll budget은`0x100000`,pending callback 대기는 firmware 양보로 이어진다.

## 실제 주소와 WAIT 순서

현재 `native_matmul.rs:446/463`의 weight·input 제출과 `native_matmul/group_sum.rs:106`의 fold를 읽었다.
DPE leaf는 Main`EXEC27`→MainWAIT→결과DMA→DMAWAIT→Interrupt→callback 완료를 수행한다.
group fold는 seedDMA→WAIT→inputDMA→WAIT→RHSDMA→WAIT→StoVRF13→SubWAIT→MainLOAD→MainEXEC2b→MainWAIT→resultDMA→WAIT→Interrupt다.
WAIT command는 Main`0x22000000`,Sub`0x23000000`,DMA id0`0x22010000`이다.

| 저장 구간 | slice 안 주소 | 전환 |
|---|---|---|
|DPE 결과|SRAM`0x20000`|DMA로 HBM `[G,128,32B]`에 복사|
|VPU 입력|SRAM`0x0000`|HBM 현재 group packet을64slice에 분배|
|VPU RHS|SRAM`0x0200..0x02ff`|packet8회 반복→StoVRF row64|
|VPU 결과|SRAM`0x1000`|64slice의32B packet을 HBM accumulator에 복사|

현재 page table은16개 physical32KiB page를 배치하며 DPE 결과와 VPU 주소를 별도 page·변위에 둔다.
DPE→HBM 복사가 끝난 뒤 VPU staging·DMA가 진행하며 두 unit은 동일 Main0을 순차 재설정한다.
StoVRF13 operands는`[0x0000000800000200,0x0000000400000600,0x00400000,0]`이다.
VPU Main은 fetch8B×4,stride8,flits1,words4,route10,commit32B를 선언한다.
`NativeBinary`와 group fold는 동일`binary_configuration(Add,F32/F32ToBf16)`과 같은 WAIT 순서를 사용한다.
group fold의 lane0/1·zero6 배치는 이32B 선언과 StoVRF64row 범위를 유지한다.

## leaf 분할의 정적 batch 수와 결합

G>1은 입력 행·128열 panel마다 weight6commands+input17commands를 G회,fold14commands를 G−1회 제출한다.
따라서 완료 callback 수는`3G−1`,command 수는`37G−14`다. 이 수는 각 Interrupt를 포함한다.
G16은47callback·578commands,G64는191callback·2354commands다.
48active rows·Q896/K128/V128의9panel에서 모두G16을 선택하면 first QKV는20,304callback·249,696commands를 생성한다.
G1은 panel마다 weight 한 번을 상주시켜 같은48행·9panel에서441callback·7398commands를 생성한다.
이 수는 공유 source와 schedule의 정적 식이며 실제 task 시간은 동일 VM 프로필로 수집한다.

한 leaf의 결합 명령열은 page3→weightDMA/WAIT→inputDMA/WAIT→SubLOAD4→SubEXEC141/WAIT→MainLOAD→MainEXEC27/WAIT→outputDMA/WAIT→Interrupt다.
결합은19commands·20operandcells를 사용하며 callback 수를`2G−1`로 구성한다.
page operand Reg4,Sub Reg5..8,Main Reg9,DMA Reg25/26/27을 제출 앞에 구성한다.
descriptor source·destination과 SFR payload는 publish 뒤 batch 완료까지 같은 내용을 유지한다.
G1의 weight 상주 경로와 G>1의 개별 leaf 경로는 각각 공개 pointer·row stride를 유지한다.
현재 root가 원형 결과와 실제 VM 응답을 수집하며 이 문서는 명령 결합의 구체 구성식을 제공한다.

```sh
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x50c4 --stop-address=0x5204 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x5280 --stop-address=0x5350 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x45f4 --stop-address=0x461c /mnt/build/polytime-goal2-qwen/official-first-primary.bin
sed -n '708,864p' contrib/polytime-fxb-compiler/src/isa.rs
sed -n '446,503p' contrib/polytime-fxb-compiler/src/native_matmul.rs
sed -n '94,123p' contrib/polytime-fxb-compiler/src/native_matmul/group_sum.rs
sed -n '180,205p' contrib/polytime-fxb-compiler/src/device_vector.rs
```
