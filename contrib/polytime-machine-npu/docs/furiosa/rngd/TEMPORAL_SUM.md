# VPU FP32 temporal 누적과 패킷 폭

2026-09-28. 현재 Qwen 원형 EDF·b7 ELF와 공유 compiler의 입력 흐름을 기록한다.
원형 ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
text file offset은 VA−0x1000, rodata file offset은 VA다.
원형 ZIP은 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip`이다.
first member는 `7482236ed330efa3c9df12377cc7f3a5.edf`, PE 시작은 file byte1753이다.
first PE 추출물은 `/mnt/build/polytime-goal2-qwen/official-first-primary.bin`이다.
`FETCH_FIELDS.md`는 형변환·fetch, `VECTOR_FIELDS.md`는 reduce mode 이름을 제공한다.

## 원형 depth0 FloatAdd

| main byte | 원형 값 | 연결 |
|---|---|---|
|0x0c|0x00080080|BF16→FP32 conversion8|
|0x1c|16|SRAM fetch16B|
|0x20|[1,56,4,1,1,1,1,1]|fetch limits|
|0x30|[16,64,16,0,0,0,0,0]|fetch strides bytes|
|0x50|224|fetch flit count|
|0x54|4|출력 packet의8B word 수|
|0x3b0|0x0000000038330105|Blocking,rows1,depth0,AccWithReset,FloatAdd/FloatAdd,limit56|
|0x3b8|[0,0]|두 accumulator 초기 FP32 bits|
|0x3c0|[2,56,4,1,1,1,1,1]|acc indexer limits u16[8]|
|0x3d0|[1,0,2,0,0,0,0,0]|acc indexer strides u8[8]|
|0x3f2/0x3f3|1/1|Split/Concat Buffering|
|0x110|[4,1,1,1,1,1,1,1]|commit packet4개|

23EDF에서 같은 depth0 FloatAdd mode를 가진 main7개를 직접 읽었다.
모두 conversion8,fetch16B,words4,Split1/Concat1,acc strides[1,0,2,0…]를 사용한다.

| member 앞8자 | EDF file main byte | F | C | flits |
|---|---:|---:|---:|---:|
|7482236e|0x9519|56|4|224|
|f1d12924|0x115c0|224|4|896|
|405bae1f|0xeb00|224|2|448|
|b0377e65|0xdc10|28|4|112|
|66f131ae|0x23d80|224|4|896|
|f12a75c4|0x1678f|224|2|448|
|3aa4aab4|0xdb24|14|16|224|

각 행의 acc limits는 [2,F,C,1…],commit limits는 [C,1…]다.
F는 temporal sum의 FP32 입력 수이고 C는 해당 slice의 출력 packet 수다.

## stride의 실제 폭과 producer

ELF `0x3aefd48`은 acc limits 원소 수8을 요구하고
`0x3aefd52..60`은16B를 context+0x6a0에 저장한다.
`0x3aefd74`는 stride i32 원본의 끝을 base+count×4로 만든다.
`0x3aefd80`은 helper `0x3a95900`을 호출한다.
helper `0x3a95914`는 원소 수를 byte 길이/4로 구한다.
`0x3a959a9..ae`는 각 i32의 하위 byte를 destination[index]에 저장한다.
SIMD 경로 `0x3a95960..8a`도8개 원소를 byte8개로 모은다.
`0x3aefd95`는 결과 원소 수8을 요구한다.
`0x3aefd9f..a8`은 byte8개를 context+0x6b0에 저장한다.
따라서 raw `01 00 02 00 00 00 00 00`은 stride [1,0,2,0,0,0,0,0]이다.
자체 `main.set_u8(0x3d1,1)`은 axis1 stride1을 기록한다.

Reduce mode producer `0x3aefe57..89`는 rows<<2,depth<<4,
row0<<16,row1<<20,limit<<24와 AccWithReset bit8을 구성한다.
`0x3aefe94`는 context+0x690에 저장한다.
Formatter `0x82e9c70..9fbf`는 같은 bit 좌표를 분해한다.
module width helper `0x830a020..64`는 FP module10..14,15,19,24의
접근 폭을 RNGD configuration+0x68 값8의 절반4로 계산한다.
19=SplitLayer,24=ReduceAccTree의 이름은 `VECTOR_MODULES.md`를 따른다.
`0x3aee9d3..9e9`는 선택 module19의 Split/Concat 값을 비교한 뒤
같은 두 값에 Buffering1을 함께 기록한다.
이 producer 분기는 선택 module19의 조건을 유지한다.

## 자체 부분합의 현재 배치

`src/native_matmul/group_sum.rs::emit`은 source [G,128,32B]를 읽는다.
출력열 n과 n+64를 staging packet의 FP32 word0/1에 싣는다.
group 순서는0..G−1이며 각 packet의 나머지 여섯 FP32 word는0이다.
각64개 physical slice는 같은 출력열 쌍의 G packet을 처리한다.
`src/device_reduce.rs::configuration_for_packets` 기본 필드를 받아
fetch stride만32로 바꾸고 reduce depth를0으로 기록한다.
32B temporal 후보 main은 fetch32B,conversion0,words4,Split1/Concat1을 쓴다.
acc limits는 [2,G,1…],strides는 [1,0,2,0…]이며 commit32B packet1개다.
temporal 축G의 stride0은 같은 두 accumulator를 반복 선택한다.
현재 core는 첫 partial을 복사하고 FP32 BinaryAdd로 group1..G−1을 순서대로 합한다.

원형 depth0 모델을 FP32 입력에 옮기는 직접 필드 조합은 다음과 같다.

```text
fetch_size32; conversion0; words4; fetch_limits[G,1…]; fetch_stride32
Split1; Concat1; depth0; temporal_limitG
acc_limits[2,G,1,1…]; acc_strides[1,0,2,0…]
commit32B packet1; pack [p[g,n],p[g,n+64],0,0,0,0,0,0]
```

이 조합은 원형의32B·두 절반·temporal F·commit packet 관계를 유지하는 lowering 식이다.
실제 device 완료와 각 출력값은 root의 동일 VM 실행에서 수집한다.
현재 direct27 partial+VPU 요청은 HTTP500,60.039866s로 끝났다.
이 관측의 범위는 첫 pipeline 전체이며 DPE·VPU의 구간 시간은 task profiling으로 분리한다.
현재 소스 필드 읽기는 packet 폭·accumulator 좌표 차이를 구체화한다.

## RNGD의 네 FP32 lane과 첫 scalar

원형 ELF rodata `0x9ed698`의1105B는 RNGD configuration YAML이다.
`ve_max_access_width=8`,`gat_data_width=8`,`mac_width=64`,`mac_height=8`을 싣는다.
`0x9ecf3d`의391B는 warboy configuration이며 VE access 폭2를 싣는다.
RNGD FP module 폭 helper `0x830a04f..52`는8/2=4를 반환한다.
VEPASS `0x68705b9..bf`는 같은 config+0x68을 읽고2로 나눈다.
`0x6870608`은 chunk byte폭을 원소 수×4로 계산한다.
`0x6870674..7a`는 FP32 index를4, byte pointer를16만큼 증가시킨다.
따라서32B FP32 packet은 lane4개씩 두 cycle로 이동한다.

software helper `0x6874540`은 row operation의 identity와 FP32 배열·mask·shape를 구성한다.
`0x68745af`는 Add identity0,`0x68745b9`는 Multiply identity1을 싣는다.
`0x68745f0→0x6c3b490`은 byte offset·길이를4로 나눠 FP32 array view로 바꾼다.
GAT scalar 계산기의 직접 add는 `0x6c0cf25 addss`이고 slice stride는`0x6c0ce13 rbp*4`다.
`0x6c086d1→0xa8e65d8→0x7fd3150`은 보존하는 inner 축들의 원소 수를 rbp에 반환한다.
GAT의 8B word grouping은 `LTW_RUNTIME.md`의 contraction·routing 경계와 연결한다.

## 첫 vector의 SRAM page·EXEC·주소

first PE entry는 PC`0x16a4`다. PC`0x1734..17e8`은 첫 DMA 앞에 다음 세 명령을 기록한다.

| 순서 | command·operand | 적재 |
|---|---|---|
|1|IMM opcode1,immediate1;operand`0x0000000100ff0030`|SFR`0xff0030`←1|
|2|LOADSFR opcode4;operand`0x00ff0200100076d0`|SFR`0xff0200`←SPM`0x76d0`,128B|
|3|IMM opcode1,immediate128;operand`0x0000000100ff0200`|SFR`0xff0200`←128|

## 재현 명령

```sh
od -Ax -tx1 -j $((0x8e40+0x3b0)) -N72 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
od -Ax -tx2 -j $((0x8e40+0x3c0)) -N16 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
od -Ax -tu1 -j $((0x8e40+0x3d0)) -N8 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip b0377e65585f5c0f9658b0978b5ddf50.edf | dd bs=1 skip=$((0xdc10+0x3b0)) count=72 status=none | xxd -g1
objdump -d --start-address=0x3aefd40 --stop-address=0x3aefdae /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x3a95900 --stop-address=0x3a959d6 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x3aefe57 --stop-address=0x3aefe9b /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x830a020 --stop-address=0x830a065 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
dd if=/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so bs=1 skip=$((0x9ed698)) count=1105 status=none
objdump -d --start-address=0x68705b5 --stop-address=0x6870680 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x6874540 --stop-address=0x68745fb /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
od -Ax -tx1 -j $((0x76d0)) -N128 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x1734 --stop-address=0x18e8 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
sed -n '1,100p' contrib/polytime-fxb-compiler/src/device_reduce.rs
sed -n '1,60p' contrib/polytime-fxb-compiler/src/native_matmul/group_sum.rs
```

FP32 scalar divider의 원형 경계는 `FP_DIV.md`, direct TRF payload는 `TRF_PACKET.md`에 연결한다.
