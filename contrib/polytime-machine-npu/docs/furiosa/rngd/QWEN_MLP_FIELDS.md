# Qwen MLP의 RF·SplitLayer·입력 bank

이 문서는 원형 ELF와 모델 ZIP의 직접 바이트를 연결한다.
ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
ZIP은 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip`이다.
mid member는 `b0377e65585f5c0f9658b0978b5ddf50.edf`다.
PE 배열은 EDF byte2672에서 시작하고 87040B를 차지한다.
SPM·PE 상대주소에2672를 더하면 EDF 절대주소를 얻는다.
ELF text의 VA−0x1000은 파일주소이며 rodata의 VA는 파일주소와 같다.

## RF 모듈 enum

ELF formatter `0x3b35b50`은 raw u8을8배하여 포인터 표 `0xa639748`과
길이 표 `0x787108`을 읽는다. 포인터 표는 ELF relocation에서 읽는다.
`0xa6397e0` relocation→`0x786ca3`, 길이 표의19번째 값10은 `SplitLayer`다.
`0xa6397b0`→`0x786c77`, 길이6은 `FpMul0`다.
module15의 `0xa6397c0`→`0x786c83`, 길이11은 `ReduceFpDiv`다.
원형 RF reader의 module byte는 다음 이름과 연결된다.

| raw | 이름 | 문자열 주소 | 길이 |
|---|---|---|---|
| 10 | FpFma | 0x786c68 | 5 |
| 11 | FpFpu | 0x786c6d | 5 |
| 12 | FpExp | 0x786c72 | 5 |
| 13 | FpMul0 | 0x786c77 | 6 |
| 14 | FpMul1 | 0x786c7d | 6 |
| 15 | ReduceFpDiv | 0x786c83 | 11 |
| 16 | ClipAdd | 0x786c8e | 7 |
| 17 | ClipMax | 0x786c95 | 7 |
| 18 | ClipMin | 0x786c9c | 7 |
| 19 | SplitLayer | 0x786ca3 | 10 |

RF byte writer `0x82e4e90`가 r8b를 vector 구조+0x218+i에 기록한다.
vector 구조 시작은 main+0x230이므로 실제 위치는 main+0x448+i다.
caller `0x3af1240..0x3af126d`는 선택한 module byte를 r8d에 넘긴다.
reader op는 main+0x450+i에 기록하며 실제 값에서 op·폭을 분리한다.

## 원형 세 단계의 실제 필드

| main SPM | VRU | FPU | Mul0 | RF module4/5 | RF op4/5 |
|---|---|---|---|---|---|
| 0xef00/0xf4e8 | 0x0143 | 0 | 0 | 0 | 0 |
| 0xfb50/0x10078 | 0x3145 | 0xf0000106 | 0x00f0000000010021 | [13,19] | [0x23,0x02] |

모든 표의 main commit+0x100은1, +0x10c/+0x10d는32/16이다.
EF00/F4E8은 DPE FP32 결과를 BF16로 저장한다.
FB50/10078의 FP route+0x338은 `0x402060`이다.
FP route는 FPU←cluster IO, Mul0←FPU, cluster IO←Mul0를 잇는다.
FPU hardware6은 pure sigmoid다. 생성 연결은 [QWEN_DTYPE.md](QWEN_DTYPE.md)의 FPU6 절에 있다.
Mul0 arg_mode2는 Mode10이며 op1로 두 입력을 곱한다.
배열의 reader0..3은0이며 reader4는 FpMul0·OperandRead·access_unit2다.
writer5는 SplitLayer·OperandWrite다.
FB50 main+0x44c/+0x44d의13/19와 +0x454/+0x455의0x23/0x02가 이 위치를 정한다.
runtime main+0x460/+0x462의 값은 FB50=0x480/0x480,10078=0x880/0x880이다.
main+0x458+2*i에서 i4는 공통 operand reader, i5는 writer다.
ELF0x82e4e98의 기본 reader index4와0x82e4f90의 writer index5가 이 구분을 정한다.
FB50/10078 main+0x3f0..0x3f3은 `00 00 01 01`이다.
clip route+0x3f8은0x4000이며 ClipAdd/Max/Min mode·scalar는0이다.
이 관측은 Mul0의 RF 입력과 SplitLayer writer가 sigmoid stream에 함께 참여하는 구조를 확정한다.
gate·up의 RF 값은 SRAM→RF 적재와 SplitLayer의 저장 위치로 이어 연결한다.

## BF16 저장 뒤 별도 FMA main

PE0x50b8은 SPM0x105a0의1320B main을 적재하고 PE0x518c..0x519c는 EXEC0x2000002b를 쓴다.
이 main fetch의 runtime base는0xaa00이며 직전 FB50/10078 commit이 같은 SRAM 위치에 저장한다.
fetch last_dim+0x0c는0x00080080으로 BF16 입력을 FP32 lane에 전개한다.
main+0x338은0x100006으로 FMA←cluster IO, cluster IO←FMA를 잇는다.
main+0x340은0x0088000000020023, +0x348..0x35f의 scalar는0이다.
op_mode3·arg_mode2와 RF module4/5=[10,10],op4/5=[0x23,0x02]가 입력을 정한다.
PE0x5174는 공통 reader4/writer5 base를0xc80/0xc80으로 기록한다.
main+0x1c2의0x16은 BF16 1개 cast이며 commit conversion0·폭16/16으로 저장한다.
따라서 FB50/10078의 sigmoid·Mul0 결과가 BF16로 저장된 뒤 이 별도 FMA main에 들어간다.
main 두 개의 저장 경계는 FP32 곱을 두 BF16 저장 단계로 분해한다.
최종 gate/up 이름과 두 RF 입력의 의미는 weight bank 및 OperandRead 경로에 연결한다.
원형 read op enum formatter0x82ea270은 길이표0x5dfd00·상대표0x9e9420을 읽는다.
raw0=Nop(3B),1=BroadcastRead(13B),2=ContiguousRead(14B),3=OperandRead(11B)다.
원형 reader4 module13/10의0x23은 OperandRead·access_unit2다.
writer5 module19/10의0x02는 OperandWrite다.
writer formatter0x82f7ec4의 vtable0xa811a98+24→relocation0xa811ab0→0x82e92e0이다.
이 formatter는 byte의 bits0..1만 읽어 WriteIndexerOperation을 출력한다.
표0x9e8830의 raw2는0x82e931e→typed op2로 이어진다.
enum formatter0x82ea2d0의 길이표0x9e9470=[3,5,12]와 상대표0x9e9488은
raw0=Nop,raw1=Write,raw2=OperandWrite(문자열0x9e9119/12B)를 정한다.
writer0x82e4f90은 입력 op에1을 더하여 main+0x455에 기록한다.
reader의 access_unit은 bits4..5이며 writer op의 필드 범위는 bits0..1이다.
FMA op3는 MulF다. parser0x7e07268의 literal MulF→0x7e07a06에서 raw19를 저장한다.
lowerer0x3aea89c는 raw17..20을 표0x782f3c로 보낸다.
raw19의 상대값0x033699e4는0x3aec920→esi3→0x3ac78b0(family13)으로 이어진다.
0x83081c0의 family13 분기는 mode를 그대로 넘겨 hardware FMA3를 만든다.

## BinaryArgMode producer

parser `0x79cb510..0x79cb68f`는 raw0=Mode01,1=Mode00,2=Mode10,3=Mode11을 저장한다.
writer `0x8304f30`은 GOT `0xa8f4868`→`0x8306f80`에 operand 배열을 넘긴다.
`0x8306f80`의 len2 배열 [0,0]→raw1, [0,1]→raw0, [1,0]→raw2, [1,1]→raw3다.
len1의 [0]→raw0, [1]→raw2도 동일한 첫 입력 선택을 보존한다.
따라서 원형 Mul0 Mode10의 두 입력 ID는 [1,0]이다.
source type의 `Mainstream`·`rf` 이름은 입력0/1의 의미 연결에 사용한다.

## SplitLayer producer와 제어 byte

lowerer `0x3aee6af..0x3aee6de`는 instruction kind6에서 module19를 선택한다.
`0x3aee9aa..0x3aee9e9`는 module19일 때 context+0x6d2/+0x6d3를 읽는다.
두 값이 같으면 두 byte를1로 기록한다. 서로 다른 값이면 분기 `0x3aeea83`으로 이동한다.
instruction별 writer `0x3af03f1..0x3af03fa`는 node+0x18을 context+0x6d2에 기록한다.
`0x3aeff02..0x3aeff0b`는 node+0x18을 context+0x6d3에 기록한다.
module route 조정 함수 `0x830a230`의 jump table은 `0x9eb92c`다.
entry19의 상대값0x0791e918은 target `0x830a244`로 이어져 기존 route를 보존한다.
main+0x3f2는 split_layer_mode, +0x3f3는 concat_layer_mode다.
formatter `0x82f7890`은 VAU+0x1c2를 읽고 `0x82f7d96`이 RO0x5236c0의 이름을 출력한다.
`0x82f789f`는 VAU+0x1c3를 읽고 `0x82f7dba`가 RO0x9ea86f의 이름을 출력한다.
VAU base0x230을 더하면 두 main 위치를 직접 얻는다.
context 제어 byte의 직렬화 경로와 두 mode의 lane 산술을 이어 읽는다.
module 폭 helper0x830a020은10..14·15·19·24에 설정+0x68의 절반 count를 반환한다.
설정+0x68의 이름은 ve_max_access_width다.0x8318c03은 RO0x9ec767의19B 이름을 읽는다.
설정 복사0x831956e..0x831957b에서 rsp0xe0−0x78=0x68로 위치를 얻는다.
RNGD payload RO0x9ed698/1105B의 ve_max_access_width는8이며 FP module count는4다.
이 집합은 FpFma..FpMul1·ReduceFpDiv·SplitLayer·ReduceAccTree다.
caller0x3aee6d2의 module19가0x3aee83d의 저장과0x3aee9aa의 비교까지 유지된다.
SplitLayer writer의 폭은 FP 산술 stage의 count와 같다.
GATE FP32를 같은480/880 writer와 OperandRead로 공급하여 SiLU→AA00 BF16를 만드는 흐름은
이 입력 보존 배치와 FP route의 결합에서 얻는 강한 해석이다.
105a0의 c80 operand와 UP BF16 사이의 cache·snoop 주소 대응을 이어 확정한다.
ELF YAML RO0x9ed8a2의 VE RF 크기는2048,0x9eda70의 cache 크기는1024다.

## UP/GATE SRAM 입력 연결

mid의 weight0·reserved1·stack2/3 뒤 IO 포트가 이어진다.
UP은 내부 IO4로 PE args+64, GATE는 IO10으로 args+112를 사용한다.
PE0x3064의 args+64 DMA가 physical0x10000000에 UP을 적재한다.
PE0x4ac0의 args+112 DMA가 physical0x10020000에 GATE를 적재한다.
두 DMA의 전체 weight 길이는8716288B이며 slice·time 배치는 같은 형상이다.
PE0x4a3c..0x4a58은 SRAM page_table[4]에0x80을 기록한다.
PE0x4a7c..0x4aa0은 page_table[5]에0x84를 기록한다.
이후 main EF00/F4E8 fetch 주소0xff1818/0xff1018에0x10000을 기록한다.
ELF RO0x9ed698의 SRAM 설정은 physical524288B/16page,virtual4194304B/128page다.
두 몫은32768B이며 main fetch0x10000은 VP2→PP2→physical0x10010000을 읽는다.
UP DMA SPM0xaab0의 per-slice 길이는133×256=34048B다.
PE0x30cc의 SPM0xab10 main은 fetch[14,76]stride[32,448]로 UP을 재배치한다.
PE0x3150..0x316c의 commit0x10000,0x3404..0x3410의 EXEC0x20000023가 packed UP을 만든다.
EF00/F4E8 fetch[1,4,28,19]stride[16,448,16,1792]의 extent도0x8500=34048B다.
첫 dot은 packed UP을 읽는다. 뒤 PE0x4d84..0x4dd4는 같은0xab10 main으로
GATE fetch0x20000→commit0x10000→EXEC0x20010023를 실행하여 다음 dot 입력을 만든다.

## 재현 명령

```sh
readelf -rW /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so | rg 'a6397[bcde]0|a8e6be0|a8f4868'
xxd -g8 -s 0x787108 -l 248 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x3aee9aa --stop-address=0x3aeea10 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x8306f80 --stop-address=0x8307070 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip b0377e65585f5c0f9658b0978b5ddf50.edf | dd bs=1 skip=68104 count=32 status=none | xxd -g1
```

마지막 명령은 EDF2672+SPM0xfb50+main0x448의 RF module/op byte를 읽는다.
현재 portable source는 FP32 sigmoid(gate)×gate→BF16, 그 값×UP BF16→BF16이다.
원형 AA00 BF16 중간값과105a0의 RF 곱은 다음 source 저장 경계를 정한다.
