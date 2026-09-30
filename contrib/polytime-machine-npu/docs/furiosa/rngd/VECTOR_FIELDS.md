# RNGD vector SFR 필드와 packed 제어

기준 ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
정적 formatter의 입력 포인터, 비트 추출, 출력 이름을 공식 PE의 SFR 바이트와 연결했다.
모든 주소는 ELF 가상 주소이며 main 오프셋은 `0xff1000 + context*0x800` 기준이다.
정수는 little endian이다. 공식 PE의 SFR 주소와 파일 내부 바이트를 직접 연결한다.
필드 자리·폭은 정적 분해 결과다. 원시 enum 값은 실행 명령의 실제 값을 함께 기록한다.

## 1. 영역과 formatter

| main 영역 | 내용 | formatter 또는 실제 값 |
|---|---|---|
| 0x160..0x1c8 | VectorRouteUnit, VRU | 0x82f6ef0..0x82f72cf |
| 0x1c8..0x230 | VectorReduceUnit, VRD | 자체 vector 공통 첫 word 0x00050000 |
| 0x230..0x528 | VectorArithmeticUnit, VAU | 0x82f7720..0x82f7f73 |

VAU formatter `0x82f7730..0x82f792d`는 필드 포인터를 준비한다.
`0x82f7952..0x82f7f57`는 각 포인터를 rodata 필드 이름에 연결한다.
이 연결은 예약 영역을 포함하므로 편집 주소를 연산 이름에 정확히 맞춘다.

## 2. VRU 배치

| main 오프셋 | 폭 | 이름 |
|---|---|---|
| 0x160 | 3 | vector_route_unit_source, 아래 네 4비트 선택자 포함 |
| 0x163 | 1 | valid_generator_mode |
| 0x164 | 1 | route_mask |
| 0x165 | 1 | route_group_size; formatter 0x82f6f14→0x82f6ffb→이름 0x523dc0(16B); RMS 0x8e40=4, 0x9468/0x9990=0 |
| 0x166 | 2 | index_base |
| 0x168 | 16 | index_limits, 8개 16비트 축 |
| 0x178 | 16 | index_strides, 8개 16비트 축 |
| 0x188 | 16 | lowered_limit |
| 0x198 | 16 | lowered_stride |
| 0x1a8 | 8 | original_dim |
| 0x1b0 | 8 | original_valid_count |
| 0x1b8 | 4 | slice_mask |
| 0x1bc | 4 | slice_match |
| 0x1c0 | 2 | compaction_mode |
| 0x1c2 | 2 | cast_compaction_mode |

VRU source formatter `0x8314270..0x83144c2`의 nibble 분해:

| source bit | 이름 | 공식 명령6의 0x1005 |
|---|---|---|
| 0..3 | ve_data_io_source | 5 |
| 4..7 | gacc_out_source | 0 |
| 8..11 | reduce_unit_source | 0 |
| 12..15 | arith_unit_source | 1 |

공식 명령67의 source는 0x1543, 명령156은 0x3145다.
자체 packet 산술은 source=0x1005, route_mask=0xff를 쓴다.
선택자의 자리와 이름은 formatter로 확정했고, 숫자별 연결 대상은 대응 enum 분해로 확장한다.

VRD cluster source formatter `0x8307e80..0x8308154`는 네 3비트 입력과 출력 선택자를 읽는다.
word의 bits0..2=add_source, 4..6=max_source, 8..10=min_source,
12..14=mul_source, 16..18=cluster_io_source다.
자체 main0x1c8의 0x00050000은 마지막 선택자5와 앞 네 선택자0을 싣는다.
rodata `0x9eb247..0x9eb280`이 이 다섯 필드 이름을 제공한다.

## 3. VAU 배치

| main 오프셋 | 폭 | 이름 |
|---|---|---|
| 0x230 | 4 | branch_mode |
| 0x234 | 2 | 예약 영역 |
| 0x236 | 2 | branch_read_limit |
| 0x238 | 16 | branch_scalar_registers |
| 0x248 | 8 | srf_write_mode |
| 0x250 | 8 | logic_destination |
| 0x258 | 24 | logic_and |
| 0x270 | 24 | 예약 영역 |
| 0x288 | 24 | logic_xor |
| 0x2a0 | 24 | logic_lshift |
| 0x2b8 | 24 | logic_rshift |
| 0x2d0 | 8 | fxp_destination |
| 0x2d8 | 24 | fxp_add |
| 0x2f0 | 24 | fxp_lshift |
| 0x308 | 24 | fxp_mul |
| 0x320 | 24 | fxp_rshift |
| 0x338 | 8 | fp_destination |
| 0x340 | 32 | fp_fma |
| 0x360 | 24 | fp_fpu |
| 0x378 | 8 | fp_exp |
| 0x380 | 24 | fp_mul0 |
| 0x398 | 24 | fp_mul1 |
| 0x3b0 | 8 | reduce_mode |
| 0x3b8 | 8 | accumulation_init |
| 0x3c0 | 16 | acc_indexer_limits |
| 0x3d0 | 8 | acc_indexer_strides |
| 0x3d8 | 24 | fp_div |
| 0x3f0 | 1 | fxp_to_fp_mode |
| 0x3f1 | 1 | fp_to_fxp_mode |
| 0x3f2 | 1 | split_layer_mode; formatter 82f7890→82f7d96→이름5236c0(16B), RMS=1 |
| 0x3f3 | 1 | concat_layer_mode |
| 0x3f8 | 8 | clip_destination |
| 0x400 | 24 | clip_add |
| 0x418 | 24 | clip_max |
| 0x430 | 24 | clip_min |
| 0x448 | 6 | indexer_modules: reader0..4, writer5 |
| 0x450 | 5 | read_indexer_operations |
| 0x455 | 1 | write_indexer_operation |
| 0x458 | 16 | indexer_base |
| 0x468 | 6×32 | indexers, 각각 8축 limits와 strides |

indexers formatter `0x82e9040..0x82e910b`는 32B 간격의 여섯 구조를 출력한다.
각 구조는 16B limits와 16B strides로 구성한다. reader0은 0x468/0x478을 사용한다.
여섯 구조는 다섯 reader와 하나의 writer를 위한 sequencer를 제공한다.

## 4. VectorUnitOp 8바이트 mode

공통 mode formatter는 `0x83068e0..0x8306c31`이다.
FP unit은 mode 뒤 세 FP32 즉시값을 둔다. fp_exp는 8바이트 mode만 싣는다.
comparison enum formatter `0x8308200`은 raw0=False, 1=True, 2=Equal, 3=NotEqual을 쓴다.
길이 표 `0x5df800`과 상대 주소 표 `0x9eb304`로 문자열을 읽는다.
mask mode `0x11000231`의 reg0_cmp_op=2는 Equal, execution_id/mask는 각각1이다.

| bit | 폭 | 이름 |
|---|---|---|
| 0 | 4 | op_mode |
| 4 | 4 | arg_mode |
| 8,10,12 | 각2 | reg0_cmp_op, reg1_cmp_op, reg2_cmp_op |
| 16 | 2 | rhs_or_rf_cmp_op |
| 18 | 2 | acc_cmp_op |
| 24,28 | 각4 | reg0_execution_id, reg0_execution_id_mask |
| 32,36 | 각4 | reg1_execution_id, reg1_execution_id_mask |
| 40,44 | 각4 | reg2_execution_id, reg2_execution_id_mask |
| 48,52 | 각4 | rhs_or_rf_execution_id, rhs_or_rf_execution_id_mask |
| 56,60 | 각4 | acc_execution_id, acc_execution_id_mask |

공식 명령83의 FPU word는 `0x00000000f0000102`다.
공식 명령86의 Mul0 word는 `0x00f0000000010001`다.
전자는 자체 sqrt의 scalar 설정, 후자는 자체 VRF mul의 reader 설정과 같다.
자체 Add/Sub/Mul/Div는 각각 FMA mode1/2, Mul0 mode1, FPU mode1을 쓴다.
자체 sigmoid는 FPU mode6, exp는 Exp mode1을 쓴다.
연산별 route는 main0x338에 sqrt/div=0x200060, add/sub=0x100006,
mul=0x406000, exp=0x300600, sigmoid→mul=0x402060으로 작성한다.

FP 연결 word `main+0x338`의 formatter는 `0x82e98e0..0x82e9c3b`다.
bits0..2,4..6,8..10,12..14,16..18,20..22는 순서대로
fma_source, fpu_source, exp_source, mul0_source, mul1_source, cluster_io_source다.
선택자 enum은 0=Hang, 1=ToFma, 2=ToFpu, 3=ToExp, 4=ToMul0,
5=ToMul1, 6=ToClusterIo다. 각 nibble의 bit3은 예약 자리다.
enum formatter `0x82e9c40`는 길이 표 `0x9e9358`과 상대 주소 표 `0x9e9390`을 읽는다.
VAU vtable `0xa811998+24`→`0x82e9450`→GOT `0xa8f4898`→이 formatter로 연결한다.
예: sqrt `0x200060`은 FPU←cluster IO, cluster IO←FPU다.
sigmoid→mul `0x402060`은 FPU←cluster IO, Mul0←FPU, cluster IO←Mul0다.
자체 `MainSfrImage::set_fp_sources`는 이 여섯 이름의 enum으로 연결 word를 생성한다.
정수 연산의 `main+0x2d0`은 별도 FXP formatter `0x82e8b20`을 쓴다.
FXP enum은 0=Hang, 1=ToAdd, 2=ToLshift, 3=ToMul, 4=ToRshift, 5=ToClusterIo다.
VRU cast `main+0x1c2`는 formatter `0x8313a40`에서 bits0..2 mode와 bits4..7 count로 분리한다.
enum `0x8313af0`의 mode6은 `0x5d9418`의 Bfloat16이다. norm 명령86의 `0x0016`은 BF16 1개다.

## 5. ReduceLayerMode

formatter `0x82e9c70..0x82e9fbf`가 main0x3b0의 제어를 분해한다.

| bit | 폭 | 이름 |
|---|---|---|
| 0 | 1 | data_path: 0=Snoop,1=Blocking; formatter82ea340·문자열9e9136/5d7f78 |
| 2 | 2 | rows |
| 4 | 2 | depth |
| 8 | 3 | accumulation_mode |
| 12 | 1 | acc_indexer_proceed |
| 14 | 2 | fxp_shift_rounding_mode |
| 16 | 3 | row0_op_mode |
| 20 | 3 | row1_op_mode |
| 24 | 16 | accumulation_limit |
| 40 | 8 | acc_indexer_base |

자체 Sum 원형은 `0x125 | (3<<16) | (3<<20) | (packets<<24)`다.
Max는 두 row mode를4로 바꾼다. main0x3b8/0x3bc는 누적 초기 FP32 값이다.
공식 명령67의 reduce word는 `0x0000000038330105`: rows1, depth0,
accumulation_mode1, row0/row1=3, accumulation_limit56이다.
자체 tree 구성은 depth2를 쓰고 limits에 packet 수를 넣는다.

## 6. VRF reader byte

reader i=0..4의 제어 주소는 `main+0x450+i`; module 주소는 `main+0x448+i`다. writer5는44d/455다.
formatter `0x82e91d0..0x82e92ca`가 reader byte를 아래처럼 나눈다.
bits0..1=op_mode, bit2=proceed, bit3=indexer_update_mode, bits4..5=access_unit.
자체 reader0의 0x26은 op_mode2, proceed1, indexer_update_mode0, access_unit2다.
공식 명령86은 module `[0x0d,0x0e,0,0,0]`, reader `[0x26,0x25,0,0,0]`다.
MLP FB50의 reader4/writer5는 module13/19·op23/02다. writer82e92e0은bits0..1을읽고 raw2=OperandWrite(82ea2d0→9e9119)를 선택한다.

## 7. 재현 명령과 주소 환산

```sh
objdump -d --start-address=0x82f6ef0 --stop-address=0x82f72cf /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82f7720 --stop-address=0x82f7f73 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x83068e0 --stop-address=0x8306c31 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82e9c70 --stop-address=0x82e9fbf /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x8307e80 --stop-address=0x8308154 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=1753 count=51712 status=none of=/tmp/qwen-first-pe.bin
```

ELF LOAD 표에 따라 rodata는 VA=file offset, text는 file offset=VA-0x1000이다.
data.rel.ro는 file offset=VA-0x2000이며 `.rela.dyn`의 RELATIVE addend가 formatter 포인터를 채운다.
예: vtable0xa8119d8+24→0x8306d80→GOT0xa8f48f0→0x83067c0,
common mode vtable0xa812030+24→0x83068e0이다. 라이브러리 실행은 정적 바이트 읽기로 구성한다.
`F32Bf16ToBf16`는 lhs FP32·rhs BF16을 각각 32bit packet으로 싣고 FP32 Add/Mul 뒤 Commit 형변환1·출력폭16으로 한 번 저장한다. `native_binary.rs`가 입력폭4/2B를 독립 적용하며 `native_codegen/binary.rs`가 typed load2/1과 RNE 저장을 잇는다.
