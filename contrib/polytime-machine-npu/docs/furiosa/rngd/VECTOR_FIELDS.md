# RNGD Vector Main의 route·산술·RF 필드

Main SFR image는 1320 byte다. `contrib/polytime-machine-npu/src/compiler/device_vector.rs`는 자체 unary·binary·scalar 값을, `isa.rs::MainSfrImage`는 공통 setter를 제공한다. 설치 b7 ELF의 formatter는 VRU `0x82f6ef0..72cf`, VRD `0x8307e80..8154`, VAU `0x82f7720..7f73`이다. Qwen의 원본 수치는 [QWEN_DTYPE.md](QWEN_DTYPE.md), 분산 묶음은 [QWEN_GAT_FIELDS.md](QWEN_GAT_FIELDS.md)에 연결된다.

## Vector route

| Main 범위              | 필드                                              |
| ---------------------- | ------------------------------------------------- |
| `+0x160..0x162`        | IO·GACC·Reduce·Arithmetic의 4-bit source selector |
| `+0x163/+0x164/+0x165` | valid generator, route mask, route group size     |
| `+0x166`               | index base u16                                    |
| `+0x168/+0x178`        | u16[8] index limits·strides                       |
| `+0x188/+0x198`        | u16[8] lowered limits·strides                     |
| `+0x1a8/+0x1b0`        | original dimension·valid count                    |
| `+0x1b8/+0x1bc`        | slice mask·match                                  |
| `+0x1c0/+0x1c2`        | compaction·cast mode                              |
| `+0x1c8..0x22f`        | VRD arithmetic·cluster IO                         |

VRU selector의 순서가 IO/GACC/Reduce/Arithmetic이고 값은 0 Hang, 1 DataPath, 2 ReduceChannel, 3 DistributeChannel, 4 VRU, 5 VAU다. `0x0143`은 IO←Distribute, GACC←VRU, Reduce←DataPath다. `0x3145`는 IO←VAU와 Arithmetic←Distribute도 묶는다. Formatter `0x82f6f14→0x82f6ffb`는 RO `0x523dc0`에서 `route_group_size` 이름을 읽는다. 값 4는 16개 group을 뜻한다. Qwen RMS Main SPM `0x8e40`은 값 4, SPM `0x9468/0x9990`은 값 0이다.

VRD `+0x1c8`의 Add/Max/Min/Mul/cluster IO selector는 bits0..2,4..6,8..10,12..14,16..18이다. `0x00050000`은 cluster IO source5, `0x00010005`는 Add←IO·IO←Add다. RO `0x9eb247..9eb280`가 필드명을 제공한다. Cast `+0x1c2`는 mode bits0..2, count bits4..7이다. Formatter `0x8313a40..ad8`의 mode6은 RO `0x5d9418`의 Bfloat16이고 `0x0016`은 BF16 cast 한 개다. Compaction `+0x1c0`의 mode bits0..1, comparator bits4..5, execution ID bits8..11, mask bits12..15는 formatter `0x8313f90..40f0`가 해독한다. GPT sampler `0x8821`은 Conditional/Equal/ID8/mask8이다.

## VAU offset·mode

| Main offset     | 구조                             | Main offset            | 구조                               |
| --------------- | -------------------------------- | ---------------------- | ---------------------------------- |
| `+0x230/+0x236` | branch mode/read limit           | `+0x238/+0x248`        | scalar register 16 B/SRF write u64 |
| `+0x250`        | Logic route                      | `+0x258/+0x288`        | AND/XOR 각 24 B                    |
| `+0x2a0/+0x2b8` | Lshift/Rshift 각 24 B            | `+0x2d0`               | FXP route                          |
| `+0x2d8/+0x2f0` | FXP Add/Lshift 각 24 B           | `+0x308/+0x320`        | FXP Mul/Rshift 각 24 B             |
| `+0x338`        | FP route                         | `+0x340/+0x360/+0x378` | FMA/FPU/Exp                        |
| `+0x380/+0x398` | FP Mul0/Mul1                     | `+0x3b0/+0x3b8`        | Reduce mode/seed                   |
| `+0x3c0/+0x3d0` | accumulator index limits/strides | `+0x3d8`               | FP Div                             |
| `+0x3f0/+0x3f1` | FXP↔FP 변환                      | `+0x3f2/+0x3f3`        | Split/Concat layer                 |
| `+0x3f8`        | Clip route                       | `+0x400/+0x418/+0x430` | Clip Add/Max/Min                   |
| `+0x448/+0x450` | RF modules/operation bytes       | `+0x458`               | 여섯 u16 index base                |
| `+0x468..0x527` | 여섯 32-byte indexer             |                        |                                    |

RF indexer i의 u16 limits는 `+0x468+32i`, i16 strides는 `+0x478+32i`다. Reader0..4는 indexer0..4, writer5는 indexer5를 쓴다. Formatter `0x82e9040..910b`는 이 여섯 구조를, writer formatter `0x82e4f90`은 module5·operation5·base5·limits5·strides5를 읽는다.

공통 64-bit operation mode formatter `0x83068e0..6c31`은 op mode bits0..3, arg mode bits4..7, register comparator bits8/10/12, RF·accumulator comparator bits16/18, ID/mask nibble pair bits24/28·32/36·40/44·48/52·56/60을 읽는다. Comparator formatter `0x8308200`은 False0, True1, Equal2, NotEqual3이다. Qwen mask `0x11000231`은 register0 Equal, ID1/mask1을 사용한다. FP unit은 mode 옆에 FP32 scalar word 세 개를 둔다.

FP route `+0x338`은 FMA/FPU/Exp/Mul0/Mul1/cluster IO의 3-bit selector를 bits0,4,8,12,16,20에 둔다. Source enum은 0 Hang, 1 ToFma, 2 ToFpu, 3 ToExp, 4 ToMul0, 5 ToMul1, 6 ToClusterIo다. `0x200060`은 IO→FPU→IO, `0x402060`은 IO→FPU→Mul0→IO, `0x546000`은 Mul0→Mul1→IO다. `MainSfrImage::set_fp_sources`가 이 word를 쓴다. FXP route `+0x2d0`의 source enum은 0 Hang, 1 Add, 2 Lshift, 3 Mul, 4 Rshift, 5 ClusterIo다.

Reduce `+0x3b0`은 data path bit0, rows bits2..3, depth bits4..5, accumulation mode bits8..10, indexer proceed bit12, FXP round bits14..15, row operation bits16..18/20..22, accumulation limit bits24..39, indexer base bits40..47이다. Formatter `0x82e9c70..9fbf`가 필드를 출력한다. Qwen RMS `0x38330105`는 rows1, depth0, accumulation mode1, FloatAdd 두 연산, limit56이다. FP32 seed는 `+0x3b8/+0x3bc`다.

## RF module과 operand read/write

RF module byte는 `+0x448+i`, reader operation은 `+0x450+i`에 놓인다. 설치 ELF formatter `0x3b35b50`은 길이 표 `0x787108`·pointer 표 `0xa639748`로 module 이름을 얻는다.

| raw ID | 이름                                                          | raw ID | 이름                                                        |
| -----: | ------------------------------------------------------------- | -----: | ----------------------------------------------------------- |
| 0..5   | Branch, LogicAnd, LogicOr, LogicXor, LogicLshift, LogicRshift | 6..9   | FxpAdd, FxpLshift, FxpMul, FxpRshift                        |
| 10..15 | FpFma, FpFpu, FpExp, FpMul0, FpMul1, ReduceFpDiv              | 16..19 | ClipAdd, ClipMax, ClipMin, SplitLayer                       |
| 20..24 | GReduceMul, GReduceAdd, GReduceMax, GReduceMin, ReduceAccTree | 25..30 | WriteCache, FxpToFp, FpToFxp, Filter, WriteVrf, ConcatLayer |

Reader operation byte의 bits0..1은 operation, bit2는 proceed, bit3은 indexer update, bits4..5는 access unit이다. Byte `0x26`은 operation2/proceed1/access2다. Qwen MLP SPM `0xfb50`은 reader4 module13 FpMul0, writer5 module19 SplitLayer, operation `0x23/0x02`다. Reader4는 `+0x460`, writer5는 `+0x462` base를 쓴다. `0x23`은 OperandRead/access2, `0x02`는 OperandWrite다. 두 RF base는 FP32 gate operand를 Sigmoid/Mul 경로에 보유한다. [QWEN_MLP_FIELDS.md](QWEN_MLP_FIELDS.md)는 projection·activation 포트에 이 경로를 결합한다.

## 연산 코드와 조건 실행

`benchmarks/rngd-vector-decode-*`가 연산 word 하나를 Main 하나로 입력값에 적용해 읽은 값이다. Scalar 피연산자 word는 `0xf000_0100 | arg<<4 | op`(comparator 0 True), scalar 0은 unit offset `+8`, scalar 1은 `+12`다. arg 0은 stream∘s, arg 2는 s∘stream이다.

| Unit                                                                            | op: 결과                                                                                       |
| ------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| FPU `+0x360`                                                                    | 1 x/s, 2 sqrt, 4 exp, 5 tanh, 6 sigmoid, 7 erf, 8 log, 9 sin, 10 cos (sin·cos는 \|x\| ≤ 2π)    |
| Exp `+0x378`                                                                    | 1 exp(x), 2 exp(−x)                                                                            |
| FMA `+0x340`, Mul0/Mul1 `+0x380/+0x398`                                         | FMA 1 x+s, 2 x−s, 3 x·s; Mul 1 x·s                                                             |
| Divider `+0x3d8`                                                                | 1 x/s                                                                                          |
| Clip Add/Max/Min `+0x400/+0x418/+0x430`                                         | 3 x+s, max, min(NaN 전파); Min 1은 NaN lane에 s                                                |
| Logic `+0x258` AND, `+0x270` OR, `+0x288` XOR, `+0x2a0` Lshift, `+0x2b8` Rshift | 1 비트 연산; Rshift 1 논리, 2 산술                                                             |
| FXP `+0x2d8` Add, `+0x308` Mul, `+0x320` Rshift                                 | Add 1 wrap 합, 2 포화 합, 3 wrap 차, 4 포화 차; Mul 2 wrap 곱; Rshift 1 반올림, 2 산술, 3 논리 |

정규 범위 입력의 FPU·Exp 결과는 정확 반올림 값의 2 ulp 안이고 subnormal 입력과 결과는 0으로 간다. 처리 순서는 Branch, Logic, FXP, FXP→FP `+0x3f0`, FP cluster(route 순서), Divider, Clip, VRU cast이고 FP→FXP `+0x3f1`은 FP cluster 다음에 선다. 변환 필드 2s+1은 2^(31−s) 배율이며 63은 정수와 FP32 사이의 변환이다: FP→FXP는 0.5에서 0에서 먼 쪽으로 반올림하고 int32 범위로 포화한다.

Branch `+0x230` = enable bit0 | FP32 bit4 | comparator<<8(1 equal, 2 less, 3 greater, 4 \|x\|<s, 5 \|x\|>s), 비교값 `+0x238`이 lane마다 tag bit 0을 남긴다. Unit word의 comparator 0 Equal(ID t, mask 1)은 tag가 t인 lane에서 unit을 실행하고 다른 lane은 값을 그대로 보낸다; comparator 1 True는 그 lane에 scalar 1을 준다. RF comparator Equal(bits16..17, ID t bits48..51, mask 1 bits52..55)은 tag가 t인 lane에서 RF 피연산자를 읽는다.

교대 run Main(Branch count mode)에서 count tag는 stream chunk lane에 8을 둔다. Scalar unit word의 comparator 0을 Equal(ID 8, mask 8)로 두면 unit은 stream chunk에서 작동하고 첫 run chunk는 RF writer에 원래 값으로 닿는다; comparator True의 unit은 두 chunk 모두를 바꾼다(`vector.rs::stream_only`).

VRU cast `+0x1c2` = mode | 1<<4: 2 Int8, 3 Int16, 4 FP8 E4M3, 5 FP8 E5M2, 6 BF16, 7 FP16; 정수 lane은 하위 bit를 남기고 commit 폭은 8·16 B다(FP8 lane은 8 B: 공급 FP8 mid task의 양자화 Main 55·232·414·587이 cast `0x14`와 `+0x10c`·`+0x10d`·`+0x120` = 8을 싣는다). Fetch 변환 4(Int8→Int32)와 5(Int16→Int32)는 부호를 확장하고, 6(E4M3→FP32)과 7(E5M2→FP32)은 한 flit에 1 B 원소 8개를 넓히며, 9(FP16→FP32)는 subnormal을 보존한다. Cast 없는 16 B commit, fetch 변환 10, FP→FXP 필드 6은 batch를 status 37로 멈춘다.

```sh
ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82f6ef0 --stop-address=0x82f72cf "$ELF"
objdump -d --start-address=0x82f7720 --stop-address=0x82f7f73 "$ELF"
objdump -d --start-address=0x83068e0 --stop-address=0x8306c31 "$ELF"
objdump -d --start-address=0x82e9c70 --stop-address=0x82e9fbf "$ELF"
```
