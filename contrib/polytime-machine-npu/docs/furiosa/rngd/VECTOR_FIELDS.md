# RNGD Vector Main의 route·산술·RF 필드

Main SFR image는 1320 byte다. `contrib/polytime-fxb-compiler/src/device_vector.rs`는 자체 unary·binary·scalar 값을, `isa.rs::MainSfrImage`는 공통 setter를 제공한다. 설치 b7 ELF의 formatter는 VRU `0x82f6ef0..72cf`, VRD `0x8307e80..8154`, VAU `0x82f7720..7f73`이다. Qwen의 원본 수치는 [QWEN_DTYPE.md](QWEN_DTYPE.md), 분산 묶음은 [QWEN_GAT_FIELDS.md](QWEN_GAT_FIELDS.md)에 연결된다.

## Vector route

| Main 범위 | 필드 |
|---|---|
| `+0x160..0x162` | IO·GACC·Reduce·Arithmetic의 4-bit source selector |
| `+0x163/+0x164/+0x165` | valid generator, route mask, route group size |
| `+0x166` | index base u16 |
| `+0x168/+0x178` | u16[8] index limits·strides |
| `+0x188/+0x198` | u16[8] lowered limits·strides |
| `+0x1a8/+0x1b0` | original dimension·valid count |
| `+0x1b8/+0x1bc` | slice mask·match |
| `+0x1c0/+0x1c2` | compaction·cast mode |
| `+0x1c8..0x22f` | VRD arithmetic·cluster IO |

VRU selector의 순서가 IO/GACC/Reduce/Arithmetic이고 값은 0 Hang, 1 DataPath, 2 ReduceChannel, 3 DistributeChannel, 4 VRU, 5 VAU다. `0x0143`은 IO←Distribute, GACC←VRU, Reduce←DataPath다. `0x3145`는 IO←VAU와 Arithmetic←Distribute도 묶는다. Formatter `0x82f6f14→0x82f6ffb`는 RO `0x523dc0`에서 `route_group_size` 이름을 읽는다. 값 4는 16개 group을 뜻한다. Qwen RMS Main SPM `0x8e40`은 값 4, SPM `0x9468/0x9990`은 값 0이다.

VRD `+0x1c8`의 Add/Max/Min/Mul/cluster IO selector는 bits0..2,4..6,8..10,12..14,16..18이다. `0x00050000`은 cluster IO source5, `0x00010005`는 Add←IO·IO←Add다. RO `0x9eb247..9eb280`가 필드명을 제공한다. Cast `+0x1c2`는 mode bits0..2, count bits4..7이다. Formatter `0x8313a40..ad8`의 mode6은 RO `0x5d9418`의 Bfloat16이고 `0x0016`은 BF16 cast 한 개다. Compaction `+0x1c0`의 mode bits0..1, comparator bits4..5, execution ID bits8..11, mask bits12..15는 formatter `0x8313f90..40f0`가 해독한다. GPT sampler `0x8821`은 Conditional/Equal/ID8/mask8이다.

## VAU offset·mode

| Main offset | 구조 | Main offset | 구조 |
|---|---|---|---|
| `+0x230/+0x236` | branch mode/read limit | `+0x238/+0x248` | scalar register 16 B/SRF write u64 |
| `+0x250` | Logic route | `+0x258/+0x288` | AND/XOR 각 24 B |
| `+0x2a0/+0x2b8` | Lshift/Rshift 각 24 B | `+0x2d0` | FXP route |
| `+0x2d8/+0x2f0` | FXP Add/Lshift 각 24 B | `+0x308/+0x320` | FXP Mul/Rshift 각 24 B |
| `+0x338` | FP route | `+0x340/+0x360/+0x378` | FMA/FPU/Exp |
| `+0x380/+0x398` | FP Mul0/Mul1 | `+0x3b0/+0x3b8` | Reduce mode/seed |
| `+0x3c0/+0x3d0` | accumulator index limits/strides | `+0x3d8` | FP Div |
| `+0x3f0/+0x3f1` | FXP↔FP conversion | `+0x3f2/+0x3f3` | Split/Concat layer |
| `+0x3f8` | Clip route | `+0x400/+0x418/+0x430` | Clip Add/Max/Min |
| `+0x448/+0x450` | RF modules/operation bytes | `+0x458` | 여섯 u16 index base |
| `+0x468..0x527` | 여섯 32-byte indexer | | |

RF indexer i의 u16 limits는 `+0x468+32i`, i16 strides는 `+0x478+32i`다. Reader0..4는 indexer0..4, writer5는 indexer5를 쓴다. Formatter `0x82e9040..910b`는 이 여섯 구조를, writer formatter `0x82e4f90`은 module5·operation5·base5·limits5·strides5를 읽는다.

공통 64-bit operation mode formatter `0x83068e0..6c31`은 op mode bits0..3, arg mode bits4..7, register comparator bits8/10/12, RF·accumulator comparator bits16/18, ID/mask nibble pair bits24/28·32/36·40/44·48/52·56/60을 읽는다. Comparator formatter `0x8308200`은 False0, True1, Equal2, NotEqual3이다. Qwen mask `0x11000231`은 register0 Equal, ID1/mask1을 사용한다. FP unit은 mode 옆에 FP32 scalar word 세 개를 둔다.

FP route `+0x338`은 FMA/FPU/Exp/Mul0/Mul1/cluster IO의 3-bit selector를 bits0,4,8,12,16,20에 둔다. Source enum은 0 Hang, 1 ToFma, 2 ToFpu, 3 ToExp, 4 ToMul0, 5 ToMul1, 6 ToClusterIo다. `0x200060`은 IO→FPU→IO, `0x402060`은 IO→FPU→Mul0→IO, `0x546000`은 Mul0→Mul1→IO다. `MainSfrImage::set_fp_sources`가 이 word를 쓴다. FXP route `+0x2d0`의 source enum은 0 Hang, 1 Add, 2 Lshift, 3 Mul, 4 Rshift, 5 ClusterIo다.

Reduce `+0x3b0`은 data path bit0, rows bits2..3, depth bits4..5, accumulation mode bits8..10, indexer proceed bit12, FXP round bits14..15, row operation bits16..18/20..22, accumulation limit bits24..39, indexer base bits40..47이다. Formatter `0x82e9c70..9fbf`가 필드를 출력한다. Qwen RMS `0x38330105`는 rows1, depth0, accumulation mode1, FloatAdd 두 연산, limit56이다. FP32 seed는 `+0x3b8/+0x3bc`다.

## RF module과 operand read/write

RF module byte는 `+0x448+i`, reader operation은 `+0x450+i`에 놓인다. 설치 ELF formatter `0x3b35b50`은 길이 표 `0x787108`·pointer 표 `0xa639748`로 module 이름을 얻는다.

| raw ID | 이름 | raw ID | 이름 |
|---:|---|---:|---|
| 0..5 | Branch, LogicAnd, LogicOr, LogicXor, LogicLshift, LogicRshift | 6..9 | FxpAdd, FxpLshift, FxpMul, FxpRshift |
| 10..15 | FpFma, FpFpu, FpExp, FpMul0, FpMul1, ReduceFpDiv | 16..19 | ClipAdd, ClipMax, ClipMin, SplitLayer |
| 20..24 | GReduceMul, GReduceAdd, GReduceMax, GReduceMin, ReduceAccTree | 25..30 | WriteCache, FxpToFp, FpToFxp, Filter, WriteVrf, ConcatLayer |

Reader operation byte의 bits0..1은 operation, bit2는 proceed, bit3은 indexer update, bits4..5는 access unit이다. Byte `0x26`은 operation2/proceed1/access2다. Qwen MLP SPM `0xfb50`은 reader4 module13 FpMul0, writer5 module19 SplitLayer, operation `0x23/0x02`다. Reader4는 `+0x460`, writer5는 `+0x462` base를 쓴다. `0x23`은 OperandRead/access2, `0x02`는 OperandWrite다. 두 RF base는 FP32 gate operand를 Sigmoid/Mul 경로에 보유한다. [QWEN_MLP_FIELDS.md](QWEN_MLP_FIELDS.md)는 projection·activation 포트에 이 경로를 결합한다.

```sh
ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82f6ef0 --stop-address=0x82f72cf "$ELF"
objdump -d --start-address=0x82f7720 --stop-address=0x82f7f73 "$ELF"
objdump -d --start-address=0x83068e0 --stop-address=0x8306c31 "$ELF"
objdump -d --start-address=0x82e9c70 --stop-address=0x82e9fbf "$ELF"
```
