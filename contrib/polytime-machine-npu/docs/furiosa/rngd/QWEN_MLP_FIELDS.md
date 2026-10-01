# Qwen MLP의 weight·RF·BF16 계약

Qwen mid-tokenwise EDF member `b0377e65585f5c0f9658b0978b5ddf50.edf`의 PE image는 EDF byte 2672에서 시작하며 크기는 87040 B다. 이 문서의 SPM offset은 그 PE image를 기준으로 한다. 일반 함수는 `examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs::post_attention`이다.

## 일반 함수의 값

```text
residual  = BF16(O_dot_FP32 + hidden_BF16)
norm      = RMSNorm(residual)
up        = BF16(UP_dot_FP32)
gate      = GATE_dot_FP32
silu      = BF16(gate / (1 + exp(-gate)))
activated = BF16(silu_BF16 * up_BF16)
output    = BF16(DOWN_dot_FP32 + residual_BF16)
```

`post_attention`는 O·GATE·DOWN의 projection에 FP32 공간을, UP·SiLU·activated에 BF16 공간을 사용한다. O와 DOWN의 residual 합은 FP32 덧셈과 BF16 저장을 하나의 경계로 묶는다.

공개 mid 입력 5의 UP weight는 private I/O block4와 X0+64, 입력 4의 GATE weight는 block10과 X0+112, 입력 6의 DOWN weight는 block15와 X0+152에 연결된다. Hidden 폭 896과 intermediate 4864의 BF16 weight 행렬 하나는 8,716,288 B다. UP panel은 SRAM physical `0x10000000`, GATE panel은 `0x10020000`을 사용한다. FC Main SPM `0xab10`은 limits [14,76], byte strides [32,448]의 입력을 virtual SRAM `0x10000`의 DPE panel로 재배치한다. UP DPE Main은 SPM `0xef00/0xf4e8`다.

## RF module과 Main 이미지

RF module byte i는 Main `+0x448+i`, operation byte는 `+0x450+i`다. 설치 b7 ELF formatter `0x3b35b50`은 pointer 표 `0xa639748`와 길이 표 `0x787108`에서 이름을 읽는다.

| raw | module | raw | module |
|---:|---|---:|---|
| 10 | FpFma | 15 | ReduceFpDiv |
| 11 | FpFpu | 16 | ClipAdd |
| 12 | FpExp | 17 | ClipMax |
| 13 | FpMul0 | 18 | ClipMin |
| 14 | FpMul1 | 19 | SplitLayer |

Reader4의 operation `0x23`은 OperandRead/access unit2, writer5 `0x02`는 OperandWrite다. Writer formatter `0x82e92e0`의 operation enum은 Nop0, Write1, OperandWrite2이며 reader formatter `0x82ea270`은 Nop0, BroadcastRead1, ContiguousRead2, OperandRead3이다.

| SPM Main | route·mode | RF reader4/writer5 | 저장 값 |
|---|---|---|---|
| `0xef00/0xf4e8` | VRU `0x0143`, DPE | module 0/0 | BF16 UP projection |
| `0xfb50/0x10078` | VRU `0x3145`, FPU `0xf0000106`, Mul0 `0x00f0000000010021` | module13/19, operation23/02 | BF16 SiLU, SRAM `0xaa00` |
| `0x105a0` | FP route `0x100006`, FMA `0x0088000000020023` | module10/10, operation23/02 | BF16 activated |

SPM `0xfb50/0x10078`의 FP route는 cluster input→FPU hardware mode6→Mul0→cluster output이다. ELF unary producer는 mode6을 sigmoid에 연결한다. `+0x3f2/+0x3f3=1/1`은 split/concat layer mode다. Reader4는 FpMul0, writer5는 SplitLayer이며 같은 RF base `0x480/0x880`에서 FP32 gate operand를 공급한다. Main commit conversion1과 32/16-B 폭은 SRAM `0xaa00`의 BF16 SiLU 저장을 만든다.

SPM `0x105a0`은 `0xaa00`의 BF16을 읽고 RF base `0xc80`의 factor와 곱한다. `+0x1c2=0x16`은 BF16 cast, commit 폭은 16/16 B다. FMA hardware mode3은 parser `0x7e07268`·lowerer `0x3aea89c`의 MulF다. 이 저장 경계는 일반 함수의 BF16 activated 값에 대응한다. `BinaryArgMode` formatter `0x8306f80`은 [0,0]→raw1, [0,1]→raw0, [1,0]→raw2, [1,1]→raw3을 사용하고 gate Mul0은 raw2다.

장치 설정의 VE register file은 2048 B, cache는 1024 B, `ve_max_access_width=8`이며 SplitLayer·FP module은 접근당 FP32 네 lane을 사용한다. 공통 SFR field는 [VECTOR_FIELDS.md](VECTOR_FIELDS.md), conversion 수치는 [QWEN_DTYPE.md](QWEN_DTYPE.md)에 있다.

```sh
rg -n 'fn post_attention|fn matmul_bf16|fn matmul_f32|fn silu_f32_to_bf16|fn mul_bf16' examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs
RNGD_ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x3b35b50 --stop-address=0x3b35cb0 "$RNGD_ELF"
```
