# Qwen MLP의 RF module과 Main image

대상 PE image는 Qwen mid T128 EDF `b0377e65585f5c0f9658b0978b5ddf50.edf`(EDF byte 2672, 87040 B)다. 값 경계와 weight 포트는 [QWEN_MLP_FIELDS.md](QWEN_MLP_FIELDS.md)에 있다.

RF module byte i는 Main `+0x448+i`, operation byte는 `+0x450+i`다. 설치 b7 ELF formatter `0x3b35b50`은 pointer 표 `0xa639748`와 길이 표 `0x787108`에서 이름을 읽는다.

| raw | module | raw | module      |
| --: | ------ | --: | ----------- |
| 10  | FpFma  | 15  | ReduceFpDiv |
| 11  | FpFpu  | 16  | ClipAdd     |
| 12  | FpExp  | 17  | ClipMax     |
| 13  | FpMul0 | 18  | ClipMin     |
| 14  | FpMul1 | 19  | SplitLayer  |

Reader4의 operation `0x23`은 OperandRead/access unit2, writer5 `0x02`는 OperandWrite다. Writer formatter `0x82e92e0`의 operation enum은 Nop0, Write1, OperandWrite2이며 reader formatter `0x82ea270`은 Nop0, BroadcastRead1, ContiguousRead2, OperandRead3이다.

| SPM Main         | route·mode                                                | RF reader4/writer5          | 저장 값                  |
| ---------------- | --------------------------------------------------------- | --------------------------- | ------------------------ |
| `0xef00/0xf4e8`  | VRU `0x0143`, DPE                                         | module 0/0                  | BF16 UP projection       |
| `0xfb50/0x10078` | VRU `0x3145`, FPU `0xf0000106`, Mul0 `0x00f0000000010021` | module13/19, operation23/02 | BF16 SiLU, SRAM `0xaa00` |
| `0x105a0`        | FP route `0x100006`, FMA `0x0088000000020023`             | module10/10, operation23/02 | BF16 activated           |

SPM `0xfb50/0x10078`의 FP route는 cluster input→FPU hardware mode6→Mul0→cluster output이다. ELF unary producer는 mode6을 sigmoid에 연결한다. `+0x3f2/+0x3f3=1/1`은 split/concat layer mode다. Reader4는 FpMul0, writer5는 SplitLayer이며 같은 RF base `0x480/0x880`에서 FP32 gate operand를 공급한다. Main commit 변환 1과 32/16-B 폭은 SRAM `0xaa00`의 BF16 SiLU 저장을 만든다.

SPM `0x105a0`은 `0xaa00`의 BF16을 읽고 RF base `0xc80`의 factor와 곱한다. `+0x1c2=0x16`은 BF16 cast, commit 폭은 16/16 B다. FMA hardware mode3은 parser `0x7e07268`·lowerer `0x3aea89c`의 MulF다. 이 저장 경계는 일반 함수의 BF16 activated 값과 같다. `BinaryArgMode` formatter `0x8306f80`은 [0,0]→raw1, [0,1]→raw0, [1,0]→raw2, [1,1]→raw3을 사용하고 gate Mul0은 raw2다.

장치 설정의 VE register file은 2048 B, cache는 1024 B, `ve_max_access_width=8`이며 SplitLayer·FP module은 접근당 FP32 네 lane을 사용한다. 공통 SFR field는 [VECTOR_FIELDS.md](VECTOR_FIELDS.md), 변환 수치는 [QWEN_DTYPE.md](QWEN_DTYPE.md)에 있다.

```sh
RNGD_ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x3b35b50 --stop-address=0x3b35cb0 "$RNGD_ELF"
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip b0377e65585f5c0f9658b0978b5ddf50.edf | od -Ax -tx1 -j $((2672+0xfb50+0x448)) -N 16
```
