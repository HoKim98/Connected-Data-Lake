# Qwen canonical 연산의 dtype 경계

2026-09-28. 공식 `binary_bundle.zip`의 EDF PE 배열과 ELF formatter를 직접 연결했다.
목적은 portable source 산술의 FP32 연결과 BF16 저장 경계를 공식 배치에 맞추는 것이다.
모델 경로는 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct`다.
ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
숫자는 아래 EDF 시작 위치와 PE SPM 변위를 더해 원형 바이트에서 직접 읽었다.
기술자의 역할은 FP 연결 word, commit 폭, 연속 PE 실행 배치로 연결한다.

## PE 배열 기준

| EDF entry | EDF 안 PE 시작 byte | PE 길이 |
|---|---:|---:|
| 7482236ed330efa3c9df12377cc7f3a5.edf, first128 | 1753 | 51712 |
| b0377e65585f5c0f9658b0978b5ddf50.edf, mid128 | 2672 | 87040 |
| d881ed2c7a76f4ec72ec0074ddfc2c9c.edf, prefill1024 | 1239 | 52480 |

각 시작은 CBOR `task_binaries_map.binaries`의 byte-string payload다.
first의 길이 header는 `59 ca 00`, mid는 `5a`+4B big endian, attention은 `59 cd 00`이다.
공식 LOADSFR 기술자의 low24비트는 이 PE 배열 안 SPM byte 변위다.
아래 main 오프셋은 LOADSFR가 읽는 SPM 이미지 안 변위다.

공식 checkpoint는 모델 디렉터리의 `params-*.safetensors/model.safetensors`다.
파일의 첫 LEu64는 JSON header 길이 `0x7eb0`=32432B이며 tensor payload는 byte32440에서 시작한다.
header에서 L0 gamma 두 개, Q/K/V bias, RoPE cos_sin_cache의 dtype는 모두 BF16이다.
K bias data_offsets=[298421760,298422016], Q bias=[300257024,300258816],
V bias=[310253056,310253312]이고 각 실제 위치는 payload 시작을 더한다.
원형 FP32 bias와 gamma 값은 이 BF16 checkpoint 값의 FP32 확장으로 연결된다.

## norm scale과 gamma

first norm scale·gamma의 main 이미지는 SPM `0x9990`에서 시작한다.
main0x338 raw `00 60 54 00 00 00 00 00`, 즉 `0x546000`이다.
FP 연결은 Mul0←ClusterIo, Mul1←Mul0, ClusterIo←Mul1이다.
Mul0와 Mul1 main0x380/0x398의 mode는 각각 `0x00f0000000010001`이다.
따라서 입력×inverse와 이어지는 gamma 곱은 같은 FP cluster의 연속 FP32 경로다.
두 곱 사이의 데이터는 Mul0 출력에서 Mul1 입력으로 직접 이동한다.
main0x1c2 raw `16 00`은 최종 Bfloat16 cast, count1이다.
main0x100 conversion0, main0x10c/0x10d width16/16B는 이 cast 결과를 저장한다.
mid SPM `0xdcf0`와 `0x12d88`도 같은 FP 연결과 cast0x16을 쓴다.
portable source는 `scale_f32`→`mul_f32_to_bf16` 순서로 두 곱의 FP32 연결을 표현한다.

cast formatter `0x8313a40..0x8313ad8`은 low byte bits0..2=mode,
bits4..7=count를 분해한다. enum formatter `0x8313af0`은
길이 표 `0x9ec3c0`와 상대 주소 표 `0x9ec400`을 읽는다.
mode6의 길이는8, 상대 주소는 `0xffbed018`; 문자열은 `0x5d9418`의 `Bfloat16`이다.
FP selector의 enum과 자리 분해는 `VECTOR_FIELDS.md`를 따른다.

## attention dot과 scale

attention QK dot·scale의 main 이미지는 SPM `0x9f00`와 `0xa4e8`이다.
둘 다 main0x1c8 raw `00 50 04 00 00 00 00 00`으로 VRD Mul 경로를 잇는다.
main0x1d0 mode raw `02 01 00 f0 00 00 00 00`, scalar0x1d8 raw `00 00 00 3e`다.
scalar의 FP32 값은0.125이고 head dimension64의 reciprocal square root와 같다.
VRU source main0x160=`0x0104`, DPE와 vector 연산을 같은 main EXEC에 둔다.
main0x100 conversion1, main0x10c/0x10d width32/16B가 scale 뒤 BF16 결과를 저장한다.
동일 EXEC의 DPE→VRD scale 경로에는 FP32 데이터가 연속해서 흐른다.
portable source는 `matmul_f32`→`scale_f32(0.125)`→BF16 round를 쓴다.

## MLP dot과 sigmoid 경로

mid MLP 첫 dot의 main SPM은 `0xef00`/`0xf4e8`이다.
FP 연결 `0x600000`은 arithmetic cluster IO를 통과시키며 FPU/Mul mode는0이다.
main0x100 conversion1, main0x10c/0x10d width32/16B가 DPE 결과를 BF16로 저장한다.
이 commit은 DPE 결과의 BF16 저장 경계를 만든다.
이어지는 MLP main SPM은 `0xfb50`/`0x10078`이다.
main0x338=`0x402060`: FPU←ClusterIo, Mul0←FPU, ClusterIo←Mul0이다.
FPU0x360 mode=`0x00000000f0000106`, Mul0x380 mode=`0x00f0000000010021`이다.
이 main도 DPE feed와 K896·N4864 반복 축을 담고 VRU source는 `0x3145`다.
commit conversion1, width32/16B가 이 DPE·sigmoid·Mul0 연결의 BF16 저장 경계를 만든다.
mid PE `0x3064`의 args+64는 UP weight io4이고 `0x4ac0`의 args+112는 GATE weight io10이다.
UP resident DMA→첫 dot BF16 저장→GATE prefetch→다음 FP32 dot·sigmoid 배치로 연결한다.
현재 source는 UP BF16→GATE FP32→SiLU FP32→mixed Mul BF16를 표현한다.
RF reader4=FpMul0·OperandRead,writer5=SplitLayer·OperandWrite가 gate 보존 해석을 잇는다. main105a0는 AA00 BF16 뒤 MulF(FMA3)→BF16다.

## O·down·MLP fusion의 직접 필드

| PE | main SPM | 연결 후보 | VRU0x160 | VRD0x1c8 | Add0x1e8 |
|---|---|---|---:|---:|---:|
| mid | `0xbc70` | O+잔차 | `0x0143` | `0x10005` | `0x00f0000000010002` |
| mid | `0x114a8` | down+잔차 | `0x0143` | `0x10005` | 同上 |
| last | `0xc480` | O+잔차 | `0x0143` | `0x10005` | 同上 |
| last | `0x10b90` | down+잔차 | `0x0143` | `0x10005` | 同上 |
| mid | `0xef00`,`0xf4e8` | 첫 MLP dot | `0x0143` | `0x10005` | 同上 |
| mid | `0xfb50`,`0x10078` | 다음 MLP dot·sigmoid·곱 | `0x3145` | `0x10005` | 同上 |

위 main은 route0x80=`0x0b`, commit0x100=1, width0x10c/0x10d=32/16B를 쓴다.
VRD의 Add←IO→Add와 RF rhs mode는 FP32 DPE 뒤 Add와 BF16 commit을 한 EXEC에 둔다.
O·down의 잔차 포트와 MLP 두 weight 포트는 primary AArch64 argument 연결로 이어 읽는다.
VRU enum formatter `0x8314580`은 길이표 `0x9ec470`, 상대주소표 `0x9ec4a0`을 읽는다.
raw0=Hang, 1=FromDataPath, 2=FromReduceChannel, 3=FromDistributeChannel,
4=FromVRU, 5=FromVAU다. 문자열1..5는 `0x9ec34b..0x9ec38b`에 있다.
`0x0143`은 IO←DistributeChannel, gacc←VRU, reduce←DataPath, arith←Hang이다.
`0x3145`는 IO←VAU, gacc←VRU, reduce←DataPath, arith←DistributeChannel이다.

## QKV dot과 bias 합

first QKV projection main SPM `0xabb8`의 route word main0x80은 `0x0b`다.
DPE→VRD→commit을 한 EXEC에 연결한다.
main0x1c8 raw `05 00 01 00 00 00 00 00`은 VRD Add←IO, IO←Add다.
add mode main0x1e8은 `0x00f0000000010002`이며 오른쪽 피연산자를 RF에서 읽는다.
main0x338의 FP 경로는 `0x600000` IO 통과, main0x1c2 cast는0이다.
main0x100 conversion1, main0x10c/0x10d width32/16B가 bias 합 뒤 BF16로 저장한다.
portable source의 FP32 dot→FP32 bias 합→BF16 저장 순서와 이 경계가 연결된다.

## softmax와 mask

attention mask main은 SPM `0x8340`에 있다.
Logic route main0x250=`0x100006`, LogicAnd mode main0x258=`0x11000231`이다.
scalar main0x260의 실제 raw byte는 `00 00 7f ff`, LEu32는 `0xff7f0000`이다.
이 FP32 비트는 BF16의 가장 작은 유한값을 FP32로 확장한 값이다.
mode bits0..3=1, bits4..7=3, reg0_cmp_op bits8..9=2,
reg0_execution_id bits24..27=1, mask bits28..31=1이다.
PE 함수 `0x994`는 SPM `0x8340`을 main context1에 적재한다.
PE `0xb1c..0xb60`은 `0x1000000000000003`을 SETSFR8B로 `0xff1a30`에 쓴다.
이 주소는 context1 main0x230의 branch_mode=3와 main0x236의 branch_read_limit=4096을 싣는다.
동적 Bool stream 선택은 이 branch 입력과 LogicAnd의 Equal 조건을 잇는다.
comparator enum formatter `0x8308200`의 길이 표는 `0x5df800`, 상대 주소 표는 `0x9eb304`다.
값0=False, 1=True, 2=Equal, 3=NotEqual이다. Equal 문자열은 `0x9eb2a4`다.
True 문자열은 `0x5d4fe0`, NotEqual 문자열은 `0x5d8690`에서 직접 읽는다.
공식 설치 모델 `attention/ops/attention_mask.py::conditional_masking`의
`torch.where(attn_mask,attn_score,mask_value)`가 Bool1→score, Bool0→finite_min을 확정한다.
branch 로그의 Equal 조건과 실제 score 선택 방향은 이 consumer 계약에 맞춰 연결한다.
main0x1c2 cast0x16, commit16/16B가 이 단계 결과를 BF16로 저장한다.

softmax max main SPM `0xb4d8`의 reduce main0x3b0=`0x0000000100440125`다.
두 FP32 누적 초기값 main0x3b8/0x3bc의 raw byte는 `00 00 80 ff`, 즉 −∞다.
exp·sum main SPM `0x8868`은 FP 연결 main0x338=`0x300106`을 쓴다.
FMA←IO, Exp←FMA, IO←Exp이며 FMA mode2와 Exp mode1을 연속 연결한다.
reduce main0x3b0=`0x0000000100330125`는 FP32 sum을 쌓고 commit을 꺼 둔다.
마지막 main SPM `0x8d90`은 FP 연결 `0x200136`을 쓴다.
FMA←IO, Exp←FMA, FPU←Exp, IO←FPU이고 FPU mode1이 RF 분모를 읽는다.
main0x1c2 cast0x16과 commit16/16B가 divide 뒤 BF16 probability를 저장한다.
따라서 exp·sum·divide 사이 데이터는 FP32이며 probability 저장에서 BF16로 반올림한다.
portable source의 FP32 subtract·exp·sum·divide→BF16 경계가 이 산술과 연결된다.
원형 mask scalar의 조건 선택 의미와 fully masked 행의 결과는 별도 의미 연결을 진행한다.

## RMS inverse의 원형 구성

## 현재 장치 결과 연결

2026-09-28 같은 VM의 원형 b7 모델 호출 두 회는 응답 `1`, token16을 냈다.
parent가 전달한 원형 호출시간은0.021697s다. UP BF16/GATE FP32 own 호출은96.048157s, token8420 `Here`다.
own logprob는 Here −0.804602623, 1 −1.556193352이고 원형은 1 −0.745263159, Here −1.370790124다.
정답 기준은 실제 원형 token16으로 두고 source dtype와 산술 순서를 그 결과에 연결한다.

## FPU6의 생성 경로

ELF `0x7e07e4e..0x7e07e61` parser는 `Sigmoid`를 unary enum6으로 저장한다.
software unary 함수 `0x7e04d60`의 jump table `0x9d6974`에서 enum6은 `0x7e04e74`로 간다.
이 body는 부호 반전→exp→1/(1+exp(−x))이며 sigmoid 값을 생성한다.
원형 instruction lowerer `0x3aea9d3`는 source op byte를 읽고 `0x3aebb0b`에서
표 `0x786d8b`의 `[03,00,00,02,04,00,05,00,06,07,08,09]`를 읽는다.
Sigmoid enum6→typed FPU enum5를 `0x3ac7520`에 넘긴다.
그 함수는 family14로 GOT `0xa8e6920`→`0x83081c0`을 호출한다.
family14의 `0x83081e2`는 표 `0x9eb2f8`의 `[0,1,2,4,5,6,7,8,9,10]`을 읽는다.
따라서 typed FPU5→hardware6은 pure Sigmoid이며 gate 곱은 별도 Mul stage다.
같은 경로의 source Sqrt3→typed FPU2→hardware2도 직접 연결된다.
BinaryArgMode parser `0x79cb510..0x79cb68f`는 0=Mode01, 1=Mode00, 2=Mode10, 3=Mode11을 저장한다.
Mul0 mode `0x10021`의 arg_mode2는 Mode10이다. reader4/writer5·FMA3·UP 재배치는 `QWEN_MLP_FIELDS.md`에 연결한다.
텍스트 재현은 `objdump -d --start-address=0x3aebb00 --stop-address=0x3aebb30`와
`objdump -d --start-address=0x83081c0 --stop-address=0x83081f8`에 위 ELF 경로를 사용한다.

## 원형 바이트 재현

```sh
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=41889 count=120 status=none | xxd -g 1
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip d881ed2c7a76f4ec72ec0074ddfc2c9c.edf | dd bs=1 skip=42399 count=32 status=none | xxd -g 1
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip b0377e65585f5c0f9658b0978b5ddf50.edf | dd bs=1 skip=65624 count=32 status=none | xxd -g 1
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip d881ed2c7a76f4ec72ec0074ddfc2c9c.edf | dd bs=1 skip=35439 count=24 status=none | xxd -g 1
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=45969 count=16 status=none | xxd -g 1
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=39185 count=48 status=none | xxd -g 1
objdump -d --start-address=0x8313a40 --stop-address=0x8313b18 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

위 주소·mode·dtype 경계는 공식 실행 배치를 연결한다.
FP32 reduction tree와 개별 FP unit의 근사 산술 차이는 모델 전체 실행 결과와 함께 기록한다.
