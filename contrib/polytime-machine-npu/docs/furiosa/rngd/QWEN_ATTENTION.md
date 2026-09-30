# Qwen attention dtype·BF16 저장 경계

2026-09-28. 원형 ZIP의 EDF·PE 바이트, 설치 모델 source, ELF 정적 연산을 연결한다.
source는 `examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs`의
`full_attention`→`attention_separate`와 separate prefill/decode entry를 공유한다.
연산 함수는 일반 배열·포인터·dtype를 쓰고 호출 메타데이터가 NPU 타겟을 선택한다.

## 1. 직접 재현 좌표

모델 ZIP: `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip`.
attention EDF member: `d881ed2c7a76f4ec72ec0074ddfc2c9c.edf`.
EDF CBOR `Edf.nodes[].Npu.task_binaries_map.binaries`의 PE payload는 EDF byte1239부터52480B다.
SPM 변위는 이 PE payload의 시작을 기준으로 읽는다.
현재 원형 PE 복사본: `/mnt/build/polytime-goal2-qwen/official-attn-primary.bin`.
ELF: `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`.
ELF text의 file offset은 VA−0x1000, rodata는 VA, data.rel.ro는 VA−0x2000이다.

```sh
QWEN_ZIP=/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip
unzip -p "$QWEN_ZIP" d881ed2c7a76f4ec72ec0074ddfc2c9c.edf | dd bs=1 skip=1239 count=52480 of=/tmp/qwen-attn.pe status=none
od -Ax -tx1 -j $((0x8d90+0x100)) -N208 /tmp/qwen-attn.pe
od -Ax -tx1 -j $((0x8d90+0x338)) -N144 /tmp/qwen-attn.pe
aarch64-linux-gnu-objdump -D -b binary -m aarch64 /tmp/qwen-attn.pe
objdump -d -Mintel --start-address=0x82e2ca0 --stop-address=0x82e2d3a /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

## 2. 공개 배열과 source 산술

Q는BF16 `[B,T,Qheads,D]`, K/V는BF16 `[B,A,KVheads,D]`다.
`G=Qheads/KVheads`, K packed는 `[A,D]`, V packed는 `[D,A]`다.
scores workspace는FP32 `[G,A]`, probabilities는BF16 `[G,A]`다.
현재checkpoint에서는D64, G7, scale0.125다. source와typed detector는동적D/G/A/scale를쓴다.
source cache·mask·gather·scatter 주소는 `QWEN_CALL_ABI.md` §7·§11을 따른다.

| 순서 | 원형 SPM | 입력·계산·저장 | source leaf |
|---|---:|---|---|
| QK | 0x9f00/0xa4e8 | BF16×BF16→FP32 dot→FP32 scale→BF16 | matmul_f32→scale_f32→divide_f32_to_bf16(...,1) |
| mask | 0x8340 | BF16 score→FP32 selector→BF16 | scores의BF16확장, Bool0→finite-min |
| max | 0xb4d8 | BF16 score 확장→FP32 max | max_values |
| exp·sum | 0x8868 | FP32 subtract→FP32 Exp1→FP32 Sum | subtract_f32→exp_values→sum_values |
| probability | 0x8d90 | FP32 subtract→Exp1→FPU1 divide→BF16 | divide_f32_to_bf16 |
| PV | 0xbfe0/0xc180 | BF16 probability×BF16 V→FP32 dot→BF16 | matmul_bf16 |

source는Exp결과를FP32 workspace에저장해Sum과Divide에서재사용한다.
원형은Sum용Exp와최종Divide용Exp를별도EXEC에서같은FP32수식으로계산한다.
두경로의Exp입력은BF16 score의FP32확장−같은FP32max다.

## 3. QK의 dot·scale 한 저장 경계

main0xf0..f3 bytes는9f00 `03 04 00 01`, a4e8 `03 04 01 01`이다.
reg_types3=BF16, read_log4, read_mode0/1, cache1이다.
main0xa0의DPE limits=`[2,4,16,4,7,1,1,1]`.
main0xe0 acc_info=`0x10020004`; main0x90 feed=`02 00 08 01 01 01 00 03`.
VRD main0x1c8 raw=`00 50 04 00 00 00 00 00`, word=`0x45000`.
main0x1d0 Mul mode=`0x00000000f0000102`, scalar1d8=`0x3e000000`(0.125).
VRU main0x160=`0x0104`는DPE결과를VRD산술에연결한다.
cast1c2=0, commit100=1, input/output widths10c/10d=32/16B다.
따라서scoreBF16저장은FP32dot와scale뒤에한번발생한다.
source의FP32scale뒤`divide_f32_to_bf16(...,1.0)`가이저장위치를만든다.
score workspace의소비루프는BF16비트를FP32로확장해mask·max에전달한다.

## 4. FP32 softmax의 두 EXEC

maxmainb4d8 fetch0x0c=`0x00080080`는BF16배열을FP32산술입력으로전개한다.
reduce0x3b0=`0x0000000100440125`, init3b8/3bc=`0xff800000`(−∞)다.
cast1c2=0, commitwidths0/0으로max부분합을RF에보존한다.
exp·summain8868의FProute338=`0x300106`:
FMA←IO, Exp←FMA, IO←Exp다.
FMA340 mode=`0x00f0000000010002`는RFmax를읽는subtract다.
Exp378 mode=`0x00000000f0000101`은Exp1이다.
reduce3b0=`0x0000000100330125`, init3b8/3bc=0이다.
cast1c2=0, commitwidths0/0이며exp·sum사이는FP32다.

최종main8d90의FProute338=`0x200136`:
FMA←IO, Exp←FMA, FPU←Exp, IO←FPU다.
FMA subtract와Exp1은앞EXEC와같은mode를쓴다.
FPU360 mode=`0x00f0000000010001`은RFdenominator를읽는divide다.
cast1c2 bytes=`16 00`, commit100=0, widths10c/10d=16/16B다.
FP32divide결과가이VRUcast에서BF16probability로저장된다.
source는FP32exp·sum·division을유지하고BF16확률저장을한번수행한다.
native source replacement의typedloop가Div와RNE비트변환을함께선택한다.

## 5. PV와 누적 묶음

mainbfe0/c180은각352B의DPEmain이미지다.
0xf0..f3는각각`03 03 00 00`, `03 03 01 00`이다.
BF16 read_log3/cache0, DPElimits=`[4,64,7,2,1,1,1,1]`,
acc_info0xe0=`0x10040040`, feed0x90=`02 00 08 01 01 01 00 03`다.
commit100=1, widths10c/10d=32/16B가FP32dot를BF16weightedV로저장한다.
원형QK는read_log4/cache1, PV는read_log3/cache0를쓴다.
정확FP32누적순서는이두geometry와DPEreduction depth·register mapping을함께따른다.
자체현재matrix경로의read_log4와원형PVread_log3비교는DPE누적연결작업범위다.

## 6. BF16 변환기와 현재compiler 연결

VRUcastformatter8313a40은modebits0..2/countbits4..7을읽는다.
enum8313af0의mode6→rodata5d9418 `Bfloat16`; raw0x16은BF16 count1이다.
Commitformatter82f2890은main+100의8Bword를`type_conversion`으로출력한다.
fieldname은rodata9ea11f, u64formatter는82f9700이다.
parser7b07617..35는문자열 `F32ToBf16`을raw1로변환한다.
7b0763e..85의`F32ToBf16Relu`는raw2다. main의raw1이첫변환이름과연결된다.

ELF82e2ca0..d33의FP32→BF16software변환은tie-to-even을직접구현한다.
normal finite input bits u의반올림조건은bit15=1과`(u&0x17fff)!=0`이다.
출력은 `(u>>16)+round_up`으로, bit16이짝수tie의유지와홀수tie의증가를결정한다.
FP32subnormal은signed0, finiteoverflow는signedBF16finite-max로처리한다.
NaN은0x7fc0, infinity는signedinfinity를보존한다.
GOTa8edc40→82e2ca0, caller6bdb8bf가주소를읽고6bdb901이호출해BF16array에쓴다.
double입력용82e4130..41cb는FP32로좁힌뒤동일비트분기를쓴다.
GOTa8f4610→82e4130, caller81181d0→BF16store81181d6으로직접연결된다.
두hardware경로의전체특수값동치는VRUcast·Commitproducer와이변환기의연결범위다.

`device_vector.rs::binary_configuration`의BF16result Mul/Div는
main1c2=0x16,100=0,10c/10d=16/16을작성한다.
선택조건은operation과BinaryFormat이며모델명·차원값과독립이다.
SigmoidMul·Add는conversion1,width32/16B로원형SiLU와residual저장경계를유지한다.
이변경은원형norm gamma·MLP최종곱·softmaxprobability의physicalcast를맞춘후보다.
QKscore의source divide-by-one도동일Divleaf를공유해cast경로를쓴다.
정확모델출력은동일VM의공식logprobs와여러prompt/decode tensor결과로계속연결한다.

## 7. finite mask와 padded 행

원형Bool1은score, Bool0은0xff7f0000을선택한다.
maskedfinite score−max→exp의FP32underflow가확률0을만든다.
fully masked 행은모든score가finite-min이며subtract뒤모두0,exp모두1이다.
따라서BF16probability는BF16(1/A), output은이확률과실제packedV의PV결과다.
source는kvhead별한번계산한이동일값을paddedquery·grouphead로복사한다.
cacheprefix는Kgather/Vgather각각의signedindex를읽고둘다유효한열만mask와결합한다.
prefix pack→current append→PV→cache scatter의source순서는원형gather의선행읽기를보존한다.
