# Qwen LTW·WTL 실행 산술 계약

2026-09-28. 공식 모델 ZIP·EDF·b7 ELF와 현재 설치된 Python 소스를 직접 읽었다.
원형은 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct`, ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
현재 PE는 `/mnt/build/polytime-goal2-qwen/official-first-primary.bin`, first EDF entry는 `7482236ed330efa3c9df12377cc7f3a5.edf`다.
PE payload는 EDF byte1753에서 시작하며 길이는51712B다. 아래 SPM은 PE payload 안 byte주소다.
라이선스·포트·Copy·mutable alias 계약은 `TARGET_CONTRACT.md`를 함께 따른다.

## 공식 논리 소스와 실제 PE

설치 패키지의 경로는 아래와 같다.
`/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/models`.
`core/operators/layernorm.py:66..99`는 x를 FP32로 확장하고
`var=mean(x*x)`, `y=x*rsqrt(var+eps)`를 계산한다.
`scale_in_fp32=false` 분기는 y를 원래 dtype로 cast한 뒤 gamma를 곱한다.
`core/layers/layernorm.py:38..55`의 기본값은 false다.
`language/architecture/qwen2.py:283..286,403..406`은 이 기본값으로 norm을 생성한다.
artifact의 `hf_configs`는 dtype=`bfloat16`, rms_norm_eps=`0.000001`을 싣는다.
실제 EDF의 compiler fusion은 아래 main 연결에 산술과 저장 경계를 기록한다.
자체 source의 round 위치는 실제 PE의 연결과 연결한다.

## Bool mask producer와 consumer

`common/export/serve/utils.py::CausalModelUtils.create_attention_masks:219..255`는
q_len=kv_len에서 `tril(ones((B,Q,K),dtype=bool))`를 만든다.
decode처럼 길이가 다른 분기는 같은 크기의 Bool ones를 만든다.
`core/attention/ops/attention_mask.py::conditional_masking:141..`은
`where(attn_mask,attn_score,mask_value)`를 계산한다. Bool1은 score를 보존한다.
`core/attention/ltw_backends/llm.py:343..354`는 mask_value에 BF16 최소 유한값을 쓴다.
원형 PE의 FP32 비트는 `0xff7f0000`이며 BF16 최소 유한값을 확장한 값이다.
source의 Bool1 허용 조건은 이 producer·consumer의 의미를 유지한다.
native `split_logits_per_request`(`0x29ef100`)→request rowcount split→sampling `0x2c37c90` Single(−1)→BF16 마지막 유효행→greedy u32 token 순서는 `SAMPLING_RUNTIME.md`의 주소·수식을 따른다.

같은 LTW backend의 `llm.py:288..333`은 prefix K/V 읽기→current K/V 저장→
prefix/current concat을 수행한다. prefix tensor는 읽은 시점의 값으로 attention에 들어간다.
자체 source는 prefix snapshot과 current K/V를 결합한 뒤 cache 저장을 수행한다.
Copy alias는 cache 갱신의 장치 주소를 유지하며 공개 attention 출력은 weighted V 하나다.

## b7 WTL 고정 argument 순서

common Llama의 WTL getter가 아래 순서를 구성한다. 각 행의 마지막 항목은 출력이다.

| 역할 | 실제 입력 순서 | 출력 |
|---|---|---|
| first,11 | embedding,input_ids,Q,K,V,rotary_cache,pos,scatter,Kcache,Vcache,inputnorm | Q,residual |
| mid,16 | weightedV,residual,O,postnorm,gate,up,down,Q,K,V,rotary_cache,pos,scatter,Kcache,Vcache,next_inputnorm | Q,residual |
| last,9 | weightedV,residual,O,postnorm,gate,up,down,finalnorm,lmhead | logits |
| attention,5 | Q,gather,Kcache,Vcache,mask | weightedV |

first constructor는 ELF `0x28b413c..0x28b422a`다.
mid constructor는 `0x2d49c00..0x2d49d18`, common caller는 `0x28b5650`다.
last constructor는 `0x2b0b390..0x2b0b424`다.
attention 구성은 `0x28b449a..0x28b4507`에서 tag7 mask를 포함한다.
원형 gate/up 이름은 common getter `0x28c779c..0x28c7d32`에서 순서를 연결한다.
source가 up,gate를 받는 배열은 deployment arguments에서 공개 input5,input4로 연결한다.

원형 artifact의 canonical 계약은 first9/4,mid16/4,last9/1,prefill8/1,decode10/1이다.
v3 `extras.wtl=false`는 분리 getter를 선택한다.
b7 Qwen2의 common Llama 실행 분기는 WTL assert를 수행한다.
ELF `0x28b4129`의 비교와 `0x28c2035`의 메시지는
`engine/model/archs/llama.rs:88`, `Llama only supports WTL execution mode`로 연결된다.
현재 실행 로그는 `canonical-loader-wtlfalse.log`에 이 분기를 보존한다.
현재 자체 serving 후보는 위 WTL 공개 계약을 사용한다.

| 상대주소 | 값 | 산술·배열 역할 |
|---|---|---|
| `0x20` | limits `[1,56,4,1,1,1,1,1]` | temporal56,바깥4 packet축 |
| `0x30` | strides `[16,64,16,0,0,0,0,0]`B | fetch byte순서 |
| `0x50` |224| fetch flits |
| `0x54` |4| words per packet |
| `0x110` | limits `[4,1,1,1,1,1,1,1]` | commit packet4개 |
| `0x120` | stride32B | 각 FP32 packet 저장 |
| `0x160` | `0x1543` | IO←Distribute,GaccOut←VRU,Reduce←VAU,Arithmetic←DataPath |
| `0x164` |0| route_mask |
| `0x165` |4| route_group_size |
| `0x338` | `0x406000` | Mul0←cluster IO,cluster IO←Mul0 |
| `0x380` | `0xf0000111` | square 입력 선택 |
| `0x3b0` | `0x38330105` | rows1,depth0,AccWithReset,FloatAdd 두 행,limit56 |
| `0x3b8` |0,0| FP32 누적 초기값 |
| `0x3c0` | `[2,56,4,1,1,1,1,1]` | accumulator index limits |
| `0x3d0` | `[1,0,2,0,0,0,0,0]`u8 | accumulator index strides |
| `0x3d8` | `0xf0000101` | FP division |
| `0x3e0` | `0x44600000` | FP32 896 |
| `0x3f8` | `0x1004` | clip Add←IO,IO←Add |
| `0x400` | `0xf0000103` | FP add |
| `0x408` | `0x338637bd` | FP32 epsilon/16 |

reduce formatter `0x82e9c70..0x82e9fbf`는 rows bits2..3,depth bits4..5,
accumulation_mode bits8..10,row0/1 op bits16..18/20..22,limit bits24..39를 읽는다.
`0x82ea370`의 enum1은 rodata `0x9e9154`의 `AccWithReset`이다.
`0x82ea000`의 enum3은 rodata `0x5dc760`의 `FloatAdd`다.
depth0은 lane별 temporal 합을 유지하고 각각56회를 누적한다.
VRU formatter `0x82f6f14`는 구조+5 포인터를 준비하며
`0x82f6ffb`는 rodata `0x523dc0`,길이16의 `route_group_size`를 출력한다.
따라서 main+0x165의 원형4는 명명된 그룹 제어값이다.
`0x338637bd`는 epsilon=`0x358637bd`의 exponent를4 줄인 정확한 /16 값이다.

산술 연결은 각 partial의 square→56회 FP32 add→FP32 /896→FP32 epsilon/16 add→
VRU·VRD 그룹 통합→sqrt→reciprocal 순서다.
partial16개 해석은 temporal56×16=896,epsilon/16,route_group_size4를 함께 따른다.
fetch3584B는 한 slice의56열×32token×BF16,commit128B는32token×FP32를 표현한다.
16slice는 동일32token의 hidden896을 분할하고64slice는 bucket128을 처리한다.
각 partial을 `X[l,t]`로 쓰면 source가 유지할 FP32 연산식은 다음과 같다.

```text
p[l,0] = 0
p[l,t+1] = FP32(p[l,t] + FP32(X[l,t] * X[l,t]))   t=0..55
q[l] = FP32(FP32(p[l,56] / 896) + FP32(epsilon / 16))
mean_plus_epsilon = G(q[0],...,q[15])
inverse = FP32(1 / FP32(sqrt(mean_plus_epsilon)))
y[c] = BF16_RNE(FP32(FP32(x[c] * inverse) * gamma[c]))
```

G는 원형 GAT의 FP32 add 연결이다. IR의 실제 필드는 `contraction_size`다.
ELF `0x484dd5f..dd75`는 IR+0x190과 RO`0x51e820`(16B `contraction_size`)를 직렬화하며 +0x198은 `routing_mask`다.
flattened kind16의 contraction 크기는 instruction+0x30이다. `0x3af05cb`는 이 u64에 `tzcnt`를 수행하고 `0x3af05d1`은 VRU context+0x4ad에 결과를 저장한다.
같은 VRU의 routing_mask는 `0x3af0189`가 context+0x4ac에 기록한다. 구조+4/+5는 main+0x164/+0x165이며 raw4/3/2/6은 power2 contraction16/8/4/64를 표현한다.
`0x3af147a..14b2`는 context+0x4a8의 VRU 이미지를 stack+0x790으로 복사한다. 실제 PE의 QKV·RMS raw4는16개 부분합 그룹을 제어한다.
`global_adder_tree.rs` 계산기 `0x6c07da0`의 FP32 경로 `0x6c0cc4d..cf78`는 첫 group 복사→index1부터 순회→`0x6c0cf25 addss`→`0x6c0ce67 movss` 즉시 저장이다.
계산기 G4식은 `FP32(FP32(FP32(p0+p1)+p2)+p3)`이고 G16도 같은 ascending fold다. PE의 physical slice 순서는 전송 tile 및 routing_mask를 함께 연결한다.
IR helper `0x792b7d0`은 axis3/contraction_size, `0x792b990`은 `(contraction_size−1) XOR routing_mask` 축 broadcast를 수행한다. raw input helper`0x792c620`은 shape를 복사한다.
논리 좌표의 현재 해석은 `X[l,t]=x[56*l+t]`다. 아래 감마 전송 경로가 이 연속56 분할을 지지한다.
전체 합 뒤 /896·epsilon add 식은 실수 값이 같으며 FP32 round 위치가 다르다.

## 감마 주소와 분할 좌표

first EDF의 공개 input2 `norm_weight`는 device tensor617로 Copy한다.
host·device metadata는 모두 BF16,shape[896],stride1이다. task 내부 input5가 device617이다.
예약4포인터 뒤 input5는 args+72이며 PE PC`0x20a8`의 `ldr x7,[x0,#72]`가 감마를 읽는다.
PC`0x20c4`의 source axes는 SPM`0x8800`,destination base는`0x10004800`이다.

| 이미지 | 원형 배열 | 주소 의미 |
|---|---|---|
| DMA axes8800 source | limits[1,2,8,2],strides[224,0,224,0]B | 연속112γ를8번 읽고 두 zero-stride축으로 복제 |
| DMA axes8800 destination | limits[1,2,16,1],strides[224,0x8000000,0x800000,0]B | 16조각과 두 바깥 그룹에 전송 |
| main8860 | TPE word0x02100410,fetch[1,2,4,8],strides[16,16,256,32]B | γ 복제 조각을 TPE에 공급 |
| main89c0 | fetch[4,2],strides[32,112]B,8flits,16words | 두번째 축112B가112γ 조각을56γ씩 나눔 |
| main8ce0 | fetch[1,7],strides[16,16]B,7flits,2words | 112B=56γ 조각을 전달 |
| main9990 | γ reader28pairs | 같은56γ extent로 FP32 x·inverse에 곱함 |

## sqrt·reciprocal·gamma 저장

gamma main SPM `0x9990`의 route=`0x546000`이다.
Mul0←IO,Mul1←Mul0,IO←Mul1로 두 FP32 곱을 연속해서 계산한다.
Mul0/Mul1의 mode는 각각 `0x00f0000000010001`이다.
main+0x1c2=`0x0016`이 두 곱 뒤 BF16 cast,count1을 수행한다.
main+0x100 conversion0,commit width16/16B가 cast 결과를 저장한다.
현재 `serving.rs::normalize`의 `scale_f32`→`mul_f32_to_bf16` 경계가 이 연결을 따른다.
mid의 같은 gamma 연결은 SPM `0xdcf0`,`0x12d88`에 있다.

RoPE의 설치 소스 `core/operators/rotary_embedding.py:132..267`은 coefficient `[cos,-sin,sin,cos]`와 head64→chunk32/32→2×2 bmm→chunk 복원을 수행한다.
first Npu inputs는 embedding696,rope680,Qbias596,ids693,pos677,norm617,K559,V620,Q734다. 예약4 뒤 rope=args40,pos=args64이며 outputs Q626/hidden676/V692/K616은 args104/112/120/128이다.

## 재현 명령

```sh
jq -c '.model.model_metadata.hf_configs | {dtype,rms_norm_eps}' /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/artifact.json
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=1753 count=51712 status=none | od -Ax -tx8 -j $((0x8e40)) -N $((0x530))
od -Ax -tx4 -j $((0x9468+0x338)) -N $((0xe0)) /mnt/build/polytime-goal2-qwen/official-first-primary.bin
od -Ax -tx8 -j $((0x9990+0x338)) -N $((0x1f0)) /mnt/build/polytime-goal2-qwen/official-first-primary.bin
od -Ax -tx8 -j $((0x9428)) -N64 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x2090 --stop-address=0x2410 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
objdump -d --start-address=0x3af00cf --stop-address=0x3af05f7 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82f1e80 --stop-address=0x82f21ab /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x6c0cc4d --stop-address=0x6c0cf78 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x830a020 --stop-address=0x830a065 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
od -Ax -tx1 -j53800 -N800 /mnt/build/polytime-goal2-qwen/target-contracts/first128.edf
ssh furiosa-npu-sandbox 'sed -n "66,99p" /mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/models/core/operators/layernorm.py'
```

ELF text는 file offset=VA−0x1000,rodata는 file offset=VA다.
same VM·same b7·own module 원형 artifact 두 요청은 content=`1`,token16을 반환했다.
원형 warmed 요청은0.021697s,자체 WTL16 요청은87.167163s와 content=`Here`,token8420을 냈다.
현재 결과 차이는 산술·포트·round 순서를 원형 PE와 연결하는 작업의 실제 기준값이다.
