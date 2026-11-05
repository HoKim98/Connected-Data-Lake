# Qwen RMS 식, PE 부분합, VPU temporal 축

Qwen 논리 hidden 폭은 896이고 epsilon은 FP32 `1e−6`이다. 공급 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/artifact.json`의 `model.model_metadata.hf_configs`는 `dtype=bfloat16`, `rms_norm_eps=0.000001`을 준다. 일반 함수는 `{rms_inverse,normalize}`에 있다. 공급 first T128 EDF `7482236ed330efa3c9df12377cc7f3a5.edf`는 PE image를 EDF byte `1753`에 두며 길이는 `51712`B다. 이 문서의 SPM 주소는 그 PE image 기준이다.

## 일반 함수의 FP32 계산

`rms_inverse(input,width,epsilon,partials,mirrored)`는 row를 연속 열 구간 `partials`개로 나누고 마지막 구간이 나머지 열을 맡는다. 구간은 FP32 제곱을 열 순서로 더하거나, `mirrored`가 1이면 4열 block을 `(s0+s3)+(s1+s2)`로 묶어 block 순서로 더한다. 구간 합 p는 `p/width+epsilon/partials`로 구간 순서에 따라 합쳐지고 역수는 `1/sqrt(합)`이다. `rms_norm_rows`는 `BF16_RNE(FP32(x·r)·gamma)`로 한 번 반올림한다. `partition`이 site와 단계마다 구간을 고른다: 한 row 단계(decode)는 input G16 seq, post-attention G32 seq, 다음 layer input G16 mirror4, final G64 seq이고 여러 row 단계(prefill)는 input G16 mirror4, post-attention G4 seq, 다음 layer input G16 mirror4, final G4 seq이다. 이 구간 구조는 공급 EDF의 구조와 같다([OFFICIAL_QWEN_NUMERICS.md](OFFICIAL_QWEN_NUMERICS.md)). NPU에서는 composite `NormRanges`가 이 구조를 고른다: T ≤ 4 bucket은 `native_core::emit_rms_norm_ranged`, 여러 row bucket은 `native_stream::emit_rms_norm_ranged`(core 구간 역수 run과 slice의 FP32 곱 두 개·BF16 반올림 한 번)로 낮추고, 호출 측이 gamma row를 SCM window에 한 번 옮긴다.

```text
p(g)=FP32 합(구간 g, c 오름차순) FP32(x(c)*x(c))
     mirror4: FP32 합(block 오름차순) FP32(FP32(s0+s3)+FP32(s1+s2))
q(g)=FP32(FP32(p(g)/width)+FP32(epsilon/G))
u=FP32 합(g 오름차순) q(g)
r=FP32(1/sqrt(u))
y(c)=BF16_RNE(FP32(FP32(x(c)*r)*gamma(c)))
```

`bf16_bits`는 `bits+0x7fff+((bits>>16)&1)`의 nearest-even 변환을 사용한다. 공급 설치 모델의 `core/operators/layernorm.py::RMSNormOp.compute`는 `x.float().pow(2).mean`, `rsqrt(var+eps)`, 입력 dtype 변환, gamma 곱을 연결한다. 공급 PE의 결합된 gamma 연산은 FP32 곱 두 개와 마지막 BF16 변환을 사용한다.

## 공급 PE의 RMS main

First EDF main `0x8e40`은 BF16 square와 depth-zero FloatAdd를 수행한다.

| main 상대 offset       | 값                                       | 필드 역할                                           |
| ---------------------- | ---------------------------------------- | --------------------------------------------------- |
| `+0x0c/+0x1c`          | `0x00080080`, 16B                        | BF16 fetch→FP32 expansion, SRAM byte 폭             |
| `+0x20/+0x30`          | limits `[1,56,4]`, strides `[16,64,16]`B | local 56축·packet 4축                               |
| `+0x50/+0x54`          | 224 / 4                                  | fetch flit 수·8B words/packet                       |
| `+0x160/+0x164/+0x165` | `0x1543`, 0, 4                           | VRU route, mask, `log2(16)` group 합                |
| `+0x380`               | `0xf0000111`                             | FP32 square의 Mul0 mode                             |
| `+0x3b0`               | `0x38330105`                             | Blocking/rows1/depth0/AccWithReset/FloatAdd/limit56 |
| `+0x3c0/+0x3d0`        | limits `[2,56,4]`, u8 strides `[1,0,2]`  | 32B FP32 flit의 두 half와 temporal group            |
| `+0x3d8/+0x3e0`        | `0xf0000101`, `0x44600000`               | FP divide와 FP32 896                                |
| `+0x3f8/+0x400/+0x408` | `0x1004`, `0xf0000103`, `0x338637bd`     | Clip Add route, FP Add, FP32 epsilon/16             |
| `+0x110/+0x120`        | limits `[4]`, stride 32B                 | 네 FP32 Commit packet                               |

16개 slice는 각각 56개 hidden 좌표의 제곱합을 만들고 `56*16=896`을 덮는다. `0x338637bd`는 epsilon bit `0x358637bd`의 exponent를 4 낮춘 값이다. 원형 GAT `0x6c0cc4d..0x6c0cf78`은 partial 0을 복사하고 partial 1..15를 `0x6c0cf25 addss`로 오름차순 합친다. `0x3af05cb..0x3af05d1`은 IR K축 크기에 `tzcnt`를 적용해 main `+0x165`의 group log를 만든다.

```text
p(g)=PE depth-zero FloatAdd(x² at 56 coordinates of slice g)
q(g)=FP32(FP32(p(g)/896)+FP32(epsilon/16)), 0≤g<16
u(0)=q(0)
u(g+1)=FP32(u(g)+q(g+1)), 0≤g<15
inverse=FP32(1/sqrt(u(15)))
```

`0x9468`의 `+0x3d8=0xf0000121`은 FP divide, `+0x3e0=0x3f800000`은 FP32 1, `+0x3f8=0x4000`은 Clip output route다. Gamma main `0x9990`은 route `+0x338=0x00546000`의 Mul0→Mul1, 두 곱 mode `0x00f0000000010001`, cast `+0x1c2=0x16`, Commit 입력·출력 16B를 사용한다. 원형 gamma는 BF16[896]이고 `0x89c0`의 fetch `[4,2]`·strides `[32,112]`B가 112원소 DMA chunk를 56 gamma 쌍으로 나눈다. 자체 Rust 경로도 decode input site에서 같은 56×16 구간 합을 쓴다.

## Temporal VPU access 폭과 자체 reduction

공급 mean main `0x8e40`의 accumulator limit `[2,56,4]`, u8 stride `[1,0,2]`에서 첫 축은 32B FP32 flit의 16B half 두 개를 고른다. 56축 stride 0은 같은 accumulator group을 재사용한다. ELF `0x3aefd48..0x3aefda8`은 limit·stride를 main `+0x3c0/+0x3d0`에, `0x3aefe57..0x3aefe94`는 operation·rows·depth·temporal limit를 `+0x3b0`에 기록한다. RNGD `ve_max_access_width=8`에서 ELF `0x830a020..0x830a064`는 FP32 네 원소의 module access를 만든다. VEPASS `0x68705b9..0x687067a`는 접근마다 FP32 pointer를 16B 이동한다. 32B flit은 16B access 두 개로 구성된다.

`contrib/polytime-machine-npu/src/compiler/device_reduce.rs::configuration_for_packets`은 FP32 4원소 packet의 local depth-2 tree와 temporal accumulator를 쓴다. Sum seed는 FP32 0, Max seed는 `−∞`다. `src/compiler/native_reduce.rs::emit_bf16_square_callable`은 16B source packet의 첫 BF16 원소를 읽고 fetch 변환 `0x00080080`으로 FP32에 확장한다. Mul0 `0xf0000111`, depth 0, Split/Concat `1/1`, accumulator limit `[2,64,1]`, u8 stride `[1,0,2]`가 square와 temporal FloatAdd를 연결한다. K-leaf FP32 partial의 VPU Binary Add는 [DPE_TILING.md](DPE_TILING.md)에, BF16 MAC root의 rounding은 [MAC_FP32.md](MAC_FP32.md)에 있다.

## 공개 포트와 공급 객체

원형 분리형 first/mid/last는 입력 `9/16/9`, 출력 `4/4/1`이고 prefill/decode attention은 입력 `8/10`, 출력 `1/1`이다. 공개 포트 이름과 word 배열은 [QWEN_CALL_ABI.md](QWEN_CALL_ABI.md)에 있다. 모델 디렉터리의 `LICENSE`는 Apache License 2.0 본문을 담는다. 일반 Rust 함수의 수식과 공급 PE 객체의 binary body는 별도의 컴파일 경로다.

정적 byte 조회:

```sh
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=1753 count=51712 status=none | od -Ax -tx8 -j $((0x8e40+0x3b0)) -N 160
ssh furiosa-npu-sandbox 'objdump -d -Mintel --start-address=0x3af05c1 --stop-address=0x3af05d7 /mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so'
```
