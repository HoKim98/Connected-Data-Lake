# Vector unit 원소별 stream

`contrib/polytime-fxb-compiler/src/native_stream.rs`는 HBM 배열을 fused PE group의 slice SRAM run으로 나누고 route 10 Main으로 fetch → vector → commit을 돌린다. layout `stream_elementwise`(기본 true)가 SiLU·BF16 곱·FP32+BF16 합·BF16 합을 켜고 `stream_pes`(기본 4)가 PE 수를 정한다. 6인자 `rms_norm_rows`는 `NormLeaves`가 `emit_rms_norm`으로 낮춘다. PE-local 배열과 128원소 unit 나머지는 core 본문(`native_core::emit_elementwise_local_into`)이다.

원소별 leaf는 EDF마다 공유 engine 하나(`emit_shared`)로 들어간다: leaf text(`shared_entry`)가 X10..X13에 인자, X9에 stream 번호를 싣고 `B`로 engine에 가며, engine은 stream별 Main image·인자 표·core 본문과 copy routine 하나를 담는다(mid T=1 text 150.2 → 117.0 KB). pass 하나는 slice마다 unit U개를 싣는다: U는 `ceil(units/256)`부터 32개 범위에서 units를 나누는 가장 작은 수이고(49×896 → U 7, slice 49개), 그 범위 밖의 units는 slice 256개의 가장 넓은 pass부터 돈다. slice는 P = min(4, ceil(units/64)) PE에 나뉘어 짧은 배열은 lead engine에 남는다. 입력 run 둘(tag 1·2)과 Main LOADSFR이 WAIT 앞에 나가고 출력 run은 tag 3이며, PE descriptor는 pass마다 한 번 clean한다.

| 본문 | Main | 비고 |
|---|---|---|
| `silu_f32_to_bf16` | FPU sigmoid → Mul0 × ring | 공급 gate Main `0xfb50` 값 |
| `mul_bf16` | 교대 run, FMA MulF | 공급 product Main `0x105a0` 값 |
| `add_f32_bf16_to_bf16` | 확장 Main, 교대 run Clip AddF | 공급 Main `0xcc18` 값 |
| `add_bf16` | 교대 run Clip AddF | `mul_bf16`의 run 배치 |
| 6인자 `rms_norm_rows` | 확장, FP32 곱 × 역수 run, BF16 곱 × gamma | core가 8 lane 순서 제곱합과 역수를 계산 |
| 구간 `rms_norm_rows` | 확장, FP32 곱 × 역수 run(FP32 commit `0x10c/0x10d/0x120=32`, cast 0), gamma 확장, FP32 곱 × gamma(cast `0x16`) | `emit_rms_norm_ranged`; core 루틴 `emit_rms_inverse_runs`가 row마다 구간 역수 256B run을 쓴다. batch k의 vector pass가 도는 동안 core가 batch k+1의 역수를 다른 run set에 쓴다. T ≤ 4 bucket은 core 본문 |
| `softmax_rows` | max·exp 합, 나눗셈 | `native_softmax.rs` |
| `transform_rows`(RoPE) | FP32 곱 run 둘, Clip Add, BF16 | `emit_pair_rows`: 64 row 48 µs, core 113. HBM row(계수는 local)는 크기와 무관하게 slice로 가고 입력 run 다섯이 각자 tag로 WAIT 앞에 나간다. T < 4 bucket은 core 본문만 싣는다 |

교대 run Main은 두 run을 16 flit chunk로 번갈아 fetch한다. branch count word(`+0x230=0x10000002`)가 chunk마다 branch ID를 바꾸고, FMA·Clip mode word `0x0088000000020023`의 ID 8/mask 8 조건이 첫 chunk를 register file에 쓰고 둘째 chunk가 그 값을 읽어 계산하게 한다. compaction `0x8821`이 결과 flit을 고르고 cast `0x16`이 BF16으로 반올림한다. 필드 표와 공급 softmax·RMS Main 해독은 [VECTOR_STREAM_FIELDS.md](VECTOR_STREAM_FIELDS.md)에 있다.

## BF16 곱의 retire 조건

곱 Main의 결과 flit은 ID 조건이 참인 chunk에서 나온다. 조건이 늘 거짓이면 commit이 packet 대기에 머물러 batch가 정지한다: SPM image의 `+0x230=0`을 그대로 쓴 Main, ID/mask 쌍을 bits 56..63에 둔 Main. branch word를 SETSFR로 쓰고 쌍을 bits 48..55에 둔 곱이 retire하고 CPU 값과 bit 단위로 같다.

## 하드웨어 결과

본문별 하드웨어 비교는 [VECTOR_STREAM_FIELDS.md](VECTOR_STREAM_FIELDS.md)에 있다: `mul_bf16`·`add_f32_bf16_to_bf16`·`rms_norm_rows`·`softmax_rows`는 CPU 값과 bit 단위로 같다. 구간 본문은 serve logprob이 core 본문과 같고 48 token prefill이 1.6 ms 줄었다. `rms_norm_rows` 입력은 PE-local row group이다. attention softmax는 `native_softmax.rs`의 vector 경로가 같은 교대·reduction 기법을 쓴다.

serve profile(`benchmarks/rngd-qwen-stage-profile-20261003T085802`·`-091928`·`-092605`·`-101210`): prefill mid T=64 stage당 BF16 합 6회 79 → 34 µs, 곱 16.7 → 8.6, SiLU 13.4 → 8.0, FP32+BF16 합 18.3 → 7.4, RoPE 66 → 39, 구간 RMSNorm 186 → 151 µs; decode T=1 곱 5.5 → 4.3, SiLU 4.4 → 4.6 µs. token id와 logprob은 그대로다.

정지한 batch 본문은 TUC head·tail을 `0x40ffe0`에 쓰고 status 37을 반환한다. 환경 변수 `POLYTIME_NORM_PHASES`가 주소를 주면 구간 본문이 phase 0 setup, 1 core 역수 run, 2 cache line·descriptor, 3 vector batch, 4 출력 line의 `{count, ticks}`를 그 주소부터 쌓는다.

```sh
rg -n 'fn pair_main|fn silu_main|pub fn emit_rms_norm|pub fn emit_shared|pub fn shared_entry|RUN_SET' contrib/polytime-fxb-compiler/src/native_stream.rs
```
