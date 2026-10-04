# Vector unit 원소별 stream

`contrib/polytime-fxb-compiler/src/native_stream.rs`는 HBM 배열을 fused PE group의 slice SRAM run으로 나누고 route 10 Main으로 fetch, vector, commit을 돌린다. layout `stream_elementwise`(기본 true)가 SiLU·BF16 곱·FP32+BF16 합·BF16 합 사용을, `stream_pes`(기본 4)가 PE 수를 정한다. PE-local 배열과 128원소 unit 나머지는 core 본문(`emit_elementwise_local_into`)이다.

원소별 leaf는 EDF마다 공유 engine 하나(`emit_shared`)를 쓴다: leaf text(`shared_entry`)가 X10..X13에 인자, X9에 stream 번호를 싣고 `B`하며, engine은 stream별 Main image·인자 표·core 본문과 copy routine 하나를 담는다. pass 하나는 slice마다 unit U개를 싣는다: U는 `ceil(units/256)`..32에서 units를 나누는 가장 작은 수이고(49×896: U 7), 그 범위 밖의 units는 slice 256개의 가장 넓은 pass부터 돈다. slice는 P = min(4, ceil(units/64)) PE에 나뉜다. 입력 run 둘(tag 1·2)과 Main LOADSFR가 WAIT 앞에 나가고 출력 run은 tag 3이며, PE descriptor는 pass마다 한 번 clean한다.

| 본문 | Main | 비고 |
|---|---|---|
| `silu_f32_to_bf16` | FPU sigmoid, Mul0 × ring | 공급 Main `0xfb50` |
| `mul_bf16` | 교대 run, FMA MulF | 공급 Main `0x105a0` |
| `add_f32_bf16_to_bf16` | 확장 Main, 교대 run Clip AddF | 공급 Main `0xcc18` |
| `add_bf16` | 교대 run Clip AddF | `mul_bf16`의 run 배치 |
| 6인자 `rms_norm_rows` | 확장, FP32 곱 × 역수 run, BF16 곱 × gamma | `emit_rms_norm`; core가 8 lane 제곱합·역수 |
| 구간 `rms_norm_rows` | 확장, FP32 곱 × 역수 run(cast 0), gamma 확장, FP32 곱 × gamma(cast `0x16`) | `emit_rms_norm_ranged`; HBM row 8개 이상은 제곱합도 vector(slice 쌍) |
| `softmax_rows` | max·exp 합, 나눗셈 | `native_softmax.rs` |
| `transform_rows`(RoPE) | FP32 곱 run 둘, Clip Add, BF16 | `emit_pair_rows`, row를 PE min(4, ⌈rows/8⌉)개에 나눈다 |

교대 run Main은 두 run을 16 flit chunk로 번갈아 fetch한다. branch count word `+0x230=0x10000002`가 chunk마다 branch ID를 바꾸고, FMA·Clip mode word `0x0088000000020023`의 ID 8/mask 8 조건(bits 48..55)이 첫 chunk를 register file에 쓰고 둘째 chunk가 읽어 계산하게 한다. compaction `0x8821`이 결과 flit을 고르고 cast `0x16`이 BF16 반올림을 한다. `+0x230=0`(SPM image 값)이나 bits 56..63의 ID/mask 쌍은 조건을 늘 거짓으로 두어 commit을 packet 대기에 묶는다. 필드 표·하드웨어 수치: [VECTOR_STREAM_FIELDS.md](VECTOR_STREAM_FIELDS.md)

serve profile(µs): prefill mid T=64 stage당 BF16 합 6회 35, 곱 9.2, SiLU 8.1, FP32+BF16 합 7.4, RoPE 45, 구간 RMSNorm 85; decode T=1 곱 4.3, SiLU 4.6. 정지한 batch 본문은 TUC head·tail을 `0x40ffe0`에 쓰고 status 37을 반환한다. `POLYTIME_NORM_PHASES` 주소에 구간 본문이 phase 0..4(setup, core 역수, cache·descriptor, vector batch, 출력)와 제곱합 경로 phase 8..12의 `{count, ticks}`를 쌓는다.

```sh
rg -n 'fn pair_main|fn silu_main|pub fn emit_rms_norm|pub fn emit_shared|pub fn shared_entry|RUN_SET' contrib/polytime-fxb-compiler/src/native_stream.rs
```
