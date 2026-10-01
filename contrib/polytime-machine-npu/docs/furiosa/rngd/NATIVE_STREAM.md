# Vector unit 원소별 stream

`contrib/polytime-fxb-compiler/src/native_stream.rs`는 HBM 배열을 fused PE group의 slice SRAM run으로 나누고 route 10 Main으로 fetch → vector → commit을 돌린다. layout `stream_elementwise`(기본 true)가 SiLU·BF16 곱·FP32+BF16 합을 켜고 `stream_pes`(기본 4)가 PE 수를 정한다. `rms_norm_rows`는 `NormLeaves`가 `emit_rms_norm`으로 낮춘다.

| 본문 | Main | 비고 |
|---|---|---|
| `silu_f32_to_bf16` | FPU sigmoid → Mul0 × ring | 공급 gate Main `0xfb50` 값 |
| `mul_bf16` | 교대 run, FMA MulF | 공급 product Main `0x105a0` 값 |
| `add_f32_bf16_to_bf16` | 확장 Main, 교대 run Clip AddF | 공급 Main `0xcc18` 값 |
| `rms_norm_rows` | 확장, FP32 곱 × 역수 run, BF16 곱 × gamma | core가 열 순서 제곱합과 역수를 계산 |
| `softmax_rows` | max·exp 합 reduction → VRF row, 나눗셈 | `native_softmax.rs`, 공급 attention Main 값 |

교대 run Main은 두 run을 16 flit chunk로 번갈아 fetch한다. branch count word(`+0x230=0x10000002`)가 chunk마다 branch ID를 바꾸고, FMA·Clip mode word `0x0088000000020023`의 ID 8/mask 8 조건이 첫 chunk를 register file에 쓰고 둘째 chunk가 그 값을 읽어 계산하게 한다. compaction `0x8821`이 결과 flit만 남기고 cast `0x16`이 BF16으로 반올림한다. 필드 표와 공급 softmax·RMS Main 해독은 [VECTOR_STREAM_FIELDS.md](VECTOR_STREAM_FIELDS.md)에 있다.

## BF16 곱 정지의 원인

곱 Main의 결과 flit은 ID 조건이 참인 chunk에서만 나온다. 조건이 한 번도 참이 되지 않으면 compaction이 모든 flit을 버리고 commit이 packet을 기다려 EXEC가 retire되지 않는다. 정지한 두 구성이 이 상태다: 공급 SPM image의 `+0x230`은 0이고 공급 batch는 LOADSFR 뒤 SETSFR로 branch word를 쓴다(정적 image 복사는 branch를 끈다). ID/mask nibble 쌍을 bits 56..63에 둔 구성도 조건이 거짓이다. 공급 word는 쌍을 bits 48..55에 둔다. 두 값을 맞춘 곱은 하드웨어에서 끝나고 CPU 값과 bit 단위로 같다.

## 하드웨어 결과

본문 하나씩을 고정 VM의 npu:0:0-3에서 실행해 CPU 값과 비교한 표는 [VECTOR_STREAM_FIELDS.md](VECTOR_STREAM_FIELDS.md)에 있다: `mul_bf16`·`add_f32_bf16_to_bf16`·`rms_norm_rows`·`softmax_rows`는 bit 단위로 같고 core 본문보다 27·27·1.9·1.5배 빠르다. 128원소 unit으로 나누어지지 않는 나머지와 PE-local 배열은 `native_core` 본문이 계산한다. 64 unit보다 짧은 배열은 lead slice 하나에 unit 하나씩 싣는다(`PASS_SLICES`, T=1 SiLU 54.7 → 4.2 µs). `rms_norm_rows`는 PE-local row group을 받는다: core 제곱합이 HBM row를 load당 300 ns로 읽어 49 row에 49.6 ms가 든다. attention softmax는 `native_softmax.rs`의 vector 경로가 같은 교대·reduction 기법을 쓴다.

Stall 기록: batch가 멈추면 본문이 TUC command head·tail을 `0x40ffe0`에 남기고 status 37로 돌아온다.

```sh
rg -n 'fn pair_main|fn widen_main|fn silu_main|pub fn emit_rms_norm|pub fn emit_elementwise' contrib/polytime-fxb-compiler/src/native_stream.rs
```
