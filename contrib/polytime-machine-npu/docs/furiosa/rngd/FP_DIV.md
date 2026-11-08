# FP32 division의 operand와 Main route

Qwen first T128 EDF member `7482236ed330efa3c9df12377cc7f3a5.edf`의 PE image는 EDF byte 1753에 있다. RMS mean Main SPM `0x8e40`과 reciprocal Main SPM `0x9468`은 standalone FP divider를 Main `+0x3d8`에 둔다. Attention softmax Main `0x8d90`은 FPU mode 1을 Main `+0x360`에 둔다. 두 unit은 서로 다른 vector route다.

| Main                    | FP divider `+0x3d8` | scalar `+0x3e0`       | split/concat `+0x3f2/+0x3f3` | 식           |
| ----------------------- | ------------------- | --------------------- | ---------------------------- | ------------ |
| RMS mean `0x8e40`       | `0xf0000101`        | `0x44600000`=896 FP32 | 1/1                          | sum/896      |
| RMS reciprocal `0x9468` | `0xf0000121`        | `0x3f800000`=1 FP32   | 1/1                          | 1/sqrt(mean) |

Reciprocal Main의 `+0x3f8=0x4000`은 Clip IO route다. 원본 byte는 `0x8e40+0x3d8`에서 `01 01 00 f0 00 00 00 00 00 00 60 44`, `0x9468+0x3d8`에서 `21 01 00 f0 00 00 00 00 00 00 80 3f`다. BinaryArgMode parser `0x79cb510..b68f`는 raw 0/1/2/3을 operand pair Mode01/Mode00/Mode10/Mode11에 매핑한다. Reciprocal raw mode2는 scalar1을 좌항, sqrt stream을 우항에 둔다. Mean은 폭 scalar896을 분모로 사용한다.

## 원형 software quotient

ELF binary calculator `0x7dac8a0`의 raw21 `/`는 `0x7daca90→0x82e21e0→0x8361e70`을 호출한다. Raw22 `/fast`는 `0x7daca81`의 `divss`를 실행한다. Finite normal 입력에 대한 custom divider `0x8361fb8..202c`의 수식은 아래와 같다.

```text
q = floor((mantissa_left << 25) / mantissa_right)
remainder = (mantissa_left << 25) % mantissa_right
mantissa = (q >= 2^25) ? (q >> 2) : (q >> 1)
exponent = E_left - E_right + 127 - (q < 2^25)
```

보유 quotient bit와 remainder는 nearest-even 반올림을 구성한다. `0x7dac8bc..958`은 subnormal 입력을 부호 있는 0으로, NaN을 `0x7fc00000`으로 정규화한다. `0x7daca99..ad6`은 출력 class를 적용한다. `FloatOp::DivF` formatter `0x7906ba5`와 `FpDivOp::DivF` formatter `0x7906240`는 BinaryArgMode payload를 사용한다.

자체 `contrib/polytime-machine-npu/src/compiler/native_scalar.rs`는 `ScalarOperation::Div`를 `device_vector::BinaryOperation::Div`에 연결한다. `device_vector.rs::binary_configuration`은 Main `+0x360`에 FPU mode1을, RF reader에 우항을, FP32 packet 변환에 입출력 폭을 배치한다. Standalone divider와 FPU route의 전체 Main offset은 [VECTOR_FIELDS.md](VECTOR_FIELDS.md)에 있다.

```sh
RNGD_ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x7dac8a0 --stop-address=0x7dacad7 "$RNGD_ELF"
rg -n 'ScalarOperation::Div|BinaryOperation::Div|0x360' contrib/polytime-machine-npu/src/compiler/{native_scalar,device_vector}.rs
```
