# Qwen attention의 입력·연산·출력

공급 `binary_bundle.zip`의 `d881ed2c7a76f4ec72ec0074ddfc2c9c.edf`는 PE image를 EDF byte `1239`에 두며 image 길이는 `52480`B다. 이 문서의 main 주소는 그 image 시작 byte 기준이다. Portable body는 `{attention_separate,prefill_attention,decode_attention}`에 있다. [QWEN_CALL_ABI.md](QWEN_CALL_ABI.md)는 word index와 public port를 정한다.

입력 Q는 BF16 `[B,T,14,64]`, K/V는 BF16 `[B,A,2,64]`이다. KV head 하나는 query head 7개를 공급한다. scale은 FP32 `1/8`이다. `attention_separate`의 workspace는 FP32 score `[7,A]`, BF16 key `[A,64]`, BF16 value `[64,A]`, BF16 probability `[7,A]`, Bool score mask `[7,A]`를 64B 정렬 byte offset으로 배치한다. `k_gather/v_gather`의 음수는 zero key/value row를 선택한다. cache slot은 `slot / block_size * block_size + slot % block_size` 식으로 scatter된다.

| PE main         | 입력·산술                                       | 저장 폭                                  |
| --------------- | ----------------------------------------------- | ---------------------------------------- |
| `0x9f00/0xa4e8` | BF16 QK dot → FP32 scale `1/8`                  | BF16 score, commit 변환 1, `32→16`B      |
| `0x8340`        | Bool mask 1은 score, 0은 FP32 `0xff7f0000` 선택 | BF16 masked score                        |
| `0xb4d8`        | BF16 확장 → FP32 max, seed `−∞`                 | FP32 partial                             |
| `0x8868`        | FP32 score−max → exp → sum                      | FP32 partial                             |
| `0x8d90`        | FP32 exp/denominator                            | BF16 probability, cast `0x16`, `16→16`B  |
| `0xbfe0/0xc180` | BF16 probability×BF16 V → FP32 accumulation     | BF16 weighted V, commit 변환 1, `32→16`B |

QK main `+0xf0..+0xf3`은 `03 04 00 01`과 `03 04 01 01`로 BF16 register type 3, read log2 4, read mode 0/1, cache mode 1을 담는다. DPE iteration은 `[2,4,16,4,7]`, `acc_info=0x10020004`다. VRD `+0x1c8=0x45000`, Mul0 `+0x1d0=0xf0000102`, scalar `+0x1d8=0x3e000000`, VRU source `+0x160=0x0104`는 scale과 BF16 commit을 연결한다.

Max main `0xb4d8`의 reduction word는 `0x0000000100440125`다. Exp/sum main `0x8868`은 route `0x300106`, FMA subtract `0x00f0000000010002`, Exp `0xf0000101`, reduction `0x0000000100330125`를 사용한다. Probability main `0x8d90`은 route `0x200136`와 FPU divide `0x00f0000000010001`을 사용한다. PV main `0xbfe0/0xc180`의 `+0xf0..+0xf3`은 `03 03 00 00`/`03 03 01 00`, iteration `[4,64,7,2]`, `acc_info=0x10040040`이다. [VECTOR_FIELDS.md](VECTOR_FIELDS.md)는 route와 cast 필드를 정한다.

Bool mask 1은 score를 유지한다. Bool mask 0 위치와 gather 범위 밖 위치는 finite negative BF16 maximum의 FP32 확장 `0xff7f0000`을 사용한다. 모든 위치가 mask 0인 row는 동일 score의 확률 `BF16(1/A)`과 packed V를 계산한다. Source `attention_separate`는 QK FP32 dot → FP32 scale → BF16 score, score−max/exp/sum FP32 → BF16 probability, PV BF16 dot → BF16 weighted V의 경계를 구현한다. BF16 변환의 finite normal 값은 nearest-even을 사용하며 원형 ELF `0x82e2ca0`의 FP32→BF16 연산과 연결된다.
