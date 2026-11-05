# MainFetchLastDimInfo의 packed u64

Main image `+0x08`의 u64는 마지막 축 padding·유효 원소 수·입력 자료형 변환을 담는다. 모든 다중 byte 값은 little-endian이다. 필드 값은 `(word>>start)&((1<<width)-1)`로 읽는다.

| bit start | 폭  | 필드                                 |
| --------: | --: | ------------------------------------ |
| 0         | 32  | `last_dim_pad_value`                 |
| 32        | 3   | `last_dim`                           |
| 35        | 1   | `pad_order`                          |
| 36        | 4   | `last_dim_rightmost_valid_count_dim` |
| 40        | 7   | `last_dim_left_pad_size`             |
| 48        | 4   | `type_conversion`                    |
| 54        | 1   | `last_dim_left_pad_mode`             |
| 56        | 8   | `zero_point_dims`                    |

`type_conversion` ordinal은 아래 배열의 인덱스다.

```text
[None, Int4ToInt5, Int4ToInt32, Int8ToInt9, Int8ToInt32,
 Int16ToInt32, Float8e4m3ToFloat32, Float8e5m2ToFloat32,
 Bfloat16ToFloat32, Float16ToFloat32, Float32ToBfloat16,
 Int4ToInt9, Int16ToInt9, Float8e4m3ToBfloat16,
 Float8e5m2ToBfloat16]
```

설치 b7 ELF formatter `0x8309120`은 byte4의 low3·bit3·high4, byte5 low7, byte6 low4·bit6, byte7을 표의 필드에 연결한다. Enum formatter `0x83093d0`은 길이 표 `0x9eb770`과 상대주소 표 `0x9eb7e8`을 소비한다.

Qwen first-tokenwise PE의 시작 offset은 EDF byte 1753이다. SPM `0x8e40` Main의 `+0x0c=0x00080080`은 left padding 0과 `Bfloat16ToFloat32` 변환 ordinal 8을 담는다.

```sh
RNGD_ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x8309120 --stop-address=0x8309400 "$RNGD_ELF"
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=38169 count=88 status=none | xxd -g4
```

Main image의 주소 배치는 [SFR_FIELDS.md](SFR_FIELDS.md)에 있다.
