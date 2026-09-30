# MainFetchLastDimInfo의 패킷과 형변환

원형 ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
formatter `8309120..83092d2`가 main+8의 8B 구조를 직접 분해한다.
표의 bit 좌표는 main+8 기준이며, 정수는 little endian이다.

| bit | 폭 | 이름 | 문자열 VA |
|---|---|---|---|
| 0 | 32 | last_dim_pad_value | 9eb429 |
| 32 | 3 | last_dim | 5dde88 |
| 35 | 1 | pad_order | 9eb43b |
| 36 | 4 | last_dim_rightmost_valid_count_dim | 9eb444 |
| 40 | 7 | last_dim_left_pad_size | 9eb466 |
| 48 | 4 | type_conversion | 9eb47c |
| 54 | 1 | last_dim_left_pad_mode | 9eb48b |
| 56 | 8 | zero_point_dims | 9eb4a1 |

`83093d0`의 enum formatter는 길이 표9eb770·상대 주소 표9eb7e8을 읽는다.
raw0=None,1=Int4ToInt5,2=Int4ToInt32,3=Int8ToInt9,4=Int8ToInt32,
5=Int16ToInt32,6=Float8e4m3ToFloat32,7=Float8e5m2ToFloat32,
8=Bfloat16ToFloat32,9=Float16ToFloat32,10=Float32ToBfloat16,
11=Int4ToInt9,12=Int16ToInt9,13=Float8e4m3ToBfloat16,14=Float8e5m2ToBfloat16다.

공식 first RMS main8e40의 main+0xc=0x00080080은 conversion8을 싣는다.
16B BF16 입력8개가 FP32 32B로 확장되고, words_per_packet=4를 쓴다.
sqrt main9468의 같은 word=0x80은 conversion0이며 fetch_size=32다.
sqrt fetch limits[4,1…],stride32,flits4는 32B 패킷4개를 공급한다.
양쪽 split_layer_mode·concat_layer_mode는 Buffering=1이다.
fetch geometry는+58 channel,+59 outer_size_log,+5a/+5b outer_dim0/1_size_log,+5c/+5e outer_dim0/1_chunk_size다. formatter82f6b80..82f6edf에서 이름과 byte 폭을 읽는다.
별도 fp_div 후보는32B 폭·words4·한 packet에서 scalar를8 lane에 반복했다.
현재 scalar는 FPU division·fetch8B×4를 쓰며 출력 packet의 첫 word를 반환한다.

```sh
objdump -d --start-address=0x8309120 --stop-address=0x83093f8 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=38169 count=88 status=none | xxd -g4
```
위 ZIP 좌표는 PE 시작1753B+main8e40다. raw main0xc=0x00080080의 left_pad_size는0,conversion은8이다.
