# RNGD Main·TRF SFR 주소와 bit 필드

PE의 LOADSFR·SETSFR은 little-endian Main·Sub 이미지를 SFR에 둔다. `contrib/polytime-machine-npu/src/compiler/isa.rs::MainSfrImage`는 1320-byte Main 구조와 자료형별 setter를 제공하고, `device.rs`·`device_vector.rs`는 행렬·vector 입력값을 구성한다.

## SFR 주소

| 영역                         | 주소·범위                     |
| ---------------------------- | ----------------------------- |
| Main 문맥 m                  | `0xff1000 + m×0x800`, m∈{0,1} |
| Main fetch·DPE·commit prefix | 352 byte                      |
| Main vector 포함 전체 image  | 1320 byte                     |
| TRF Sub                      | `0xff0100..0xff01ff`          |
| SRAM page 표                 | `0xff0200..0xff027f`          |

LOADSFR target `0x10/0x18`은 Main0/1을 선택한다. Main0 fetch·commit base는 `0xff1018/0xff1108`, Main1은 `0xff1818/0xff1908`이다. TUC word 구조는 [TUC_DMA.md](TUC_DMA.md)를 따른다.

## Main fetch·commit·route

| offset              | byte 형식     | 필드                                        |
| ------------------- | ------------- | ------------------------------------------- |
| `+0x00/+0x08`       | u64/u64       | fetch mode, 마지막 축 정보                  |
| `+0x10`             | 8 B           | rightmost valid count                       |
| `+0x18/+0x1c`       | u32/u8        | SRAM fetch base, fetch 폭                   |
| `+0x20/+0x30`       | u16[8]/i32[8] | fetch limits, byte strides                  |
| `+0x50/+0x54/+0x58` | u32/u16/u64   | flit 수, packet당 word 수, network geometry |
| `+0x80/+0x84`       | u8/u8         | Main route, channel route                   |
| `+0x88..0xf7`       | 112 B         | DPE 구조                                    |
| `+0x100/+0x108`     | u8/u32        | commit 변환, SRAM commit base               |
| `+0x10c/+0x10d`     | u8/u8         | commit 입력·출력 폭                         |
| `+0x110/+0x120`     | u16[8]/i32[8] | commit limits, byte strides                 |
| `+0x140`            | 32 B          | commit mask                                 |

Main route의 원형 DPE 값은 9, vector 값은 10이다. Fetch 폭의 원형 값은 8·16·32다.

Main `+0x58` network geometry `00 06 00 00 01`은 slice마다 자기 fetch stream을 DPE로 보낸다. `01 08 00 n 02`(Dim0)는 연속 slice 2ⁿ개(첫 slice `s & ~(2ⁿ−1)`)의 fetch stream을 member 순서로 모아 group의 모든 slice DPE에 보낸다. member 한 차례는 packet 하나이고 packet은 `+0x54`개의 8 B source word다. DPE는 fetch flit의 2ⁿ배를 소비하고 pass 시간은 소비 flit 수로 정해진다(n=1..6). `02 08 04 06 01`(Dim1)은 16 slice 간격 네 slice를 64 B packet씩 모으고 같은 소비량에서 pass가 네 배 이상 길다(`benchmarks/rngd-dpe-network-*`). 마지막 축의 packed bit는 [FETCH_FIELDS.md](FETCH_FIELDS.md), EXEC unit bitmap은 [EXEC_FIELDS.md](EXEC_FIELDS.md)에 있다.

## TRF Sub image

| offset              | byte 형식     | 필드                               |
| ------------------- | ------------- | ---------------------------------- |
| `+0x00/+0x08`       | u32/u32       | SRAM fetch base·size               |
| `+0x10/+0x20`       | u16[8]/i32[8] | fetch limits·byte strides          |
| `+0x40/+0x44/+0x48` | u32/u16/u64   | flit 수, word 수, network geometry |
| `+0x70`             | u8            | Sub route; 원형 `0x10`             |
| `+0x78` low10       | packed        | `write_interleaving_flit_count`    |
| `+0x80`             | u64           | register-file write geometry       |

Sub `+0x80`의 u64 필드는 아래 bit 위치를 갖는다.

| start | width | 필드                           |
| ----: | ----: | ------------------------------ |
| 0     | 2     | `write_mode`                   |
| 2     | 4     | `write_mac_rows`               |
| 6     | 10    | `write_skip_flit_count`        |
| 16    | 11    | `write_row_base`               |
| 27    | 1     | `write_mac_row_interleaving`   |
| 28    | 12    | `write_row_count`              |
| 40    | 12    | `write_flits_per_period`       |
| 52    | 12    | `write_valid_flits_per_period` |

추출식은 `(word>>start)&((1<<width)-1)`이다. 원형 `0x0010010380000020`은 MAC rows 8, row count 56, 두 period 값 1이다. 자체 단일 MAC 행의 값은 `0x0010010000000004|((2F)<<28)`이다. Row count의 12-bit 최대값은 4095이고 bit40은 period 필드다.

## DPE register와 accumulator

| Main offset   | 형식          | 필드                                                                                | 자체 단일 K leaf 값 |
| ------------- | ------------- | ----------------------------------------------------------------------------------- | ------------------- |
| `+0x88/+0x8c` | u32/u32       | register·accumulator indexer base                                                   | 0/0                 |
| `+0x90/+0x91` | u8/u8         | flits_per_input, feed_input_transpose                                               | 2/0                 |
| `+0x92..0x97` | u8×6          | initial_shift_dim, shift_stride, pop_dim, shift_dim, channel_config, feed_data_type | 8,1,1,1,0,3         |
| `+0xa0`       | u16[8]        | iter_seq_limits                                                                     | [2,F,1,1,1,1,1,1]   |
| `+0xb0/+0xd0` | i32[8]/u16[8] | reg·acc indexer strides                                                             | [0,16,…]/[1,0,…]    |
| `+0xe0`       | u32           | acc_info                                                                            | `0x10020000\|F`     |
| `+0xeb`       | u8            | mac_rows                                                                            | 1                   |
| `+0xf0..0xf3` | u8×4          | reg_types, read_log_size, read_mode, read_cache_mode                                | 3,4,0,1             |

DPE index stride는 register·accumulator index 단위이고 SRAM fetch·commit stride는 byte 단위다. K packet과 tiling은 [DPE_TILING.md](DPE_TILING.md), row 배치는 [TRF_DPE_ROWS.md](TRF_DPE_ROWS.md)를 따른다.

## 원형 formatter와 EDF byte

설치 b7 ELF `0x82f82ae`는 Sub packed byte3 high4·byte4에서 row count를 조립한다. `0x82f82e0`은 byte5·byte6 low4, `0x82f8318`은 byte6 high4·byte7을 결합한다. DPE formatter `0x82f3670`은 DPE 구조 `+0x68..0x6b`를 Main `+0xf0..0xf3`의 이름에 연결한다.

Qwen first tokenwise EDF member `7482236ed330efa3c9df12377cc7f3a5.edf`의 PE 배열은 EDF byte 1753에서 시작한다. SPM `0xabb8` Main prefix 352 byte는 EDF byte `1753+0xabb8=45713`에 있다.

~~~sh
RNGD_ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x82f8180 --stop-address=0x82f8362 "$RNGD_ELF"
objdump -d -Mintel --start-address=0x82f3670 --stop-address=0x82f3b86 "$RNGD_ELF"
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=45713 count=352 status=none | xxd -g8
~~~
