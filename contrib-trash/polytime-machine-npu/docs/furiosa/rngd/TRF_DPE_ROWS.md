# TRF packet, MAC bank, DPE read index

공급 Qwen `binary_bundle.zip`의 first T128 member `7482236ed330efa3c9df12377cc7f3a5.edf`는 PE image를 EDF byte `1753`에, last T128 member `3aa4aab44071be8cb22388260eee3ea3.edf`는 byte `1364`에 둔다. 아래 SPM 주소는 각 PE image의 시작 byte 기준이다. Sub-register writer와 DPE main의 byte 폭은 별개 필드가 결정한다.

| PE image            | TRF writer SPM·word            | MAC rows | RF rows | DPE main    | type/read log |
| ------------------- | ------------------------------ | -------: | ------: | ----------- | ------------- |
| first               | `0x9eb8`, `0x0010010380000020` | 8        | 56      | `0xabb8`    | BF16 3 / 3    |
| last                | `0xee30`, `0x0010010700000020` | 8        | 112     | `0x117c0`   | BF16 3 / 3    |
| last paired context | `0xe608`, `0x0010010700000021` | 8        | 112     | paired main | BF16 3 / 3    |

Writer word bits 0은 write mode, 2..5는 `mac_rows`, 16..27은 row base, 28..39는 row count, 40..51은 period, 52..63은 valid period다. ELF writer producer `0x3affe80→0x3b001cb`의 식:

```text
row_count = rf_size * valid_flits_per_period
            / (flits_per_period * mac_rows * row_bytes)
row_base = rf_offset / row_bytes
skip_flit_count = data_offset / (network_channels * row_bytes)
```

`row_bytes=32`. IR node `+0xd8/+0xe0/+0xe8`은 data/rf offset과 rf size, `+0xf0/+0xf8`은 period extent, `+0x1b8`은 MAC rows다. `0x3b000d4..0x3b00145`는 MAC rows `<<2`, skip `<<6`, row base `<<16`, row count `<<28`, period `<<40`, valid period `<<52`로 packed writer를 만든다. First의 RF size `14336`B와 period `1/1`은 `14336/(8*32)=56` rows를 낸다.

## First sub image의 byte 흐름

| SPM field             | 값                                             | 의미                            |
| --------------------- | ---------------------------------------------- | ------------------------------- |
| network `0x9ef8`      | flits 448, words/packet 8                      | 32B output flit, 8B source word |
| network `0x9f00`      | `02 08 04 06 01 00 00 00`                      | Dim1Broadcast 네 배             |
| fetch `0x9f38`        | SRAM base `0x5600`                             | source byte 주소                |
| fetch `0x9f48/0x9f58` | limits `[2,4,7,8]`, strides `[8,1024,16,128]`B | `2*4*7*8=448` source words      |

Fetch source는 `448*8=3584`B, network는 `448*32=14336`B, writer는 `8*56*32=14336`B다. Packet 하나는 `8*8=64`B의 source를 담고 전체 56개 packet이 3584B를 운반한다. Dim1Broadcast는 stream을 네 배로 전개한다. ELF `0x78ee3b0`은 `packet_volume*element_bytes / cfg.word_bytes(8)`로 words/packet을 계산하고 `0x78ee1e0`은 전체 byte 수와 32B flit 폭으로 flit 수를 만든다. `0x3afd5f4/0x3afd5e4`는 network SFR `+0x44/+0x40`에 값을 기록한다.

## DPE register index와 누산

First main `0xabb8`은 `acc_info=0x10040007`, DPE iteration `[4,4,7,14]`, register strides `[32,8,128,0]`, accumulator strides `[4,1]`을 쓴다. register lane `l<8`의 index는 `32*i0+8*i1+128*i2+l`이다. 56-row region은 MAC 8개에 `8*56*32=14336`B를 채운다.

Last head `0x117c0`은 `acc_info=0x1004001c`, iteration `[4,2,7,4,32]`, register strides `[16,8,256,64,0]`, accumulator strides `[2,1]`을 쓴다. index는 `16*i0+8*i1+256*i2+64*i3+l`이고 주소 집합은 0..1791이다. BF16 element index의 byte 수 `1792*2*8=28672`는 writer `112*8*32=28672`와 같다. Register stride 16은 SRAM byte 32개를 진행한다.

`acc_info` bits0..15는 limit, 16..21은 column count, bit24는 reset, bit28은 major다. `0x1004001c`의 limit/cols/reset/major는 `28/4/0/1`이다. ELF `0x82f72d0..0x82f73ca`가 이 필드를 이름과 함께 출력한다. Main `+0xe9`는 tree depth, `+0xf1`은 read log, `+0xeb`는 `mac_rows`이며 formatter `0x82f3aa3`은 RO label `0x5d8a10`을 쓴다. Last `0xc480`은 `+0xf0..+0xf3=03 04 00 01`로 read log 4를 쓰면서 `+0xeb=8`로 MAC bank 8개를 쓴다. Read 폭과 MAC bank 수는 독립이다.

## 자체 leaf의 packet 구성

`contrib/polytime-machine-npu/src/compiler/device.rs::NativeGroupedBf16Gemv::configuration`은 `F=P/16` reduction flit과 channel group 2개를 사용한다. TRF fetch 한도는 `8*F`개 8B word, network flit은 `2*F`, words/packet은 `8*F`, writer는 MAC row 1개 × `2*F` RF row다. Network와 writer의 byte 수는 `2*F*32=64*F`로 같다. Input/weight Direct DMA descriptor limits `[1,64,2,F]`은 32B BF16 packet을 64개 physical slice에 배포하고 slice stride `0x400000`B를 쓴다. Weight source row stride는 `2*G*P`B다. `src/compiler/native_matmul/device.rs::Tile`은 register read log 4와 `acc_info=0x10020000|F`를 설정한다. Partial packet과 group fold는 [DPE_TILING.md](DPE_TILING.md)에 있다.

## 입력 row TRF·weight pair 배치의 성질

입력 row 하나를 MAC row 1개 TRF에 두고 slice마다 weight channel row를 pair(fetch 축 0 stride = row byte)로 흘리는 배치에서 EXEC 한 번이 slice의 channel n개를 계산하고, acc column 2개가 pair row당 Commit packet 4개(`C·D/L`)를 낸다. 이 배치의 출력 값은 source 값의 약 1/50 크기이고, Commit limit이 pair당 2이면 pair row 19개 batch에서 정지한다. Commit base `0x70000`은 0을, `0x4000`은 값을 낸다. decode 행렬 곱은 [STATIONARY_MATMUL.md](STATIONARY_MATMUL.md)의 weight 상주 경로를 쓴다.
