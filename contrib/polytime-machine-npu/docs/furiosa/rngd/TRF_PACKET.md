# TRF packet 크기와 RF 저장 행

원형 자료는 Qwen2.5-0.5B의 licensed EDF ZIP과 serving b7 ELF다.
ZIP은 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip`이다.
ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
first128 member `7482236ed330efa3c9df12377cc7f3a5.edf`의 PE 시작은1753B다.
아래 SPM 변위는 이 PE 시작에 더한다. local 직접 payload는
`/mnt/build/polytime-goal2-qwen/official-first-primary.bin`이다.
자체 생성 core는 `contrib/polytime-fxb-compiler/src/native_matmul/device.rs`다.

## first QKV의 직접 숫자

| 조각 | SPM | 직접 필드 |
|---|---|---|
| RF writer | 0x9eb8 | u64 `0x0010010380000020` |
| network | 0x9ef8 | flit_count448, words_per_packet8, topology `02 08 04 06 01 00 00 00` |
| SRAM fetch | 0x9f38 | base0x5600, limits[2,4,7,8], strides[8,1024,16,128]B |
| DPE main | 0xabb8 | read3/tree3, iter[4,4,7,14], RF strides[32,8,128,0] |

writer word는 mac_rows8, row_count56, period1, valid_period1을 쓴다.
각 RF 행은32B이며, 전체 저장 공간은 `8*56*32=14336B`다.
fetch는 `2*4*7*8=448`개의64-bit SRAM word, 즉3584B를 읽는다.
network 출력은 `448 flits*32B=14336B`다.
따라서 이 network의 원형 byte 흐름은3584B 입력을4배 전개한다.
raw network mode2는 원형 enum 변환의 Dim1Broadcast와 연결된다.
packet의 source 크기는 `8 words*8B=64B`이며, source에는56개 packet이 있다.
각64B packet은4배 전개 후256B, 즉32B RF 행8개를 채운다.
이 byte 연결은 fetch·network·writer의 직접 숫자로 도출한다.

## writer의 생성식

ELF `0x3affe80`은 WriteToRegisterFile 정보를 packed RF writer로 낮춘다.
호출점은 `0x3afca7f`와 `0x3afcc50`이다. r14는 해당 node다.
node의 명명된 값은 rodata `0x9c3846`과 `0x8287e0` 주변 field 순서로 잇는다.

| node 변위 | 값 | 직접 사용 주소 |
|---|---|---|
| +0xd8 | data_offset | 0x3afff03의 skip 계산 |
| +0xe0 | rf_offset | 0x3afff31의 row_base 계산 |
| +0xe8 | rf_size | 0x3afff68 이후 numerator |
| +0xf0 | write_flits_per_period | 0x3afff40 |
| +0xf8 | write_valid_flits_per_period | 0x3afff64 |
| +0x100 | interleaving_flit_count | 0x3b00149 이후 bit27 |
| +0x1b8 | mac_rows extent | 0x3afff4a |

`0x3afff40..0x3afff85`는 다음 식을 계산한다.

```text
row_count = rf_size * valid_period / (period * mac_rows * cfg_row_bytes)
row_base = rf_offset / cfg_row_bytes
skip_flit_count = data_offset / (network_channels * cfg_row_bytes)
```

cfg_row_bytes는 config+0x70이며 현재 RF 행 폭32B와 연결된다.
network_channels는 network 정보+0x360의 extent다.
`0x3affec5`의 GOT `0xa8e6e00`은 `0x78f0b80`으로 이어지며,
그 함수가 network+0x360과 config+0x70을 곱한다.
period1/valid_period1이면 `row_count=rf_size/(mac_rows*32B)`다.
이 식은 source read_log와 RF 저장 행 수를 독립된 입력으로 다룬다.

packed word의 직접 저장은 `0x3b001cb`다. 결과 구조 header8B 뒤에 SFR를 둔다.

| writer word 자리 | 값의 생성 주소 |
|---|---|
| mac_rows<<2 | 0x3b000d4 |
| skip_flit_count<<6 | 0x3b000e3 |
| row_base<<16 | 0x3b000f0 |
| row_count<<28 | 0x3b000fc |
| period<<40 | 0x3b0011c |
| valid_period<<52 | 0x3b00145 |

word의 나머지 field 폭은 `SFR_FIELDS.md`의 sub0x80 표에 둔다.

## network flits와 packet words의 서로 다른 생성식

compiler의 network 정보 주소는 context+0x410이다.
`0x3afc8ea..0x3afc961`은 네 getter를 호출한다.

| GOT | RELATIVE addend / 함수 | 반환 값 |
|---|---|---|
| 0xa8e6ca8 | 0x78ee3b0 | words_per_packet |
| 0xa8e6cb0 | 0x78f08b0 | network mode 및 두 topology extent |
| 0xa8e6cb8 | 0x78eecc0 | packet 단위 topology 부가 값 |
| 0xa8e6cc0 | 0x78ee1e0 | network flit_count |

`0x78ee3b5`는 network+0x368의 packet_volume을 읽고,
GOT `0xa8e7150`→`0x82b5170`으로 dtype에 맞는 byte 크기를 만든다.
`0x78ee3cb..0x78ee405`는 config+0x58의64-bit word 크기8B로 나눈다.
그 값은 compiler `0x3afd5f4`에서 network SFR+0x44에 저장된다.

`0x78ee1e8`은 network+0x178의 전체 shape extent를 읽는다.
GOT `0xa8e6b20`→`0x7e817b0`은 extent product 경로로 이어진다.
`0x78ee1f8`의 channels와 config+0x70을 dtype width로 연결한 뒤,
`0x78ee214..0x78ee242`는 전체 byte 크기를 이 flit 폭으로 나눈다.
그 값은 compiler `0x3afd5e4`에서 network SFR+0x40에 저장된다.
dtype helper `0x82b4c50`은 bit width로 입력 byte 수를 element 수에 맞춘다.
dtype helper `0x82b5170`은 element 수를 byte 수로 바꾼다.
원형 field 이름은 rodata `0x828724`의 BroadcastFetchNetwork에서
input_shape·element_type·num_channels·broadcast_kind·packet_volume 순서로 읽는다.
따라서 flit_count와 words_per_packet은 각각 전체 stream과 한 packet을 기술한다.

## 자체 Direct 배치의 byte 연결

현재 read3의 BF16 word_bytes는16B이고 Time4, leaf_steps7이다.
TRF fetch limits[2,7,4], strides[8,16,112]는56개64-bit word=448B다.
Direct network는14개32B flit, packet56개64-bit word를 사용한다.
writer는 mac_rows1, row_count14, period1/1으로448B를 저장한다.
`14*32=448B`가 source 크기와 일치한다.
현재 core의 `row_count=Time*leaf_steps*word_bytes/32`는 원형 writer 식을 따른다.
원형 first의 network448/words8은 MAC8·broadcast4·14336B 배치와 함께 구성한다.
Direct MAC1 배치의 전체 byte 흐름은14/56으로 닫힌다.
network packet 분할은 field의 stream·packet·broadcast extent에서 결정한다.

18:17 MAC8 배치는 fetch[4,8,R14]와 stride[8,0,32]B를 쓴다.
각 주소는 `8*w+32*r`이며 w0..3, bank0..7, r0..13으로 순회한다.
32B source 행 r을8회 읽어 `14*8*32=3584B` stream을 만든다.
Direct flit112와 words448은 이 전체 stream을32B·8B 단위로 각각 기록한다.
writer MAC8·row14는 `8*14*32=3584B`를 저장한다.
입력 X를 Time4 위치에 반복한 source에서는 각 bank가 같은 BF16 leaf 값을 받는다.
이 행 반복은 source448B의8배이며 원형 Broadcast4의 byte 크기와 별도로 유지한다.
현재 순차 K-leaf core의 `Tile::configuration`은 각 leaf를 MAC1/read4 경로에 연결한다.

DPE32-product macro는 read3에서4개 FP32 결과, read4에서2개 결과를 만든다.
이 output rate는 `MAC_FP32.md`의 `0x7e10090`·`0x7e120e0` 경로로 잇는다.
원형4개 main의 VRU index_count는 아래 관계를 직접 숫자로 유지한다.

```text
index_count = acc_cols * product(DPE iteration limits) / acc_limit
first ABB8: 4 * (4*4*7*14) / 7 = 896
own [Time,F,outer]: Time * (Time*F*outer) / F = Time²*outer
```

자체 TRF가 담는 BF16 수와 DPE32-product output cadence는 별도 extent다.
singleM RF 데이터를 여러 MAC operand로 펼치는 consumer와 VRU는 이 cadence를 공유한다.
HTTP500·60.028941s·IPC deadline ids77..112는 해당 K 분할 후보의 실제 장치 결과다.
직접 partial Commit/VPU 합산 경로의 결과는 같은 VM 실행에서 이어 기록한다.

## GAT inner 축과 MAC bank

원형 axis class parser `0x7e9f340..0x7e9f58e`는 아래7값을 읽는다.

```text
0 Chip, 1 Cluster, 2 Split, 3 Partitioning,
4 InSlice, 5 TrfMacRows, 6 Access
```

`0x792c620`은 input shape+0x38을 clone한 뒤 GOT `0xa8eb4f0`→
`0x7ff9490`으로 flattened shape를 생성한다.
constructor `0x7ff9814`의 class5 filter는 TrfMacRows vector를 rsp+0x2b8에 둔다.
`0x7ff98e2`의 class6 filter는 Access vector를 rsp+0x198에 둔다.
`0x7ff99b0`의 class4 filter는 InSlice를 처리할 입력 vector를 만든다.
`0x7ffad5b..0x7ffad9c`는 TrfMacRows와 처리한 InSlice remainder vector를
`0x8063230`에서 이어 붙이고 rsp+0x168에 저장한다.
`0x7ffadf2..0x7ffae07`은 그 결과를 flattened+0x48 vector에 둔다.
`0x7ffadb1..0x7ffadb9`는 처리한 Access vector를 flattened+0x60에 둔다.
성공 반환 `0x7ffb0a7` 이후128B 복사는 이 필드 배치를 유지한다.

GAT software `0x6c086d1`의 GOT `0xa8e65d8`→`0x7fd3150`은
rbp의 inner scalar extent를 다음 식으로 계산한다.

```text
P = product(extents at vector+0x48; ptr+0x50, len+0x58)
Q = product(extents at vector+0x60; ptr+0x68, len+0x70)
inner = P * round_up(Q, alignment+0x78)
```

각 flattened axis64B의 extent는+0x38이다. `0x7fd3277..0x7fd329c`가
Q 정렬과 P 곱을 수행한다. Float32 GAT 경로는 inner*4B를 복사하고,
`0x6c0ce13`에서 다음 contraction group 주소를 inner*4B만큼 증가시킨다.
`0x6c0cf25`는 group0 다음 group1..G−1의 같은 scalar 위치에 addss를 쓴다.
GAT data width8B는2개 F32 scalar이며 MAC8의 bank extent는 별도 shape 축이다.
shape class와 alignment가 원형 software의 scalar extent를 함께 정한다.

## 원형 byte와 producer 재현

```sh
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=42385 count=192 status=none | xxd -g1
objdump -d --start-address=0x3affe80 --stop-address=0x3b001dd /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x78ee1e0 --stop-address=0x78ee263 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x78ee3b0 --stop-address=0x78ee476 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x3afd5e4 --stop-address=0x3afd638 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x7e9f340 --stop-address=0x7e9f58f /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x7ffad5b --stop-address=0x7ffae36 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x7fd3150 --stop-address=0x7fd32a4 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
cat contrib/polytime-fxb-compiler/src/native_matmul/device.rs
```

ELF .text의 file offset은 VA−0x1000이다. rodata VA는 file offset과 같다.
RELA file offset0x9818, 크기0x50fa00, 각24B `<QQq>`의 addend가 위 함수 VA를 잇는다.
이 문서의 결과는 직접 field·정적 식·byte 배치 해석으로 기록한다.
