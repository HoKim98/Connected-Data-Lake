# 가중치 상주 BF16 행렬 곱

`contrib/polytime-machine-npu/src/compiler/native_matmul/stationary.rs`는 K≤1024 행렬 leaf(Q·K·V·O·gate·up·LM head, prefill attention QK·PV)와 아래 K>1024 형식을 맡는다. slice TRF는 channel 행 32 KiB(16 channel × 64 flit)를 품고, 입력 row가 flit으로 흐른다. panel 명령 배치와 row copy는 [STATIONARY_PANEL.md](STATIONARY_PANEL.md), 하드웨어 계측은 [STATIONARY_TIMING.md](STATIONARY_TIMING.md)에 있다.

| 형상         | 조건                                                                      | slice당 channel                                                                           | `stationary_forms` bit         |
| ------------ | ------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- | ------------------------------ |
| wide FP32    | K≤1024, K%16=0                                                            | 16 (MAC row 8 × entry 2)                                                                  | 0 (기본 켬)                    |
| wide BF16    | 같은 K, Commit 변환 1                                                     | 16                                                                                        | 1 (기본 켬)                    |
| long         | K>1024, K%64=0                                                            | 4 (MAC row 4 × part 4)                                                                    | 2 (기본 끔)                    |
| K group      | K>1024, K%128=0, 여러 row bucket의 K%1024=0 폭                            | 8E(E 2..8), slice 8·16개가 K chunk를 나눔([CROSS_SLICE_MATMUL.md](CROSS_SLICE_MATMUL.md)) | 3 (기본 켬)                    |
| split-K FP32 | bit 3과 함께                                                              | 16, part마다 wide FP32와 core fold                                                        | 4 (기본 끔)                    |
| narrow       | 한 row bucket, K≤1024, channel이 PE마다 slice 64개 panel 하나에 드는 호출 | 8 (MAC row 4 × entry 2)                                                                   | `MatmulPlan.narrow_mac_rows` 4 |

narrow slice는 slice당 TRF load를 절반으로 줄인다: 한 row Q·K·V(1152×896 FP32)와 O(896×896 BF16)가 13.9 µs에서 12.0 µs가 되고 출력 byte는 wide 형식과 같다. MAC row 2는 틀린 합을 낸다(`benchmarks/rngd-matmul-narrow-*`).

wide 형식의 입력 group G는 K/16 flit이 2G의 배수이고 chunk 2K/G가 128 B 이상인 가장 큰 G(≤8)다(`input_group`, K=896·768에서 G=8). slice `G·q+i`는 block의 모든 row에서 byte `[i·2K/G, (i+1)·2K/G)`를 chunk fragment 하나로 받고, Main의 fetch는 그 chunk를 읽으며 Dim0 network(`01 08 00 log₂G 02`, packet당 word `4·K/(16G)`)가 group의 chunk를 member 순서로 모아 모든 slice의 DPE stream이 row를 K 순서로 흐른다([SFR_FIELDS.md](SFR_FIELDS.md)). 입력 DMA는 group마다 row 한 벌이고 합 순서와 출력 byte는 G=1과 같다. 112 row gate·up은 G=4로 93.9·94.2 µs, G=1로 147.8·148.3 µs다(`benchmarks/rngd-matmul-prefill-*`). serve stage profile의 112 row mid stage 행렬 본문 합(Q·K·V·gate FP32 / O·up BF16 / down 구간 다섯)은 G=8로 123.8 / 128.3 / 187.3 µs, G=4로 133.7 / 138.7 / 189.8 µs다(`benchmarks/rngd-qwen-stage-profile-*`).

## Split-K

Part 수는 `ceil(K/1024)`이고 part 폭은 128 column 단위로 고르게 나눈다(down K 4864: 1024·1024·1024·896·896). Row block마다 part c가 matmul workspace의 `[row, part, N]` FP32 block에 쓴다(frame `Y_PITCH = parts·N·4`). lead core가 row마다 part 순서로 더해 Y row를 만들고, tensor DMA가 row block b+1의 적재와 row t−1의 저장을 row t의 core 덧셈과 겹친다.

## 본문 시간 (고정 VM, `benchmarks/rngd-matmul-forms-*`·`benchmarks/rngd-matmul-bodies-*`)

| 호출                                          | µs                        |
| --------------------------------------------- | ------------------------- |
| 한 row QKV 1152×896 FP32 / O 896×896 BF16     | 14.7 / 14.5               |
| 한 row gate·up 4864×896                       | 32.1                      |
| 한 row LM head 151936×896 BF16                | 740 (368 GB/s)            |
| 49 row QKV / O / gate / up                    | 34.2 / 30.7 / 79.6 / 80.4 |
| 64 row down 구간 896×1024 BF16                | K group 26.5, wide 39.0   |
| QK 896×128×64 FP32 / PV 896×64×256(runtime K) | 22.0 / 26.0               |
| serve profile panel phase TRF / DPE           | 4.76 / 2.52               |

K≤1024 폭에서 wide 형식은 K group 형식보다 빠르고(49 row gate 79.6 µs 대 113.3 µs), 두 형식은 합 순서가 달라 출력 byte가 다르다. EXEC마다 고정 비용이 붙으므로 TRF entry 0·1은 Sub fetch 하나로 함께 싣는다.

```sh
rg -n 'fn panel_channels|fn pe_counts|fn runtime_block|fn run_fragment|PARTS|FINAL_TAG' contrib/polytime-machine-npu/src/compiler/native_matmul/stationary.rs
```
