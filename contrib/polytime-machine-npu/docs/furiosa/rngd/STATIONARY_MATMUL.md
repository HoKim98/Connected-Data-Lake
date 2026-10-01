# 가중치 상주 BF16 contraction

`contrib/polytime-fxb-compiler/src/native_matmul/stationary.rs`는 K≤1024 행렬 leaf(Q·K·V·O·gate·up·LM head, prefill attention QK·PV)를 맡는다. slice TRF는 channel 행 32 KiB(16 channel × 64 flit)를 품고, 입력 row가 flit으로 흐른다.

| 형상 | 조건 | slice당 channel | layout `stationary_forms` bit |
|---|---|---|---|
| wide FP32 | K≤1024, K%16=0 | 16 (MAC row 8 × entry 2) | 0 (기본 켬) |
| wide BF16 | 같은 K, Commit conversion 1 | 16 | 1 (기본 켬) |
| long | K%64=0 | 4 (MAC row 4 × part 4) | 2 (기본 끔) |
| split-K FP32 | K>1024, K%128=0 | 16, part마다 wide FP32 | 3 (기본 켬) |
| cross-slice FP32 | bit 3과 함께 | 16, slice 8개가 K chunk를 나눔([CROSS_SLICE_MATMUL.md](CROSS_SLICE_MATMUL.md)) | 4 (기본 끔) |

| 단계 | 배치 |
|---|---|
| TRF | Sub fetch [4 word, K/16, entry, mac], stride [8, 32, mac·2K, 2K] |
| DPE | fetch·iteration [2, K/16, 1, rows]; `acc_info=0x10010000\|K/16`; route 9 |
| 입력 | row block(≤128 row)을 channel을 가진 slice(`N/(pes·16)`, 최대 64)에 256B fragment로 복제 |
| 출력 | slice packet을 row t의 slice t%64에 모으고, row·pitch·주소를 나누는 가장 넓은 fragment(256/128/64/32B)로 Y에 쓴다 |
| weight | panel이 SRAM buffer `0x0`·`0x8000`을 번갈아 쓴다(TRF image 둘). panel batch는 DMA tag 1로 자기 weight를 기다리고, TRF 전에 다음 panel 또는 다음 split-K part(`PART_NEXT_W`/`PART_NEXT_BLOCK`)의 첫 panel weight를 시작한다 |
| 입력 전송 | row block 입력 DMA를 게시한 core는 곧바로 첫 panel을 준비하고, panel batch마다 DPE 앞의 tag 0 WAIT가 완료를 묶는다 |

## Split-K

Part 수는 `ceil(K/1024)`, part 폭은 128 column 단위로 고르게 나눈다(down 4864 → 1024·1024·1024·896·896). Row block마다 part c가 matmul workspace의 `[row, part, N]` FP32 block에 쓴다(frame `Y_PITCH = parts·N·4`). lead core가 row마다 part 순서로 더해 Y row를 만들고, tensor DMA가 다음 row block의 적재와 이전 row의 저장을 core 덧셈과 겹친다.

## 하드웨어 기록

- wide FP32는 K=1024(64 flit)까지 logprob이 정상이고 K=1280(80 flit) 이상에서 틀린 logits를 낸다. 32 KiB를 넘는 TRF 배치(entry 4, long)도 같은 결과다.
- Frame word: PE별 channel 수 네 개는 offset 384..415에 놓인다.
- Y row 기록이 빠진 실행에서 furiosa-llm은 다른 실행이 HBM에 남긴 logits를 읽는다.
- 64B 이하 fragment는 조각당 약 22 ns다. N=896 FP32 row(PE당 896B)는 128B fragment로 panel 출력 36.5 → 4.6 µs.
- Tensor DMA는 PE마다 순서대로 끝난다: tag 0/1로 나눈 weight 절반 둘은 panel당 8.9 → 9.9 µs이고, 다음 panel weight 뒤의 gather는 1.2 → 2.4 µs다. Weight 선행 전송으로 weight 단계는 8.9 → 5.9 µs, decode mid T=1은 381 → 339 µs다.

## Mid stage 계측 (49 row, 25 MHz CNTVCT)

| 단계 | 값 |
|---|---|
| panel weight DMA / TRF / DPE / gather / Y 쓰기 | 9.2 / 5.2 / 7.5 / 3.2 / 4.6 µs |
| input block 평균 | 19.3 µs |
| down split-K fold | 318 µs (row당 6.5 µs) |
