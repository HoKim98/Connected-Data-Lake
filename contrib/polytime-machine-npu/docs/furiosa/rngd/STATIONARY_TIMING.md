# 가중치 상주 contraction의 하드웨어 계측

대상 본문은 [STATIONARY_MATMUL.md](STATIONARY_MATMUL.md)의 `native_matmul/stationary.rs`다. 계측 환경은 고정 VM의 `npu:0:0-3`, 시간 단위는 25 MHz CNTVCT tick이다.

## 용량과 fragment

- wide FP32 TRF 배치의 상한은 K=1024(64 flit, 32 KiB)다. K=1280(80 flit)과 32 KiB를 넘는 TRF 배치(entry 4, long)는 틀린 logits를 낸다.
- Frame word: PE별 channel 수 네 개는 offset 384..415에 놓인다.
- 출력 port의 HBM 내용은 실행 사이에 유지된다. furiosa-llm은 Y row 기록 범위 밖 logits를 다른 실행이 남긴 값으로 읽는다.
- N=896 FP32 row(PE당 896B)의 panel 출력은 128B fragment 4.6 µs, 64B 이하 fragment 36.5 µs(조각당 약 22 ns)다.

## 구성별 값

- Row copy(단일 본문, float64 CPU 값과 같음): QK M=686·N=256·K=64 27.8 µs, PV M=686·N=64·K=256 46.4 µs(serve profile의 stationary 69.7·107.4 µs), N=896·K=896 M=200 116.2(134.1), M=700 337.8(446.3) µs.
- PE의 tensor DMA는 게시 순서로 완료된다. weight 단일 전송은 panel당 8.9 µs, tag 0/1로 나눈 절반 둘은 9.9 µs다. gather 단독은 1.2 µs, panel p+1 weight와 같은 queue의 gather는 2.4 µs다.
- Weight 선행 전송 구성: weight 단계 5.9 µs(순차 구성 8.9 µs), decode mid T=1 339 µs(순차 구성 381 µs).

## Panel 몫과 K group(K=896)

단일 본문(`benchmarks/rngd-qwen-dma-bodies-20261002T051354`), µs:

| 형상 | 64 slice panel + 나머지 | 8 slice 단위 같은 몫 | K group(forms 235) |
|---|---|---|---|
| gate 49×4864×896 FP32 | 106.8 | 84.8 | 112.9 |
| up 49×4864×896 BF16 | ≈114 | 92.1 | 113.4 |
| up 1×4864×896 BF16 | 40.0 | 36.2 | |
| LM head 1×151936×896 | 794.7 | 794.7 | |

같은 몫을 8 slice 단위로 올리지 않은 panel(608 channel)은 출력 row가 128B·32B fragment로 나뉘어 LM head 49 row가 4955 µs다. K group은 입력 복제가 1/8이고 weight가 row마다 256B run으로 흩어져 K=896에서 느리다.

## Mid stage 계측 (49 row)

| 단계 | 값 |
|---|---|
| panel weight DMA / TRF / DPE / gather / Y 쓰기 | 9.2 / 5.2 / 7.5 / 3.2 / 4.6 µs |
| input block 평균 | 19.3 µs |
| down split-K fold | 318 µs (row당 6.5 µs) |

## 74 row prefill 형상 (`benchmarks/rngd-matmul-prefill-20261003T112030`)

단일 본문, launch 5회, float64 한계 안. µs:

| 곱 | stationary | K group(forms 235) |
|---|---|---|
| Q·K·V 74×1152×896 FP32 | 47.1 | 68.8 |
| O 74×896×896 BF16 | 41.3 | 57.2 |
| gate 74×4864×896 FP32 | 113.6 | 127.6 |
| up 74×4864×896 BF16 | 114.0 | 123.6 |
| down 구간 74×896×1024 BF16 | 44.9 | 29.6 |
| 마지막 stage down 74×896×4864 BF16 | | 166.8 |
| LM head 74×151936×896 BF16 (한 row 735.6) | 1591.4 | |

| 관찰 | 값 |
|---|---|
| LM head panel 38개의 phase | weight 대기 10.2, TRF 4.8, DPE 24.5, gather 0.5, Y 0.6 µs |
| DPE 속도 | 16 channel panel에서 row당 0.33 µs. Main fetch limits `[2, K/16, 1, rows]`의 첫 축 stride가 0이라 entry 둘이 같은 입력 flit을 따로 읽고(row당 2·K/16 flit), 측정값은 flit 하나에 약 3 ns다. 여러 row 곱의 DPE 시간은 panel 수 × row 수 × K/8 × 약 3 ns다 |
| 입력 복제 | PE당 row × 2K × (가장 넓은 panel의 slice 수): 74 row에 Q·K·V 18 slice 2.4 MB, O 14 slice 1.9 MB, gate·up 40 slice 5.3 MB(102 GB/s DMA) |
| Q·K·V phase | setup 2.4, 입력 descriptor 6.1, weight·image 5.2, TRF 4.9, DPE(입력 도착 포함) 20.1 µs |
| K group | 입력은 slice당 K 조각만 받고, DPE·route가 74 row에 panel당 15–18 µs, gather가 panel당 7.6–8.6 µs다 |

stage 단위 serve profile 구성은 [OWN_EDF_SERVE.md](OWN_EDF_SERVE.md)에 있다.
