# 가중치 상주 행렬 곱의 하드웨어 계측

대상 본문은 [STATIONARY_MATMUL.md](STATIONARY_MATMUL.md)의 `native_matmul/stationary.rs`다. 계측 환경은 고정 VM의 `npu:0:0-3`, tick은 25 MHz CNTVCT다. 단일 본문 값은 float64 CPU 값과 같다.

## 용량과 전송 성질

- wide FP32 TRF 배치의 상한은 K=1024(64 flit, 32 KiB)다. K=1280(80 flit)과 32 KiB를 넘는 TRF 배치(entry 4, long)는 틀린 logits를 낸다.
- Frame word offset 384..415에 PE별 channel 수 네 개가 놓인다.
- 출력 port의 HBM 내용은 실행 사이에 유지된다. furiosa-llm은 Y row 기록 범위 밖 logits를 다른 실행이 남긴 값으로 읽는다.
- N=896 FP32 row(PE당 896 B) panel 출력: 128 B fragment 4.6 µs, 64 B 이하 fragment 36.5 µs(조각당 약 22 ns).
- PE tensor DMA는 게시 순서로 완료된다. weight 단일 전송 panel당 8.9 µs, tag 0/1 절반 둘 9.9 µs, gather 단독 1.2 µs, panel p+1 weight와 같은 queue의 gather 2.4 µs. Weight 선행 전송의 weight 단계는 5.9 µs다.
- Row copy: QK M=686·N=256·K=64 27.8 µs, PV M=686·N=64·K=256 46.4 µs, N=896·K=896 M=200 116.2 µs, M=700 337.8 µs.
- DPE는 입력 flit 하나에 약 3 ns다: Main fetch limits `[2, K/16, 1, rows]`의 첫 축 stride 0으로 entry 둘이 같은 flit을 따로 읽는다(row당 2·K/16 flit). 여러 row DPE 시간은 panel 수 × row 수 × K/8 × 3 ns다.
- PE당 입력 복제는 row × 2K × (가장 넓은 panel의 slice 수)다(74 row: Q·K·V 2.4 MB, O 1.9 MB, gate·up 5.3 MB, DMA 102 GB/s).

## Panel 몫 (K=896, 단일 본문, µs)

| 형상              | 64 slice panel + 나머지 | 8 slice 단위 같은 몫 | K group |
| ----------------- | ----------------------- | -------------------- | ------- |
| gate 49×4864 FP32 | 106.8                   | 84.8                 | 112.9   |
| up 49×4864 BF16   | 114                     | 92.1                 | 113.4   |
| up 1×4864 BF16    | 40.0                    | 36.2                 |         |
| LM head 1×151936  | 794.7                   | 794.7                |         |

8 slice 배수 밖의 몫을 가진 panel(608 channel)은 출력 row를 128 B·32 B fragment로 나누어 LM head 49 row가 4955 µs다. K group은 입력 복제가 1/8이고 weight가 row마다 256 B run으로 흩어져 K=896에서 느리다.

## 74 row prefill 형상 (단일 본문, µs)

| 곱                                 | stationary            | K group       |
| ---------------------------------- | --------------------- | ------------- |
| Q·K·V 74×1152×896 FP32             | 47.1                  | 68.8          |
| O 74×896×896 BF16                  | 41.3                  | 57.2          |
| gate / up 74×4864×896              | 113.6 / 114.0         | 127.6 / 123.6 |
| down 구간 74×896×1024 BF16         | 44.9                  | 29.6          |
| 마지막 stage down 74×896×4864 BF16 |                       | 166.8         |
| LM head 74×151936×896 BF16         | 1591.4 (한 row 735.6) |               |

LM head panel 38개의 phase는 weight 대기 10.2, TRF 4.8, DPE 24.5, gather 0.5, Y 0.6 µs다. Mid stage 49 row panel은 weight DMA 9.2, TRF 5.2, DPE 7.5, gather 3.2, Y 4.6 µs, input block 평균 19.3 µs, down split-K fold 318 µs(row당 6.5 µs)다.
