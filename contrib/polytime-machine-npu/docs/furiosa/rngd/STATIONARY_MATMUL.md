# 가중치 상주 BF16 contraction

`contrib/polytime-fxb-compiler/src/native_matmul/stationary.rs`는 K≤1024 행렬 leaf(Q·K·V·O·gate·up·LM head, prefill attention QK·PV)를 맡는다. slice TRF는 channel 행 32 KiB(16 channel × 64 flit)를 품고, 입력 row가 flit으로 흐른다. 하드웨어 계측은 [STATIONARY_TIMING.md](STATIONARY_TIMING.md)에 있다.

| 형상 | 조건 | slice당 channel | layout `stationary_forms` bit |
|---|---|---|---|
| wide FP32 | K≤1024, K%16=0 | 16 (MAC row 8 × entry 2) | 0 (기본 켬) |
| wide BF16 | 같은 K, Commit conversion 1 | 16 | 1 (기본 켬) |
| long | K>1024, K%64=0 | 4 (MAC row 4 × part 4) | 2 (기본 끔) |
| K group | K>1024, K%128=0, 여러 row bucket의 K%1024=0 폭 | 8E(E 2..8), slice 8·16개가 K chunk를 나눔([CROSS_SLICE_MATMUL.md](CROSS_SLICE_MATMUL.md)) | 3 (기본 켬) |
| split-K FP32 | bit 3과 함께 | 16, part마다 wide FP32와 core fold | 4 (기본 끔) |

| 단계 | 배치 |
|---|---|
| TRF | Sub fetch [4 word, K/16, entry, mac], stride [8, 32, mac·2K, 2K] |
| DPE | fetch·iteration [2, K/16, 1, rows]; `acc_info=0x10010000\|K/16`; route 9 |
| panel | PE의 slice 몫 ⌈N/(pes·16)⌉을 64 slice 이하 panel 수로 나누고, panel마다 ⌈s/panel 수⌉를 8 slice 단위로 올린 몫을 맡긴다. N이 16의 배수이면 받는다: PE q는 panel의 min(n, 나머지 − q·n) channel을 맡고, channel 0인 PE는 빈 slot이다 |
| runtime K | 컴파일되지 않은 K(16의 배수, ≤1024)는 K=1024 template block을 SCM(region `0x8000`)에 복사해 K 필드(Main flit·row stride·acc limit, TRF flit·stride·row 수, scalar)를 고친 block으로 돈다: 출력 byte가 그 K를 컴파일한 본문과 같다 |
| 입력 | row block(≤128 row)을 가장 큰 panel의 slice들에 복제. block batch는 입력을 게시만 하고 첫 panel의 TRF load가 입력 전송과 겹친다. 16 row 이상 block은 입력을 row part 4개(tag 16..19)로 싣고 첫 panel DPE가 part마다 SETSFR(fetch·commit base)와 EXEC으로 따라간다 |
| 출력 | slice packet을 row t의 slice t%64에 모으고, PE의 row run 전체(8 KiB 이하, 32 B 단위)를 fragment 하나로 Y에 쓴다(`run_fragment`) |
| 출력 대기 | gather(tag 3)·rows>64(tag 6)·Y(tag 5)를 이 순서로 게시하고 기다림은 다음 panel DPE 앞(tag 5)과 호출 끝에 둔다. panel descriptor block 셋이 돌아가며 쓰인다 |
| weight | panel이 SRAM buffer `0x0`·`0x8000`을 번갈아 쓴다. 호출은 진입 직후 첫 panel weight를 tag 1로 게시하고, panel batch는 TRF 앞에서 다음 panel 또는 split-K part의 첫 panel weight를 게시한다 |
| image | panel batch는 TRF image 네 조각(context 1)과 DPE Main(context 0)을 weight WAIT 앞에서 LOADSFR한다: 앞 panel의 pass는 batch 첫 명령 전에 끝났고 두 image의 SFR 범위가 다르다. parted block의 첫 panel은 DPE step에서 part Main을 싣는다 |
| SCM Y | lead SCM의 Y는 DMA 앞에서 line을 clean·invalidate하고 뒤에서 invalidate한다 |
| row copy | 모든 channel이 slice S≤32개를 채우면 PE마다 panel 전체를 들고 PE끼리 row를 나눈다: 사본 g=p·C+c가 row g·Q..g·Q+Q를 맡아 Y row run 하나로 쓴다. 이 pass는 같은 row 수의 사본만 돌고 나머지 row는 다음 pass(사본당 1 row, lead부터)로 넘긴다: lead slot이 빈 transfer의 WAIT는 다른 PE의 row 도착 전에 끝나 짧은 마지막 사본(PE 3)의 row가 launch마다 달랐다(QK 1190×256×64, `benchmarks/rngd-matmul-repeat-20261003T065749` → `-074058`). PE 몫 channel이 S≤32개를 채우면 PE끼리 channel을 나눈다(`native_matmul/row_copies.rs`) |

## Split-K

Part 수는 `ceil(K/1024)`, part 폭은 128 column 단위로 고르게 나눈다(down 4864 → 1024·1024·1024·896·896). Row block마다 part c가 matmul workspace의 `[row, part, N]` FP32 block에 쓴다(frame `Y_PITCH = parts·N·4`). lead core가 row마다 part 순서로 더해 Y row를 만들고, tensor DMA가 row block b+1의 적재와 row t−1의 저장을 row t의 core 덧셈과 겹친다.

## 단일 본문 (`benchmarks/rngd-matmul-bodies-20261003T021853`, 고정 VM)

| 호출 | run fragment·다음 panel 대기·row part | panel 안 대기·256 B 이하 fragment |
|---|---|---|
| 한 row QKV 1152×896 FP32 / O 896×896 BF16 | 14.9 / 14.7 µs | 16.9 / 15.5 µs |
| 한 row gate·up 4864×896 | 32.6 µs | 36.8 µs |
| 한 row LM head 151936×896 BF16 | 740 µs (368 GB/s) | 795 µs |
| 64 row QKV / O / gate / up | 40.8 / 36.1 / 95.2 / 95.4 µs | 55.5 / 56 / 100.6 / 114 µs |
| 64 row down 구간 896×1024 BF16, K group | 26.5 µs (stationary 39.0) | 42.3 µs (61) |
| QK 896×128×64 FP32, PV 896×64×256(runtime K) | 22.0, 26.0 µs | |

image를 weight WAIT 앞에 둔 본문(`benchmarks/rngd-matmul-forms-20261003T090428`): 한 row QKV 14.7, O 14.5, gate·up 32.1 µs, 49 row QKV 34.2, O 30.7, gate 79.6, up 80.4 µs. panel phase(serve profile)는 TRF 5.15 → 4.76, DPE 2.62 → 2.52 µs다. 첫 panel weight를 slice channel row 0..8과 8..16 두 transfer(tag 1·2)로 싣고 TRF entry 0을 앞 절반에서, entry 1을 SETSFR(Sub base·limits·flit·word 수·writer row base)로 뒤 절반에서 싣는 구성은 출력이 맞고 한 row QKV 16.9, gate 33.8 µs로 느려 거두었다(`benchmarks/rngd-matmul-split-20261003T094017`): EXEC마다 고정 비용이 붙는다. K ≤ 1024 폭의 K-group 형식(forms 235)은 49 row gate 113.3 µs로 stationary보다 느리고 합의 순서가 달라 출력 byte가 다르다.

```sh
rg -n 'fn panel_channels|fn pe_counts|fn runtime_block|fn run_fragment|PARTS|FINAL_TAG' contrib/polytime-fxb-compiler/src/native_matmul/stationary.rs
```
