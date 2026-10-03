# EDF 프로그램 크기와 호출 비용

`--fxb` 경로의 PE runtime은 step 하나를 PE 요청 하나로 받아 EDF 호출 49개(first, attention·mid ×23, attention, last)를 차례로 실행하고, 호출마다 EDF 프로그램 전체를 적재한다. 모든 EDF text에 256 KiB를 더한 build는 decode step이 2.19 ms 늘었다: 프로그램 1 KiB당 약 0.175 µs다. mid 프로그램이 1 MiB를 넘는 build는 첫 요청에서 멈춘다.

| 프로그램 바이트를 줄이는 lowering | 위치 |
|---|---|
| 모든 행렬 leaf(FP32·BF16, stride 유무)가 body 하나를 공유한다: record text가 인자 slot을 X10..X17에, 출력 형식을 `X9`에 싣고 body로 `B` | `native_matmul.rs::shared_entry`, `Aarch64SharedBody` |
| layout `subdivided_widths: false`는 port·`inner_widths` 폭만, role `port_widths: false`는 `inner_widths`만 싣고, T ≤ 128 bucket은 stationary·K-group 형식만 싣는다 | `descriptor.rs`, `MatmulPlan.max_rows` |
| prefill·decode attention role은 `sequence_attention`·`cached_attention` entry에 묶인다 | `serving.rs`, layout `entry` |
| T=1 bucket은 `bucket_entries`로 `first/mid/last_tokenwise_row`에 묶여, 여러 row용 helper(trailing row 비교, row group staging)가 closure에서 빠진다 | `descriptor.rs::kernelwise_stages`, `serving.rs` |
| stream 본문의 core 경로는 chunk pipeline 없이 PE-local 배열과 unit 나머지만 맡는다 | `native_core::emit_elementwise_local` |
| K-group weight descriptor는 두 buffer가 routine 하나를 `bl`로 공유하고, 입력 descriptor는 block마다 한 번 쓴다 | `native_matmul/cross_slice.rs::weight_routine` |
| 명령 4개 이상의 TUC batch는 operand cell 값과 명령 word를 text의 표 하나에 두고 두 loop가 cell·ring에 옮긴다 | `isa.rs::publish_tuc_table` |
| 64 row 이하 bucket의 stationary 본문은 64 row 넘는 final 전송과 그 batch variant를 뺀다 | `stationary::emit`의 `high` |
| layout `one_row_k_groups: false`: 한 row 본문은 streamed 폭의 K-group 대체 text를 빼고 streamed 형식이 거절한 호출은 core가 맡는다(mid T=1 180.9 → 150.2 KB, last T=1 131.1 → 100.7 KB, decode step 8.83 → 8.71 ms) | `MatmulPlan::one_row_groups` |
| 원소별 stream leaf는 EDF마다 engine 하나를 공유하고 그 core 본문들이 copy routine(3048 B) 하나를 쓴다(mid T=1 150.2 → 117.0 KB, last T=1 100.7 → 85.4 KB) | `native_stream::emit_shared`, `native_core::emit_elementwise_local_into` |
| T < 4 bucket의 `transform_rows`는 core 본문만 싣는다 | `native_core::PairRowLeaves` |
| prefill attention entry `sequence_attention`은 attention leaf만 부른다: model의 dense 경로와 그 행렬 본문·softmax가 closure에서 빠진다(260.0 → 138.2 KB) | `serving.rs::sequence_attention` |
| decode attention bucket B=1은 `bucket_entries`로 `cached_attention_row`에, 여러 row tokenwise bucket은 role `entry`로 `first/mid/last_tokenwise_rows`에 묶인다: trailing row helper와 한 row 경로가 closure에서 빠진다(decode attention 31.9 → 23.5 KB, mid T=64 283.3 → 266.9 KB, first T=64 174.3 → 163.5 KB, last T=64 208.4 → 202.7 KB; decode attention A=64 65.8 → 62.2 µs, `benchmarks/rngd-qwen-stage-profile-20261003T115208`) | `serving.rs`, `serving/src/lib.rs` case 15..18 |

text: mid T=1 182.1 → 152.7 KB, mid T=128 332.6 → 221.8 KB, last T=128 240.0 → 154.8 KB. Weight 흐름 형식([STREAMED_MATMUL.md](STREAMED_MATMUL.md))은 공유 행렬 본문에 14.3 KB를 더한다.

decode attention role에 `dense_attention`을 두면 EDF text가 31.9 → 138.9 KB가 되어 launch당 적재가 약 19 µs 늘고, A=96 호출에서 tensor unit 경로가 얻는 약 12 µs를 넘는다. serving `opt-level` `s`·`z`는 EDF text를 1–4 % 줄인다: text의 대부분은 device 본문이다.

## 같은 경로의 다른 lowering

| 항목 | 내용 |
|---|---|
| table row 이동 | `gather_table_rows`·`scatter_table_rows`는 `native_rows.rs`의 묶음 DMA(slot run은 transfer 하나) |
| row 복제·이동 | `fill_rows`(row 하나를 source stride 0으로)·`copy_rows`(두 row stride 사이)는 엔진 4개가 row run을 나눠 옮긴다. `replicate_rows`·bias row 복제와 여러 row의 Q·K·V 합본 열 분리가 이 leaf를 쓴다 |
| 한 row의 Q·K·V | 붙은 weight(Q·K·V 또는 V·K·Q, 로더 배치 V·K·Q·down·up·gate·post_ln·O)는 행렬 하나로, 나머지는 셋으로 곱해 SCM window에 두고 bias 더하기·RoPE를 그 자리에서 한다(`project_row`) |
| 한 row의 post-attention | O·down 출력, 잔차 합, RMSNorm row가 SCM window에 머물고 행렬이 그 자리를 X·Y로 쓴다(`post_attention_row`) |
| RoPE | `transform_rows`는 4 pair chunk의 계수를 한 번 펼쳐 모든 head에 쓴다(head 둘씩, `native_core.rs::emit_pairwise_rows`) |
| stage profile | layout `profile: "stages"`: stage tick, launch tick(pair 30), tensor 인자 주소(pair 16..29) |
