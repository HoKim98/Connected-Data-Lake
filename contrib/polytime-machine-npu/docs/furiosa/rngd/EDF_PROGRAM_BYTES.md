# EDF 프로그램 크기와 호출 비용

`--fxb` 경로의 PE runtime은 step 하나를 PE 요청 하나로 받아 EDF 호출 49개(first, attention·mid ×23, attention, last)를 차례로 실행하고, 호출마다 EDF 프로그램 전체를 적재한다. 적재 비용은 프로그램 1 KiB당 약 0.175 µs다(text 256 KiB가 decode step 2.19 ms). 1 MiB를 넘는 mid 프로그램은 첫 요청에서 멈춘다.

| text를 줄이는 lowering | 위치 |
|---|---|
| 모든 행렬 leaf가 body 하나를 공유한다: record text가 인자를 X10..X17, 출력 형식을 X9에 싣고 `B` | `native_matmul.rs::shared_entry` |
| `subdivided_widths: false`는 port·`inner_widths` 폭만, `port_widths: false`는 `inner_widths`만 싣고, T ≤ 128 bucket은 stationary·K-group 형식만 싣는다 | `descriptor.rs`, `MatmulPlan.max_rows` |
| `one_row_k_groups: false`: 한 row 본문은 streamed 폭의 K-group text를 빼고, streamed 형식 밖의 호출은 core가 맡는다 | `MatmulPlan::one_row_groups` |
| K-group weight descriptor routine 하나를 두 buffer가 `bl`로 공유한다 | `cross_slice.rs::weight_routine` |
| 64 row 이하 bucket의 stationary 본문은 64 row 초과 전송을 뺀다 | `stationary::emit`의 `high` |
| 명령 4개 이상의 TUC batch는 text의 표 하나를 두 loop가 cell·ring에 옮긴다 | `isa.rs::publish_tuc_table` |
| 원소별 stream leaf는 EDF마다 engine 하나와 copy routine(3048 B) 하나를 공유한다 | `native_stream::emit_shared` |
| T < 4 `transform_rows`는 core 본문만 싣는다 | `native_core::PairRowLeaves` |
| `bucket_entries`가 T=1을 `first/mid/last_tokenwise_row`에, decode attention B=1을 `cached_attention_row`에, 여러 row bucket을 `*_tokenwise_rows`에 묶는다 | `serving.rs`, `kernelwise_stages` |
| prefill attention entry `sequence_attention`은 attention leaf만 부른다 | `serving.rs` |

EDF text(KB): first T=64 163.5, mid T=64 266.9, last T=64 202.7, mid T=1 117.0, last T=1 85.4, decode attention 23.5, prefill attention 138.2. Weight 흐름 형식([STREAMED_MATMUL.md](STREAMED_MATMUL.md))은 공유 행렬 본문에 14.3 KB를 더한다.

decode attention role의 `dense_attention`은 text 138.9 KB로 launch당 적재 약 19 µs를 더하고, 이 값은 A=96 호출의 tensor unit 이득 약 12 µs보다 크다. serving `opt-level` `s`·`z`의 text 감소는 1–4 %다(text 대부분이 device 본문).

## 같은 경로의 lowering

- table row 이동: `gather_table_rows`·`scatter_table_rows`는 `native_rows.rs`의 묶음 DMA(slot run 하나에 transfer 하나).
- `fill_rows`(source stride 0)·`copy_rows`는 엔진 4개가 row run을 나눠 옮긴다. `replicate_rows`, bias row 복제, Q·K·V 합본 열 분리가 이 leaf를 쓴다.
- `project_row`: 붙은 weight(로더 배치 V·K·Q·down·up·gate·post_ln·O)를 행렬 하나로 곱하고 bias·RoPE를 SCM window에서 한다. `post_attention_row`: O·down 출력, 잔차 합, RMSNorm row가 SCM window에 머문다.
- RoPE `transform_rows`는 4 pair chunk 계수를 한 번 펼쳐 head 둘씩 쓴다(`emit_pairwise_rows`).
- layout `profile: "stages"`: stage tick, launch tick(pair 30), tensor 인자 주소(pair 16..29).
