# GPT-OSS 장치 leaf 결선

`contrib/polytime-fxb-compiler/src`의 네 `LeafLowering`이 GPT-OSS stage closure의 source record를 장치 본문으로 대체한다. 결선 지점은 `descriptor.rs::source_leaf_lowerings()` 목록이고 lowering마다 `Box::new(...)` 한 줄이다. 선택 근거는 interpreter 실행 사례와 호출 구조다.

| lowering | 대체 record | 선택 | stage 키 |
|---|---|---|---|
| `native_moe::MixtureLeaves` | `mixture(words, out, ws, &Mixture)` | reader 실행으로 field offset, `mxfp4_project` callee | `moe` {hidden, intermediate, query_width, experts, active, tokens, pes} |
| `native_sink_attention::SinkAttentionLeaves` | `attend(words)` | full·sliding 사례 | `attention` {max_columns} |
| `native_gpt_rows::GptRowLeaves` | matmul_bf16, bias_rows, add_bf16, rms_norm_rows, transform_pairs, scatter_rows, greedy_sample | leaf별 사례 | `rows` {columns} |
| `native_mxfp4::Mxfp4Leaves` | mxfp4_project, mxfp4_table | 사례 | `mxfp4` {columns, chunk_rows, pes} |

`matmul_f32`는 `native_matmul::find_leaves`가 맡는다. `MixtureLeaves`가 mixture 전체(O projection, residual, RMSNorm, router, top-k, expert dispatch, combine)를 맡고, `Mxfp4Leaves`는 mixture 바깥의 `mxfp4_project` 호출을 맡는다. 본문 상태값은 0 완료, 1 compile 형상 밖, 37 TUC 정지다.

| 본문 (GPT 기본값) | workspace B | native stack B |
|---|---:|---:|
| mixture, block 128 token | 29,196,544 | 212,688 |
| attend, M 131072 | 4,194,304 | 59,712 |
| matmul_bf16, K 2880 | 760,576 | 104,976 |
| row 본문 | 0 | 50,752 |
| mxfp4_project, K 2880 | 18,871,296 | 105,360 |

Expert dispatch: block의 token을 expert별 목록으로 모으고, expert마다 up·gate·down plane을 `emit_dequantize`로 한 번 W'에 풀어 matrix 본문 하나로 그 expert의 모든 row를 곱한다. (token, rank) row는 `bf16(bf16(d + b)·w)`로 stash에 두고 rank 순서로 0.0부터 더한다.

공식 Main 설정(legacy `mid_tokenwise_moe_tw4` PE image TUC 기록): dequant Main fetch mode `0x900042000002`, `+0x0c` `0x00060080`(E4M3→FP32), EXEC `0x2b`, EXEC당 code flit 3072; scale Main `+0x0c` `0x00040080`(Int8→Int32), Logic AND `0xff`·Lshift 23, EXEC `0x20b`; pair table 명령 opcode 11 operand `0x0024000008006000`·`0x0408000802009000`. 공식 router는 vector Main 둘(`topk_by_score_naive_filtered_by_rank`)로 top-k를 고르고, 이 본문은 같은 `total_cmp` 순서를 core에서 고른다.

수치: matrix 합은 장치 FP32 순서, 지수는 `native_core::exp8`(binary64 기준 1 ulp), 나머지 반올림 지점은 source와 같다. PE 에뮬레이터 대조 결과는 `benchmarks/stat.csv`의 gpt-prep 행과 `benchmarks/gpt-device-leaves-*`에 있다.

하드웨어 단계: DPE·vector Main의 실제 동작(에뮬레이터는 Main 의미를 모델로 계산한다), stage SCM stack 창 안의 mixture 212 KB, 128 B K/V fragment DMA, 그리고 `Mxfp4::decode_block`의 DataAddress에 linked placement가 비어 interpreter가 mixture 사례를 거부하는 frontend 출력이다(선택은 구조 근거를 쓴다).
