# GPT-OSS 장치 leaf 결선

`contrib/polytime-fxb-compiler/src`의 네 `LeafLowering`(`descriptor.rs::source_leaf_lowerings()`)이 role key가 stage key가 된 stage([GPT_CHIP_PLACEMENT](GPT_CHIP_PLACEMENT.md))에서 source record를 장치 본문으로 대체한다.

| lowering | 대체 record | 선택 | stage 키 |
|---|---|---|---|
| `native_moe::MixtureLeaves` | `mixture(words, out, ws, &Mixture)` | reader 실행으로 field offset, `mxfp4_project` callee | `moe` {hidden, intermediate, query_width, experts, active, tokens, pes} |
| `native_sink_attention::SinkAttentionLeaves` | `attend(words)` | full·sliding 사례 | `attention` {max_columns} |
| `native_gpt_rows::GptRowLeaves` | matmul_bf16, bias_rows, add_bf16, rms_norm_rows, transform_pairs, scatter_rows, greedy_sample | leaf별 사례 | `rows` {columns} |
| `native_mxfp4::Mxfp4Leaves` | mxfp4_project, mxfp4_table | 사례 | `mxfp4` {columns, chunk_rows, pes} |

`matmul_f32`는 `native_matmul::find_leaves`, mixture 전체(O projection부터 combine까지)는 `MixtureLeaves`, 그 밖의 `mxfp4_project`는 `Mxfp4Leaves`가 맡는다. 상태값은 0 완료, 1 compile 형상 밖, 37 TUC 정지다.

| 본문 (GPT 기본값) | workspace B | native stack B |
|---|---:|---:|
| mixture, block 128 token | 29,196,544 | 212,688 |
| attend, M 131072 | 4,194,304 | 59,712 |
| matmul_bf16, K 2880 | 760,576 | 104,976 |
| row 본문 | 0 | 50,752 |
| mxfp4_project, K 2880 | 18,871,296 | 105,360 |

Expert dispatch: block의 token을 expert별 목록으로 모으고, expert마다 up·gate·down plane을 `emit_dequantize`로 한 번 W'에 풀어 matrix 본문 하나로 그 expert의 모든 row를 곱한다. (token, rank) row는 `bf16(bf16(d + b)·w)`로 stash에 두고 rank 순서로 0.0부터 더한다. `emit_dequantize`는 lead PE Advanced SIMD 형식이다: copy routine이 row 8개의 code·지수를 frame에 싣고, block마다 16 code BF16 표의 0 아닌 항목 지수에 `e−127`을 더하고, 16 B code의 nibble 32개(low 먼저)를 그 표의 low·high byte TBL로 바꾼다(정규 범위에서 정확). 장치 값은 source와 bit 단위로 같다(row당 약 5.5 µs). `emit_dequantize_vector`(vector Main 형식)는 장치에서 scale 곱 RF 피연산자로 0을 읽어 ±0을 낸다.

공식 Main 설정(RC5 묶음 `mid_tokenwise_moe_tw4` PE image): dequant Main fetch mode `0x900042000002`, `+0x0c` `0x00060080`(E4M3→FP32), Logic AND `0x7fffffff`, FXP route `0x00030105`(RF reader0 FxpAdd, indexer `[4,576]` stride `[0,4]`), Clip `0x1432`; scale Main `+0x0c` `0x00040080`(Int8→Int32), FxpAdd `0x10000204`(`0x7f`), commit 32 B packet; pair table 명령 opcode 11 operand `0x0024000008006000`·`0x0408000802009000`. Router top-k는 `total_cmp` 순서를 core에서 고른다.

수치: matrix 합은 장치 FP32 순서, 지수는 `native_core::exp8`(binary64 기준 1 ulp), 나머지 반올림 지점은 source와 같다. PE 에뮬레이터 수치는 `benchmarks/gpt-device-leaves-*`에 있다.

Interpreter는 DataAddress·FunctionAddress 행을 `decode_linked` 주소로 실행하고, `MixtureLeaves`는 reader field offset, `mxfp4_project` callee, mixture 사례 결과로 record를 고른다.
