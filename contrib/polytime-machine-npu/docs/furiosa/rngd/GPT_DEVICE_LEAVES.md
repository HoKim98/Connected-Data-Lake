# GPT-OSS 장치 leaf 결선

`contrib/polytime-machine-npu/src/compiler`의 네 `LeafLowering`(`descriptor.rs::source_leaf_lowerings()`)이 role key가 stage key가 된 stage([GPT_CHIP_PLACEMENT](GPT_CHIP_PLACEMENT.md))에서 source record를 장치 본문으로 대체한다.

| lowering                                     | 대체 record                                                                                                         | 선택                                                 | stage 키                                                                |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- | ----------------------------------------------------------------------- |
| `native_moe::MixtureLeaves`                  | `mixture(words, out, ws, &Mixture)`                                                                                 | reader 실행으로 field offset, `mxfp4_project` callee | `moe` {hidden, intermediate, query_width, experts, active, tokens, pes} |
| `native_sink_attention::SinkAttentionLeaves` | `attend(words)`: 여러 query 행은 tensor-unit 경로, 그 밖은 line 경로([GPT_ATTENTION_PATHS](GPT_ATTENTION_PATHS.md)) | full·sliding 사례                                    | `attention` {max_columns}                                               |
| `native_gpt_rows::GptRowLeaves`              | matmul_bf16, bias_rows, add_bf16, rms_norm_rows, transform_pairs, scatter_rows, greedy_sample                       | leaf별 사례                                          | `rows` {columns}                                                        |
| `native_mxfp4::Mxfp4Leaves`                  | mxfp4_project, mxfp4_table                                                                                          | 사례                                                 | `mxfp4` {columns, chunk_rows, pes}                                      |

`matmul_f32`는 `native_matmul::find_leaves`, mixture 전체(O projection부터 combine까지)는 `MixtureLeaves`, 그 밖의 `mxfp4_project`는 `Mxfp4Leaves`가 맡는다. 상태값은 0 완료, 1 compile 형상 밖, 37 TUC 정지다.

| 본문 (GPT 기본값)        | workspace B | native stack B |
| ------------------------ | ----------: | -------------: |
| mixture, block 128 token | 29,196,544  | 212,688        |
| attend, M 131072         | 4,194,304   | 59,712         |
| matmul_bf16, K 2880      | 760,576     | 104,976        |
| row 본문                 | 0           | 50,752         |
| mxfp4_project, K 2880    | 18,871,296  | 105,360        |

Core pass: residual pass(GROUP 2행)가 출력 행을 쓰고, RMSNorm pass가 출력 행 4개를 다시 싣고 `native_gpt_rows::column_square_sums`(행마다 FP32 lane 하나, 8열마다 4×4 TRN 전치 둘, 열 순서 FMLA)로 제곱합을 낸다. Router는 score 행 32개를 copy 하나로 싣고 4 expert씩 `s = bf16(r + b)`·`total_cmp` key·비유한 flag를 vector로 만들며, key 한 번 훑기로 상위 `active`개를 삽입 정렬로 고른다(strict `>`, 같은 key는 낮은 expert가 앞). pitch 2 bias 압축은 `ld2`로 짝수 원소를 8개씩 고른다. `rms_norm_rows`(row lowering)도 4행 lane 제곱합을 쓴다.

Expert dispatch: block의 token을 expert별 목록으로 모으고, expert마다 up·gate·down plane을 그 expert의 모든 row와 곱한다. Row가 16개 이하인 block은 `native_mxfp4::emit_gemv`(fused GEMV)가 맡는다: vector dequant pass가 PE p의 channel p·P..를 slice마다 R row(N/pes를 나누는 8의 최소 배수, slice ≤ 64)씩 slice SRAM `0x20000`에 BF16로 두고, row마다 TRF가 입력 row를 받고 grouped GEMV Main이 EXEC당 weight row 둘을 곱한다. Commit 주소는 8 B 단위로 나아가므로 합은 row마다 8 B cell이고, PE마다 DMA 하나가 cell을 lead SCM에 모으고 core가 cell의 첫 word를 묶어 Y로 보낸다(HBM fragment는 32 B 단위). GEMV Main의 accumulator limit(`+0xe0` bits 0..15)은 reduction flit 수와 같다: limit이 Main 반복 곱을 나누지 않는 구성은 장치를 멈춘다(host IOTLB_INV_TIMEOUT, PCI 이탈). 더 긴 block은 `emit_dequantize`로 plane을 W'에 한 번 풀어 matrix 본문 하나로 곱한다. (token, rank) row는 `bf16(bf16(d + b)·w)`로 stash에 두고 rank 순서로 0.0부터 더한다. `emit_dequantize`는 vector 형식([GPT_MXFP4_DEQUANT](GPT_MXFP4_DEQUANT.md))을 돌리고, 형식 밖 geometry(상태 1)는 lead PE Advanced SIMD 형식 `emit_dequantize_core`(16 code BF16 표 TBL, row당 약 4.5 µs)가 맡는다. 두 형식의 W'는 source와 bit 단위로 같다.

| 2880×2880 plane (fused PE 4)        | 시간              |
| ----------------------------------- | ----------------: |
| fused GEMV M 1 / 3 / 32             | 61 / 104 / 726 µs |
| vector dequant + K-group matrix M 1 | 258 + 108 µs      |
| core dequant                        | 13.2 ms           |

공식 Main 설정(RC5 묶음 `mid_tokenwise_moe_tw4` PE image): dequant Main fetch mode `0x900042000002`, `+0x0c` `0x00060080`(E4M3→FP32), Logic AND `0x7fffffff`, FXP route `0x00030105`(RF reader0 FxpAdd, indexer `[4,576]` stride `[0,4]`), Clip `0x1432`; scale Main `+0x0c` `0x00040080`(Int8→Int32), FxpAdd `0x10000204`(`0x7f`), commit 32 B packet; pair table 명령 opcode 11 operand `0x0024000008006000`·`0x0408000802009000`. Router top-k는 `total_cmp` 순서를 core에서 고른다.

수치: matrix 합은 장치 FP32 순서다. fused GEMV는 16곱 root(정확 합)를 K 순서로 FP32 사슬로 더한다(float64 대비 2.9e-7, mixture T1·T3 source 참조와 bit 단위 동일). K-group 본문은 slice chunk(K=2880: 384열 7개 + 192열)마다 같은 root 사슬을 만들고 chunk 합을 chunk 순서로 FP32 사슬로 더한다(2880/2880 bit 일치). 두 순서의 출력 bit는 2880개 중 2750개가 같다. 지수는 `native_core::exp8`(binary64 기준 1 ulp), 나머지 반올림 지점은 source와 같다. 장치 수치는 `benchmarks/rngd-gpt-dequant-*`, PE 에뮬레이터 수치는 `benchmarks/gpt-device-leaves-*`에 있다.

Interpreter는 DataAddress·FunctionAddress 행을 `decode_linked` 주소로 실행하고, `MixtureLeaves`는 reader field offset, `mxfp4_project` callee, mixture 사례 결과로 record를 고른다.
