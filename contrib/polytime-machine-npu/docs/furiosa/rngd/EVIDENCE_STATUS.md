# RNGD Probe Batch Evidence Status

**목차**

- [1. Scope](#section-1)
- [2. Method](#section-2)
- [3. Verifier verdicts](#section-3)
- [4. The shared QEMU gate](#section-4)
- [5. All TUC instructions and operand semantics](#section-5)
- [6. DMA including indirect source and destination](#section-6)
- [7. PCI and MMIO transport](#section-7)
- [8. TRF and VRF modes](#section-8)
- [9. All fetch conversions and table lookup](#section-9)
- [10. BF16, FP8, INT8 and INT4 contraction](#section-10)
- [11. Temporal and spatial accumulators](#section-11)
- [12. Vector arithmetic, predicates and indexers](#section-12)
- [13. All nonlinear modes and special values](#section-13)
- [14. Sparse hardware addressing](#section-14)
- [15. Training gradients and updates](#section-15)
- [16. FFT](#section-16)
- [17. Multi-PE and multi-card execution](#section-17)
- [18. Full model architectures and checkpoint encodings](#section-18)
- [19. Matched published-model performance](#section-19)
- [20. Command index](#section-20)

<a id="section-1"></a>

## 1. Scope

One hardware probe batch wrote thirteen JSON lines files into
`/mnt/build/polytime-npu-work/runs/`. Each file has one verifier in
`hack/polytime/furiosa-npu/` that reads the lines, holds them to the model the
probe computed beside each case, and writes one evidence document.
`hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py` reads those
evidence documents and derives fifteen requirement rows with seven acceptance
fields each.

This specification states, for every one of the fifteen rows, the run file the
batch produced for it, the verdict its verifier answered, the acceptance fields
that batch turns true, and for every field that stays false the exact clause of
the assembler condition that blocks it.

Ten verifiers accepted their run and wrote evidence. Three refused and wrote
nothing. The batch turns 64 of the 105 acceptance fields true and completes
2 of the 15 rows.

All run paths are relative to `/mnt/build/polytime-npu-work/runs/`.
All producer paths are relative to `hack/polytime/furiosa-npu/`.
All evidence paths are relative to `contrib/polytime-machine-npu/tests/reference/`.
All implementation paths are relative to `contrib/polytime-machine-npu/`.

<a id="section-2"></a>

## 2. Method

Each verifier ran over its own run file with `--output` pointed at
`/mnt/build/polytime-npu-work/runs/<name>-evidence.json`, so the batch's live
reference directory stayed untouched.

The assembler then ran twice over two staged copies of the reference directory:

| Staging tree | Contents |
| --- | --- |
| `assemble/baseline` | The reference directory with all thirteen probe-batch evidence names removed. |
| `assemble/overlay` | The same tree with the ten evidence documents this batch produced installed under their reference names. |

A field this batch turns is a field that answers `false` in the baseline tree
and `true` in the overlay tree. The baseline turns 14 fields; the overlay turns
64. A third run of the assembler over the live reference directory answers the
same 64 fields, field for field, so the evidence this batch produced reproduces
the state the directory already carries.

The three names whose verifier refused carry a placeholder document in the live
reference directory that holds a `false` verification flag and an empty `cases`
array. A placeholder of that shape and an absent file answer the same seven
`false` fields, because every clause of every field reads a case property or a
verification flag.

<a id="section-3"></a>

## 3. Verifier verdicts

| Run file | Lines | Verifier | Exit | Verdict |
| --- | --- | --- | --- | --- |
| `pcie-transport.jsonl` | 2910 | `verify-rngd-pcie-transport.py` | 0 | `{"cases": 2910, "faults": 0}` |
| `register-file.jsonl` | 582 | `verify-rngd-register-file.py` | 0 | `{"cases": 582, "enumerated_modes": 582, "verified": true}` |
| `fetch-modes.jsonl` | 184 | `verify-rngd-fetch-modes.py` | 1 | `{"cases": 184, "verified": false, "missed": [16 names]}` |
| `contraction.jsonl` | 1568 | `verify-rngd-contraction.py` | 1 | `ValueError: feed-data-type-0-matched misses its model` |
| `accumulators.jsonl` | 863 | `verify-rngd-accumulators.py` | 0 | `{"cases": 863, "accumulators_verified": true}` |
| `vector-units.jsonl` | 6125 | `verify-rngd-vector-units.py` | 1 | `ValueError: 512 cases miss their model, first: rhs_or_rf/1/0/0` |
| `nonlinear.jsonl` | 296 | `verify-rngd-nonlinear.py` | 0 | `{"cases": 295, "nonlinear_verified": true}` |
| `sparse.jsonl` | 115 | `verify-rngd-sparse.py` | 0 | `{"cases": 115, "sparse_verified": true}` |
| `training.jsonl` | 49 | `verify-rngd-training.py` | 0 | `{"cases": 49, "training_verified": true}` |
| `fft.jsonl` | 68 | `verify-rngd-fft.py` | 0 | `{"cases": 68, "modes": 68}` |
| `multi-pe.jsonl` | 5071 | `verify-rngd-multi-pe.py` | 1 | `{"cases": 5070, "misses": 65, "recomputation_failures": 0, "multi_pe_verified": false}` |
| `architectures.jsonl` | 34 | `verify-rngd-architectures.py` | 1 | `ValueError: model.rs declares other axes` |
| `performance.jsonl` | 60 | `verify-rngd-performance.py` | 0 | `{"cases": 60, "unreached": 0}` |

Three verifiers raise before writing, so `rngd-contraction.json`,
`rngd-vector-units.json` and `rngd-architectures.json` carry nothing from this
batch. Two verifiers write their document and then exit 1, so
`rngd-fetch-modes.json` and `rngd-multi-pe.json` carry a complete case list
beside a `false` verification flag.

<a id="section-4"></a>

## 4. The shared QEMU gate

Thirteen of the fifteen rows read `vm_verified` through `vm_suite_verified`,
which holds four clauses over `rngd-linux-vm.json`: the file exists, `passed`
is `true`, `numerical_tasks_passed` is `true`, and the suite list names the
crate integration test the row owns.

| Clause | Value on disk |
| --- | --- |
| File present | Yes |
| `numerical_tasks_passed` | `true` |
| Suite names the row's test | Yes, for all thirteen tests |
| Crate carries `tests/<name>.rs` | Yes, for all thirteen tests |
| `passed` | `false` |

`passed` reads `false` because the run recorded `failed_cases: 2` over 89
executed harnesses and 879 passing cases, with
`sources_without_a_passing_harness: ["model_coverage", "virt_pci"]`.

This gate is the single blocking condition for `vm_verified` on rows 3 through
15. This probe batch carries no QEMU run and turns none of those thirteen
fields. Every row section below names this gate as its `vm_verified` condition
and does not restate the numbers.

<a id="section-5"></a>

## 5. All TUC instructions and operand semantics

**Run file**: none. This row reads `rngd-opcode-universe.json`,
`rngd-instruction-semantics.json`, `rngd-packed-fields.json` and
`rngd-instruction-set.json`, and the probe batch produced none of them.

**Verifier verdict**: not applicable.

**Fields turned by this batch**: none.

**Field state**: all seven fields answer `true` from evidence pinned before
this batch. The row is complete.

<a id="section-6"></a>

## 6. DMA including indirect source and destination

**Run file**: none. This row reads `rngd-indirect-dma.json`,
`rngd-runtime-analysis.json` and `rngd-control-source.json`.

**Verifier verdict**: not applicable.

**Fields turned by this batch**: none.

**Field state**: all seven fields answer `true` from
`rngd-indirect-dma.json`, which carries `address_entry_verified: true`, and
from `tests/indirect_dma.rs`. The row is complete.

<a id="section-7"></a>

## 7. PCI and MMIO transport

**Run file**: `pcie-transport.jsonl`, 2910 lines,
sha256 `98e29509b4297e69e391f5d0686dab647d5a9c1589c97604004b055ed27b1e81`.

**Verifier verdict**: `verify-rngd-pcie-transport.py` exit 0,
`{"cases": 2910, "faults": 0}`. The evidence carries
`pcie_transport_verified: true`, `case_total: 2910` and its run digest.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`, `examples`, `native_verified`. Six of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/pcie.rs` and `src/arch/furiosa/rngd/pcie_mapping.rs`, both files the crate carries, and `rngd-current-build.json` carries `exit_code: 0`. |
| `calling_convention` | true | `record_contract` and `model_contract` carry text, `rngd-control-source.json` carries a named PLDA address map and named bitfield views, every `_t` aggregate the model contract quotes appears in that inventory, and every case carries `encoded == model`. |
| `usage` | true | The driver example exists, the group tally equals the declared `groups`, the case count equals `case_total`, and the run digest is pinned. |
| `expected_results` | true | Every case carries `matches_model: true`, `observed == model` and `transported: true`, and `faults` is empty. |
| `examples` | true | The enumeration holds, every case encodes to its model, and every case carries a name. |
| `native_verified` | true | `pcie_transport_verified: true`, no faults, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4: `rngd-linux-vm.json` carries `passed: false`. |

<a id="section-8"></a>

## 8. TRF and VRF modes

**Run file**: `register-file.jsonl`, 582 lines,
sha256 `c004cfdbacdbae6977a9ffdfd3b5c7108984d5bc17cf7cb007f8e51f26d21e46`.

**Verifier verdict**: `verify-rngd-register-file.py` exit 0,
`{"cases": 582, "enumerated_modes": 582, "verified": true}`. The evidence
carries `register_file_verified: true`.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`, `examples`, `native_verified`. Six of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/register_file.rs` and `src/arch/furiosa/rngd/operand.rs`. |
| `calling_convention` | true | `mode_contract` carries text, the named task builder is a function the crate defines, every case carries `command_word == model_command_word` and `operands == model_operands`, and `rngd-packed-fields.json` and `rngd-lowering-contracts.json` carry their layouts and functions. |
| `usage` | true | The driver example exists, the case count equals `enumerated_modes`, and the case names reach both the `trf` and the `vrf` unit. |
| `expected_results` | true | Every case carries `matches_model: true`, `observed_words == encoded_words` and `observed_opcode == opcode`, and `misses` is empty. |
| `examples` | true | The enumeration holds, both files are reached, and every case carries encoded words. |
| `native_verified` | true | `register_file_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-9"></a>

## 9. All fetch conversions and table lookup

**Run file**: `fetch-modes.jsonl`, 184 lines,
sha256 `90b6f064f628fb9f7c7a7708354771ad24319a69d55214b553fecaab8e027337`.
Groups: 16 conversion, 13 fetch-mode, 64 lookup-geometry, 91 table-lookup.

**Verifier verdict**: `verify-rngd-fetch-modes.py` exit 1. Every structural
requirement holds, so the verifier writes its evidence and then refuses on the
case list:

```
{"cases": 184, "verified": false, "missed": ["conversion-code-01",
 "conversion-code-03", "conversion-code-11", "conversion-code-12",
 "conversion-code-13", "conversion-code-14", "mode-zero-points-0-tail-false",
 "mode-zero-points-0-tail-true", "mode-zero-points-1-tail-false",
 "mode-zero-points-1-tail-true", "mode-zero-points-2-tail-false",
 "mode-zero-points-2-tail-true", "mode-zero-points-3-tail-false",
 "mode-zero-points-3-tail-true", "mode-zero-point-bytes-0x00",
 "mode-zero-point-bytes-0xff"]}
```

**The property that fails**: all 16 missed cases carry
`error: "RNGD task launch failed"` and no observed window, so
`matches_model` stays `false`. They fall into two sets:

- Six of the sixteen conversion codes: 1 `Int4ToInt5`, 3 `Int8ToInt9`,
  11 `Int4ToInt9`, 12 `Int16ToInt9`, 13 `Float8e4m3ToBfloat16` and
  14 `Float8e5m2ToBfloat16`. These are exactly the codes whose widened target
  is `int5`, `int9` or `bfloat16`. The seven codes that widen to `int32` or
  `float32` (2, 4, 5, 6, 7, 8 and 9), code 10 `Float32ToBfloat16` and code 0
  `None` all match. Code 15 matches because its model is the rejection it
  received.
- Ten of the thirteen fetch-mode cases, which is every case with
  `mode_code: 3` (`TensorLoopWithZeropoints`): the eight
  `num_zero_points` by `zero_point_tail_mode` settings, and the two
  zero-point byte edges `[0, 0]` and `[255, 255]`. Fetch modes 0, 1 and 2 all
  match.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`examples`. Four of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/fetch.rs` and `src/arch/furiosa/rngd/operand.rs`, and `rngd-packed-fields.json` and `rngd-field-catalog.json` carry their contents. |
| `calling_convention` | true | The four contracts carry text, all 91 table cases carry `response == expected_response`, and all 64 lookup cases carry a field name and an expected word. |
| `usage` | true | The driver example exists, the group tally equals the declared counts, and the run reaches all 16 conversion codes and all 4 fetch modes. |
| `expected_results` | **false** | The clause `modelled` requires every case to carry `matches_model: true` and requires `cases_missing_their_model` to be empty. The evidence carries 16 entries in `cases_missing_their_model`. The other three clauses of this field hold. |
| `examples` | true | The enumeration holds, every case name is distinct, and every case carries a group. |
| `native_verified` | **false** | The clause requires `fetch_modes_verified: true`. The evidence carries `false`, because the verifier sets that flag from the same empty-miss-list condition. The run digest is pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-10"></a>

## 10. BF16, FP8, INT8 and INT4 contraction

**Run file**: `contraction.jsonl`, 1568 lines,
sha256 `65a3272dd3d42d3c726f2f655f3d54131746f140278736747e0fd0637fec6268`.
Groups: 256 each for `feed_data_type`, `mac_tree_types`, `reg_types` and their
`_matched` counterparts, 16 each for `type_conversion` and
`type_conversion_matched`.

**Verifier verdict**: `verify-rngd-contraction.py` exit 1, raised at line 228
before writing anything:

```
ValueError: feed-data-type-0-matched misses its model
```

**The property that fails**: the verifier walks every row and requires
`matches_model is True`. 526 of the 1568 rows miss. The misses fall only in the
four `*_matched` groups; all 784 plain carrier rows match.

| Group | Rows | Misses | Retired with wrong lanes | Held on a rejected launch |
| --- | --- | --- | --- | --- |
| `feed_data_type_matched` | 256 | 192 | 128 | 64 |
| `reg_types_matched` | 256 | 192 | 128 | 64 |
| `mac_tree_types_matched` | 256 | 128 | 64 | 64 |
| `type_conversion_matched` | 16 | 14 | 2 | 12 |

The first refusal, `feed-data-type-0-matched`, is a retired task whose lane
words disagree with the exact reference. Its model is `int4/twos-complement`
over `type_conversion: 1`, `widened_feed: "int5"`, `contraction_columns: 16`:

- expected lanes `[0, 1, -1, 2, -2, 3, -3, 4]`, published as
  `[0, 1, 4294967295, 2, 4294967294, 3, 4294967293, 4]`
- observed lanes `[1, 4294967257, 4294967291, 13, 13, 15, 8, 4294967273]`

The 204 held rows carry `outcome: "held"` and
`error: "RNGD task launch failed"` against `expected_outcome: "retired"`; the
322 retired rows carry no error and disagreeing lane words. Across the 526
misses the widened feed widths are `int9` 163, `int32` 163, `int5` 161,
`bfloat16` 35 and `float32` 4.

The probe's own stderr confirms the device state: seven lines of
`chip 2 reopen attempt 0: /dev/rngd/npu2dmar: operation would block`, then
`1568 contraction modes swept`, then
`Error: "526 contraction modes miss their model"`.

**Fields turned**: none.

**Field state**: all seven fields answer `false`. The blocking condition is the
same for each: `contraction_fields` calls `load('rngd-contraction.json')` and
returns `blank()` when that document is absent. This batch produced no such
document, because the verifier raised before its write. The row's second
input, `rngd-complete-acceptance-run-1.json`, is present.

Even with the document written, `expected_results` and `native_verified` would
stay false: the `modelled` clause requires every case to carry
`matches_model: true`, and 526 cases do not.

<a id="section-11"></a>

## 11. Temporal and spatial accumulators

**Run file**: `accumulators.jsonl`, 863 lines,
sha256 `d8c466165842973b8741312fa74a103b1c71e5590fa50190b4ac2cb3f3f60d51`.

**Verifier verdict**: `verify-rngd-accumulators.py` exit 0,
`{"cases": 863, "accumulators_verified": true}`. Every case carries
`matches_model: true` and `encoder_matches_model: true`.

**Fields turned**: `implementation`, `usage`, `expected_results`,
`native_verified`. Four of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/commit.rs`, and `rngd-accumulator-candidates-native.json` is present. |
| `calling_convention` | **false** | `mode_word_contract`, `block_contract` and `record_contract` all carry text, so the blocking clause is `blocks`, which requires `observed_block == model_block` on every case. See below. |
| `usage` | true | The driver example exists, the case count equals `modes_enumerated` and the sum of `family_sizes`, `axis_contract` carries text, and the case names reach both the `temporal` and the `spatial` axis. |
| `expected_results` | true | Every case carries `matches_model: true` and `encoder_matches_model: true`, `cases_missing_their_model` and `cases_missing_the_encoder` are empty, and the enumeration holds. |
| `examples` | **false** | Blocked by the same `blocks` clause. |
| `native_verified` | true | `accumulators_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

**The `blocks` clause**: 623 of the 863 cases carry an `observed_block` that
differs from `model_block`. In every one of the 623, byte 1 of the 48-byte
reduce-layer SFR block differs, under the xor mask `0xe8`: the device returns
zero at the three bits the encoder writes there. The first case,
`mode-temporal-Snoop-Nop-MatchedOnly-RoundToNearestEven-IntAddxIntAdd`, models
byte 1 as `0x40` and reads back `0x00`; the largest family,
`mode`, carries 480 of the 623.

Twelve of the 623 differ in more than one byte:

| Byte | Cases | Xor mask | Families |
| --- | --- | --- | --- |
| 0 | 4 | `0xc2` | `gap` |
| 1 | 623 | `0xe8` | all twelve families |
| 2 | 3 | `0x88` | `gap` |
| 6 | 2 | `0xff` | `tail` |
| 7 | 2 | `0xff` | `tail` |
| 40 | 2 | `0x80` | `division` |
| 41 | 3 | `0xc0` | `division` |
| 42 | 3 | `0xf0` | `division` |

The verifier accepts all 863 cases because its own model compares
`observed_block` against `expected_block`, and every one of the 623 carries
`observed_block == expected_block` and `model_block == encoded_block`. The
assembler reads the stricter pair. The two conditions disagree by exactly the
bits the SFR block does not latch.

<a id="section-12"></a>

## 12. Vector arithmetic, predicates and indexers

**Run file**: `vector-units.jsonl`, 6125 lines,
sha256 `62949a204750ed4544434bbe6208ba781eaf9c5f5500e28bdb99965a14c09cf9`.
Groups: 5120 predicate, 360 arithmetic, 314 indexer, 272 op-mode-universe,
32 argument-mode, 16 argument-mode-join, 11 fixed-point-mode.

**Verifier verdict**: `verify-rngd-vector-units.py` exit 1, raised at line 244
before writing anything:

```
ValueError: 512 cases miss their model, first: rhs_or_rf/1/0/0
```

**The property that fails**: 512 of the 6125 rows carry
`matches_model: false`. Every one of them is the same shape:

| Field | Value on all 512 |
| --- | --- |
| `group` | `predicate` |
| `target` | `rhs_or_rf` |
| `unit` | `FxpAdd` |
| `cluster` | `FixedPoint` |
| `operand_selection` | `00` |
| `op_mode` | 1 |
| `arg_mode` | 1 |
| `predicate_holds` | `true` |
| `gates_the_operand` | `false` |
| `error` | `RNGD task launch failed` |

The split is exactly `predicate_holds`. The `rhs_or_rf` port carries 1024
cases; the 512 with `predicate_holds: false` all match, and the 512 with
`predicate_holds: true` all fail to launch. The other four operand ports
(`reg0`, `reg1`, `reg2`, `acc`) carry 1024 cases each under
`operand_selection: 01`, and all 4096 match under both values of
`predicate_holds`. The six non-predicate groups match in full.

The first refusal, `rhs_or_rf/1/0/0`, carries `comparison: 1`,
`immediate: 2`, `mode_word: 4026597649` (`0xF0010111`),
`route_word: 65541` (`0x00010005`), expected lanes
`[0, 2147483646, -14, -2, 0, 2, -2147483648, -2]`, and the rule
`register-stream pair for an open rhs port`.

**Fields turned**: none.

**Field state**: all seven fields answer `false`. The blocking condition is the
same for each: `vector_unit_fields` calls `load('rngd-vector-units.json')` and
returns `blank()` when that document is absent, and this batch produced none.
The row's other two inputs, `rngd-vector-semantics.json` and
`rngd-vector-units-native.json`, are present.

Even with the document written, `expected_results` would stay false: its
`modelled` clause requires every case to carry `matches_model: true`.

<a id="section-13"></a>

## 13. All nonlinear modes and special values

**Run file**: `nonlinear.jsonl`, 296 lines,
sha256 `0dff57d75e794543be92eda8ff182c776d23208de81349a15af6eebaeb99f9e5`,
which the verifier reduces to 295 cases: 16 `fpu-mode-`, 16 `exp-mode-`,
256 `commit-conversion-` and 7 `composed-`.

**Verifier verdict**: `verify-rngd-nonlinear.py` exit 0,
`{"cases": 295, "nonlinear_verified": true}`. Every case carries
`matches_model: true` and `missed_cases` is empty.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`native_verified`. Four of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/activation.rs` and `src/arch/furiosa/rngd/float.rs`. |
| `calling_convention` | true | `mode_field_contract`, `unit_contract` and `conversion_contract` carry text, and `rngd-float-fields.json` carries route fields and the FPU conversion table. |
| `usage` | true | The driver example exists, the enumeration spans both 16-value unit mode fields, all 256 commit conversions and the composed activations, and `table_contract` and `recovery_contract` carry text. |
| `expected_results` | **false** | Blocked by the `specials` clause. See below. |
| `examples` | **false** | Blocked by the same `specials` clause. |
| `native_verified` | true | `nonlinear_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

**The `specials` clause**: the assembler requires every one of the 24
`special_values` entries of every matching case to carry
`matches: true` **and** a non-null `observed_bits`. The 288 single-step cases
hold. The 7 `composed-` cases do not: their value entries carry
`index`, `matches`, `steps` and `value`, and publish the observed word inside
each element of `steps` rather than at the entry itself. Every one of the 168
entries across those 7 cases carries `matches: true`, so the clause fails only
on the missing entry-level `observed_bits` key. The failing cases are the seven
composed activations, named `composed-relu` first.

<a id="section-14"></a>

## 14. Sparse hardware addressing

**Run file**: `sparse.jsonl`, 115 lines,
sha256 `9067cbdf53254e889b0b64c1c3d14d8f30965e5b84925eadfa69aed628733268`.

**Verifier verdict**: `verify-rngd-sparse.py` exit 0,
`{"cases": 115, "sparse_verified": true}`, with the probe reporting
`sparse cases 115 misses 0`.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`, `examples`, `native_verified`. Six of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/addressing.rs` and `src/arch/furiosa/rngd/task.rs`. |
| `calling_convention` | true | `iterator_contract`, `opcode_contract` and `index_contract` carry text, and the named task builder is a function the crate defines. |
| `usage` | true | The driver example exists, the case count equals `modes_enumerated`, and the case names reach the gather, scatter, CSR, CSC, dual and product families. |
| `expected_results` | true | Every case carries `matches_model: true`, `unmodelled_iterations: 0` and `observed_rows == model_rows`, and `compressed_contract` carries text. |
| `examples` | true | The enumeration, the six families and the walk all hold. |
| `native_verified` | true | `sparse_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-15"></a>

## 15. Training gradients and updates

**Run file**: `training.jsonl`, 49 lines,
sha256 `818ad333988151a4bc8f65766aa5e950d770a44eeab91e747c3c2bd440fb0120`.

**Verifier verdict**: `verify-rngd-training.py` exit 0,
`{"cases": 49, "training_verified": true}`, with the probe reporting
49 training modes over 841 kernels and 277 checked values.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`, `examples`, `native_verified`. Six of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/training.rs`. |
| `calling_convention` | true | `matrix_contract`, `update_contract` and `vector_contract` carry text, and every case carries the same declared `window`. |
| `usage` | true | The driver example exists, the case count equals `modes_enumerated` and the sum of the family lists, the families reach `update`, a gradient family and a loss family, and `coverage_contract` carries text. |
| `expected_results` | true | Every case carries `matches_model: true`, every check carries `matches: true`, at least one check is exact, every descending case holds its descending rule, `failures` is empty and `loss_contract` carries text. |
| `examples` | true | The enumeration holds, every check matches, and the evidence carries a summary. |
| `native_verified` | true | `training_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-16"></a>

## 16. FFT

**Run file**: `fft.jsonl`, 68 lines,
sha256 `4145cbd4029fb9e4181399bb5af49876a1b4d52eea8eccc86664653a8b74bc36`.

**Verifier verdict**: `verify-rngd-fft.py` exit 0,
`{"cases": 68, "modes": 68}`. The evidence carries `fft_verified: true`,
`modes_enumerated: 68` and `hermitian_cases: 16`.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`, `examples`, `native_verified`. Six of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/compute.rs`. |
| `calling_convention` | true | `schedule_contract` and `real_domain_contract` carry text, and every case carries a task digest, a positive butterfly group count, a positive device operation count and an arena base. |
| `usage` | true | The driver example exists, the enumeration spans both domains, both directions, radices 2, 4, 8 and 16, and at least nine power-of-two sizes, and `mode_space` and `arena` carry text. |
| `expected_results` | true | Every case carries `matches_reference: true`, its maximum absolute error inside its own tolerance and, where present, its Hermitian gap inside the same bound; the Hermitian case count equals `hermitian_cases`; `tolerance_contract` carries text. |
| `examples` | true | The enumeration holds and every case publishes an observed head as long as its expected head. |
| `native_verified` | true | `fft_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-17"></a>

## 17. Multi-PE and multi-card execution

**Run file**: `multi-pe.jsonl`, 5071 lines,
sha256 `ea6d74c34f3d6625845f63ab34ac8aee9c1ad2ef8b228ddc7584908839d68adc`,
which the verifier reduces to 5070 cases over cards 2 and 3, 2534 modes per
card plus two card-to-card directions.

**Verifier verdict**: `verify-rngd-multi-pe.py` exit 1. The verifier writes its
evidence and then refuses:

```
{"cases": 5070, "misses": 65, "recomputation_failures": 0,
 "multi_pe_verified": false}
```

**The property that fails**: 65 rows carry `matches_model: false`.

- 64 rows in the `trampoline` phase, 32 on chip 2 and 32 on chip 3. They are
  the cases `trampoline-complete-dma-id0` through
  `trampoline-complete-dma-id31`, each once per card, all carrying
  `operation: "0x300"`, the rule
  `a-completion-id-answers-once-a-request-carries-it`, the expectation
  `the staged request carries the tag, the trampoline answers and the task
  publishes its marker`, and the observation
  `missing or mismatched IPC completion`. The remaining 6 trampoline rows,
  3 per card, match.
- 1 `run-summary` row, which republishes the same count as
  `misses: 64` and carries `matches_model: false` itself.

Every other phase matches in full: 2048 request-word, 1568 address-helper,
512 remote-window, 272 dram-entry, 256 peer-selector, 256 message-send,
40 shared-field, 28 fusion, 16 slot-mask, 2 message-loopback and 2
card-to-card rows.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`examples`. Four of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/transport.rs`. |
| `calling_convention` | true | `aperture_contract`, `request_word_contract`, `fusion_contract` and `ipc_contract` carry text, and every request-word case carries an observed string, a DMA tag id and a profile id. |
| `usage` | true | The driver example exists, the enumeration holds over two cards and 2534 modes, and both card-to-card directions and a positive message-send count are present. |
| `expected_results` | **false** | The `symmetric` clause holds: both cards publish the same 2534 case names. The `modelled` clause fails on four of its five sub-clauses: not every case carries `matches_model: true`, `miss_count` is 65 rather than 0, `missed_cases` carries 65 entries, and the `trampoline` phase carries `misses: 64`. `recomputation_failures` is empty. |
| `examples` | true | The enumeration, the symmetry and the `rngd-network-native.json` receipts all hold. |
| `native_verified` | **false** | The clause requires `multi_pe_verified: true`. The evidence carries `false`. The run digest is pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-18"></a>

## 18. Full model architectures and checkpoint encodings

**Run file**: `architectures.jsonl`, 34 lines,
sha256 `1b2e49fddecd3716b11d2474331c8c3614bf14b24bcfad7475deff6c03e6b3e1`.
The probe itself ended on
`Error: Invalid("synthetic checkpoint tensor is absent")`.

**Verifier verdict**: `verify-rngd-architectures.py` exit 1, raised at line
1245 inside `confirm_source()`, which runs before the verifier opens the run
file at all:

```
ValueError: model.rs declares other axes
```

**The property that fails**: `confirm_source()` derives the architecture table
from `src/arch/furiosa/rngd/model.rs` and requires it to equal the table pinned
in the verifier. All three comparisons disagree.

Six of the twelve axes gained values in `model.rs` that the verifier's table
does not carry:

| Axis | Pinned | Derived from `model.rs` | Added |
| --- | --- | --- | --- |
| `head_norm` | 3 | 6 | `rms-norm-unit-offset`, `rms-norm-with-value`, `rms-norm-projection` |
| `residual_form` | 5 | 6 | `alt-up-per-layer` |
| `feed_forward` | 7 | 8 | `mlp-gelu-tanh` |
| `rotary` | 9 | 12 | `long-rope`, `interleaved`, `interleaved-local-only` |
| `mask` | 4 | 5 | `sliding-window-pattern` |
| `attention_scale` | 3 | 4 | `unit` |

The other six axes agree. The case list grew from 36 pinned to 51 derived, with
fifteen new cases: `gemma-multi-head-unit-offset`,
`gemma3-bidirectional-embedding`, `gemma3n-altup-per-layer`,
`phi2-qk-layernorm`, `phi2-gelu-tanh`, `phi2-qk-layernorm-gelu-tanh`,
`phi3-long-rope`, `phi3-long-rope-causal`, `stablelm-parallel-qk-norm`,
`stablelm-pre-norm-qk-norm`, `nemotron-partial-rotary`,
`dynamic-ntk-grouped-query`, `granitemoe-routing`,
`qwen3moe-query-key-norm-routing` and `glm4-moe-shared-routing`. One catalog
name prefix changed: `qwen3.8-flash-next` now maps to
`qwen3moe-query-key-norm-routing` rather than `qwen3-next-gated-recurrent`.

The run is short of its own table independently of that: it carries 34 of the
51 derived cases, missing eleven architecture cases and all six
`encoding-*` cases. Of the 34 recorded, 2 carry `matches_model: true`
(`granite-scaled-residual` and `granitemoe-shared-expert`), 2 carry no verdict
at all (`olmo2-post-norm` and `gemma3n-altup-per-layer`, both ending on
`head normalization weight length disagrees`), and 30 carry
`matches_model: false` with a maximum absolute logit difference above the
`0.015625` tolerance, reaching `3.0400390625`.

**Fields turned**: none.

**Field state**: all seven fields answer `false`. The blocking condition is the
same for each: `architecture_fields` calls `load('rngd-architectures.json')`
and returns `blank()` when that document is absent, and this batch produced
none. The row's other three inputs, `rngd-model-coverage.json`,
`rngd-model-fixtures.json` and `ollama-catalog.json`, are present.

<a id="section-19"></a>

## 19. Matched published-model performance

**Run file**: `performance.jsonl`, 60 lines,
sha256 `a676d5b071aeb00161d581010fb8efe7bea7f048e41eb89732097f2975dd75e0`.

**Verifier verdict**: `verify-rngd-performance.py` exit 0,
`{"cases": 60, "unreached": 0}`. The evidence carries
`performance_verified: true`, `required_cases: 60`, an empty
`claims_unreached` and a `claims_reached` list equal to the full
claim-by-metric-by-clock product.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`. Four of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/benchmark.rs`. |
| `calling_convention` | true | `boundary_contract` and `clock_contract` carry text, the named task builder is a function the crate defines, and every case carries `matches_measurement_model: true`, `schedule_holds: true`, `launches_retired == launches_planned`, `device_span_inside_host_span: true` and a positive device counter frequency under the device clock. |
| `usage` | true | The driver example exists, the 60 case names equal the 60 required claim triples, and every target in `rngd-published-performance.json` carries an HTTP source URL, a source excerpt, a conditions object and a missing-conditions list. |
| `expected_results` | true | Every case carries a positive observed rate, a positive published rate, a numeric ratio and a positive per-stream target; `claims_unreached` is empty and `claims_reached` equals the required set; `claim_contract` carries text. |
| `examples` | **false** | Blocked by the `matched` clause. See below. |
| `native_verified` | **false** | Blocked by the same `matched` clause. `performance_verified`, `reached` and the run digest all hold. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

**The `matched` clause**: the assembler requires every target in
`rngd-published-performance.json` to carry a non-null `native_measurement` and
`passed: true`. Both targets carry `native_measurement: null` and
`passed: false`:

| Target | Metric | Published | State |
| --- | --- | --- | --- |
| `qwen3:32b` | `decode_tokens_per_second` | 1100 at batch 32 over 4 cards | `native_measurement: null`, `passed: false` |
| `gpt-oss-120b` | `time_per_output_token_ms` | 5.8 ms over 2 cards | `native_measurement: null`, `passed: false` |

Both carry the scope line `Published reference; native reproduction pending`.
This file is not a product of the probe batch, so the batch turns neither
field. The `numeric` sub-clause holds on the `qwen3:32b` target alone, which
carries both a positive `published_tokens_per_second` and a `chart_sha256`.

<a id="section-20"></a>

## 20. Command index

Each verifier ran once, over its own run file, with its output held away from
the reference directory:

```
python3 hack/polytime/furiosa-npu/verify-rngd-<name>.py \
  /mnt/build/polytime-npu-work/runs/<name>.jsonl \
  --output /mnt/build/polytime-npu-work/runs/<name>-evidence.json
```

for `<name>` in `fetch-modes`, `contraction`, `accumulators`, `vector-units`,
`nonlinear`, `sparse`, `multi-pe`, `architectures`, `performance`,
`pcie-transport`, `register-file`, `training` and `fft`.

The assembler ran three times, each with its output held away from the
reference directory:

```
python3 hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py \
  --references /mnt/build/polytime-npu-work/assemble/baseline \
  --output /mnt/build/polytime-npu-work/assemble/baseline-requirements.json

python3 hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py \
  --references /mnt/build/polytime-npu-work/assemble/overlay \
  --output /mnt/build/polytime-npu-work/assemble/overlay-requirements.json

python3 hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py \
  --references contrib/polytime-machine-npu/tests/reference \
  --output /mnt/build/polytime-npu-work/assemble/ondisk-requirements.json
```

The three runs answer 14, 64 and 64 of the 105 fields, and the overlay and the
on-disk runs agree field for field on all fifteen rows.
