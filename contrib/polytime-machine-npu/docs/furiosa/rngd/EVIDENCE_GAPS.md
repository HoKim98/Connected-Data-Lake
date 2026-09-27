# RNGD Acceptance Evidence Gaps

**목차**

- [1. Scope](#section-1)
- [2. How a field turns true](#section-2)
- [3. The shared QEMU gate](#section-3)
- [4. Requirement rows](#section-4)
- [5. Conditions that need a producer change](#section-5)
- [6. Producer command index](#section-6)

<a id="section-1"></a>

## 1. Scope

`hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py` derives fifteen
requirement rows with seven acceptance fields each, and writes them to
`contrib/polytime-machine-npu/tests/reference/rngd-acceptance-requirements.json`.
`hack/polytime/furiosa-npu/validate-rngd-end-to-end.py` reads that file and
requires all seven fields of all fifteen rows.

This specification names, for every field that currently answers `false`, the
script that produces its evidence, the evidence file, the JSON property the
assembler reads and the condition that property satisfies. It is the sheet the
next hardware run works from.

State when this sheet was written: 15 rows, 105 fields, 78 fields true, 7 rows
complete. The command of section 2 prints that state, and the repository
answers it with the outside build tree present and with it hidden alike.

All evidence paths are relative to `contrib/polytime-machine-npu/tests/reference/`.
All producer paths are relative to `hack/polytime/furiosa-npu/`.
All implementation paths are relative to `contrib/polytime-machine-npu/`.

<a id="section-2"></a>

## 2. How a field turns true

Each row owns one condition function in the assembler. A field answers `true`
when every clause of its condition holds over the evidence on disk. A clause
reads one of four shapes:

| Shape | Meaning |
| --- | --- |
| Document property | A named key of the evidence document carries a value of the stated kind. |
| Case property | Every element of the document's `cases` array carries the stated key with the stated value. |
| Enumeration | The case count equals the declared mode space, and every case name is distinct. |
| Cross file | A second pinned artifact carries the property the row's condition names. |

An absent evidence file, an evidence file whose `cases` array is empty, and an
evidence file whose verification flag reads `false` each leave every field of
that row `false`.

<a id="section-3"></a>

## 3. The shared QEMU gate

Thirteen of the fifteen rows answer `vm_verified` through `vm_suite_verified`,
which holds three clauses over one file:

| Item | Value |
| --- | --- |
| Producer | `validate-npu-vm.py` |
| Evidence | `rngd-linux-vm.json` |
| Property | `passed` | 
| Condition | `passed == true` and `numerical_tasks_passed == true`, the row's suite name appears in the document, and `tests/<suite>.rs` is a file the crate carries. |

`numerical_tasks_passed` is `true`. Every suite name appears in the document
and every `tests/<suite>.rs` is present. `passed` is `false`, so all thirteen
`vm_verified` fields are `false`. `passed` holds only when every row of `tests`
carries `outcome` in `("passed", "skipped")`. Three conditions leave it open:

1. **The `--no-default-features` configuration does not build.** Thirty-seven
   rows carry `outcome: "not built"`. The recorded `reason` names
   `src/arch/furiosa/rngd/transport.rs`: `vec!` at lines 1655, 1658, 1660 and
   868, `format!` at 547 and 593, `Vec` at 522, 539, 568, 585, 766, 867 and
   further, `String` at 546 and 592. A local
   `cargo test -p polytime-machine-npu --no-default-features --no-run`
   reproduces the same errors. Condition: `transport.rs` compiles without the
   default features, so every expected target delivers an executable.
2. **The `model_coverage` harness recorded a failure.** The pinned row carries
   `cases: 4, passed: 2, failed: 2, outcome: "failed"`. The same target now
   passes 4 of 4 locally, so the recorded failure is stale. Condition: a fresh
   guest run records `outcome: "passed"` for `model_coverage`.
3. **The `virt_pci` source carries no harness row.** `integration_test_sources`
   names `virt_pci` and `sources_without_a_passing_harness` names it, while
   `tests` carries no row for it under either configuration. The target builds
   and passes 27 of 27 cases locally. Condition: a fresh guest run carries a
   `virt_pci` row with `outcome: "passed"`.

One re-run of `validate-npu-vm.py` after `transport.rs` builds without default
features closes all thirteen `vm_verified` fields. The suite names the rows
require are `pcie_transport`, `register_file_modes`, `fetch_modes`,
`contraction_modes`, `accumulator_modes`, `vector_units`, `nonlinear_modes`,
`sparse_addressing`, `training_updates`, `fft_transform`, `multi_pe`,
`model_architectures` and `published_performance`.

<a id="section-4"></a>

## 4. Requirement rows

### 4.1 All TUC instructions and operand semantics

Every field answers `true`. `rngd-opcode-universe.json` carries 128 opcodes with
four probes each and `hardware_instruction_universe_established: true`;
`rngd-instruction-semantics.json` carries `semantic_table_complete: true` with
`semantic_completion` and `universal_examples` on every one of the 128 rows;
`tests/opcode_universe.rs` is present. No open field.

### 4.2 DMA including indirect source and destination

Every field answers `true`. `rngd-indirect-dma.json` carries
`address_entry_verified: true` and `tests/indirect_dma.rs` is present. No open
field.

### 4.3 PCI and MMIO transport

Producer: `verify-rngd-pcie-transport.py`. Evidence: `rngd-pcie-transport.json`,
`rngd-control-source.json`, `rngd-current-build.json`.

`rngd-pcie-transport.json` carries `pcie_transport_verified: true`, a 64-character
`run_sha256`, `groups` matching the `group` tally of its cases, `encoded ==
model`, `observed == model`, `transported: true` and `matches_model: true` on
every case, and an empty `faults`. Six fields answer `true`.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `pcie_transport`. |

### 4.4 TRF and VRF modes

Producer: `verify-rngd-register-file.py`. Evidence: `rngd-register-file.json`,
`rngd-packed-fields.json`, `rngd-lowering-contracts.json`.

`rngd-register-file.json` carries `register_file_verified: true`, a 64-character
`run_sha256`, `enumerated_modes` equal to its distinct case count, `trf-` and
`vrf-` case-name prefixes, `command_word == model_command_word`, `operands ==
model_operands`, `observed_words == encoded_words`, `observed_opcode == opcode`
and `matches_model: true` on every case, and an empty `misses`. Six fields
answer `true`.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `register_file_modes`. |

### 4.5 All fetch conversions and table lookup

Producer: `verify-rngd-fetch-modes.py`, reading the JSON lines that
`rngd-fetch-modes-probe CHIP BOOT FIRMWARE` prints on the accelerator host.
Evidence: `rngd-fetch-modes.json`, with `rngd-field-catalog.json` and
`rngd-packed-fields.json` already complete.

`implementation` answers `true`: the file names `src/arch/furiosa/rngd/fetch.rs`
and the row's paths `fetch.rs` and `operand.rs` are files the crate carries.
The four mode contracts and `table_response_contract` carry text. Every other
field rests on `cases`, which is `[]`.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `calling_convention` | `rngd-fetch-modes.json` | `cases[group == "table-lookup"].command_word`, `.response`, `.expected_response` | Every table-lookup case carries a string `command_word` and `response == expected_response`. |
| `calling_convention` | `rngd-fetch-modes.json` | `cases[group == "lookup-geometry"].field`, `.expected_word` | Every lookup-geometry case carries a string `field` and a string `expected_word`. |
| `usage` | `rngd-fetch-modes.json` | `conversion_cases`, `mode_cases`, `lookup_geometry_cases`, `table_lookup_cases` | The four counts read 16, 13, 64 and 91, the `group` tally of `cases` equals them, and `len(cases) == modes_enumerated == 184`. |
| `usage` | `rngd-fetch-modes.json` | `cases[group == "conversion"].conversion_code` | The set of conversion codes equals `{0 … 15}`. |
| `usage` | `rngd-fetch-modes.json` | `cases[group == "fetch-mode"].mode_code` | The set of mode codes equals `{0, 1, 2, 3}`. |
| `expected_results` | `rngd-fetch-modes.json` | `cases[].matches_model`, `cases_missing_their_model` | Every case carries `matches_model: true` and `cases_missing_their_model` is empty, together with the two code sets above. |
| `examples` | `rngd-fetch-modes.json` | `cases[].case`, `cases[].group` | Every case name is distinct, every case carries a string `group`, and the enumeration above holds. |
| `native_verified` | `rngd-fetch-modes.json` | `fetch_modes_verified`, `run_sha256` | `fetch_modes_verified == true` and `run_sha256` is 64 characters. |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `fetch_modes`. |

### 4.6 BF16, FP8, INT8 and INT4 contraction

Producer: `verify-rngd-contraction.py`, reading the JSON lines that
`rngd-contraction-probe CHIP BOOT FIRMWARE` prints on the accelerator host.
Evidence: `rngd-contraction.json`, with `rngd-complete-acceptance-run-1.json`
already present.

The evidence on disk carries `contraction_verified: false`, `cases: []` and
`recovered_rules` alone. Every field is open.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `implementation` | `rngd-contraction.json` | `implementation` | Reads `src/arch/furiosa/rngd/dot.rs`, which is the row's only implementation path. |
| `calling_convention` | `rngd-contraction.json` | `precision_field_contract` | Carries text. |
| `calling_convention` | `rngd-contraction.json` | `group_rows`, `mode_space`, `modes_enumerated` | `group_rows` reads `{feed_data_type: 256, mac_tree_types: 256, reg_types: 256, type_conversion: 16}`, equals the `group` tally of `cases`, and `len(cases) == mode_space == modes_enumerated == 784` with distinct case names. |
| `calling_convention` | `rngd-contraction.json` | `verified_triple` | Reads `{feed_data_type: 3, mac_tree_types: 4, reg_types: 3}`, and the case names `feed-data-type-3`, `mac-tree-types-4` and `reg-types-3` all appear. |
| `usage` | `rngd-contraction.json` | `driver_example` | Reads `examples/rngd-contraction-probe.rs`, a file the crate carries. |
| `usage` | `rngd-contraction.json` | `cases[].expected_readings` | The union of the prefixes before `/` across every case's `expected_readings` list covers `int4`, `int8`, `float8e4m3`, `float8e5m2` and `bfloat16`. See section 5.1. |
| `expected_results` | `rngd-contraction.json` | `cases[].matches_model`, `cases[].outcome` | Every case carries `matches_model: true` and `outcome` in `{"retired", "held"}`. |
| `expected_results` | `rngd-contraction.json` | `cases[required == true].identified_reading` | Each of the four required cases carries `outcome: "retired"`, `matches_model: true`, `observed_lanes == expected_lanes` and `identified_reading == "bfloat16/binary32"`. See section 5.1. |
| `expected_results` | `rngd-contraction.json` | `reference_model` | Carries text. |
| `examples` | `rngd-contraction.json` | `cases[].candidate_models` | Every case carries a non-empty `candidate_models`, together with the required-case clause and the precision union above. See section 5.2. |
| `native_verified` | `rngd-contraction.json` | `contraction_verified`, `run_sha256` | `contraction_verified == true` and `run_sha256` is 64 characters. |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `contraction_modes`. |

### 4.7 Temporal and spatial accumulators

Producer: `verify-rngd-accumulators.py`, reading the JSON lines that
`rngd-accumulators-probe CHIP BOOT FIRMWARE` prints on the accelerator host.
Evidence: `rngd-accumulators.json`, with `rngd-accumulator-candidates-native.json`
already present.

`implementation` answers `true`: the file names `src/arch/furiosa/rngd/commit.rs`,
the row's only implementation path. `block_contract`, `modes_enumerated` (863),
`readback_contract` and the read-back masks are present. `cases` is `[]` and the
file predates three contract keys the current producer writes.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `calling_convention` | `rngd-accumulators.json` | `mode_word_contract`, `record_contract` | Both carry text, beside the `block_contract` already present. |
| `calling_convention` | `rngd-accumulators.json` | `cases[].model_block`, `cases[].observed_block` | Every case carries both as strings and `observed_block == model_block`. |
| `usage` | `rngd-accumulators.json` | `family_sizes`, `modes_enumerated` | `family_sizes` is an object whose values sum to 863, `len(cases) == modes_enumerated == 863`, and every case name is distinct. |
| `usage` | `rngd-accumulators.json` | `axes` | Reads `["temporal", "spatial"]`, and for each axis at least one case name contains `-temporal-` or `-spatial-`. |
| `usage` | `rngd-accumulators.json` | `axis_contract` | Carries text. |
| `expected_results` | `rngd-accumulators.json` | `cases[].matches_model`, `cases[].encoder_matches_model`, `cases_missing_their_model`, `cases_missing_the_encoder` | Every case carries both flags as `true` and both miss lists are empty, together with the enumeration above. |
| `examples` | `rngd-accumulators.json` | `cases[].model_block`, `axes` | The enumeration, the block equality and the axis coverage above all hold. |
| `native_verified` | `rngd-accumulators.json` | `accumulators_verified`, `run_sha256` | `accumulators_verified == true` and `run_sha256` is 64 characters. |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `accumulator_modes`. |

### 4.8 Vector arithmetic, predicates and indexers

Producer: `verify-rngd-vector-units.py`, reading the JSON lines that
`rngd-vector-units-probe CHIP BOOT FIRMWARE` prints on the accelerator host.
Evidence: `rngd-vector-units.json`, with `rngd-vector-semantics.json` and
`rngd-vector-units-native.json` already complete.

The evidence on disk reads `{"vector_units_verified": false, "cases": []}`.
Every field is open.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `implementation` | `rngd-vector-units.json` | `implementation`, `task_builder` | `implementation` reads `src/arch/furiosa/rngd/vector.rs` and `task_builder` reads `src/arch/furiosa/rngd/arithmetic.rs:unit_task`; both paths are among the row's implementation paths. |
| `calling_convention` | `rngd-vector-units.json` | `arithmetic_contract`, `operation_nibble_contract`, `predicate_contract`, `argument_contract`, `indexer_contract` | All five carry text. |
| `calling_convention` | `rngd-vector-units.json` | `task_builder` | Names `fn unit_task`, which `src/arch/furiosa/rngd/arithmetic.rs` defines. |
| `calling_convention` | `rngd-vector-units.json` | `cases[group == "fixed-point-mode"].mode_word` | Every fixed-point case carries a numeric `mode_word` whose low nibble equals its `op_mode`. |
| `usage` | `rngd-vector-units.json` | `driver_example` | Reads `examples/rngd-vector-units-probe.rs`, a file the crate carries. |
| `usage` | `rngd-vector-units.json` | `cases[].group` | The `group` tally carries a non-zero count for each of `arithmetic`, `op-mode-universe`, `fixed-point-mode`, `predicate`, `argument-mode`, `argument-mode-join` and `indexer`, the counts sum to `len(cases)`, and every case name is distinct. The producer fixes 272 op-mode-universe rows, 11 fixed-point rows, 5120 predicate rows, 32 argument-mode rows, 16 argument-mode-join rows, 314 indexer rows and 44 distinct unit/mode pairs. |
| `usage` | `rngd-vector-units.json` | `predicate_ports`, `indexer_fields`, `fixed_point_encoders`, `unit_mode_pairs` | All four are non-empty lists. |
| `usage` | `rngd-vector-units.json` | `cases[group == "op-mode-universe"].op_mode` | The set of nibbles equals `{0 … 15}`. |
| `expected_results` | `rngd-vector-units.json` | `cases[].matches_model` | Every case carries `matches_model: true`. |
| `expected_results` | `rngd-vector-units.json` | `cases[group == "predicate"].predicate_holds`, `.target` | Every predicate case carries a boolean `predicate_holds` and a `target` the `predicate_ports` list names. |
| `expected_results` | `rngd-vector-units.json` | `fixed_point_contract`, `magnitude_clip_contract` | Both carry text. |
| `examples` | `rngd-vector-units.json` | `cases[group == "predicate"]` | The enumeration and the predicate clause above hold; `rngd-vector-units-native.json` already carries `cases`. |
| `native_verified` | `rngd-vector-units.json` | `vector_units_verified`, `run_sha256` | `vector_units_verified == true` and `run_sha256` is 64 characters. |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `vector_units`. |

### 4.9 All nonlinear modes and special values

Producer: `verify-rngd-nonlinear.py`, reading the JSON lines that
`rngd-nonlinear-probe CHIP BOOT FIRMWARE` prints on the accelerator host.
Evidence: `rngd-nonlinear.json`, with `rngd-float-fields.json` and
`rngd-activation-vm.json` already complete.

`implementation` and `calling_convention` answer `true`: the file names
`src/arch/furiosa/rngd/float.rs` and `src/arch/furiosa/rngd/activation.rs`, all
three mode contracts carry text, and `rngd-float-fields.json` carries both
`route_fields` and `fpu_conversion_table`. `modes_enumerated` reads 295 and
`special_values` reads 24. `cases` is `[]`.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `usage` | `rngd-nonlinear.json` | `cases[].case` | Case names carry 16 `fpu-mode-` prefixes, 16 `exp-mode-` prefixes, 256 `commit-conversion-` prefixes and at least one `composed-` prefix, the four counts sum to `len(cases)`, `len(cases) == modes_enumerated == 295`, and every name is distinct. |
| `expected_results` | `rngd-nonlinear.json` | `cases[].matches_model`, `missed_cases` | Every case carries `matches_model: true` and `missed_cases` is empty. |
| `expected_results` | `rngd-nonlinear.json` | `cases[].values` | Every matching case carries a `values` list of exactly `special_values` (24) entries, each with `matches: true` and a non-null `observed_bits`. |
| `examples` | `rngd-nonlinear.json` | `cases[].values`, `cases[].case` | The enumeration and the special-value clause above hold; `rngd-activation-vm.json` already carries `cases`. |
| `native_verified` | `rngd-nonlinear.json` | `nonlinear_verified`, `run_sha256` | `nonlinear_verified == true` and `run_sha256` is 64 characters. |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `nonlinear_modes`. |

### 4.10 Sparse hardware addressing

Producer: `verify-rngd-sparse.py`, reading the JSON lines that
`rngd-sparse-probe CHIP BOOT FIRMWARE` prints on the accelerator host. Evidence:
`rngd-sparse.json`, with `rngd-virtual-model.json` already present.

The evidence on disk carries `sparse_verified: false`, `rules` and `cases: []`,
and none of the contract or path keys the current producer writes. Every field
is open. The producer computes `model_rows` and `observed_rows` itself and adds
them to each row, so the probe answers the remaining case properties.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `implementation` | `rngd-sparse.json` | `implementation`, `task_builder` | `implementation` reads `src/arch/furiosa/rngd/addressing.rs` and `task_builder` reads `src/arch/furiosa/rngd/task.rs:dma_descriptor_task`; both paths are among the row's implementation paths. |
| `calling_convention` | `rngd-sparse.json` | `iterator_contract`, `opcode_contract`, `index_contract` | All three carry text. |
| `calling_convention` | `rngd-sparse.json` | `task_builder` | Names `fn dma_descriptor_task`, which `src/arch/furiosa/rngd/task.rs` defines. |
| `usage` | `rngd-sparse.json` | `driver_example` | Reads `examples/rngd-sparse-probe.rs`, a file the crate carries. |
| `usage` | `rngd-sparse.json` | `modes_enumerated`, `cases[].case` | `len(cases) == modes_enumerated == 115` and every case name is distinct. |
| `usage` | `rngd-sparse.json` | `cases[].case` | Case names carry the six families `gather`, `scatter`, `csr`, `csc`, `dual` and `product` as substrings. |
| `expected_results` | `rngd-sparse.json` | `cases[].matches_model`, `.unmodelled_iterations`, `.observed_rows`, `.model_rows` | Every case carries `matches_model: true`, `unmodelled_iterations == 0`, an `observed_rows` list and `observed_rows == model_rows`. |
| `expected_results` | `rngd-sparse.json` | `compressed_contract` | Carries text. |
| `examples` | `rngd-sparse.json` | `cases[]` | The enumeration, the family coverage and the walk clause above all hold. |
| `native_verified` | `rngd-sparse.json` | `sparse_verified`, `run_sha256` | `sparse_verified == true` and `run_sha256` is 64 characters. |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `sparse_addressing`. |

### 4.11 Training gradients and updates

Producer: `verify-rngd-training.py`. Evidence: `rngd-training.json`, with
`rngd-virtual-model.json` already present.

`rngd-training.json` carries `training_verified: true`, a 64-character
`run_sha256`, a `families` map whose names sum to `modes_enumerated`, one
`window` on every case, `checks` whose entries all carry `matches: true` with at
least one `exact: true`, `descending_holds: true` on every case carrying
`descending_labels`, and an empty `failures`. Six fields answer `true`.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `training_updates`. |

### 4.12 FFT

Producer: `verify-rngd-fft.py`. Evidence: `rngd-fft.json`, with
`rngd-virtual-model.json` already present.

`rngd-fft.json` carries `fft_verified: true`, a 64-character `run_sha256`, both
sample domains, both directions, radices `{2, 4, 8, 16}`, at least nine distinct
power-of-two `points`, a `task_digest`, positive `butterfly_groups`, positive
`device_operations` and an `arena_base` on every case, `matches_reference: true`
with `max_absolute_error` inside `tolerance`, a `hermitian_gap` count equal to
`hermitian_cases`, and `observed_head` matching the length of `expected_head`.
Six fields answer `true`.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `fft_transform`. |

### 4.13 Multi-PE and multi-card execution

Producer: `verify-rngd-multi-pe.py`, reading the JSON lines that
`rngd-multi-pe-probe CHIP BOOT FIRMWARE [PEER_CHIP]` prints on the accelerator
host, or the pinned evidence when it is given no run. Evidence:
`rngd-multi-pe.json`, with `rngd-network-native.json` already complete.

`implementation`, `calling_convention`, `usage` and `examples` answer `true`:
the file names `src/arch/furiosa/rngd/transport.rs`, all four contracts carry
text, `cards` reads `[0, 1]`, `card_modes` reads 2566, `case_count` and
`len(cases)` both read 5134, the `phase` tally equals the declared phase case
counts, both cards publish the same 2566 case names, `card-to-card` carries two
cases and `message-send` carries 256, and `request-word` cases carry a string
`observed` with numeric `dma_tag_id` and `profile_id`.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `expected_results` | `rngd-multi-pe.json` | `cases[].matches_model` | Every one of the 5134 cases carries `matches_model: true`. 306 carry `false` today. |
| `expected_results` | `rngd-multi-pe.json` | `miss_count`, `missed_cases` | `miss_count == 0` and `missed_cases` is empty. They read 307 today. |
| `expected_results` | `rngd-multi-pe.json` | `phases.<name>.misses` | Every phase carries `misses: 0`. Today `remote-windows` carries 240, `trampoline` 64 and `card-to-card` 2. |
| `expected_results` | `rngd-multi-pe.json` | `recomputation_failures` | Empty. It holds 240 case names today, the unrouted data-aperture reads. |
| `native_verified` | `rngd-multi-pe.json` | `multi_pe_verified` | `multi_pe_verified == true`. `run_sha256` is already 64 characters. |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `multi_pe`. |

`misses` counts the verdicts the probe formed on the accelerator host when it
printed each row of run `e123cbcb`. The probe now carries the rules
`MULTI_PE_SEMANTICS.md` states, so a fresh run turns the 64 completion rows
and the 2 card-to-card rows of that count. `recomputation_failures` counts the
cases the verifier's own model misses, and one family fills it.

One family stays unpredicted and one rule misses one recorded answer:

1. The words a read of an unrouted data-aperture entry answers follow no rule
   over the case inputs. Run `e123cbcb` answered
   `0xf768000000000065 0xf768000000007821 0xf768000000007829
   0xf768000000007831` on all 240, run `c272e85e` answered
   `0xf76800000000006c 0xf768000000007829 0xf768000000007831
   0xf768000000007839` on all 240, and run `ea6d74c3` answered four zero
   words on all 240 with a task that issues the aperture read alone. The
   `zero-landing-line` candidate predicts 0 of 240 in each of the two
   nonzero runs and 240 of 240 in `ea6d74c3`. 240 cases, open.
2. The card-to-card rule, a receive holds in a session that publishes one
   peer, explains five of the six directions the three runs record. Run
   `c272e85e` answered "RNGD task launch failed" to its `npu0-to-npu1`
   receive on the same inputs. 1 case, open, and outside the pinned run.

Four earlier misses are repaired, and `reconciled_misses` in the same file
states each cause and the change that removed it:

1. `self_remote_base` and `pert_isr` read zero because PERT leaves the task half
   of the shared tail zero. The identity task publishes both slots from
   `self_cluster_pe_base` of the live `npu_vid` and `pe_id` and from its own
   `ret` handler, and restores both to zero before it exits. 4 cases.
2. The fusion and slot-mask probes place the task image below `SHARED_FIELDS_ADDR`
   and predict that a mask naming a peer waits. The image predicate names
   `TASK_IMAGE_BASE` (`0x100000`) exactly, and the retirement rule follows
   `self_cluster_pe_base`, which masks the PE index with three, so every mask
   retires. 44 cases.
3. The window sweep models all sixteen data-aperture entries as remote PE
   windows. `get_base_raw_dram` splits the aperture, so the sweep names the
   role of each entry and reads a partition entry beside the DRAM address
   `dram_alias` names. 240 cases.
4. The send, loopback and card-to-card phases address `msg_send` by `npu_id`.
   The destination names the aperture entry `npu_vid` carries, and an own-entry
   send returns when a PE of the running card drains it. 20 cases.
5. The trampoline probe asks for a DMA completion identifier no outstanding
   request carries, and stages a Tensor DMA under `dma_tag_id` to put one in
   flight. `pcie_completion_probe` calls `shared->dma_send` once for each
   request and then enters `TRAMPOLINE_COMPLETE_DMA | identifier`, so the
   selector and the request share one identifier space. A Tensor DMA tag
   rides `dma_w_operand0_t::dma_tag_id` and retires through the TUC `WAIT`
   command instead, which is a separate space. 64 cases.

### 4.14 Full model architectures and checkpoint encodings

Producer: `verify-rngd-architectures.py`, reading the JSON lines that
`rngd-architectures-probe CHIP BOOT FIRMWARE` prints on the accelerator host.
Evidence: `rngd-architectures.json`, with `rngd-model-coverage.json`,
`rngd-model-fixtures.json` and `ollama-catalog.json` defining the pending
full-model contract.

The evidence on disk reads `{"architectures_verified": false, "cases": []}`.
Every field is open. The model coverage file now records
`models_awaiting_a_decoder: 240`, `ready_fraction: 0.0`, and
`required_models: 240`. The catalog has 240 names and exhausted pages; the
fixtures are synthetic safetensors shape examples. Hardware row T14 stays
open until complete checkpoints execute through PolyASM in the VM.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `implementation` | `rngd-architectures.json` | `implementation`, `checkpoints` | `implementation` reads `src/arch/furiosa/rngd/model.rs` and `checkpoints` reads `src/arch/furiosa/rngd/tensor.rs`; both are the row's implementation paths. |
| `calling_convention` | `rngd-architectures.json` | `method` | Carries text. |
| `calling_convention` | `rngd-architectures.json` | `cases[].identity_published`, `.receipt_published`, `.receipt`, `.checkpoint_digest` | Every case carries both flags as `true`, a string `receipt` and a string `checkpoint_digest`. |
| `usage` | `rngd-architectures.json` | `driver_example` | Reads `examples/rngd-architectures-probe.rs`, a file the crate carries. |
| `usage` | `rngd-architectures.json` | `architectures`, `cases[].case` | Every case name is distinct and `len(cases) == architectures`. See section 5.3. |
| `usage` | `rngd-model-coverage.json` | `native_architectures` | The PolyASM VM implementation registry currently lists zero whole-model names; any future name must have matching VM cases. |
| `expected_results` | `rngd-architectures.json` | `cases[].matches_model`, `.logits`, `.model_logits` | Every case carries `matches_model: true`, a non-empty `logits` list and a `model_logits` list of the same length. |
| `expected_results` | `rngd-architectures.json` | `architecture_axes`, `axis_values`, `cases[].axes` | `architecture_axes` names the eleven non-encoding axes, every value of every axis appears in some case's `axes`, and `axis_values == 49`, the sum of the axis value counts. |
| `expected_results` | `rngd-architectures.json` | `agreement` | Carries text. |
| `examples` | `rngd-architectures.json` | `cases[].receipt` | The enumeration and the receipt clause above hold; `rngd-model-fixtures.json` already names safetensors. |
| `native_verified` | `rngd-architectures.json` | `architectures_verified`, `run_sha256` | `architectures_verified == true` and `run_sha256` is 64 characters. |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `model_architectures`. |

### 4.15 Matched published-model performance

Producer: `verify-rngd-performance.py` for the measurement side, reading the
JSON lines that `rngd-performance-probe` prints on the accelerator host.
Evidence: `rngd-performance.json` and `rngd-published-performance.json`.

`rngd-performance.json` is complete: `performance_verified: true`, a
64-character `run_sha256`, 60 required cases named
`<claim>/<metric>/<clock>` over ten claims, three metrics and two clocks, all
60 in `claims_reached`, an empty `claims_unreached`,
`matches_measurement_model: true`, `schedule_holds: true`, `launches_retired ==
launches_planned`, `device_span_inside_host_span: true`, a positive
`device_counter_frequency` on every `device-cntvct` case, and positive
`observed_tokens_per_second`, `published_tokens_per_second`,
`ratio_against_published` and `per_stream_target_tokens_per_second` on every
case. Four fields answer `true`.

The three open fields all rest on one clause over the pinned publication.

| Open field | Evidence | Property | Condition |
| --- | --- | --- | --- |
| `examples` | `rngd-published-performance.json` | `targets[].native_measurement`, `targets[].passed` | Every target carries a non-null `native_measurement` and `passed: true`. Both targets carry `null` and `false` today. |
| `native_verified` | `rngd-published-performance.json` | `targets[].native_measurement`, `targets[].passed` | The same clause, beside `performance_verified: true` and the 60 reached claims already on disk. |
| `vm_verified` | `rngd-linux-vm.json` | `passed` | Section 3, suite `published_performance`. |

The acceptance gate in `validate-rngd-end-to-end.py` reads the same file through
`require_target` and holds two further conditions over each target's
`conditions` object, which the sheet records so one run satisfies both readers:

| Target | Property | Condition |
| --- | --- | --- |
| `qwen3:32b` | `conditions.precision`, `conditions.prompt_tokens`, `conditions.generated_tokens` | Each names the published value rather than `null`, and the measured receipt reports the same value. |
| `gpt-oss-120b` | `conditions.batch_size`, `conditions.prompt_tokens`, `conditions.generated_tokens` | Each names the published value rather than `null`, and the receipt's `driver` is one of the two `required_drivers`. |

<a id="section-5"></a>

## 5. Conditions that need a producer change

Three conditions cannot turn true from a hardware run alone, because the
property the assembler reads is one no producer writes today. Each takes a
change before the run, so the run records evidence that closes its field.

### 5.1 The contraction probe publishes no reading names

`assemble-rngd-hardware-coverage.py` reads `cases[].expected_readings` for the
precision union of the `usage` field and `cases[required == true].identified_reading`
for the `expected_results` field. `examples/rngd-contraction-probe.rs` publishes
`model`, `candidate_models`, `expected_lanes` and `observed_lanes`, and no
`expected_readings` or `identified_reading`. Condition: the probe publishes
`expected_readings` as the list of `<precision>/<rendering>` names the mode
admits, and publishes `identified_reading` as the single name the retired lanes
select, which reads `bfloat16/binary32` on the four required cases.

### 5.2 The contraction examples clause and the held rows disagree

`examples` holds `bool(case["candidate_models"])` over every case, while
`verify-rngd-contraction.py:check_row` rejects a row whose `expected_outcome` is
`held` and which carries a lane model. The mode space holds by design:
`mac_tree_types` codes 5 through 7 and `type_conversion` code 15 retire as held
tasks. The clause therefore answers `false` for any complete run. Condition:
the `examples` clause reads `candidate_models` on the retired cases only, so a
held case satisfies the field by holding.

### 5.3 The architecture enumeration compares two different counts

`architecture_fields` holds `len(cases) == evidence["architectures"]`.
`verify-rngd-architectures.py` publishes `architectures` as the count of
distinct decoder architectures, which is 30, and publishes 36 cases: the 30
architectures plus six cases that hold the architecture fixed so the checkpoint
encoding alone separates them. It publishes the case count separately as
`cases_run`. The clause therefore answers `false` for any complete run.
Condition: the enumeration clause reads `cases_run` for the case count and keeps
`architectures` for the architecture count.

<a id="section-6"></a>

## 6. Producer command index

Each probe runs on the accelerator host and prints one JSON object per line.
The verifier reads those lines as its `run` argument and writes the evidence
file the assembler reads.

| Row | Probe | Verifier | Evidence |
| --- | --- | --- | --- |
| 4.5 | `rngd-fetch-modes-probe CHIP BOOT FIRMWARE` | `verify-rngd-fetch-modes.py RUN` | `rngd-fetch-modes.json` |
| 4.6 | `rngd-contraction-probe CHIP BOOT FIRMWARE` | `verify-rngd-contraction.py RUN` | `rngd-contraction.json` |
| 4.7 | `rngd-accumulators-probe CHIP BOOT FIRMWARE` | `verify-rngd-accumulators.py RUN` | `rngd-accumulators.json` |
| 4.8 | `rngd-vector-units-probe CHIP BOOT FIRMWARE` | `verify-rngd-vector-units.py RUN` | `rngd-vector-units.json` |
| 4.9 | `rngd-nonlinear-probe CHIP BOOT FIRMWARE` | `verify-rngd-nonlinear.py RUN` | `rngd-nonlinear.json` |
| 4.10 | `rngd-sparse-probe CHIP BOOT FIRMWARE` | `verify-rngd-sparse.py RUN` | `rngd-sparse.json` |
| 4.13 | `rngd-multi-pe-probe CHIP BOOT FIRMWARE [PEER_CHIP]` | `verify-rngd-multi-pe.py RUN` | `rngd-multi-pe.json` |
| 4.14 | `rngd-architectures-probe CHIP BOOT FIRMWARE` | `verify-rngd-architectures.py RUN` | `rngd-architectures.json` |
| 4.15 | `rngd-performance-probe` | `verify-rngd-performance.py RUN` | `rngd-performance.json` |
| 3 | none | `validate-npu-vm.py` | `rngd-linux-vm.json` |

Each verifier takes `--output` and `--binary`. `--output` defaults to the
evidence path in the table. `--binary` pins the digest of the probe executable
the run used.

After the evidence lands, one command rebuilds the requirement sheet:

```
python3 hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py
```

It writes `contrib/polytime-machine-npu/tests/reference/rngd-acceptance-requirements.json`
and prints `fields_verified` out of `fields_total`, which reads 78 of 105
today, over 7 complete rows.
