# RNGD Technical Reference Index

**목차**

- [1. Reference Rules](#section-1)
- [2. Evidence Files](#section-2)
- [3. Implementation Files](#section-3)
- [4. Analysis Interfaces](#section-4)
- [5. Detailed Source Anchors](#section-5)


<a id="section-1"></a>

## 1. Reference Rules

자료는 파일명, hash, JSON field 경로로 식별한다. 특정 실행의 코드 identity는 해당
자료의 source hash로 결정한다. 소스 파일의 존재는 장치 적합성의 증거가 아니다.
결과 자료는 fixture의 입력·출력·전제와 함께 해석해야 한다.

<a id="section-2"></a>

## 2. Evidence Files

| 자료 | SHA256 | 최상위 구조 |
| --- | --- | --- |
| [README.md](../../../tests/reference/README.md) | a8a304e5a0582eafa6040d376aec4aa0c3f69bb3e36a7054bca31fa181300445 | binary / text reference |
| [build-evidence/complete-examples.log](../../../tests/reference/build-evidence/complete-examples.log) | 12a1408c2c5e54137d42fdd58aaffd41561dafd38e654f61a2b569e0d10ba69d | binary / text reference |
| [build-evidence/no-std.log](../../../tests/reference/build-evidence/no-std.log) | 4bd4cb53a79cdda01157bcfe0065ca87ef90305af033b9c38de968d16954f5d6 | binary / text reference |
| [complete-acceptance-run-1/build.log](../../../tests/reference/complete-acceptance-run-1/build.log) | 8d8a9b5f288905a534b9af1e43028896ad6c07796e394c7d27450f740d5370f5 | binary / text reference |
| [complete-acceptance-run-1/evidence-files.json](../../../tests/reference/complete-acceptance-run-1/evidence-files.json) | 8e81b1157607982647591c65b7291a98a6db1767eec6487f6f3167c976467fdf | scope, files |
| [complete-acceptance-run-1/fetch-receipts-240.log](../../../tests/reference/complete-acceptance-run-1/fetch-receipts-240.log) | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 | binary / text reference |
| [complete-acceptance-run-1/fetch-receipts-241.log](../../../tests/reference/complete-acceptance-run-1/fetch-receipts-241.log) | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 | binary / text reference |
| [complete-acceptance-run-1/fetch-receipts-242.log](../../../tests/reference/complete-acceptance-run-1/fetch-receipts-242.log) | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 | binary / text reference |
| [complete-acceptance-run-1/fetch-receipts-243.log](../../../tests/reference/complete-acceptance-run-1/fetch-receipts-243.log) | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 | binary / text reference |
| [complete-acceptance-run-1/fetch-receipts-245.log](../../../tests/reference/complete-acceptance-run-1/fetch-receipts-245.log) | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 | binary / text reference |
| [complete-acceptance-run-1/mistral-native-provenance.json](../../../tests/reference/complete-acceptance-run-1/mistral-native-provenance.json) | 1ca316fdb4190d5b98815706e27e7a56018f09934a4d24f13225021510bdf403 | scope, original_whole_run, native_case, native_manifest, native_source_directory, whole_verdict_changed |
| [complete-acceptance-run-1/model-240.log](../../../tests/reference/complete-acceptance-run-1/model-240.log) | 031260973d224cd5fb3f623584f00ad17ecd086596f23dfffaaf511d5fdee69d | binary / text reference |
| [complete-acceptance-run-1/model-241.log](../../../tests/reference/complete-acceptance-run-1/model-241.log) | d8ca3b3fd520757d45d8288ac0ab57713005f5c0dac2e055ed05416a98a752d8 | binary / text reference |
| [complete-acceptance-run-1/model-242.log](../../../tests/reference/complete-acceptance-run-1/model-242.log) | bb8eed2c17ecc70a48276e51cf48b0bb04614dcee00553c5df45c561d62d761c | binary / text reference |
| [complete-acceptance-run-1/model-243.log](../../../tests/reference/complete-acceptance-run-1/model-243.log) | bde61e3f663b35783982609100b624c5c1991e75ea8344dc141b1ef8be81e5be | binary / text reference |
| [complete-acceptance-run-1/model-244.log](../../../tests/reference/complete-acceptance-run-1/model-244.log) | 82a8f3f7d35b5eab785f8b1dc460da00812ebf4041215bb3a24e3cd8bd24b9c9 | binary / text reference |
| [complete-acceptance-run-1/model-245.log](../../../tests/reference/complete-acceptance-run-1/model-245.log) | f9f32fc0fb294a1de2ebca67cb4414d1f5427448ee5f709f7d0ddda18a704929 | binary / text reference |
| [complete-acceptance-run-1/receipts-240/model-240-comparison.json](../../../tests/reference/complete-acceptance-run-1/receipts-240/model-240-comparison.json) | df9cc2d72b658db83267353aa8d8852da4b0bba16742c01b0c76120a15770a90 | model, revision, model_sha256, reference, acceptance, native, decoded, cases |
| [complete-acceptance-run-1/receipts-240/model-240.json](../../../tests/reference/complete-acceptance-run-1/receipts-240/model-240.json) | 73d626e2bc7c1d3017c505b1dedaf5fa7000130e1b36954ddf2698bc781cd371 | arithmetic, generated_tokens, model, position, prompt_tokens, tokens |
| [complete-acceptance-run-1/receipts-241/model-241-comparison.json](../../../tests/reference/complete-acceptance-run-1/receipts-241/model-241-comparison.json) | 3e932192a07425f71874101eb5c0f976770bf2cce3c99109996a3c4e20a39710 | model, revision, model_sha256, reference, acceptance, native, decoded, cases |
| [complete-acceptance-run-1/receipts-241/model-241.json](../../../tests/reference/complete-acceptance-run-1/receipts-241/model-241.json) | 434783d1b8e6d788c2a2193f5b5cd8fa91c74385accb61fb783c19ed4cd2e705 | arithmetic, generated_tokens, model, position, prompt_tokens, tokens |
| [complete-acceptance-run-1/receipts-242/model-242-comparison.json](../../../tests/reference/complete-acceptance-run-1/receipts-242/model-242-comparison.json) | cead44cb18beba5c849950366f9b5f5ea4f37375e487b84630f95c18947bf5b9 | model, revision, model_sha256, reference, acceptance, native, decoded, cases |
| [complete-acceptance-run-1/receipts-242/model-242.json](../../../tests/reference/complete-acceptance-run-1/receipts-242/model-242.json) | 727cc13b2ba9cb78473cfc9c22d4815c23c2b3e4cf8f2c71c636affcda63da9e | arithmetic, generated_tokens, model, position, prompt_tokens, tokens |
| [complete-acceptance-run-1/receipts-243/model-243-comparison.json](../../../tests/reference/complete-acceptance-run-1/receipts-243/model-243-comparison.json) | e1f09cda4328e29b6c595e5c9914f40bc694f349a29fe994a29eef0ed3ab625e | model, revision, model_sha256, reference, acceptance, native, decoded, cases |
| [complete-acceptance-run-1/receipts-243/model-243.json](../../../tests/reference/complete-acceptance-run-1/receipts-243/model-243.json) | d2137a3c2ef7b75cd02e39ffc7627f386403a0d92a2591067d7b769a8113e42d | arithmetic, generated_tokens, model, position, prompt_tokens, tokens |
| [complete-acceptance-run-1/receipts-244/model-244-0.f32](../../../tests/reference/complete-acceptance-run-1/receipts-244/model-244-0.f32) | ad10fa58248b1611b3cb9878c51655597bd39310603623e7602840192a4edd68 | binary / text reference |
| [complete-acceptance-run-1/receipts-244/model-244-1.f32](../../../tests/reference/complete-acceptance-run-1/receipts-244/model-244-1.f32) | 80a6788c2e87f7a19867ad4811d7656435f72c30e46bc17b6101fd80971b53aa | binary / text reference |
| [complete-acceptance-run-1/receipts-244/model-244-2.f32](../../../tests/reference/complete-acceptance-run-1/receipts-244/model-244-2.f32) | dc71c953207b5e9bedbb9976fb5b70eafcd174f677482b8ac7582331d6e62ab0 | binary / text reference |
| [complete-acceptance-run-1/receipts-244/model-244.json](../../../tests/reference/complete-acceptance-run-1/receipts-244/model-244.json) | 56114c1e320d10dcbb046964ed6fa150e9b6eb3d8fce7151039fd5901fde37ee | arithmetic, generated_tokens, model, position, prompt_tokens, tokens |
| [complete-acceptance-run-1/receipts-245/model-245-comparison.json](../../../tests/reference/complete-acceptance-run-1/receipts-245/model-245-comparison.json) | e4871205998c669f44da380d766f60db3dedcde4ca0d3c72e367317de3f02688 | model, revision, model_sha256, reference, acceptance, native, decoded, cases |
| [complete-acceptance-run-1/receipts-245/model-245.json](../../../tests/reference/complete-acceptance-run-1/receipts-245/model-245.json) | 41ac08732941c1125a26a5a52a773cdb1ec545273bab7171f3898ca8db2b5852 | arithmetic, generated_tokens, model, position, prompt_tokens, tokens |
| [complete-acceptance-run-1/reference-240.log](../../../tests/reference/complete-acceptance-run-1/reference-240.log) | be315bf3e4297f8813378262c015107c3be6be9ae9c058e6319dc9194234cf34 | binary / text reference |
| [complete-acceptance-run-1/reference-241.log](../../../tests/reference/complete-acceptance-run-1/reference-241.log) | 4fd0fea11746a11dd0dc003abf843e622085005beab21294a33895571c283d33 | binary / text reference |
| [complete-acceptance-run-1/reference-242.log](../../../tests/reference/complete-acceptance-run-1/reference-242.log) | e6d12107ff249c031438c45a7cbdfb6edf75cd1895cdb3a1606c7e8cbca5d3ce | binary / text reference |
| [complete-acceptance-run-1/reference-243.log](../../../tests/reference/complete-acceptance-run-1/reference-243.log) | 3d5df8947d699b75adf496bc208e519fc32fb9eb5c8e7e5430013b7609b02463 | binary / text reference |
| [complete-acceptance-run-1/reference-244.log](../../../tests/reference/complete-acceptance-run-1/reference-244.log) | 869478df377ed9149636a696ce7616808428de3fbac98d9f626b6ddbb05eb844 | binary / text reference |
| [complete-acceptance-run-1/reference-245.log](../../../tests/reference/complete-acceptance-run-1/reference-245.log) | 6a19e3a8a13b957051fe0cc9f8ab8f24265fd6f469ee8b4f7410d9fda33c9f2e | binary / text reference |
| [complete-acceptance-run-1/remote-directory.log](../../../tests/reference/complete-acceptance-run-1/remote-directory.log) | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 | binary / text reference |
| [complete-acceptance-run-1/spectral-emit.log](../../../tests/reference/complete-acceptance-run-1/spectral-emit.log) | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 | binary / text reference |
| [complete-acceptance-run-1/spectral-native.log](../../../tests/reference/complete-acceptance-run-1/spectral-native.log) | 79ea9dfb3644926eb72f05da67e24492394d89682df02ef60710ee8e7c345a89 | binary / text reference |
| [complete-acceptance-run-1/spectral-vm.log](../../../tests/reference/complete-acceptance-run-1/spectral-vm.log) | fb9615915f9b29987cf5847b348f089d959f410f24c2b51d3c00b69aa052615e | binary / text reference |
| [complete-acceptance-run-1/upload.log](../../../tests/reference/complete-acceptance-run-1/upload.log) | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 | binary / text reference |
| [image-oracle.rs](../../../tests/reference/image-oracle.rs) | 7efb1d5a77d74b7ea85027e9a1de140e0f3f5794170d0d4ad937bdafa3dd7ea7 | binary / text reference |
| [ollama-catalog.json](../../../tests/reference/ollama-catalog.json) | 0c0eb1b754222e0f8408eea85ea87df1d3051fa96d73d9877060f40ef9f9d5b1 | source, request_headers, pages, models, all_pages_exhausted, coverage |
| [ollama-model-manifests.json](../../../tests/reference/ollama-model-manifests.json) | ce5b0dff2e4b32030302a6ef41548d26274c63fe1b6385f6c6b2764ceefcf6ba | scope, models |
| [ollama-unmanifested.json](../../../tests/reference/ollama-unmanifested.json) | 9cb95d11e0ec36da7639d3fb8c91cb659443c1f09742f5a63ef04d124b3c69fd | scope, entries, cloud_only, resolved, models |
| [rngd-acceptance-requirements.json](../../../tests/reference/rngd-acceptance-requirements.json) | fd69cce025ef49770e91f6c1bcb68c9ad6eb80825faeaa9fe202b6961ef84c7d | hardware_instruction_universe_established, scope, fields, all_requirements_verified, requirements |
| [rngd-accumulator-candidates-native.json](../../../tests/reference/rngd-accumulator-candidates-native.json) | 11cc23c46c8cd212e8715f515349c87b4e0d926f7320bb4b1f9028a9f16f73e3 | method, supported, observations |
| [rngd-accumulators.json](../../../tests/reference/rngd-accumulators.json) | f9b16ae1ff7b466b0480493e904e631b271896352f04aee04be981715ecf91b8 | cases |
| [rngd-activation-vm.json](../../../tests/reference/rngd-activation-vm.json) | 3c4b2b5aefac01421102f1d946d8ff9bf9290987a4b195218a893126966068e6 | layers, failure_cases, kind, task_sha256, cases, rejections, scope |
| [rngd-all-sfr-task.json](../../../tests/reference/rngd-all-sfr-task.json) | 46f686291b80f57bf32b002c1166e108502cc5ff0735fd6db0bc2ace5b6a1da8 | cases |
| [rngd-base-relocation-selection.json](../../../tests/reference/rngd-base-relocation-selection.json) | b3b531fa9711814ea22ca02deb614f38454d00c4ec534e843eaeabfc23db2fda | driver_sha256, entry, selector_entry, cases, scope |
| [rngd-batch-unblock.json](../../../tests/reference/rngd-batch-unblock.json) | 9190262ddcd5989c87922e6b9cbd9b99a8809e99588da466db6a4a2c77d58006 | object_sha256, cases, relocated_rodata_address, producer_values_synthetic, compiler_pipeline_invoked |
| [rngd-bf16-rne-vm.json](../../../tests/reference/rngd-bf16-rne-vm.json) | a46516a93ebbb63735bf3edb9fd820776c95b7b2da0ca706be614e00a1106169 | layers, failure_cases, kind, task_sha256, cases, rejections, scope |
| [rngd-catalog-fixtures.json](../../../tests/reference/rngd-catalog-fixtures.json) | 86e41dc29b1713e7915d6d7e6ec16482e4fd1d1f0772ac025eba0b47adb1e707 | array record |
| [rngd-clock-control.json](../../../tests/reference/rngd-clock-control.json) | bfd60026bc177d39c9afbee108f88390df95e91575f47bf45bd7939edfc6a293 | firmware_sha256, compiler_pipeline_invoked |
| [rngd-command-references.json](../../../tests/reference/rngd-command-references.json) | ae4b2491877ec61b28d3580d78c83095b288c96506020ee865eba25131e26278 | driver_sha256, method, requested_names, functions, relative_relocation_slots |
| [rngd-commit.json](../../../tests/reference/rngd-commit.json) | 361fea14f302eae0d201744e1824ca87576f4afe8fd2c617bf1cbe52a4417f46 | driver_sha256, constructor, conversion_names, typed_output_sha256, original_and_rust_output_sha256, compiler_pipeline_invoked, scope |
| [rngd-complete-acceptance-run-1.json](../../../tests/reference/rngd-complete-acceptance-run-1.json) | 7fd1a82211b658922e8a0b6ac38ee0f536743185cb6d3959a66e11898204f618 | cases, errors, scope, test_category, source_snapshot, synthetic_models, catalog, instruction_contract_sha256 |
| [rngd-completion.json](../../../tests/reference/rngd-completion.json) | 8c0430b86ddd3e61685b0c44d75b5f2e6740226e860e8a4f10434ad5a644637e | tail_sync_cases, object_sha256, cases, interrupt_delivery_simulated, compiler_pipeline_invoked |
| [rngd-compute-native.json](../../../tests/reference/rngd-compute-native.json) | 5cb92bb708a6dcbaf0c0587de225b779f5e5c967144d23cbe4e8de1e2bcb9674 | chip, cases |
| [rngd-compute-vm.json](../../../tests/reference/rngd-compute-vm.json) | 90197ebf101892448a9821ac28bde92b4014deba8b9d1f45e75336dd39d82e46 | cases, rejections, failure_cases |
| [rngd-contraction.json](../../../tests/reference/rngd-contraction.json) | 287d9de8181554eb778378bb1caa6a0842ae52bd4039cdaf1042dc9b680b7420 | cases |
| [rngd-control-native.json](../../../tests/reference/rngd-control-native.json) | 449a38e68e7b13c0bfe9ad2555702be8c05e0097137e9ee240c37fc8d5fb4b6b | chip, compiler_pipeline_invoked, fixture_manifest, results, error |
| [rngd-control-source.json](../../../tests/reference/rngd-control-source.json) | 3b67fc54c86b99914d918c3856e0d93759d3aa3b7a36059b2f5126f15b1ebc27 | schema_version, scope, analysis_kind, call_order, semantic_completion, source_files, definitions, aggregates, named_bitfield_views, plda_address_map, function_contracts, definition_references, control_api_references |
| [rngd-current-build.json](../../../tests/reference/rngd-current-build.json) | d070c835002635880f4c086830a405adebd17b82b3e1f8c3a595ccc3173d9969 | command, exit_code, scope, sources, log_sha256, build_variants |
| [rngd-delivery-index.json](../../../tests/reference/rngd-delivery-index.json) | badf8552593042d6c9f951a48ab58c9e73770fd65876dfa55e154b38745577ae | scope, functional_cases_total, functional_pass_fraction, counter_baseline_utc, files, index_excludes_itself, test_source_files_scope |
| [rngd-direct-network.json](../../../tests/reference/rngd-direct-network.json) | 72379f8d4e6c967fc1f9dade9d6857c0556315647324f8d7ef1b10f5e0037621 | driver_sha256, source_discriminant, name, topology, dimensions, chunk, cases, compiler_pipeline_invoked, scope |
| [rngd-dot-vm.json](../../../tests/reference/rngd-dot-vm.json) | d9406f0d71071a63d08ba9cb99267afb1f763e7072288bca649525f5ad56628a | kind, task_sha256, cases, rejections, failure_cases, scope |
| [rngd-element-offset.json](../../../tests/reference/rngd-element-offset.json) | 83287eb818705b96f430207caa7703a0c44c4d88b9e35bdad5c41468c154aa79 | driver_sha256, conversion, scalar_size_helper, widths_by_type_tag, cases, compiler_pipeline_invoked, limitations |
| [rngd-execute-word.json](../../../tests/reference/rngd-execute-word.json) | e203a1d69865ef373dbb220c5c07f92c71b3f68e9a9d0b714ca50b22297d7aa4 | driver_sha256, serializer, opcode, cases, compiler_pipeline_invoked, limitations |
| [rngd-fetch-access-width.json](../../../tests/reference/rngd-fetch-access-width.json) | dbd72e8342acd288d5ad088f198732aaffff4a560c5d5400de91351cd4b81da6 | driver_sha256, selector, cases, compiler_pipeline_invoked, scope |
| [rngd-fetch-mode.json](../../../tests/reference/rngd-fetch-mode.json) | 96bc0e88d9bff464f2b8dedaa2093e58364644c4b6eeebb7f4ebe2a3a615d900 | driver_sha256, formatter, fields, fetch_modes, compiler_pipeline_invoked, limitations |
| [rngd-fetch-modes.json](../../../tests/reference/rngd-fetch-modes.json) | 7f83e9d089fe99be97c7afb23fd05a372781cff63a40b6f08b5e8aafb8ef3558 | scope, cases |
| [rngd-fetch-volume.json](../../../tests/reference/rngd-fetch-volume.json) | 833de18eaee9621f9e2c1727d526e356c2e057f37b934b400f0c3f2a57d35a69 | driver_sha256, entry, selected_group_tag, cases, flit_cases, parameter_getter_substitution, external_hooks, compiler_pipeline_invoked, limitations |
| [rngd-fft.json](../../../tests/reference/rngd-fft.json) | 352c2cd0d7d8e64e97ccfb179c295fb393ff99955932ea32937c85cb2b607c2f | cases |
| [rngd-field-catalog.json](../../../tests/reference/rngd-field-catalog.json) | eeae09aaba5f564e7f4a62bebcd8fdeae649b7d86146bbb3360c0bc2e49c73d6 | array record |
| [rngd-float-fields.json](../../../tests/reference/rngd-float-fields.json) | f73ac6327fc253b9136f92468b7d890846a1d7640522af512aef05f110d09dcc | elf_sha256, method, arithmetic_offset, fields, fp_route_formatter, route_fields, fpu_mode_tag, fpu_conversion_table, native_modes |
| [rngd-fma-candidates-native.json](../../../tests/reference/rngd-fma-candidates-native.json) | 53926e22e2ee979b08f7d9abd2f4a2120e2cc022722c4daa8ec02160a9a1a9e1 | method, observations |
| [rngd-full-sfr-task.json](../../../tests/reference/rngd-full-sfr-task.json) | 3d83141087096e9d066e1f5e6ae0ffdb45fc290a13e13f251f8953430f25b7d8 | map_bytes, cases |
| [rngd-fxp-sources.json](../../../tests/reference/rngd-fxp-sources.json) | 929ab08a3fa33fc72419f74ab3094f82ccd09329b4578e061130022961b91262 | driver_sha256, rows, shift_mode_cases, add_mode_cases, multiply_mode_cases, compiler_pipeline_invoked |
| [rngd-hardware-config.json](../../../tests/reference/rngd-hardware-config.json) | c3e4b6db6dffac9930f90d3bc267c60b78b850f2204e975134ffce081810c765 | driver_sha256, embedded_config_address, embedded_config_length, embedded_config_sha256, parameters, fetch_size, compiler_pipeline_invoked, limitations |
| [rngd-hardware-coverage-2026-09-24.json](../../../tests/reference/rngd-hardware-coverage-2026-09-24.json) | fd69cce025ef49770e91f6c1bcb68c9ad6eb80825faeaa9fe202b6961ef84c7d | hardware_instruction_universe_established, fields, all_requirements_verified, requirements |
| [rngd-image.hex](../../../tests/reference/rngd-image.hex) | 247d06e58e13c664f25de740648ca616e2d324c594584b347316b88180fb66de | binary / text reference |
| [rngd-indirect-dma.json](../../../tests/reference/rngd-indirect-dma.json) | bb35343ceafd922605c69b4d82ac6feda09682e76a75a02483176ce1e37122a4 | scope, address_entry_contract, list_entry_contract, implementation, task_builder, driver_example, run_sha256, cases, binary_sha256 |
| [rngd-instruction-formatter-dispatch.json](../../../tests/reference/rngd-instruction-formatter-dispatch.json) | 63019fc88539cac3b434cb9ceb3a2645d110d69ed7ed3dcd48c188de52c5f6de | driver_sha256, scope, dispatch |
| [rngd-instruction-semantics.json](../../../tests/reference/rngd-instruction-semantics.json) | f42f59b2141c459ba073d1e9848321cd3b3103fba29dbd20386526cd05d47ac5 | schema_version, opcode_bits, scope, hardware_instruction_universe_established, opcode_universe, serializer_sha256, operand_encoder_sha256, inference_rule, evidence, instructions, packed_record_layouts, lowering_source_contracts, runtime_software_control, compute_operations, reduction_contract, compute_operand_selection, pcie_control, acceptance |
| [rngd-instruction-set.json](../../../tests/reference/rngd-instruction-set.json) | 6a3a570b18d95a2efcf1dc19a274eaa74a65d61ecf029ef4ab7d8cb23ecd6e09 | driver_sha256, method, compiler_pipeline_invoked, variants |
| [rngd-isa-batch-plan.json](../../../tests/reference/rngd-isa-batch-plan.json) | 0c4a8f020b99eab34b4e4bb8db0861ab8d56bfa60cb95efbcda833d0c6329683 | 128 opcode values, 512 encoded probes, semantic evidence status |
| [rngd-integer-add-task.json](../../../tests/reference/rngd-integer-add-task.json) | 950b8ea14f08774f0dcafbcdbea5d2629d3504e1554cda4e0139be863889313e | task_sha256, scope, cases |
| [rngd-integer-add-vm.json](../../../tests/reference/rngd-integer-add-vm.json) | 7d0e42b94d2308b8508eda5be26c1bc6601cded8daf76bff0e13189e110a44f8 | layers, failure_cases, kind, task_sha256, cases, rejections, scope |
| [rngd-integer-affine-task.json](../../../tests/reference/rngd-integer-affine-task.json) | 603f5472ed02104d9c44499e8019675a8bc5411cb8b76216aaf11e6713e664c5 | task_sha256, scope, cases |
| [rngd-integer-affine-vm.json](../../../tests/reference/rngd-integer-affine-vm.json) | fcf760eadd697055f4078026e2638ca5b5bd7158958d0ba5a54c840608c97ce3 | layers, failure_cases, kind, task_sha256, cases, rejections, scope |
| [rngd-integer-mul-task.json](../../../tests/reference/rngd-integer-mul-task.json) | 62e8e15a423cabd9c10f340ecefdf71b42262496e6ae98d87e0db8e0ce3df48d | task_sha256, scope, cases |
| [rngd-integer-mul-vm.json](../../../tests/reference/rngd-integer-mul-vm.json) | 90ad1b9c4f7f2119617cbca349c1436b63b2399224a972c6a877bd08c6e1506e | layers, failure_cases, kind, task_sha256, cases, rejections, scope |
| [rngd-last-dimension.json](../../../tests/reference/rngd-last-dimension.json) | 0d0012b312c84dccfce9754920b0a8a86008a5748c8bbf01cf8f8e4da4dfeca9 | driver_sha256, formatter, conversion_names, fields, no_special_dimension_word, rightmost_valid_count, compiler_pipeline_invoked, limitations |
| [rngd-linux-vm.json](../../../tests/reference/rngd-linux-vm.json) | c2e92be5dfa4453366600340fa7e57542dc0b3131baa4df2751569513257b558 | harnesses, rust_tests, numerical_cases, failure_paths, guest_log_sha256, kernel_sha256, kernel_source, runner_sha256, suites |
| [rngd-lowering-contracts.json](../../../tests/reference/rngd-lowering-contracts.json) | c561614d93d9a0ca8c7d0ad099a8eaed144562194fc4714603d514524eeeb5f3 | schema_version, scope, source_revision, source_files, functions, constants, compiler_pipeline_invoked, hardware_semantic_completion |
| [rngd-main-register-map.json](../../../tests/reference/rngd-main-register-map.json) | 30cb27abc5041ed058e1327602e9b42a75f93342d8f3e0c8349df7a8b94a5895 | array_fields, primitive_formatters, driver_sha256, formatter, components, nested_pointer_offsets, fetch_formatter, commit_formatter, vector_route_formatter, compiler_pipeline_invoked, limitations |
| [rngd-main-routing.json](../../../tests/reference/rngd-main-routing.json) | 90ea464739b9745287c7ee9fe1090f448fe4829e9f3c1cbd11ecb6b81ae1c9c4 | driver_sha256, fragments, field_offsets, cases, compiler_pipeline_invoked, scope |
| [rngd-main-subunits.json](../../../tests/reference/rngd-main-subunits.json) | 2005e2de30fc12d44110800ce1bb542a9020815860e8932ed8bc7aece84514f7 | driver_sha256, leaf_range, leaf_sha256, original_and_rust_output_sha256, compiler_pipeline_invoked, scope |
| [rngd-mlp-vm.json](../../../tests/reference/rngd-mlp-vm.json) | 22d46b6e5d7fea6a6c5d581c4c15d03d4562d163899952340fc4bb6acec2e8f9 | kind, task_sha256, cases, rejections, failure_cases, scope |
| [rngd-mode-fragment.json](../../../tests/reference/rngd-mode-fragment.json) | f02bdb7976bf07704150b05c7479a0173944f3195c2ad4234c39d30b38feb5b2 | driver_sha256, function, compiler_pipeline_invoked, rows |
| [rngd-model-cache-capacity-2026-09-24.json](../../../tests/reference/rngd-model-cache-capacity-2026-09-24.json) | a773ad439803f669dcb0e5c9b6d47bbe33fffa483417162a53c52321b132eeed | catalog_models, resolved_manifests, unresolved_manifests, unique_known_blobs, known_unique_blob_bytes_lower_bound, available_bytes_at_cache, all_at_once_fits_current_free_space |
| [rngd-model-coverage.json](../../../tests/reference/rngd-model-coverage.json) | d85bcad52cf974bf115fbac2ff95050bd2871fc49ab3e8f7ab105467956c3942 | scope, catalog_sha256, manifests_sha256, unmanifested_sha256, cloud_only_models, required_models, classified_architectures, native_architectures, models_with_a_ready_decoder, models_awaiting_a_decoder, families_awaiting_a_decoder, models |
| [rngd-model-fixtures.json](../../../tests/reference/rngd-model-fixtures.json) | 06ca671e05fe72c9bd32e7e15b7dc52cd3bec31a118baba6475f23ed4487ff60 | array record |
| [rngd-native-suite.json](../../../tests/reference/rngd-native-suite.json) | 259b26b9ce81c76ad6bb229a4852890424275dae7e3d9787341c81001afa65b4 | array record |
| [rngd-network-native.json](../../../tests/reference/rngd-network-native.json) | d3f2e604ae40d275a817db75e5443da3ab97fc3a06ccd2b904ddf60dce041106 | device, cases |
| [rngd-network-vm.json](../../../tests/reference/rngd-network-vm.json) | b4af3150d47fbe30919674915ad3eaa063f50c5b968540bd4f88766bad5833a4 | cases |
| [rngd-neural-native.json](../../../tests/reference/rngd-neural-native.json) | 446aa64f272ffd4d1d86418f72b308ae1e154c2ad37826830b7c597794f60b93 | hardware, driver, firmware_sha256, bootloader_sha256, cases, inputs, first_weights, second_weights |
| [rngd-nonlinear.json](../../../tests/reference/rngd-nonlinear.json) | 69a014caf8bbe9609f6c8e7e9bf2a688875b58b44ed132a0da2cd2124f8b55d9 | cases |
| [rngd-opcode-universe.json](../../../tests/reference/rngd-opcode-universe.json) | 07b39eaae7b57342f2c8801f0157bd9cd561d25031722a9412a7451f410afcb4 | scope, hardware_instruction_universe_established, probes_per_opcode, probe_variants, method, implementation, driver_example, sweep_sha256, sweep_rows, decoded_opcodes, decoded_count, named_opcodes, decoded_without_a_pinned_name, named_without_a_decoded_response, opcodes, sweep_binary_sha256 |
| [rngd-packed-fields.json](../../../tests/reference/rngd-packed-fields.json) | 935c88e188b82a4e1e5a69a9ae89f6b305f24806ec4aa333af0d02bb1795c8c2 | driver_sha256, compiler_pipeline_invoked, method, layouts |
| [rngd-packet-words.json](../../../tests/reference/rngd-packet-words.json) | fd222f0552b4e3dcd34d59808edada433cbff491aae225fabfc91144e567dccc | driver_sha256, getter, calculation, cases, substitutions, compiler_pipeline_invoked, limitations |
| [rngd-pcie-transport.json](../../../tests/reference/rngd-pcie-transport.json) | a3f7172897423ebc36d59c28e68134d25a83eedddf2a6e64f10d791a2bac0812 | cases |
| [rngd-performance.json](../../../tests/reference/rngd-performance.json) | 8aa7b5b1c6e6e9f0421e90cf137b17567cd6a61ef7074494641570da75e12e22 | cases |
| [rngd-pipeline2-vm.json](../../../tests/reference/rngd-pipeline2-vm.json) | e6d1fc5425668ed3b90c88421bb3f1bc454f286a4370e4d3b996869e1a880d4f | layers, failure_cases, kind, task_sha256, cases, rejections, scope |
| [rngd-pipeline3-vm.json](../../../tests/reference/rngd-pipeline3-vm.json) | d89ab3e1136dfb4e489348d6567ba5774b7c750504d3311f1f458ee0cf779773 | layers, failure_cases, kind, task_sha256, cases, rejections, scope |
| [rngd-polyasm2-vm.json](../../../tests/reference/rngd-polyasm2-vm.json) | e6d1fc5425668ed3b90c88421bb3f1bc454f286a4370e4d3b996869e1a880d4f | layers, failure_cases, kind, task_sha256, cases, rejections, scope |
| [rngd-polyasm3-vm.json](../../../tests/reference/rngd-polyasm3-vm.json) | d89ab3e1136dfb4e489348d6567ba5774b7c750504d3311f1f458ee0cf779773 | layers, failure_cases, kind, task_sha256, cases, rejections, scope |
| [rngd-published-performance.json](../../../tests/reference/rngd-published-performance.json) | 407c3d77784d0f8b2b7b0a82b60a149c25f8bdba9a5cd74f5e4ec1482fc970cc | scope, model, source_url, source_excerpt, chart_url, chart_sha256, conditions, metric, published_tokens_per_second, published_value_is_approximate, missing_publication_conditions, native_measurement |
| [rngd-qwen-native.json](../../../tests/reference/rngd-qwen-native.json) | c8751bda3a4908d0a7f8f115bab729d45c2fb8114cbab861f22f4fffb16e4c7d | model, revision, model_sha256, reference, acceptance, native, decoded, cases |
| [rngd-register-file.json](../../../tests/reference/rngd-register-file.json) | 8b1bd42ea94b2b98964ede9982151f1d829675ab99bab9f4f52f4550f8a3b956 | cases |
| [rngd-runtime-analysis.json](../../../tests/reference/rngd-runtime-analysis.json) | c18f03892caa58fa9e7195519af5dd4a50d3577657e634b6ba93aedd5ba8b65a | driver_sha256, archive_file_range, archive_sha256, members, compiler_pipeline_invoked, executes_vendor_code |
| [rngd-runtime-native.json](../../../tests/reference/rngd-runtime-native.json) | 5824851ce396f408dc8435a74f0d57fb79014b4b7b9b352726d515cf24654863 | compiler, results |
| [rngd-sfr-fragments.json](../../../tests/reference/rngd-sfr-fragments.json) | 9b5dd28f79f5c39785d12ae57436567e351409e4c85d063d7223edc57ed20da2 | driver_sha256, compiler_pipeline_invoked, slice_descriptor_cases, argument_cases, limitations |
| [rngd-sfr-readback-task.json](../../../tests/reference/rngd-sfr-readback-task.json) | 13621de08dcd0cca9865df47f4c7a64feb03c51a34ae2a813cdb5edeb5b9b6c7 | array record |
| [rngd-sfr-task.json](../../../tests/reference/rngd-sfr-task.json) | e5238ba05c9f9eeda5716292e2ae2f5eafe25aa12e3116f15a49a2e09e32d4ad | task_sha256, cases, limitations |
| [rngd-slice-map-task.json](../../../tests/reference/rngd-slice-map-task.json) | 452da6c9c21925b5a04a3b1f9a5a2f68a2fc4af734e8a6bd34f74e5074fda3f7 | register_writes, compiler_pipeline_invoked |
| [rngd-sparse.json](../../../tests/reference/rngd-sparse.json) | 6b8dd47997c87e22c90ecca07ea8f93f9ba1e18b28a34551f4efbd62c4930ce5 | cases |
| [rngd-split-copy-task.json](../../../tests/reference/rngd-split-copy-task.json) | 76c4d59fd9a585aae63ae857643663c599746671f45895d5b764711ccd8e002f | cases |
| [rngd-spm-linearization.json](../../../tests/reference/rngd-spm-linearization.json) | ce114882100d23b9dd5ead16396c82a1786ddd73568fad23ed24dfa7ad5190e6 | driver_sha256, entry, cases, parameter_getter_substituted, scope |
| [rngd-sram-dma-task.json](../../../tests/reference/rngd-sram-dma-task.json) | 72f90e58aa60a49ee87d0dfc7a2ddde094a2557d2e1ed9e0d346fc69c73959f0 | task_bytes, transfers, cases, dma_emulated, compiler_pipeline_invoked |
| [rngd-stall.json](../../../tests/reference/rngd-stall.json) | cfcaeaa9fcd056ef0ad08575e1895119683ca88e285fbe6e1695f5feee7195c3 | driver_sha256, name, opcode, field_bits, parameter_getter_substituted, scope |
| [rngd-static-analysis.json](../../../tests/reference/rngd-static-analysis.json) | 3c37f1d94159900aee641f0b93b87437592a0682d28fa023958b83ca16452b1e | execute_tensor_unit_internal_tag, single_operand_helper, sha256, fields, relocations, external_symbols, source_locations, vector_mode_dispatch, vector_mode_conversion_table, internal_name_tables, fixed_point_cluster_sources, vector_arithmetic_unit_object_fields, vector_arithmetic_unit_slot_dispatch, fixed_point_unit_mode_links, lowered_fixed_point_record_dispatch, disassembly_ranges, executes_vendor_code |
| [rngd-stress-tasks.json](../../../tests/reference/rngd-stress-tasks.json) | a972d08aa3ba3034a95d88cd799587dfbe6abd7d75ae2b1f14409758ebade41f | tool_sha256, maps, compiler_pipeline_invoked, scope |
| [rngd-synthetic-checkpoints.json](../../../tests/reference/rngd-synthetic-checkpoints.json) | 711714cd5fc4374163271352e6da320e8fd8be75454089813394be6f3a164c81 | scope, generator_sha256, models, specs |
| [rngd-tensor-copy-task.json](../../../tests/reference/rngd-tensor-copy-task.json) | 1ed908732f184b8ff43467007d08dfe07186269380d9d4c7cc219847425072ac | task_sha256, scope, cases |
| [rngd-training.json](../../../tests/reference/rngd-training.json) | 4516a4f23c63fdc72cf36aeda81830981840d9b5ac1a948ed6de6c85def3db99 | cases |
| [rngd-tuc-init.json](../../../tests/reference/rngd-tuc-init.json) | 5673ad21ead149388d56cf653f28bb4ae54dd43cdcc07010b15fab798a822fe6 | object_sha256, entry_offset, cases, scope |
| [rngd-tuc-push.json](../../../tests/reference/rngd-tuc-push.json) | 78d1a88b776f10ee1b1b34f869ba44c31f0b51af9d327e244de93c43d080d68f | reserved_allocation, allocation, object_sha256, fragment, boundary_cases, compiler_pipeline_invoked, cases, limitations |
| [rngd-vector-default.hex](../../../tests/reference/rngd-vector-default.hex) | 3a3b83b1515499791af4bb8ec281e18c79f515e1d9d1df40ff6565ea4aa6cecb | binary / text reference |
| [rngd-vector-default.json](../../../tests/reference/rngd-vector-default.json) | ae483589ec1644a77807519f6fed8f12091ad4e8932638e15930e110343e394c | driver_sha256, initializer, size, output_hex, poison_patterns, output_sha256, compiler_pipeline_invoked |
| [rngd-vector-route-defaults.json](../../../tests/reference/rngd-vector-route-defaults.json) | 0766b8416c668d4d7353453ecc76474dae8962f58a6f765f730bdee287c89523 | driver_sha256, entry, cases, cast_target_names, hardware_parameter_getter_substituted, scope |
| [rngd-vector-route.json](../../../tests/reference/rngd-vector-route.json) | 5d4d6365c5c0c9fd348acc45fc188f40d88fb240e8a50fef4d0cb1a173572367 | driver_sha256, formatter, fields, selectors, rust_roundtrip_cases, invalid_decode_cases, rust_output_sha256, compiler_pipeline_invoked, scope |
| [rngd-vector-semantics.json](../../../tests/reference/rngd-vector-semantics.json) | b2b8522f676f3ea1675658411d2d1b73c7f4baa92885becf9904c3a0e5e2050a | scope, source_revision, source_sha256, analysis, direct_encoder_sha256, hardware_instruction_universe_established, allocation_contract, reduction_contract, unary_float_contract, binary_argument_modes, ternary_argument_modes, operations |
| [rngd-vector-units-native.json](../../../tests/reference/rngd-vector-units-native.json) | 59d792a2eebcc416a6b2b1b654b30ed034921cb7236cbdae87f3e3eaa883cff5 | chip, integer_input, float_input, immediate, cases |
| [rngd-vector-units.json](../../../tests/reference/rngd-vector-units.json) | cd841936b1f0023a128f191cb7a84ce836088cb0e0a665b68f451c2827f038dd | cases |
| [rngd-virtual-model.json](../../../tests/reference/rngd-virtual-model.json) | 3f2f595bbf1d4d9539ef7239070809a12bf60a93c576f1669b283de43cc91892 | all_hardware_isa_covered, model, expected, outputs, max_absolute_errors, binary_sha256, compiler |
| [rngd-wait-word.json](../../../tests/reference/rngd-wait-word.json) | df6138b7ea92c51d8a41102af4e418224fdbf2b13b6ef7f8c92b711f303f0609 | driver_sha256, serializer, opcode, cases, compiler_pipeline_invoked, limitations |
| [rngd-word-native.json](../../../tests/reference/rngd-word-native.json) | fe4b964752c3d5b6d1cd626610360d4fb2676fdb9e465da940cd2b81d6425f73 | chip, cases |
| [rngd-word-vm.json](../../../tests/reference/rngd-word-vm.json) | 32ea6f581a4eb66e805f2d8551492ae9a9ae1b896e57f0de1141a6e53e770aee | cases, rejections, failure_cases |
| [tuc-oracle.c](../../../tests/reference/tuc-oracle.c) | 30b6d14410f17fb461c8d5100219ef3c3bfdfb8e27cf8ad9516fdf942b63f6a2 | binary / text reference |

<a id="section-3"></a>

## 3. Implementation Files

| 소스 | 모듈 정의 |
| --- | --- |
| [src/arch/furiosa/device.rs](../../../src/arch/furiosa/device.rs) | Read-only driver discovery, including PCI passthrough inside Linux guests. |
| [src/arch/furiosa/mod.rs](../../../src/arch/furiosa/mod.rs) | Architecture-specific contracts, pinned sources in the crate README. |
| [src/arch/furiosa/rngd/activation.rs](../../../src/arch/furiosa/rngd/activation.rs) | Native commit-engine activation for one eight-element FP32 packet, and the catalog of nonlinear modes the FP cluster encodes. |
| [src/arch/furiosa/rngd/addressing.rs](../../../src/arch/furiosa/rngd/addressing.rs) | Raw tensor addressing fields within RNGD fetch and commit configurations. These patches preserve the surrounding control fields. They do not construct a complete executable configuration or validate hardware address ownership. |
| [src/arch/furiosa/rngd/arithmetic.rs](../../../src/arch/furiosa/rngd/arithmetic.rs) | Single-packet integer vector arithmetic recovered from shipped RNGD tasks. |
| [src/arch/furiosa/rngd/benchmark.rs](../../../src/arch/furiosa/rngd/benchmark.rs) | Published-throughput conditions and measurement plans for RNGD.  Every published RNGD serving-throughput number appears here with the conditions its publication states, its source URL, a verbatim excerpt and the device schedule that reproduces it. The module also emits the timed control task a probe launches: an AArch64 task that brackets a bounded Tensor DMA schedule with `CNTVCT_EL0` reads and publishes the counter |
| [src/arch/furiosa/rngd/commit.rs](../../../src/arch/furiosa/rngd/commit.rs) | Commit-unit register map. Encoding does not establish compatible fetch or vector data, SRAM ownership, or valid conversion/access-width combinations. |
| [src/arch/furiosa/rngd/compute.rs](../../../src/arch/furiosa/rngd/compute.rs) | Scalar FP32 computation graphs lowered into native RNGD vector tasks. Arithmetic and intermediates remain on the NPU; this conservative schedule is a correctness path, not a claim of peak tensor throughput. |
| [src/arch/furiosa/rngd/control.rs](../../../src/arch/furiosa/rngd/control.rs) | Firmware core-interrupt block arguments, separate from TUC opcode words.  Recovered from the pinned embedded TUC runtime. These encode shared-memory software messages; a scheduler must reserve resources, publish their block, and emit `Instruction::Interrupt` in the corresponding command stream. This module neither dereferences addresses nor submits device work. |
| [src/arch/furiosa/rngd/copy.rs](../../../src/arch/furiosa/rngd/copy.rs) | Native 32-byte fetch/commit copy configuration verified on RNGD. This is data movement, not an arithmetic or inference kernel. |
| [src/arch/furiosa/rngd/dot.rs](../../../src/arch/furiosa/rngd/dot.rs) | BF16 8×16 matrix/vector kernel for the pinned RNGD firmware. Inputs and weights use separate DMA windows. All arithmetic runs in DPE. |
| [src/arch/furiosa/rngd/fetch.rs](../../../src/arch/furiosa/rngd/fetch.rs) | Fetch mode and indirect-table word encoding. These raw fields do not by themselves establish a complete or valid fetch operation. |
| [src/arch/furiosa/rngd/float.rs](../../../src/arch/furiosa/rngd/float.rs) | Direct FP32 vector operations on the native floating-point cluster. This schedule produces four valid FP32 elements per 32-byte DMA packet. |
| [src/arch/furiosa/rngd/image.rs](../../../src/arch/furiosa/rngd/image.rs) | Direct FOPT ABI-v1 encoding, without bincode or a vendor compiler.  The published `furiosa-opt-rt/abi/src/image.rs` fixes the field order, little-endian integer widths and 256-byte task alignment. Task bytes are opaque here; accepting a container does not validate tensor instructions. |
| [src/arch/furiosa/rngd/instruction.rs](../../../src/arch/furiosa/rngd/instruction.rs) | Complete variant inventory of the pinned TUC word serializer, plus DMA_W. Encoding is independently checked for every variant. Encoding availability alone does not establish a valid device schedule or operand-register data. |
| [src/arch/furiosa/rngd/machine.rs](../../../src/arch/furiosa/rngd/machine.rs) | PolyASM selection for straight-line eight-element integer tensor records.  Registers stage compile-time address arguments. `with_session` binds record entry to native RNGD execution and guest tensor memory. Each record must write complete tensor layers and return. |
| [src/arch/furiosa/rngd/machine_rows.rs](../../../src/arch/furiosa/rngd/machine_rows.rs) |  |
| [src/arch/furiosa/rngd/mapping.rs](../../../src/arch/furiosa/rngd/mapping.rs) | Live driver queue mappings using `wasm-direct-core`'s mmap ownership. This module transports words; it does not boot firmware or encode tensor ISA. |
| [src/arch/furiosa/rngd/model.rs](../../../src/arch/furiosa/rngd/model.rs) | Bounded BF16 dense → ReLU → dense inference, with device-resident tensors. |
| [src/arch/furiosa/rngd/opcode.rs](../../../src/arch/furiosa/rngd/opcode.rs) | Complete seven-bit TUC opcode-space probe for the pinned FOPT v0.8.1 firmware. The embedded `tuc.h` union `tuc_command_t` places `option` at bit 0, four six-bit operand indices at bits 1, 7, 13 and 19, and `opcode` at bit 25 with seven bits, so the encodable command universe is exactly 128 values. This module emits one ARM control task per probed word; a sweep over all 128 values establishes which values the Tensor Unit Controller retires, which it leaves pending, and which fault the PE. |
| [src/arch/furiosa/rngd/operand.rs](../../../src/arch/furiosa/rngd/operand.rs) | Packed operand-register words recovered from pinned RNGD field formatters. These encode raw hardware fields. They do not validate a schedule, address ownership, topology, or conversion semantics. See REVERSE_ENGINEERING.md. |
| [src/arch/furiosa/rngd/pcie.rs](../../../src/arch/furiosa/rngd/pcie.rs) | PLDA PCIe control contracts derived from the RNGD 2026.3.1 driver source. Plans contain ordered BAR0-relative writes; mapping, DMA ownership, memory barriers and interrupt delivery belong to the caller's transport. |
| [src/arch/furiosa/rngd/pcie_mapping.rs](../../../src/arch/furiosa/rngd/pcie_mapping.rs) | Exclusive physical-function PLDA DMA register transport. |
| [src/arch/furiosa/rngd/pipeline.rs](../../../src/arch/furiosa/rngd/pipeline.rs) | Sequential eight-element integer tensor layers executed entirely on RNGD. |
| [src/arch/furiosa/rngd/queue.rs](../../../src/arch/furiosa/rngd/queue.rs) | RNGD cluster routing in the driver's BAR2 and completion mappings. See the pinned public `furiosa-opt-rt/src/device/engine/mmio.rs` ABI. |
| [src/arch/furiosa/rngd/register_file.rs](../../../src/arch/furiosa/rngd/register_file.rs) | Recovered RNGD register-file load argument encodings and the complete mode space of the two load commands that fill them.  `LoadRegisterFile` (opcode 12) fills the tensor register file and `LoadVectorRegisterFile` (opcode 13) fills the vector register file. Each command names four TUC operand registers holding four packed 64-bit argument records. The pinned packed-field formatters at `0x6c7de00`, |
| [src/arch/furiosa/rngd/runtime.rs](../../../src/arch/furiosa/rngd/runtime.rs) | Owned, synchronous RNGD PE0 inference session for the 2026.3.1 Linux driver. Uses the driver's io_uring IPC and wasm-direct-core's synchronous ioctl. Signed bootstrap/firmware images are external, hash-pinned inputs. |
| [src/arch/furiosa/rngd/sfr.rs](../../../src/arch/furiosa/rngd/sfr.rs) | Recovered SFR load argument word. This does not schedule an SFR load or establish the address relocation needed by an executable image. |
| [src/arch/furiosa/rngd/task.rs](../../../src/arch/furiosa/rngd/task.rs) | Task coroutine ABI for the pinned FOPT v0.8.1 firmware (SHA256 f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486). ARM control code submits DMA, fetch/commit and activation operations. The switch at 0x110c0 saves x19–x30, switches SPSel, restores the other stack and returns. A fresh task's ordinary `ret` returns to its own entry, not to the firmware. |
| [src/arch/furiosa/rngd/tensor.rs](../../../src/arch/furiosa/rngd/tensor.rs) | Shape-checked dense network planning with native scalar DPE accumulation. Partial sums and activations stay in device DRAM across every task chunk. |
| [src/arch/furiosa/rngd/training.rs](../../../src/arch/furiosa/rngd/training.rs) | Gradient and parameter-update schedules for RNGD training tasks.  A training step reaches the accelerator through two established paths. The DPE tile carries every matrix product: a forward dense layer, a transposed backward product, and an outer product summed over a batch axis. Each tile seeds its FP32 accumulator from the value its destination holds, so partial sums stay in device memory across tiles. The FP32 vector cluster carries |
| [src/arch/furiosa/rngd/transport.rs](../../../src/arch/furiosa/rngd/transport.rs) | Direct encodings of the published RNGD driver ring and PDMA ABI. These are transport words, not tensor instruction opcodes. |
| [src/arch/furiosa/rngd/tuc.rs](../../../src/arch/furiosa/rngd/tuc.rs) | RNGD Tensor Unit Controller encodings recovered from embedded `tuc.h`. See `REVERSE_ENGINEERING.md` for provenance and verification boundaries. Execution commands require separately configured tensor-unit SFRs. |
| [src/arch/furiosa/rngd/vector.rs](../../../src/arch/furiosa/rngd/vector.rs) | Recovered fields of the native RNGD `VectorUnitOpMode` word. Arithmetic mode selection and complete SFR serialization remain separate. |
| [src/arch/furiosa/rngd/word.rs](../../../src/arch/furiosa/rngd/word.rs) | Native eight-lane integer logic, saturation and clipping. |
| [src/arch/furiosa/rngd.rs](../../../src/arch/furiosa/rngd.rs) | RNGD direct image and host/device transport contracts. |
| [src/arch/furiosa/warboy.rs](../../../src/arch/furiosa/warboy.rs) | Warboy B0: independent PE0/PE1 or a fused two-PE device. |
| [src/arch/mod.rs](../../../src/arch/mod.rs) | NPU/TPU targets are grouped by vendor; each branch owns its instruction encoding, image layout, memory model and transport. A future TPU branch need not expose PCI or the Linux sysfs conventions used by Furiosa. |
| [src/error.rs](../../../src/error.rs) |  |
| [src/lib.rs](../../../src/lib.rs) | Direct NPU and TPU machine support, organized by vendor architecture. Direct RNGD BF16 matrix/MLP and integer tensor emission; optional Linux inference runtime. No external NPU compiler or CPU fallback is invoked. |
| [src/pci.rs](../../../src/pci.rs) | Read-only Linux PCI configuration contracts. BARs are never programmed. |

<a id="section-4"></a>

## 4. Analysis Interfaces

도구 목록은 자료 생성·해석의 진입점을 정의한다. 실행 지시가 아니다.

| 파일 | 분류 |
| --- | --- |
| [assemble-rngd-hardware-coverage.py](../../../../../hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py) | source/binary inspector |
| [assemble-rngd-instruction-contract.py](../../../../../hack/polytime/furiosa-npu/assemble-rngd-instruction-contract.py) | source/binary inspector |
| [assemble-rngd-model-coverage.py](../../../../../hack/polytime/furiosa-npu/assemble-rngd-model-coverage.py) | source/binary inspector |
| [build-rngd-isa-batch.py](../../../../../hack/polytime/furiosa-npu/build-rngd-isa-batch.py) | ISA batch planner and verifier |
| [plan-ollama-model-cache.py](../../../../../hack/polytime/furiosa-npu/plan-ollama-model-cache.py) | catalog capacity measurement |
| [build-rngd-control-fixtures.py](../../../../../hack/polytime/furiosa-npu/build-rngd-control-fixtures.py) | fixture/reference tool |
| [build-rngd-copy-candidate.py](../../../../../hack/polytime/furiosa-npu/build-rngd-copy-candidate.py) | fixture/reference tool |
| [create-rngd-catalog-fixtures.py](../../../../../hack/polytime/furiosa-npu/create-rngd-catalog-fixtures.py) | fixture/reference tool |
| [create-rngd-synthetic-checkpoints.py](../../../../../hack/polytime/furiosa-npu/create-rngd-synthetic-checkpoints.py) | fixture/reference tool |
| [inspect-npu-host.py](../../../../../hack/polytime/furiosa-npu/inspect-npu-host.py) | source/binary inspector |
| [inspect-rngd-command-references.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-command-references.py) | source/binary inspector |
| [inspect-rngd-control-source.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-control-source.py) | source/binary inspector |
| [inspect-rngd-fetch-mode.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-fetch-mode.py) | source/binary inspector |
| [inspect-rngd-field-catalog.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-field-catalog.py) | source/binary inspector |
| [inspect-rngd-float.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-float.py) | source/binary inspector |
| [inspect-rngd-hardware-config.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-hardware-config.py) | source/binary inspector |
| [inspect-rngd-isa.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-isa.py) | source/binary inspector |
| [inspect-rngd-lowering-contracts.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-lowering-contracts.py) | source/binary inspector |
| [inspect-rngd-main-register-map.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-main-register-map.py) | source/binary inspector |
| [inspect-rngd-packed-fields.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-packed-fields.py) | source/binary inspector |
| [inspect-rngd-runtime.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-runtime.py) | source/binary inspector |
| [inspect-rngd-stress-tasks.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-stress-tasks.py) | source/binary inspector |
| [inspect-rngd-vector-semantics.py](../../../../../hack/polytime/furiosa-npu/inspect-rngd-vector-semantics.py) | source/binary inspector |
| [reference-python.py](../../../../../hack/polytime/furiosa-npu/reference-python.py) | fixture/reference tool |
| [resolve-ollama-unmanifested.py](../../../../../hack/polytime/furiosa-npu/resolve-ollama-unmanifested.py) | fixture/reference tool |
| [validate-npu-native.py](../../../../../hack/polytime/furiosa-npu/validate-npu-native.py) | fixture/reference tool |
| [validate-npu-vm.py](../../../../../hack/polytime/furiosa-npu/validate-npu-vm.py) | fixture/reference tool |
| [validate-rngd-end-to-end.py](../../../../../hack/polytime/furiosa-npu/validate-rngd-end-to-end.py) | fixture/reference tool |
| [validate-rngd-qwen.py](../../../../../hack/polytime/furiosa-npu/validate-rngd-qwen.py) | fixture/reference tool |
| [validate-rngd-virtual-model.py](../../../../../hack/polytime/furiosa-npu/validate-rngd-virtual-model.py) | fixture/reference tool |
| [verify-rngd-accumulators.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-accumulators.py) | fixture/reference tool |
| [verify-rngd-activation-vm.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-activation-vm.py) | fixture/reference tool |
| [verify-rngd-all-sfr-task.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-all-sfr-task.py) | fixture/reference tool |
| [verify-rngd-base-relocation-selection.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-base-relocation-selection.py) | fixture/reference tool |
| [verify-rngd-batch-unblock.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-batch-unblock.py) | fixture/reference tool |
| [verify-rngd-clock-control.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-clock-control.py) | fixture/reference tool |
| [verify-rngd-commit.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-commit.py) | fixture/reference tool |
| [verify-rngd-completion.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-completion.py) | fixture/reference tool |
| [verify-rngd-compute-vm.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-compute-vm.py) | fixture/reference tool |
| [verify-rngd-contraction.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-contraction.py) | fixture/reference tool |
| [verify-rngd-direct-network.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-direct-network.py) | fixture/reference tool |
| [verify-rngd-dma-task.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-dma-task.py) | fixture/reference tool |
| [verify-rngd-element-offset.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-element-offset.py) | fixture/reference tool |
| [verify-rngd-execute-word.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-execute-word.py) | fixture/reference tool |
| [verify-rngd-fetch-access-width.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-fetch-access-width.py) | fixture/reference tool |
| [verify-rngd-fetch-modes.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-fetch-modes.py) | fixture/reference tool |
| [verify-rngd-fetch-volume.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-fetch-volume.py) | fixture/reference tool |
| [verify-rngd-fxp-sources.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-fxp-sources.py) | fixture/reference tool |
| [verify-rngd-indirect-dma.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-indirect-dma.py) | fixture/reference tool |
| [verify-rngd-instruction-set.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-instruction-set.py) | fixture/reference tool |
| [verify-rngd-last-dimension.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-last-dimension.py) | fixture/reference tool |
| [verify-rngd-main-routing.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-main-routing.py) | fixture/reference tool |
| [verify-rngd-main-subunits.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-main-subunits.py) | fixture/reference tool |
| [verify-rngd-mode-fragment.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-mode-fragment.py) | fixture/reference tool |
| [verify-rngd-network-vm.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-network-vm.py) | fixture/reference tool |
| [verify-rngd-neural-vm.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-neural-vm.py) | fixture/reference tool |
| [verify-rngd-nonlinear.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-nonlinear.py) | fixture/reference tool |
| [verify-rngd-opcode-universe.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-opcode-universe.py) | fixture/reference tool |
| [verify-rngd-packet-words.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-packet-words.py) | fixture/reference tool |
| [verify-rngd-performance.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-performance.py) | fixture/reference tool |
| [verify-rngd-register-file.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-register-file.py) | fixture/reference tool |
| [verify-rngd-sfr-fragments.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-sfr-fragments.py) | fixture/reference tool |
| [verify-rngd-sfr-task.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-sfr-task.py) | fixture/reference tool |
| [verify-rngd-slice-map-task.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-slice-map-task.py) | fixture/reference tool |
| [verify-rngd-sparse.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-sparse.py) | fixture/reference tool |
| [verify-rngd-split-copy-task.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-split-copy-task.py) | fixture/reference tool |
| [verify-rngd-spm-linearization.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-spm-linearization.py) | fixture/reference tool |
| [verify-rngd-stall.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-stall.py) | fixture/reference tool |
| [verify-rngd-task-exit.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-task-exit.py) | fixture/reference tool |
| [verify-rngd-tensor-copy-task.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-tensor-copy-task.py) | fixture/reference tool |
| [verify-rngd-training.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-training.py) | fixture/reference tool |
| [verify-rngd-tuc-init.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-tuc-init.py) | fixture/reference tool |
| [verify-rngd-tuc-push.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-tuc-push.py) | fixture/reference tool |
| [verify-rngd-vector-default.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-vector-default.py) | fixture/reference tool |
| [verify-rngd-vector-route-defaults.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-vector-route-defaults.py) | fixture/reference tool |
| [verify-rngd-vector-route.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-vector-route.py) | fixture/reference tool |
| [verify-rngd-vector-units.py](../../../../../hack/polytime/furiosa-npu/verify-rngd-vector-units.py) | fixture/reference tool |

<a id="section-5"></a>

## 5. Detailed Source Anchors

다음 색인은 함수 추적·주소·배치 자료의 위치를 식별한다. 작업 서술이나 완료 주장은 규범으로 채택하지 않는다.

| 기술 주제 | 원자료 절 |
| --- | --- |
| Implemented scope and evidence boundaries | REVERSE_ENGINEERING.md / Implemented scope and evidence boundaries |
| Integer logic, saturation, clipping and stable softmax | REVERSE_ENGINEERING.md / Integer logic, saturation, clipping and stable softmax |
| Pretrained Qwen3 execution | REVERSE_ENGINEERING.md / Pretrained Qwen3 execution |
| Native multiply-add operand layout | REVERSE_ENGINEERING.md / Native multiply-add operand layout |
| FP32 cluster, device-resident graphs, and execution boundaries | REVERSE_ENGINEERING.md / FP32 cluster, device-resident graphs, and execution boundaries |
| Recovery method and encoding | REVERSE_ENGINEERING.md / Recovery method and encoding |
| Native and VM evidence | REVERSE_ENGINEERING.md / Native and VM evidence |
| Variable dense layers and firmware image identity | REVERSE_ENGINEERING.md / Variable dense layers and firmware image identity |
| Official performance claims and remaining coverage | REVERSE_ENGINEERING.md / Official performance claims and remaining coverage |
| Streaming matrix execution and BF16 conversion | REVERSE_ENGINEERING.md / Streaming matrix execution and BF16 conversion |
| Additional reduction-field evidence | REVERSE_ENGINEERING.md / Additional reduction-field evidence |
| Wider contraction experiments and unsupported claims | REVERSE_ENGINEERING.md / Wider contraction experiments and unsupported claims |
| BF16 and integer encoding foundation | REVERSE_ENGINEERING.md / BF16 and integer encoding foundation |
| Native BF16 matrix and multilayer inference | REVERSE_ENGINEERING.md / Native BF16 matrix and multilayer inference |
| Recovery method and independent evidence | REVERSE_ENGINEERING.md / Recovery method and independent evidence |
| Verified DPE main-map fields | REVERSE_ENGINEERING.md / Verified DPE main-map fields |
| TRF and weight layout | REVERSE_ENGINEERING.md / TRF and weight layout |
| Dense→ReLU→dense model and results | REVERSE_ENGINEERING.md / Dense→ReLU→dense model and results |
| Owned Linux execution API | REVERSE_ENGINEERING.md / Owned Linux execution API |
| Input and identification | REVERSE_ENGINEERING.md / Input and identification |
| Authorization, provenance and handling | REVERSE_ENGINEERING.md / Authorization, provenance and handling |
| Hardware discovery ABI | REVERSE_ENGINEERING.md / Hardware discovery ABI |
| Installed driver and reference runtime compatibility | REVERSE_ENGINEERING.md / Installed driver and reference runtime compatibility |
| Live PE IPC, DMA and firmware bootstrap | REVERSE_ENGINEERING.md / Live PE IPC, DMA and firmware bootstrap |
| Task entry, exit and negative controls | REVERSE_ENGINEERING.md / Task entry, exit and negative controls |
| Direct TUC DMA task and hardware readback | REVERSE_ENGINEERING.md / Direct TUC DMA task and hardware readback |
| Hardware error and recovery boundary | REVERSE_ENGINEERING.md / Hardware error and recovery boundary |
| Compiler analysis input | REVERSE_ENGINEERING.md / Compiler analysis input |
| Reproduction | REVERSE_ENGINEERING.md / Reproduction |
| Independent verification | REVERSE_ENGINEERING.md / Independent verification |
| Limits of runtime-header evidence | REVERSE_ENGINEERING.md / Limits of runtime-header evidence |
| Static recovery of native register-file argument fields | REVERSE_ENGINEERING.md / Static recovery of native register-file argument fields |
| Vector configuration call chain | REVERSE_ENGINEERING.md / Vector configuration call chain |
| Vector predicate field recovery | REVERSE_ENGINEERING.md / Vector predicate field recovery |
| Isolated machine-code differential check | REVERSE_ENGINEERING.md / Isolated machine-code differential check |
| Internal unit and routing names | REVERSE_ENGINEERING.md / Internal unit and routing names |
| Fixed-point cluster source fields | REVERSE_ENGINEERING.md / Fixed-point cluster source fields |
| Parent vector arithmetic object | REVERSE_ENGINEERING.md / Parent vector arithmetic object |
| Unit-tag dispatch into arithmetic object slots | REVERSE_ENGINEERING.md / Unit-tag dispatch into arithmetic object slots |
| Linking fixed-point units to mode tags | REVERSE_ENGINEERING.md / Linking fixed-point units to mode tags |
| Lowered fixed-point input records | REVERSE_ENGINEERING.md / Lowered fixed-point input records |
| Add/subtract and saturation semantics | REVERSE_ENGINEERING.md / Add/subtract and saturation semantics |
| Multiply mode semantics | REVERSE_ENGINEERING.md / Multiply mode semantics |
| Shift flag identification | REVERSE_ENGINEERING.md / Shift flag identification |
| Arithmetic object copy boundary | REVERSE_ENGINEERING.md / Arithmetic object copy boundary |
| Caller aggregate boundary | REVERSE_ENGINEERING.md / Caller aggregate boundary |
| Aggregate return extent and function boundary | REVERSE_ENGINEERING.md / Aggregate return extent and function boundary |
| Aggregate callers and indirect-reference reproduction | REVERSE_ENGINEERING.md / Aggregate callers and indirect-reference reproduction |
| Wrapper forwarding consumer | REVERSE_ENGINEERING.md / Wrapper forwarding consumer |
| Forwarder callers and excluded adjustment helper | REVERSE_ENGINEERING.md / Forwarder callers and excluded adjustment helper |
| Configuration byte slices and memory-load argument | REVERSE_ENGINEERING.md / Configuration byte slices and memory-load argument |
| SFR opcode and source-expression boundary | REVERSE_ENGINEERING.md / SFR opcode and source-expression boundary |
| Embedded AArch64 TUC runtime | REVERSE_ENGINEERING.md / Embedded AArch64 TUC runtime |
| AArch64 queue-write fragment verification | REVERSE_ENGINEERING.md / AArch64 queue-write fragment verification |
| TUC register allocation | REVERSE_ENGINEERING.md / TUC register allocation |
| Deferred register release through completion blocks | REVERSE_ENGINEERING.md / Deferred register release through completion blocks |
| Completion interrupt publication | REVERSE_ENGINEERING.md / Completion interrupt publication |
| Commit-to-handler state transition check | REVERSE_ENGINEERING.md / Commit-to-handler state transition check |
| Generated single-operand register command | REVERSE_ENGINEERING.md / Generated single-operand register command |
| Reserved allocation precondition | REVERSE_ENGINEERING.md / Reserved allocation precondition |
| Generated batch tail synchronization | REVERSE_ENGINEERING.md / Generated batch tail synchronization |
| Batch-unblocking conditions | REVERSE_ENGINEERING.md / Batch-unblocking conditions |
| Relocated batch-unblocking execution check | REVERSE_ENGINEERING.md / Relocated batch-unblocking execution check |
| Tensor execution command identification | REVERSE_ENGINEERING.md / Tensor execution command identification |
| Execution field immediate widths | REVERSE_ENGINEERING.md / Execution field immediate widths |
| Verified execution-word serialization | REVERSE_ENGINEERING.md / Verified execution-word serialization |
| Execution and DMA completion waits | REVERSE_ENGINEERING.md / Execution and DMA completion waits |
| SFR pointer-expression evidence | REVERSE_ENGINEERING.md / SFR pointer-expression evidence |
| Arithmetic block initialization | REVERSE_ENGINEERING.md / Arithmetic block initialization |
| Named MainRegisterMap component layout | REVERSE_ENGINEERING.md / Named MainRegisterMap component layout |
| Scalar widths in fetch and commit components | REVERSE_ENGINEERING.md / Scalar widths in fetch and commit components |
| Embedded hardware parameters and fetch size provenance | REVERSE_ENGINEERING.md / Embedded hardware parameters and fetch size provenance |
| Element offsets and fetch base preparation | REVERSE_ENGINEERING.md / Element offsets and fetch base preparation |
| Fetch and commit dimension arrays | REVERSE_ENGINEERING.md / Fetch and commit dimension arrays |
| Calculated words per packet | REVERSE_ENGINEERING.md / Calculated words per packet |
| Fetch volume group selection | REVERSE_ENGINEERING.md / Fetch volume group selection |
| Integrated flit-count calculation | REVERSE_ENGINEERING.md / Integrated flit-count calculation |
| Last-dimension control word | REVERSE_ENGINEERING.md / Last-dimension control word |
| Fetch mode and indirect-table word | REVERSE_ENGINEERING.md / Fetch mode and indirect-table word |
| Native SFR-load submission diagnostic | REVERSE_ENGINEERING.md / Native SFR-load submission diagnostic |
| Native fetch-mode readback | REVERSE_ENGINEERING.md / Native fetch-mode readback |
| Main-context execution-mask derivation | REVERSE_ENGINEERING.md / Main-context execution-mask derivation |
| Vector routing source selectors | REVERSE_ENGINEERING.md / Vector routing source selectors |
| Coupled main/fetch channel routing | REVERSE_ENGINEERING.md / Coupled main/fetch channel routing |
| Direct fetch-network metadata | REVERSE_ENGINEERING.md / Direct fetch-network metadata |
| Complete commit-block initialization | REVERSE_ENGINEERING.md / Complete commit-block initialization |
| SRAM DMA round-trip and single-iteration stride requirement | REVERSE_ENGINEERING.md / SRAM DMA round-trip and single-iteration stride requirement |
| Read-only physical-to-logical slice map validation | REVERSE_ENGINEERING.md / Read-only physical-to-logical slice map validation |
| Firmware TU clock-control queue | REVERSE_ENGINEERING.md / Firmware TU clock-control queue |
| Fetch/commit candidate: unresolved tensor completion | REVERSE_ENGINEERING.md / Fetch/commit candidate: unresolved tensor completion |
| Candidate SFR readback and unit isolation | REVERSE_ENGINEERING.md / Candidate SFR readback and unit isolation |
| Packet-width and firmware register-cycle variants | REVERSE_ENGINEERING.md / Packet-width and firmware register-cycle variants |
| Named fetch conversion codes | REVERSE_ENGINEERING.md / Named fetch conversion codes |
| Matched context-bank and broadcast-readback checks | REVERSE_ENGINEERING.md / Matched context-bank and broadcast-readback checks |
| Fetch access width is distinct from flit width | REVERSE_ENGINEERING.md / Fetch access width is distinct from flit width |
| Separating tensor completion from output data movement | REVERSE_ENGINEERING.md / Separating tensor completion from output data movement |
| Repeated input DMA across logical slices | REVERSE_ENGINEERING.md / Repeated input DMA across logical slices |
| Spatial-address linearization and base-space comparison | REVERSE_ENGINEERING.md / Spatial-address linearization and base-space comparison |
| Full main-map initialization | REVERSE_ENGINEERING.md / Full main-map initialization |
| Stall command and pre-execution scheduling | REVERSE_ENGINEERING.md / Stall command and pre-execution scheduling |
| Vector-route construction and direct-route diagnostic | REVERSE_ENGINEERING.md / Vector-route construction and direct-route diagnostic |
| Cast/compaction field encoding | REVERSE_ENGINEERING.md / Cast/compaction field encoding |
| Inactive reduce defaults and complete-map readback | REVERSE_ENGINEERING.md / Inactive reduce defaults and complete-map readback |
| Installed stress-tool artifact as an additional research input | REVERSE_ENGINEERING.md / Installed stress-tool artifact as an additional research input |
| Native fetch/commit copy and data-path isolation | REVERSE_ENGINEERING.md / Native fetch/commit copy and data-path isolation |
| Rust-emitted fetch/commit task | REVERSE_ENGINEERING.md / Rust-emitted fetch/commit task |
| Native FP32 ReLU with BF16 output | REVERSE_ENGINEERING.md / Native FP32 ReLU with BF16 output |
| Executed activation task in a bounded device model | REVERSE_ENGINEERING.md / Executed activation task in a bounded device model |
| Native integer vector add and multiply | REVERSE_ENGINEERING.md / Native integer vector add and multiply |
| PolyASM integer record lowering | REVERSE_ENGINEERING.md / PolyASM integer record lowering |
| Sequential layers with device-resident intermediates | REVERSE_ENGINEERING.md / Sequential layers with device-resident intermediates |
| Runtime queue initialization versus hardware setup | REVERSE_ENGINEERING.md / Runtime queue initialization versus hardware setup |
| Complete pinned TUC serializer inventory and packed operands | REVERSE_ENGINEERING.md / Complete pinned TUC serializer inventory and packed operands |
| Whole-task acceptance boundary | REVERSE_ENGINEERING.md / Whole-task acceptance boundary |
| Dense-decoder coverage in the whole-task execution | REVERSE_ENGINEERING.md / Dense-decoder coverage in the whole-task execution |
| Connected synthetic model: native and ARM64 VM evidence | REVERSE_ENGINEERING.md / Connected synthetic model: native and ARM64 VM evidence |
| Synthetic dense-decoder checkpoint preparation | REVERSE_ENGINEERING.md / Synthetic dense-decoder checkpoint preparation |
| Dense-decoder BF16 boundaries and DPE attention | REVERSE_ENGINEERING.md / Dense-decoder BF16 boundaries and DPE attention |
| Canonical TUC word decoding | REVERSE_ENGINEERING.md / Canonical TUC word decoding |
| Whole opcode-space semantic contract | REVERSE_ENGINEERING.md / Whole opcode-space semantic contract |
| Complete opcode-space hardware sweep | REVERSE_ENGINEERING.md / Complete opcode-space hardware sweep |
| Indirect Tensor DMA index contract | REVERSE_ENGINEERING.md / Indirect Tensor DMA index contract |
| Catalog architecture map and checkpoint fixtures | REVERSE_ENGINEERING.md / Catalog architecture map and checkpoint fixtures |
| PCIe controller source inventory and direct register plans | REVERSE_ENGINEERING.md / PCIe controller source inventory and direct register plans |
| Whole-image reference indexing | REVERSE_ENGINEERING.md / Whole-image reference indexing |
| Public vector semantics and operand selection | REVERSE_ENGINEERING.md / Public vector semantics and operand selection |
| PCIe register transport | REVERSE_ENGINEERING.md / PCIe register transport |
| Granite decoder scaling | REVERSE_ENGINEERING.md / Granite decoder scaling |
| Fresh model and performance receipts | REVERSE_ENGINEERING.md / Fresh model and performance receipts |
| Whole-execution evidence and instruction-table scope | REVERSE_ENGINEERING.md / Whole-execution evidence and instruction-table scope |
| Complete embedded TUC function inventory and DMA bookkeeping | REVERSE_ENGINEERING.md / Complete embedded TUC function inventory and DMA bookkeeping |
| Firmware core-interrupt protocol | REVERSE_ENGINEERING.md / Firmware core-interrupt protocol |
| PCI enable and interrupt namespaces | REVERSE_ENGINEERING.md / PCI enable and interrupt namespaces |
| Reduction identities, shape rules and optimizer obligations | REVERSE_ENGINEERING.md / Reduction identities, shape rules and optimizer obligations |
| Public lowering contracts and private implementation boundary | REVERSE_ENGINEERING.md / Public lowering contracts and private implementation boundary |


원자료: [REVERSE_ENGINEERING.md](../../../REVERSE_ENGINEERING.md).
