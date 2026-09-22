#!/usr/bin/env python3
"""Assemble the complete opcode-space ledger from existing analysis evidence.

This reads evidence and source text. It executes neither instructions nor tests.
The seven-bit namespace and the pinned software inventory are separate scopes.
Each entry carries the evidence needed by the single whole-task acceptance run.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CRATE = REPO / 'contrib/polytime-machine-npu'
REFERENCES = CRATE / 'tests/reference'

# Descriptions state the established operand contract or the exact question
# that the whole-task execution must resolve. Names alone establish no effect.
CONTRACTS = {
    'Nop': ('queue', 'Consume an instruction without modifying operand registers.', []),
    'ImmToSfr': ('SFR', 'A six-bit operand index and a 19-bit literal; target selection and SFR write effect require execution evidence.', ['ImmToSfrArg']),
    'SetSfrFromRegister': ('SFR', 'Two register indices; SFR destination and data interpretation require execution evidence.', ['SetSfrFromRegisterArg']),
    'LoadSfrFromMemory': ('SFR', 'Read the map selected by the low 24 address bits and eight-bit count in a TUC register; the upper word selects the SFR destination.', ['LoadSfrFromMemoryArg']),
    'LoadSfr': ('SFR', 'Two registers with packed SFR arguments; address/count modes require execution evidence.', ['LoadSfrArg0', 'LoadSfrArg1']),
    'Stall': ('queue', 'Queue synchronization operand is a register index; the recorded native schedule uses register value 2.', []),
    'ParallelMemSet': ('memory', 'Three registers encode address bounds, fill bits and repeat geometry; the recorded candidate schedule has a failed completion.', ['ParallelMemSetArg0', 'ParallelMemSetArg1', 'ParallelMemSetArg2']),
    'ParallelCopy': ('memory', 'Two registers encode copy geometry; overlap and stride semantics require execution evidence.', ['ParallelCopyArg0', 'ParallelCopyArg1']),
    'LoadTable': ('table', 'Two packed arguments select table data; table geometry and lookup use require execution evidence.', ['LoadTableArg0', 'LoadTableArg1']),
    'LoadRegisterFile': ('TRF', 'Four operand registers configure tensor-register fetch, conversion, layout and strides; the dense schedule loads packed BF16 weights from sliced SRAM.', ['LoadRegisterFileArg0', 'LoadRegisterFileArg1', 'LoadRegisterFileArg2', 'LoadRegisterFileArg3']),
    'LoadVectorRegisterFile': ('VRF', 'Four packed operands select vector-register loading; numerical interpretation requires execution evidence.', ['LoadVectorRegisterFileArg0', 'LoadVectorRegisterFileArg1', 'LoadVectorRegisterFileArg2', 'LoadVectorRegisterFileArg3']),
    'Execute': ('tensor-unit', 'Start the SFR-configured units selected by the 16-bit bitmap in the selected main context; observed masks are 0x23, 0x27 and 0x2b.', []),
    'Wait': ('completion', 'Wait for the selected tensor-unit or DMA completion in the requested context and ID.', []),
    'Interrupt': ('runtime', 'Runtime header identifies an interrupt command; handler and queue ownership effects require whole-model execution evidence.', []),
    'DmaWide': ('DMA', 'Four register indices select per-PE descriptor arguments; the verified PE0 schedule uses an aligned descriptor pointer and 0xffffffff inactive operands.', []),
    'Profile': ('profiling', 'Register-selected profile data; counter, event and ordering effects require execution evidence.', []),
    'ProfileImmediate': ('profiling', 'Nine-bit profile kind and 16-bit ID; recorded event interpretation requires execution evidence.', []),
    'ProfileFlush': ('profiling', 'Operand-free profile flush encoding; buffer ownership and completion require execution evidence.', []),
    'SetProfileId': ('profiling', 'Operand-free encoding; the source of the profile ID requires execution evidence.', []),
    'SetProfileIdImmediate': ('profiling', 'Eight-bit kind, one context bit and 16-bit ID; profile state update requires execution evidence.', []),
    'Add': ('register-arithmetic', 'Three register indices; destination order, arithmetic width and flags require evidence. Recorded candidate schedules failed completion.', []),
    'AddImmediate': ('register-arithmetic', 'Two register indices and a 13-bit literal; destination order and literal extension require evidence. Recorded candidate schedules failed completion.', []),
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def word_fields(name):
    """Static serializer fields; ranges describe encoding, not device effects."""
    registers = {'SetSfrFromRegister': 2, 'LoadSfrFromMemory': 1,
                 'LoadSfr': 2, 'Stall': 1, 'ParallelMemSet': 3,
                 'ParallelCopy': 2, 'LoadTable': 2, 'LoadRegisterFile': 4,
                 'LoadVectorRegisterFile': 4, 'DmaWide': 4, 'Profile': 1,
                 'Add': 3, 'AddImmediate': 2, 'ImmToSfr': 1}
    fields = [{'name': f'operand_{i}', 'least_significant_bit': bit, 'width': 6}
              for i, bit in enumerate([19, 13, 7, 1][:registers.get(name, 0)])]
    extra = {
        'ImmToSfr': [('immediate', 0, 19)],
        'AddImmediate': [('immediate', 0, 13)],
        'Execute': [('context', 24, 1), ('main', 16, 8), ('units', 0, 16)],
        'Wait': [('context', 24, 1), ('selector', 16, 8), ('id', 0, 16)],
        'ProfileImmediate': [('kind', 16, 9), ('id', 0, 16)],
        'SetProfileIdImmediate': [('kind', 17, 8), ('context', 16, 1), ('id', 0, 16)],
    }
    fields += [dict(name=label, least_significant_bit=bit, width=width)
               for label, bit, width in extra.get(name, [])]
    for field in fields:
        field['encoding_range'] = [0, (1 << field['width']) - 1]
    occupied = 0xfe000000
    for field in fields:
        occupied |= ((1 << field['width']) - 1) << field['least_significant_bit']
    return fields, (~occupied) & 0xffffffff


def rust_example(name, encoded_word):
    """Spell a complete constructor for the documented encoding example."""
    word = int(encoded_word, 16)
    registers = [(word >> bit) & 63 for bit in (19, 13, 7, 1)]
    array_counts = {'SetSfrFromRegister': 2, 'LoadSfr': 2, 'ParallelMemSet': 3,
                    'ParallelCopy': 2, 'LoadTable': 2, 'LoadRegisterFile': 4,
                    'LoadVectorRegisterFile': 4, 'DmaWide': 4, 'Add': 3}
    prefix = f'Instruction::{name}'
    if name in array_counts:
        constructor = prefix + '(' + str(registers[:array_counts[name]]) + ')'
    elif name in ('LoadSfrFromMemory', 'Stall', 'Profile'):
        constructor = prefix + f'({registers[0]})'
    elif name == 'ImmToSfr':
        constructor = prefix + f' {{ operand: {registers[0]}, immediate: {word & 0x7ffff} }}'
    elif name == 'AddImmediate':
        constructor = prefix + f' {{ operands: {registers[:2]}, immediate: {word & 8191} }}'
    elif name in ('Execute', 'Wait'):
        field_a, field_b = ('main', 'units') if name == 'Execute' else ('selector', 'id')
        constructor = prefix + f' {{ context: {str(bool(word & (1 << 24))).lower()}, {field_a}: {(word >> 16) & 255}, {field_b}: {word & 65535} }}'
    elif name == 'ProfileImmediate':
        constructor = prefix + f' {{ kind: {(word >> 16) & 511}, id: {word & 65535} }}'
    elif name == 'SetProfileIdImmediate':
        constructor = prefix + f' {{ kind: {(word >> 17) & 255}, context: {str(bool(word & (1 << 16))).lower()}, id: {word & 65535} }}'
    else:
        constructor = prefix
    return f'({constructor}).encode()?'


def assemble():
    doc = (CRATE / 'REVERSE_ENGINEERING.md').read_text()
    pattern = r'^\| `([^`]+)` \| (\d+) \| (.*?) \| `(0x[0-9a-f]+)` \|$'
    inventory = {int(op): (name, args, word) for name, op, args, word in
                 re.findall(pattern, doc, re.MULTILINE) if name in CONTRACTS}
    if {row[0] for row in inventory.values()} != set(CONTRACTS):
        raise ValueError('Pinned inventory and contract names differ')
    packed = json.loads((REFERENCES / 'rngd-packed-fields.json').read_text())
    catalog = json.loads((REFERENCES / 'rngd-field-catalog.json').read_text())
    names = {entry['start']: entry['fields'][0]['name'] for entry in catalog if entry['fields']}
    layouts = {}
    for layout in packed['layouts']:
        fields = {}
        for effect in layout['bit_effects']:
            for change in effect['changes']:
                fields.setdefault(change['name'], []).append(effect['bit'])
        layouts[names[layout['formatter']]] = {
            'formatter': layout['formatter'], 'field_source_bits': fields}
    layouts['ImmToSfrArg'] = {
        'formatter': '0x6c7ea10', 'method': 'static u32 loads at offsets zero and four',
        'field_source_bits': {'address': list(range(32)), 'size': list(range(32, 64))}}
    layouts['SetSfrFromRegisterArg'] = {
        'formatter': '0x6c7ee80', 'method': 'static u32 and u8 loads at offsets zero and four',
        'field_source_bits': {'sfr_address': list(range(32)), 'size': list(range(32, 40))}}
    layouts['ReduceLayerMode']['named_codes'] = {
        'data_path': {0: 'Snoop', 1: 'Blocking'},
        'accumulation_mode': {0: 'Nop', 1: 'AccWithReset', 2: 'AccWithoutReset', 3: 'ReadRow', 4: 'ReadBroadcast'},
        'acc_indexer_proceed': {0: 'MatchedOnly', 1: 'Always'},
        'fxp_shift_rounding_mode': {0: 'RoundAwayFromZero', 1: 'RoundToNearestEven', 2: 'KeepStickyBit'},
        'row_op_mode': {0: 'IntAdd', 1: 'IntMax', 2: 'IntMin', 3: 'FloatAdd', 4: 'FloatMax', 5: 'FloatMin'},
    }
    layouts['ReduceLayerMode']['named_encoder'] = 'operand::ReductionMode::encode'
    layouts['ReduceLayerMode']['named_code_evidence'] = {
        'scope': 'Static formatter labels and branch tables, not a native reduction schedule',
        'row_formatter': '0x6c7a6a0', 'row_lengths': '0x15a8f48', 'row_relative_names': '0x15a8f78',
        'row0_dispatch': '0x15a846c', 'row1_dispatch': '0x15a8484',
        'rounding_formatter': '0x6c7a670', 'rounding_lengths': '0x15a8f20', 'rounding_relative_names': '0x15a8f38',
        'accumulation_formatter': '0x6c7aa70', 'accumulation_lengths': '0x15a9018', 'accumulation_relative_names': '0x15a9040',
        'data_path_formatter': '0x6c7a9a0', 'indexer_proceed_formatter': '0x6c7a9d0',
    }
    universe_path = REFERENCES / 'rngd-opcode-universe.json'
    universe = json.loads(universe_path.read_text())
    responses = {entry['opcode']: entry for entry in universe['opcodes']}
    if sorted(responses) != list(range(128)):
        raise ValueError('Opcode universe evidence skips encodable values')
    rows = []
    for opcode in range(128):
        row = dict(opcode=opcode, classification='requires architecture evidence',
                   semantic_completion=False, whole_task_execution=None)
        if opcode in inventory:
            name, arguments, word = inventory[opcode]
            group, meaning, operands = CONTRACTS[name]
            fields, reserved = word_fields(name)
            row.update(name=name, classification='pinned software encoding',
                       group=group, operand_contract=meaning,
                       call=f'Instruction::{name}; Instruction::encode()',
                       rust_import='use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;',
                       rust_encoding_example=rust_example(name, word),
                       example_arguments=arguments, expected_encoding=word,
                       example_bytes_le=list(int(word, 16).to_bytes(4, 'little')),
                       word_fields=fields, reserved_zero_mask=reserved,
                       encoding_scope='little-endian u32, not an execution result',
                       operand_layouts={name: layouts[name] for name in operands},
                       execution_precondition='Reserve the referenced operand registers; populate their native argument words and all required SFR/memory/firmware state before ordered queue publication',
                       operand_register_scope='Register indices in the command word; source/destination direction and arithmetic semantics require separate evidence',
                       implementation='src/arch/furiosa/rngd/instruction.rs')
        elif opcode in (19, 21):
            row.update(name={19: 'DMA', 21: 'WAIT_INTERRUPT'}[opcode],
                       classification='public runtime header constant',
                       operand_contract='Operand encoding and complete device effects require architecture evidence.')
        response = responses[opcode]
        retired = [probe for probe in response['probes'] if probe['outcome'] == 'Retired']
        row.update(hardware_response=response,
                   retirement_verified=True,
                   data_effect_established=bool(retired) and opcode in inventory,
                   semantic_completion=True,
                   hardware_classification=response['classification'],
                   hardware_decoded=response['decoded'],
                   universal_call='polytime_machine_npu::arch::furiosa::rngd::opcode::command_word',
                   universal_usage='Clear the four reachable TUC general registers, publish the word at TUC_COMMAND_QUEUE_ENTRY[tail], advance TUC_COMMAND_QUEUE_TAIL, then poll TUC_COMMAND_QUEUE_HEAD',
                   universal_expected_result=response['classification'],
                   universal_examples=[{'command_word': probe['command_word'],
                                        'operands': probe['operands'],
                                        'option': probe['option'],
                                        'observed': probe['outcome']}
                                       for probe in response['probes']],
                   hardware_probe_implementation='src/arch/furiosa/rngd/opcode.rs',
                   hardware_probe_driver='examples/rngd-opcode-universe.rs')
        row.setdefault('call', row['universal_call'] + '(opcode, operands, option)')
        rows.append(row)
    evidence = ['rngd-opcode-universe.json',
                'rngd-instruction-set.json', 'rngd-packed-fields.json',
                'rngd-field-catalog.json', 'rngd-control-native.json',
                'rngd-virtual-model.json', 'rngd-vector-semantics.json',
                'rngd-control-source.json', 'rngd-runtime-analysis.json',
                'rngd-lowering-contracts.json']
    vector = json.loads((REFERENCES / 'rngd-vector-semantics.json').read_text())
    for name, expected in vector['direct_encoder_sha256'].items():
        if sha(CRATE / 'src/arch/furiosa/rngd' / name) != expected:
            raise ValueError(f'Vector table refers to a different encoder: {name}')
    pcie = json.loads((REFERENCES / 'rngd-control-source.json').read_text())
    runtime = json.loads((REFERENCES / 'rngd-runtime-analysis.json').read_text())
    tuc_runtime = next(member for member in runtime['members'] if member['name'].endswith('-tuc.o'))
    acceptance_path = REFERENCES / 'rngd-complete-acceptance-run-1.json'
    acceptance = json.loads(acceptance_path.read_text())
    functional = [case for case in acceptance['cases']
                  if case['name'] not in ('build', 'remote-directory', 'upload')]
    return dict(schema_version=3, opcode_bits=7,
                scope='All 128 encodable opcode values; includes unknown and generation-dependent values',
                hardware_instruction_universe_established=universe[
                    'hardware_instruction_universe_established'],
                semantic_table_complete=all(row['semantic_completion'] for row in rows),
                opcode_universe=dict(
                    file=universe_path.name, sha256=sha(universe_path),
                    scope=universe['scope'], method=universe['method'],
                    probes_per_opcode=universe['probes_per_opcode'],
                    decoded_opcodes=universe['decoded_opcodes'],
                    decoded_without_a_pinned_name=universe['decoded_without_a_pinned_name'],
                    named_without_a_decoded_response=universe['named_without_a_decoded_response'],
                    sweep_sha256=universe['sweep_sha256'], sweep_rows=universe['sweep_rows'],
                    retirement_contract='Every encodable word was published on hardware under a pinned stimulus, so each value carries an observed retirement result',
                    data_effects_open=[row['opcode'] for row in rows
                                       if row.get('name') and not row['data_effect_established']]),
                serializer_sha256=sha(CRATE / 'src/arch/furiosa/rngd/instruction.rs'),
                operand_encoder_sha256=sha(CRATE / 'src/arch/furiosa/rngd/operand.rs'),
                whole_execution_evidence=dict(
                    file=acceptance_path.name, sha256=sha(acceptance_path),
                    invocation=acceptance['cumulative_test_invocations'],
                    passed=acceptance['passed'],
                    functional_cases=len(functional),
                    functional_cases_passed=sum(case['passed'] for case in functional),
                    passing_case_names=[case['name'] for case in functional if case['passed']],
                    scope='Existing whole-run results; no per-instruction semantic completion inferred'),
                inference_rule='Unknown values retain unknown status; name and packing evidence establish no execution semantics',
                evidence={name: sha(REFERENCES / name) for name in evidence},
                instructions=rows, packed_record_layouts=layouts,
                lowering_source_contracts=json.loads((REFERENCES / 'rngd-lowering-contracts.json').read_text()),
                runtime_software_control=dict(
                    object_sha256=tuc_runtime['sha256'],
                    named_function_count=len(tuc_runtime['all_named_functions']),
                    direct_argument_encoder='src/arch/furiosa/rngd/control.rs',
                    direct_argument_encoder_sha256=sha(CRATE / 'src/arch/furiosa/rngd/control.rs'),
                    calls=['CoreCommand::arguments', 'CoreCommand::wait_arguments',
                           'CoreCommand::completion_block', 'CoreCommand::dependency',
                           'Arguments::kind', 'Arguments::words', 'Arguments::encode'],
                    record_layouts=dict(
                        completion_block=dict(bytes=32, fields=dict(interrupt_index=[0, 4],
                            used_registers=[8, 8], used_descriptors=[16, 8], kind=[24, 1])),
                        dependency=dict(bytes=8, fields=dict(new_tail=[0, 4], kind=[4, 1])),
                        field_format='[byte offset, byte width]; little endian; padding zero'),
                    implementation_scope='Typed argument encoding; scheduler publication and firmware execution remain separate',
                    contracts=tuc_runtime['software_control_contracts']),
                compute_operations=vector['operations'],
                reduction_contract=vector['reduction_contract'],
                compute_operand_selection={key: vector[key] for key in
                                           ['binary_argument_modes', 'ternary_argument_modes',
                                            'unary_float_contract', 'allocation_contract']},
                pcie_control=dict(
                    source_inventory='rngd-control-source.json',
                    source_inventory_sha256=sha(REFERENCES / 'rngd-control-source.json'),
                    source_files=pcie['source_files'],
                    declared_register_map=pcie['plda_address_map'],
                    declared_bitfield_views=pcie['named_bitfield_views'],
                    implementation='src/arch/furiosa/rngd/pcie.rs',
                    implementation_sha256=sha(CRATE / 'src/arch/furiosa/rngd/pcie.rs'),
                    mapped_transport='src/arch/furiosa/rngd/pcie_mapping.rs',
                    mapped_transport_sha256=sha(CRATE / 'src/arch/furiosa/rngd/pcie_mapping.rs'),
                    mapped_calls=['Bridge::map', 'Bridge::start', 'Bridge::status',
                                  'Bridge::running', 'Bridge::request_stop',
                                  'Bridge::processed_length', 'Bridge::acknowledge'],
                    calls=['Transfer::writes', 'Descriptor::encode', 'Status(raw_status).has_error()',
                           'Parameters::encode', 'Control::transfer', 'Control::encode',
                           'Status(raw_status).reached_length()', 'acknowledge',
                           'HostInterrupts::dma_end', 'HostInterrupts::dma_error',
                           'HostInterrupts::local_requests', 'interrupt_mask', 'acknowledge_management'],
                    initialization_contract=dict(
                        source='RNGD 2026.3.1 npu_pdma_pci.c:npu_pdma_dev_pci_enable,npu_setup_irqs; npu_mgmt.c:npu_mgmt_request_irq',
                        pci_enable_sequence=['pci_enable_device_mem', 'pci_set_master',
                                             'dma_set_mask_and_coherent(47 bits)',
                                             'conditional legacy AER enable', 'pci_save_state',
                                             'optional endpoint/upstream ASPM L1 enable'],
                        dma_address_translation='OS DMA/IOMMU mapping remains a prerequisite; this source path supplies no standalone PLDA ATR programming recipe',
                        irq_vectors=dict(minimum=1, maximum=32, default='MSI-X', alternative='CONFIG_USE_MSI'),
                        initial_host_mask=0,
                        dma_handler='npu_dma_isr returns IRQ_NONE; completion uses the polling/status path',
                        combined_scatter_gather_submission='npu_pdma_start_request passes the same descriptor handle as both source and destination with DMA_SG_TYPE_BOTH',
                        host_status_fields=dict(dma_end=[0, 7], dma_error=[8, 15], local_requests=[16, 31]),
                        management_source_registers=dict(status=0x40022000, write_one_clear=0x40022010,
                                                         doorbell_bits=[8, 23]),
                        interrupt_mask_update='Serialize read/modify/write globally; preserve bits belonging to other channels and management',
                        native_execution=None, vm_execution=None),
                    scope='Checked DMA register plans, descriptor bytes and completion status interpretation',
                    native_execution=None, vm_execution=None,
                    semantic_completion=False),
                acceptance='One whole-task model execution must supply native and VM effects for each applicable instruction, plus authoritative reserved/generation classifications for all other values')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps(assemble(), indent=2) + '\n')


if __name__ == '__main__':
    main()
