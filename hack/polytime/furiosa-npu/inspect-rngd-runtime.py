#!/usr/bin/env python3
"""Inspect the embedded AArch64 runtime archive without linking or executing it.

Requires pyelftools==0.30; --disassemble additionally requires capstone.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
from elftools.elf.elffile import ELFFile

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
ARCHIVE_START, ARCHIVE_END = 0x1382217, 0x138863f


def inspect(path, disassemble=False):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError('unidentified driver ELF')
    archive = data[ARCHIVE_START:ARCHIVE_END]
    if archive[:8] != b'!<arch>\n':
        raise ValueError('invalid archive signature')
    at, names, members = 8, b'', []
    while at < len(archive):
        header = archive[at:at+60]
        if len(header) != 60 or header[58:] != b'`\n':
            raise ValueError('invalid archive member header')
        size = int(header[48:58])
        payload = archive[at+60:at+60+size]
        if len(payload) != size:
            raise ValueError('truncated archive member')
        name = header[:16].decode().strip()
        if name == '//':
            names = payload
        elif name != '/':
            if name.startswith('/'):
                name = names[int(name[1:]):].split(b'/\n', 1)[0].decode()
            elf = ELFFile(io.BytesIO(payload))
            if elf['e_machine'] != 'EM_AARCH64' or elf['e_type'] != 'ET_REL':
                raise ValueError('unexpected runtime object architecture/type')
            symbols = elf.get_section_by_name('.symtab')
            exports = {s.name: {'offset': hex(s['st_value']), 'size': s['st_size']}
                       for s in symbols.iter_symbols()
                       if s['st_info']['bind'] == 'STB_GLOBAL' and s['st_shndx'] != 'SHN_UNDEF'}
            entry = {'name': name, 'size': size, 'sha256': hashlib.sha256(payload).hexdigest(), 'exports': exports}
            if disassemble and name.endswith('-tuc.o'):
                from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
                code = elf.get_section_by_name('.text').data()
                # Preserve every named function, including local handlers and
                # slow paths. Relocations resolve call names without linking.
                text_index = elf.get_section_index('.text')
                relocations = {}
                for section in elf.iter_sections():
                    if section['sh_type'] != 'SHT_RELA' or section['sh_info'] != text_index:
                        continue
                    table = elf.get_section(section['sh_link'])
                    for relocation in section.iter_relocations():
                        symbol = table.get_symbol(relocation['r_info_sym'])
                        relocations[relocation['r_offset']] = {
                            'symbol': symbol.name, 'symbol_value': symbol['st_value'],
                            'symbol_section': symbol['st_shndx'],
                            'addend': relocation['r_addend'],
                            'type': relocation['r_info_type']}
                functions = []
                decoder = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
                for symbol in symbols.iter_symbols():
                    if symbol['st_info']['type'] != 'STT_FUNC' or symbol['st_shndx'] != text_index:
                        continue
                    start, length = symbol['st_value'], symbol['st_size']
                    instructions = []
                    for instruction in decoder.disasm(code[start:start+length], start):
                        row = {'offset': instruction.address, 'bytes': instruction.bytes.hex(),
                               'mnemonic': instruction.mnemonic, 'operands': instruction.op_str}
                        if instruction.address in relocations:
                            row['relocation'] = relocations[instruction.address]
                        instructions.append(row)
                    functions.append({'name': symbol.name, 'offset': start, 'size': length,
                                      'decoded_bytes': sum(len(bytes.fromhex(i['bytes'])) for i in instructions),
                                      'instructions': instructions})
                entry['all_named_functions'] = sorted(functions, key=lambda function: function['offset'])
                entry['all_named_functions_scope'] = 'Static disassembly and relocation provenance; no instruction execution or complete hardware-semantic claim'
                entry['rodata_hex'] = elf.get_section_by_name('.rodata').data().hex()
                entry['software_control_contracts'] = {
                    'core_interrupt_dispatch': {
                        'command_namespace': 'Firmware software block kind, distinct from the seven-bit hardware TUC opcode',
                        'producer': 'push_core_interrupt_command(kind, ...); commit_block_inner copies u64 arguments and emits Interrupt opcode 18',
                        'consumer': 'interrupt_handler dispatches the kind recorded in the completed block',
                        'argument_counts': [0, 1, 0, 1, 2, 4],
                        'argument_count_evidence': '.rodata+0x10: five little-endian u32 values for kinds 1..5; kind 0 follows the zero-argument branch',
                        'commands': [
                            {'kind': 0, 'name': 'none', 'arguments': [],
                             'effect': 'Release the completed block resources and advance software heads',
                             'example': {'arguments': [], 'additional_effect': 'none'}},
                            {'kind': 1, 'name': 'pcie_dma', 'arguments': ['request_bitmap_u64'],
                             'effect': 'Visit set bits in ascending order; reject indices above 31 or requests already ready/done; for nonzero size call dma_send(src,dst,size), retain its low-byte completion ID, then publish ready=1',
                             'request_array': {'address': 0xfc880, 'stride': 32, 'count': 32},
                             'dma_send_pointer_address': 0xfff90,
                             'example': {'arguments': [5], 'visited_requests': [0, 2]},
                             'zero_size': 'Skip dma_send, preserve existing completion ID, publish ready=1'},
                            {'kind': 2, 'name': 'control_tu_clock', 'arguments': [],
                             'effect': 'Producer calls prepare_tuc_clock_control with the current command tail before publishing Interrupt; consumer performs common release',
                             'prepare_function_pointer_address': 0xfff88,
                             'example': {'arguments': [], 'current_tail': 17, 'prepare_argument': 17}},
                            {'kind': 3, 'name': 'sync_tuc_timestamp', 'arguments': ['timestamp_u64'],
                             'effect': 'Store unsigned max(current_timestamp, argument) at 0xfc808',
                             'wait_condition': 'Timestamp at 0xfc808 >= requested timestamp, unsigned comparison',
                             'example': {'arguments': [9], 'before_timestamp': 12, 'after_timestamp': 12}},
                            {'kind': 4, 'name': 'sync_ipc_queue_timestamp', 'arguments': ['destination_pointer', 'timestamp_u64'],
                             'effect': 'Store timestamp through the destination pointer',
                             'wait_condition': '*destination_pointer >= requested timestamp, unsigned comparison',
                             'precondition': 'Live aligned writable u64 location on publication; live readable location while waiting',
                             'example': {'arguments': ['p', 9], 'before_p': 12, 'after_p': 9}},
                            {'kind': 5, 'name': 'sync_ipc_queue_timestamp_triple_clusters',
                             'arguments': ['pointer0_or_null', 'pointer1_or_null', 'pointer2_or_null', 'timestamp_u64'],
                             'effect': 'Store the timestamp to each non-null pointer',
                             'wait_condition': 'Every non-null pointed timestamp >= requested timestamp, unsigned comparisons',
                             'precondition': 'Every non-null pointer addresses a live aligned u64 location with the required access',
                             'example': {'arguments': ['p', None, 'q', 9], 'after_p': 9, 'after_q': 9}},
                        ],
                        'common_release': {
                            'block_address': '0xfc000 + 32*(block_head & 63)',
                            'block_fields': {'interrupt_index_u32': 0, 'register_count_u64': 8,
                                             'descriptor_count_u64': 16, 'kind_u8': 24},
                            'effect': 'Add counts to register head 0xff110 and descriptor head 0xff148; advance core-word head 0xff138 by kind arity; set command head 0xff100 to u32(interrupt_index+1); increment block head 0xff120',
                        },
                        'wait_publication': {
                            'effect': 'wait_core_interrupt_command queues a batch-tail publication behind a software timestamp predicate; it returns after enqueueing the dependency',
                            'capacity': {'batch_entries': 32, 'wait_argument_words': 128},
                            'wait_argument_counts_for_kinds_3_4_5': [1, 2, 4],
                            'ready_effect': 'Consume wait arguments, write batch new_tail&63 to TUC tail 0x0c000028, advance batch head; stop at the first unsatisfied predicate',
                        },
                        'evidence_ranges': {'producer': [0x594, 0xad0], 'consumer': [0x2a0, 0x594],
                                            'wait_enqueue': [0xc24, 0xe38], 'wait_publish': [0, 0x1d4]},
                    },
                    'wait_pcie_dma': {
                        'text_range': [0xb00, 0xc24],
                        'request_fields': {'done_u8': 0, 'ready_u8': 1,
                                           'completion_id_u16': 2, 'size_u64': 24},
                        'precondition': 'Live runtime request; ready is published by the interrupt handler after submitting or skipping DMA',
                        'effect': 'Return if done; otherwise service queued work until ready; for nonzero size call shared trampoline with arg0=(completion_id|0x300), arg1=0, arg2=0; set done=1',
                        'trampoline_pointer_address': 0xfffc0,
                        'idle_wait_arguments': [0x200, 0, 0],
                        'zero_size_example': {'before': {'done': 0, 'ready': 1, 'size': 0},
                                              'after_done': 1, 'completion_trampoline_calls': 0},
                        'scope': 'Static runtime control flow; firmware trampoline implementation and DMA completion effects are separate contracts'},
                    'record_dma_push': {
                        'text_range': [0x16e0, 0x1724],
                        'precondition': 'Unique live completion ID in 0..31 and caller-reserved queue capacity',
                        'state_addresses': {'usage': 0xff180, 'tail': 0xff190, 'queue': 0xffea8},
                        'effect': 'usage |= sign_extend_i32(1_u32 << id); queue[tail]=id; tail=(tail+1)&31',
                        'example': {'before_usage': 0, 'before_tail': 31, 'id': 3,
                                    'after_usage': 8, 'after_tail': 0, 'queue_31': 3},
                        'scope': 'Software bookkeeping only; submits no hardware DMA command'},
                    'record_dma_wait': {
                        'text_range': [0x1724, 0x17a8],
                        'precondition': 'Usage bitmap and FIFO agree; every live ID is unique and the requested live ID occurs before the FIFO tail',
                        'state_addresses': {'usage': 0xff180, 'head': 0xff188,
                                            'queue': 0xffea8, 'deferred_descriptor_release': 0xff168},
                        'effect': 'If requested usage bit is clear, return false; otherwise dequeue through the requested ID inclusive, XOR each signed-extended ID mask from usage, advance head modulo 32, add popped count to deferred descriptor release and return true',
                        'example': {'before_usage': 24, 'before_head': 0, 'queue': [3, 4],
                                    'requested_id': 4, 'after_usage': 0, 'after_head': 2,
                                    'deferred_descriptor_release_increment': 2, 'return': True},
                        'scope': 'Software bookkeeping only; caller supplies hardware completion ordering'},
                    'evidence_kind': 'Static disassembly; examples are derived state transitions, not executed tests',
                    'completion_id_31': 'AArch64 LSL W followed by SXTW makes the bit-31 mask 0xffffffff80000000; preserve this observed detail when interpreting the 64-bit usage word',
                    'native_execution': None, 'vm_execution': None,
                }
                entry['batch_unblock'] = [f'{i.address:#x}: {i.mnemonic} {i.op_str}'
                    for i in Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN).disasm(code[:0x1d4], 0)]
                entry['batch_wait_consumption_table_hex'] = elf.get_section_by_name('.rodata').data()[:12].hex()
                entry['deferred_release_ranges'] = {label: [f'{i.address:#x}: {i.mnemonic} {i.op_str}'
                    for i in Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN).disasm(code[start:end], start)]
                    for label, start, end in [('sync_tail', 0x1114, 0x11a8), ('reserved_allocation', 0x1690, 0x16e0), ('reservation_check', 0xf20, 0xfa4), ('reservation_return', 0x10c8, 0x10e4), ('free', 0x1390, 0x13c8),
                        ('commit_record', 0x6b8, 0x70c), ('commit_publication', 0x7e0, 0x8a4), ('commit_mmio_tail', 0x91c, 0x930),
                        ('interrupt_release', 0x2a0, 0x2ec)]}
                entry['tuc_alloc_registers_fast_path'] = [f'{i.address:#x}: {i.mnemonic} {i.op_str}'
                    for i in Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN).disasm(code[0x11b0:0x1248], 0x11b0)]
                entry['tuc_push_fast_path'] = [f'{i.address:#x}: {i.mnemonic} {i.op_str}'
                    for i in Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN).disasm(code[0x13f0:0x1488], 0x13f0)]
            members.append(entry)
        at += 60 + size + size % 2
    if at != len(archive):
        raise ValueError('invalid archive extent')
    return {'driver_sha256': DIGEST, 'archive_file_range': [hex(ARCHIVE_START), hex(ARCHIVE_END)],
            'archive_sha256': hashlib.sha256(archive).hexdigest(), 'members': members,
            'compiler_pipeline_invoked': False, 'executes_vendor_code': False, 'native_inference_verified': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver', type=Path)
    parser.add_argument('--disassemble', action='store_true')
    args = parser.parse_args()
    print(json.dumps(inspect(args.driver, args.disassemble), indent=2))
