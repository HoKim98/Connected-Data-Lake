#!/usr/bin/env python3
"""Verify named MainRegisterMap component offsets in the pinned ELF.

Static inspection only. Requires pyelftools. These offsets do not establish
valid field values, address units, a complete SFR configuration or inference.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
# Name, string address, object offset, pointer instruction address.
COMPONENTS = [
    ('data_path_route_main_context', 0x15aba04, 0x80, 0x6ca01ea),
    ('data_path_route_channel_config', 0x15aba20, 0x84, 0x6ca020d),
    ('dot_product_engine', 0x15aba48, 0x88, 0x6ca0296),
    ('transpose_engine', 0x161dd60, 0xf8, 0x6ca027c),
    ('commit_unit', 0x15aba5a, 0x100, 0x6ca0339),
    ('vector_route_unit', 0x15aba65, 0x160, 0x6ca0371),
    ('vector_reduce_unit', 0x15aba76, 0x1c8, 0x6ca04b8),
]
# Direct field-pointer instructions in the respective formatter prologues.
POINTERS = {
    'fetch_unit': [(0x08,0x6ca47a5),(0x10,0x6ca47ae),(0x18,0x6ca47b7),
                   (0x1c,0x6ca47c0),(0x20,0x6ca47c9),(0x30,0x6ca47d2),
                   (0x50,0x6ca47db),(0x54,0x6ca47e4),(0x56,0x6ca47ed),
                   (0x58,0x6ca47f6),(0x59,0x6ca47ff),(0x5a,0x6ca4808),
                   (0x5b,0x6ca4811),(0x5c,0x6ca481a),(0x5e,0x6ca4823)],
    'commit_unit': [(0x08,0x6c9ff11),(0x0c,0x6c9ff1a),(0x0d,0x6c9ff23),
                    (0x10,0x6c9ff2c),(0x20,0x6c9ff35)],
}


def inspect(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('unidentified driver ELF')
    with path.open('rb') as f:
        elf = ELFFile(f)
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS']
        relocation_section = elf.get_section_by_name('.rela.dyn')
        symbols = elf.get_section(relocation_section['sh_link'])
        reloc = {r['r_offset']: r['r_addend'] for r in relocation_section.iter_relocations() if r['r_info_type'] == 8}
        dynamic = {r['r_offset']: symbols.get_symbol(r['r_info_sym']).name
                   for r in relocation_section.iter_relocations() if r['r_info_type'] == 6}
    def read(a, n):
        for base, data in sections:
            if base <= a and a+n <= base+len(data):
                return data[a-base:a-base+n]
        raise ValueError(f'unmapped range {a:#x}')
    assert read(0x15ab9eb, 15) == b'MainRegisterMap'
    assert read(0x15ab9fa, 10) == b'fetch_unit'
    assert read(0x6ca01e4, 3) == b'\x48\x89\xd9'  # rcx = object base
    rows = [{'field': 'fetch_unit', 'offset': 0, 'pointer_instruction': '0x6ca01e4'}]
    for name, string, offset, instruction in COMPONENTS:
        assert read(string, len(name)) == name.encode()
        assert read(instruction, 7) == b'\x48\x8d\x8b' + struct.pack('<I', offset)
        rows.append({'field': name, 'offset': offset, 'pointer_instruction': hex(instruction)})
    assert read(0x15abaa3, 22) == b'vector_arithmetic_unit'
    assert read(0x6ca0bfc, 7) == b'\x48\x81\xc3\x30\x02\x00\x00'
    rows.append({'field': 'vector_arithmetic_unit', 'offset': 0x230,
                 'pointer_instruction': '0x6ca0bfc'})
    for slot, target in [(0x71e50d8,0x6ca4790),(0x71e5138,0x6c9ff00),
                         (0x71e5158,0x6ca4170)]:
        assert reloc[slot] == target
    for pointers in POINTERS.values():
        for offset, instruction in pointers:
            assert read(instruction,4) == b'\x48\x8d\x47' + bytes([offset])
    # Array formatter wrappers shared by fetch and commit: eight u16 limits
    # and eight i32 strides. Check every element-pointer increment.
    for wrapper, target, first, last, step, table in [
        (0x6c82890, 0x6c84810, 0x6c84852, 0x6c848d0, 2, 0x71e46e8),
        (0x6c825e0, 0x6c84540, 0x6c84582, 0x6c84600, 4, 0x71e4688),
    ]:
        assert read(wrapper, 3) == b'\x48\x8b\x3f'
        assert read(wrapper+3, 5) == b'\xe9' + struct.pack('<i', target-wrapper-8)
        for index in range(1, 7):
            assert read(first+(index-1)*0x15, 4) == b'\x49\x8d\x46' + bytes([index*step])
        assert read(last, 4) == b'\x49\x83\xc6' + bytes([7*step])
        instruction = target+0x23
        assert read(instruction, 7) == b'\x4c\x8d\x3d' + struct.pack('<i', table-instruction-7)
    assert reloc[0x71e4700] == 0x6c82a50
    # Final fetch stores: 16 bytes at +0x20 and 32 bytes at +0x30.
    assert read(0x1d518c7, 9) == bytes.fromhex('c5f8118424200a0000')
    assert read(0x1d518d9, 9) == bytes.fromhex('c5fc118424300a0000')
    primitive = []
    for table, wrapper, branch, slot, rust_type, symbol in [
        (0x71e5020,0x6c82a50,0x6c82a64,0x72461c0,'u16',
         '_RNvXs3_NtNtNtCs9DixPyJvsxB_4core3fmt3num3imptNtB9_7Display3fmt'),
        (0x71e5040,0x6c829f0,0x6c82a04,0x7245fc0,'u32',
         '_RNvXs8_NtNtNtCs9DixPyJvsxB_4core3fmt3num3impmNtB9_7Display3fmt'),
        (0x71e5060,0x6c82960,0x6c82974,0x7245850,'u8',
         '_RNvXNtNtNtCs9DixPyJvsxB_4core3fmt3num3imphNtB6_7Display3fmt'),
        (0x71e4688,0x6c829c0,0x6c829d4,0x7246430,'i32',
         '_RNvXs9_NtNtNtCs9DixPyJvsxB_4core3fmt3num3implNtB9_7Display3fmt'),
    ]:
        assert reloc[table+24] == wrapper
        assert read(wrapper,3) == b'\x48\x8b\x3f'
        assert read(branch,6) == b'\xff\x25' + struct.pack('<i',slot-branch-6)
        assert dynamic[slot] == symbol
        primitive.append({'vtable': hex(table), 'wrapper': hex(wrapper),
                          'display_slot': hex(slot), 'rust_type': rust_type,
                          'dynamic_symbol': symbol})
    return {'array_fields': {'limits': {'type': 'u16', 'count': 8, 'fetch_offset': 0x20, 'commit_offset': 0x10},
                             'strides': {'type': 'i32', 'count': 8, 'fetch_offset': 0x30, 'commit_offset': 0x20}},
            'primitive_formatters': primitive, 'driver_sha256': DIGEST, 'formatter': '0x6ca01a0', 'components': rows,
            'nested_pointer_offsets': {name: [offset for offset,_ in pointers] for name,pointers in POINTERS.items()},
            'fetch_formatter': '0x6ca4790', 'commit_formatter': '0x6c9ff00',
            'vector_route_formatter': '0x6ca4170',
            'compiler_pipeline_invoked': False, 'native_inference_verified': False,
            'limitations': 'Names and field pointers only; no field values, address units or execution semantics inferred.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver', type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect(args.driver), indent=2))
