#!/usr/bin/env python3
"""Trace the pinned ELF's embedded hardware configuration and fetch size source.

Static inspection only; never loads the vendor ELF or invokes its compiler.
Requires pyelftools and Capstone. Values describe this embedded default, not
an independently verified specification of installed hardware.
"""
import argparse
import hashlib
import json
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_REG_RSP
from elftools.elf.elffile import ELFFile

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'


def inspect(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('unidentified driver ELF')
    with path.open('rb') as f:
        elf = ELFFile(f)
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections()
                    if s['sh_type'] != 'SHT_NOBITS']
        reloc = {r['r_offset']: r['r_addend']
                 for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                 if r['r_info_type'] == 8}
    def read(a, n):
        for base, data in sections:
            if base <= a and a+n <= base+len(data):
                return data[a-base:a-base+n]
        raise ValueError(f'unmapped range {a:#x}')
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    def instruction(a, mnemonic=None, operands=None):
        i = next(decoder.disasm(read(a, 15), a))
        if mnemonic is not None:
            assert i.mnemonic == mnemonic, hex(a)
        if operands is not None:
            assert i.op_str == operands, (hex(a), i.op_str)
        return i
    def rip_target(a, expected):
        i = instruction(a)
        op = next(o for o in i.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP)
        assert i.address+i.size+op.mem.disp == expected, hex(a)
    # Fetch-size enum dispatch and the branch using hardware parameters.
    for slot, target in [(0x723c168, 0x63b0c20), (0x723c440, 0x63d1350),
                         (0x72425e8, 0x6cbbfb0), (0x71e5950, 0x6cb8580),
                         (0x7242568, 0x6cba1e0), (0x71e59c8, 0x6cb89a0)]:
        assert reloc[slot] == target
    for address, target in [(0x1d50675, 0x723c168), (0x63b0c3b, 0x723c440),
                            (0x63d13ff, 0x72425e8), (0x6cbbfc9, 0x724af60),
                            (0x6cbbfee, 0x71e5938), (0x6cb85a6, 0x7242568),
                            (0x6cba280, 0x724ad80), (0x6cbb626, 0x71e59b0),
                            (0x6cb89ca, 0x15ada70)]:
        rip_target(address, target)
    for address, mnemonic, operands in [
        (0x63d1405, 'mov', 'edx, dword ptr [rax + 0x58]'),
        (0x63d1355, 'mov', 'rdx, qword ptr [rdi + 8]'),
        (0x63d13f8, 'mov', 'edx, 4'),
        (0x1d5067b, 'mov', 'qword ptr [rsp + 0xe8], rdx'),
        (0x1d51894, 'mov', 'rsi, qword ptr [rsp + 0xe8]'),
        (0x1d5189c, 'mov', 'byte ptr [rsp + 0xa1c], sil'),
        (0x6cb89d6, 'mov', 'qword ptr [rsp + 0x30], 0x451'),
    ]:
        instruction(address, mnemonic, operands)
    # Parse only the embedded flat integer/list text, without a YAML loader.
    raw = read(0x15ada70, 0x451)
    defaults = {}
    key = None
    for line in raw.decode('ascii').splitlines():
        if line.startswith('- '):
            assert isinstance(defaults[key], list)
            defaults[key].append(int(line[2:]))
        else:
            key, value = line.split(':', 1)
            assert key not in defaults
            defaults[key] = int(value) if value.strip() else []
    # The serializer labels the config at stack+0x40. Each RCX field pointer
    # gives its in-memory offset; RSI/EDX give the exact label slice.
    rows = []
    offset = label = length = pointer = None
    for i in decoder.disasm(read(0x6cba5c0, 0x6cbaf9b-0x6cba5c0), 0x6cba5c0):
        if i.mnemonic == 'lea' and i.op_str.startswith('rcx, [rsp'):
            assert i.operands[1].mem.base == X86_REG_RSP
            offset = i.operands[1].mem.disp-0x40
            pointer = i.address
        elif i.mnemonic == 'lea' and i.op_str.startswith('rsi, [rip'):
            label = i.address+i.size+i.operands[1].mem.disp
        elif i.mnemonic == 'mov' and i.op_str.startswith('edx, '):
            length = i.operands[1].imm
        elif i.mnemonic == 'call' and None not in (offset, label, length):
            name = read(label, length).decode('ascii')
            assert name.replace('_', '').isalnum()
            row = {'field': name, 'offset': offset, 'pointer_instruction': hex(pointer)}
            if name in defaults:
                row['embedded_default'] = defaults[name]
            rows.append(row)
            offset = label = length = pointer = None
    by_name = {row['field']: row for row in rows}
    assert len(by_name) == len(rows) == 54
    assert by_name['sram_access_width']['offset'] == 0x58
    assert by_name['sram_access_width']['embedded_default'] == 8
    assert by_name['num_slices']['offset'] == 0x48
    assert defaults['architecture_id'] == 1
    return {'driver_sha256': DIGEST, 'embedded_config_address': '0x15ada70',
            'embedded_config_length': len(raw),
            'embedded_config_sha256': hashlib.sha256(raw).hexdigest(),
            'parameters': rows, 'fetch_size': {
                'aggregate_offset': 0x1c, 'parameter_offset': 0x58,
                'parameter': 'sram_access_width', 'embedded_default': 8,
                'explicit_value_branch': True, 'conditional_four_branch': True},
            'compiler_pipeline_invoked': False, 'native_inference_verified': False,
            'limitations': 'Embedded defaults may be overridden by configuration paths. '
            'Scalar storage and dataflow do not prove physical units or a valid tensor operation.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver', type=Path)
    print(json.dumps(inspect(parser.parse_args().driver), indent=2))
