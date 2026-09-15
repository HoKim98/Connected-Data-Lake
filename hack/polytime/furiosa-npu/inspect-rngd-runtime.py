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
