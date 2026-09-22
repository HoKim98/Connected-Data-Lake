#!/usr/bin/env python3
"""Index command/record references across the complete pinned ELF text section.

Static analysis only: no compiler pipeline, emulation or hardware execution.
String references establish code provenance, not the meaning of device effects.
"""
import argparse
import bisect
import hashlib
import json
import re
import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

PIN = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--driver', type=Path, required=True)
    parser.add_argument('--contract', type=Path, required=True)
    parser.add_argument('--fields', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if hashlib.sha256(args.driver.read_bytes()).hexdigest() != PIN:
        raise ValueError('Driver digest differs from the pinned analysis input')
    names = {r['name'] for r in json.loads(args.contract.read_text())['instructions'] if 'name' in r}
    names.update(r['fields'][0]['name'] for r in json.loads(args.fields.read_text())
                 if r['fields'] and len(r['fields'][0]['name']) >= 4)
    with args.driver.open('rb') as source:
        elf = ELFFile(source)
        section = elf.get_section_by_name('.text')
        code, base = section.data(), section['sh_addr']
        literals = {}
        for section in elf.iter_sections():
            if section['sh_type'] == 'SHT_NOBITS' or not section['sh_flags'] & 2 or section['sh_flags'] & 4:
                continue
            data = section.data()
            for name in names:
                offset = 0
                needle = name.encode()
                while True:
                    offset = data.find(needle, offset)
                    if offset < 0:
                        break
                    literals.setdefault(section['sh_addr'] + offset, []).append(name)
                    offset += len(needle)
        ranges = sorted((entry['initial_location'], entry['initial_location'] + entry['address_range'])
                        for entry in elf.get_dwarf_info().EH_CFI_entries() if isinstance(entry, FDE))
        relocations = [(r['r_offset'], r['r_addend']) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                       if r['r_info_type'] == 8]
    starts = [a for a, _ in ranges]

    def function(address):
        index = bisect.bisect_right(starts, address) - 1
        return ranges[index] if index >= 0 and address < ranges[index][1] else None

    candidates = {}
    # REX.W LEA reg,[RIP+disp32], followed by validation at decoded boundaries.
    for hit in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....', code, re.S):
        address = base + hit.start()
        target = address + 7 + struct.unpack_from('<i', hit[0], 3)[0]
        if target in literals:
            extent = function(address)
            if extent:
                candidates.setdefault(extent, {})[address] = target
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    functions = []
    for (start, end), references in sorted(candidates.items()):
        rows, calls = [], []
        for address, size, mnemonic, operands in decoder.disasm_lite(code[start-base:end-base], start):
            if address in references and mnemonic == 'lea' and size == 7:
                target = references[address]
                rows.append(dict(instruction=hex(address), literal=hex(target), names=literals[target]))
            if mnemonic == 'call':
                calls.append(dict(instruction=hex(address), operand=operands))
        if rows:
            functions.append(dict(start=hex(start), end=hex(end), references=rows, calls=calls))
    selected = {int(row['start'], 16) for row in functions}
    table_slots = [dict(slot=hex(slot), function=hex(target)) for slot, target in relocations if target in selected]
    result = dict(driver_sha256=PIN, method='Whole-text RIP-relative reference search with EH-frame and instruction-boundary resolution',
                  execution=False, requested_names=sorted(names), functions=functions,
                  relative_relocation_slots=table_slots,
                  counts=dict(names=len(names), functions=len(functions),
                              references=sum(len(f['references']) for f in functions),
                              table_slots=len(table_slots)))
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result['counts']))


if __name__ == '__main__':
    main()
