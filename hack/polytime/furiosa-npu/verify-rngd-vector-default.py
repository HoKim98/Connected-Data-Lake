#!/usr/bin/env python3
"""Verify the pinned arithmetic initializer in an isolated x86 process.

Uses cc only to build the test harness, never an NPU program or vendor
compiler pipeline. The original initializer and three constant-return leaves
are mapped with their four verified relocations. QEMU user mode executes the
AVX stores that Unicorn 2.1.4 cannot execute. No vendor ELF is dynamically
loaded and no model or hardware inference runs.
"""
import argparse
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
START, END, SIZE = 0x1d88310, 0x1d88432, 0x2f8
LEAVES = {0x6c79190: 0x600000, 0x6c79fb0: 0x50000, 0x6c7acf0: 0x4000}
SLOTS = {0x7241ef8: 0x6c79190, 0x7241f40: 0x6c79fb0,
         0x7241f50: 0x6c79190, 0x7241f48: 0x6c7acf0}


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('unidentified driver ELF')
    with path.open('rb') as f:
        elf = ELFFile(f)
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS']
        reloc = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
    def read(a, n):
        for base, data in sections:
            if base <= a and a+n <= base+len(data):
                return data[a-base:a-base+n]
        raise ValueError(f'unmapped range {a:#x}')
    fragments = {START: read(START, END-START)}
    for target, value in LEAVES.items():
        code = read(target, 6)
        assert code == b'\xb8' + struct.pack('<I', value) + b'\xc3'
        fragments[target] = code
    for slot, target in SLOTS.items():
        assert reloc[slot] == target
    statements = []
    pages = sorted({a & ~4095 for a in fragments})
    for page in pages:
        statements.append(f'page(0x{page:x});')
    statements.append('page(0x7241000);')
    for i, (a, code) in enumerate(fragments.items()):
        data = ','.join(str(x) for x in code)
        statements.append(f'const unsigned char code{i}[] = {{{data}}}; memcpy((void*)0x{a:x},code{i},sizeof(code{i}));')
    for slot, target in SLOTS.items():
        statements.append(f'*(uintptr_t*)0x{slot:x} = 0x{target:x};')
    for page in pages:
        statements.append(f'if(mprotect((void*)0x{page:x},4096,PROT_READ|PROT_EXEC)) return 4;')
    statements.append('if(mprotect((void*)0x7241000,4096,PROT_READ)) return 4;')
    source = r'''
#define _GNU_SOURCE
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void page(uintptr_t addr) {
  void *p = mmap((void*)addr,4096,PROT_READ|PROT_WRITE,
                MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
  if(p==MAP_FAILED) { perror("mmap fragment"); exit(3); }
  memset(p,0xcc,4096);
}
int main(void) {
''' + '\n'.join(statements) + r'''
  unsigned char *guard=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
  if(guard==MAP_FAILED || mprotect(guard+4096,4096,PROT_READ|PROT_WRITE)) return 5;
  unsigned char *out=guard+8192-0x2f8;
  unsigned char first[0x2f8];
  for(int pass=0;pass<2;pass++) {
    unsigned char poison=pass?0x5a:0xa5;
    memset(guard+4096,poison,4096);
    ((void(*)(void*))0x1d88310)(out);
    for(unsigned char *p=guard+4096;p<out;p++) if(*p!=poison) return 6;
    if(pass && memcmp(first,out,sizeof(first))) return 7;
    memcpy(first,out,sizeof(first));
  }
  if(fwrite(first,1,sizeof(first),stdout)!=sizeof(first)) return 8;
  return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix='rngd-vector-default-') as d:
        folder = Path(d)
        (folder/'harness.c').write_text(source)
        subprocess.run(['cc', '-O2', '-Wall', '-Wextra', '-Werror', str(folder/'harness.c'), '-o', str(folder/'harness')], check=True, timeout=30)
        result = subprocess.run(['qemu-x86_64', '-cpu', 'max', str(folder/'harness')], check=True, capture_output=True, timeout=10)
    expected = bytearray(SIZE)
    for offset, value in [(0x20, 0x600000), (0xa0, 0x50000), (0x108, 0x600000), (0x1c8, 0x4000)]:
        struct.pack_into('<Q', expected, offset, value)
    assert result.stdout == expected, 'initializer output differs from recovered default'
    return {'driver_sha256': DIGEST, 'initializer': [hex(START), hex(END)],
            'size': SIZE, 'output_hex': result.stdout.hex(), 'poison_patterns': [165, 90],
            'output_sha256': hashlib.sha256(result.stdout).hexdigest(),
            'compiler_pipeline_invoked': False, 'native_inference_verified': False,
            'execution': 'Original x86 initializer and constant leaves under QEMU user mode; guard pages bound the output.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver', type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.driver), indent=2))
