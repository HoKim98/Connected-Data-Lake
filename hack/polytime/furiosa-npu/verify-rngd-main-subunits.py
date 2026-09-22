#!/usr/bin/env python3
"""Compare direct Rust main-context masks with the pinned x86 register-map helper.

Only the leaf function is executed under QEMU user mode. No vendor compiler
pipeline, NPU firmware, or hardware is invoked. Requires pyelftools, cc,
rustc, qemu-x86_64, and a separately built polytime_machine_npu rlib.
"""
import argparse
import hashlib
import itertools
import json
import random
import struct
import subprocess
import tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
START, END = 0x6c9ed80, 0x6c9ede8
SIZE = 0x528


def verify(driver, library):
    assert hashlib.sha256(driver.read_bytes()).hexdigest() == DIGEST
    with driver.open('rb') as f:
        elf = ELFFile(f)
        section = elf.get_section_by_name('.text')
        code = section.data()[START-section['sh_addr']:END-section['sh_addr']]
        reloc = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
        assert reloc[0x72424a8] == START
        assert reloc[0x723d208] == 0x64ce570
    # Invalid modes branch immediately beyond the copied function to INT3.
    assert code[:13].hex() == '0fb68760010000240f3c06735b'
    assert code[-1] == 0xc3
    cases = []
    for mode, flags in itertools.product(range(6), itertools.product([0, 1], repeat=4)):
        data = bytearray(SIZE)
        for offset, flag in zip([0x20, 0xa0, 0x110], flags):
            struct.pack_into('<8H', data, offset, *([flag]*8))
        data[0x160], data[0xfa] = mode, flags[3]
        expected = flags[0]*3 | flags[1]*4 | flags[2]*32 | flags[3]*16 | bool(mode)*8
        cases.append((data, expected))
    for mode, offset, dimension in itertools.product(range(6), [0x20, 0xa0, 0x110], range(8)):
        data = bytearray(SIZE)
        for start in [0x20, 0xa0, 0x110]:
            struct.pack_into('<8H', data, start, *([65535]*8))
        struct.pack_into('<H', data, offset+2*dimension, 0)
        data[0x160], data[0xfa] = mode, 255
        cases.append((data, (55 | bool(mode)*8) & ~{0x20:3, 0xa0:4, 0x110:32}[offset]))
    rng = random.Random(0x6c9ed80)
    for _ in range(512):
        data = bytearray(rng.randbytes(SIZE))
        mode = rng.randrange(6)
        data[0x160] = rng.randrange(16)*16 + mode
        expected = bool(mode)*8
        for offset, bit in [(0x20,3), (0xa0,4), (0x110,32)]:
            values = [rng.choice([0, 1, 255, 256, 65535]) for _ in range(8)]
            struct.pack_into('<8H', data, offset, *values)
            if all(values): expected |= bit
        data[0xfa] = rng.choice([0, 1, 128, 255])
        if data[0xfa]: expected |= 16
        cases.append((data, expected))
    payload = b''.join(data for data, _ in cases)
    expected = b''.join(struct.pack('<I', mask) for _, mask in cases)
    source = r'''
#define _GNU_SOURCE
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
int main(void) {
  unsigned char code[] = {CODE};
  unsigned char *p=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
  if(p==MAP_FAILED) return 2;
  memset(p,0xcc,4096); memcpy(p,code,sizeof(code));
  if(mprotect(p,4096,PROT_READ|PROT_EXEC)) return 3;
  unsigned char *g=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
  if(g==MAP_FAILED || mprotect(g+4096,4096,PROT_READ|PROT_WRITE)) return 4;
  unsigned char *input=g+8192-0x528, copy[0x528];
  while(fread(input,1,0x528,stdin)==0x528) {
    memcpy(copy,input,sizeof(copy));
    if(mprotect(g+4096,4096,PROT_READ)) return 5;
    uint32_t result=((uint32_t(*)(const void*))p)(input);
    if(memcmp(copy,input,sizeof(copy)) || fwrite(&result,4,1,stdout)!=1) return 6;
    if(mprotect(g+4096,4096,PROT_READ|PROT_WRITE)) return 7;
  }
  return ferror(stdin)?8:0;
}
'''.replace('CODE', ','.join(map(str, code)))
    rust = '''use std::io::{Read, Write};
use polytime_machine_npu::arch::furiosa::rngd::tuc::main_subunit_bitmap;
fn main() {
 let mut data = Vec::new(); std::io::stdin().read_to_end(&mut data).unwrap();
 assert_eq!(data.len() % 0x528, 0);
 for row in data.chunks_exact(0x528) {
  let mask = main_subunit_bitmap(row.try_into().unwrap()).unwrap();
  std::io::stdout().write_all(&u32::from(mask).to_le_bytes()).unwrap();
 }
}'''
    with tempfile.TemporaryDirectory(prefix='rngd-main-subunits-') as d:
        folder = Path(d)
        (folder/'oracle.c').write_text(source)
        (folder/'check.rs').write_text(rust)
        subprocess.run(['cc','-O2','-Wall','-Wextra','-Werror',str(folder/'oracle.c'),'-o',str(folder/'oracle')],check=True,timeout=30)
        subprocess.run(['rustc','--edition','2024',str(folder/'check.rs'),'--extern',f'polytime_machine_npu={library.resolve()}','-o',str(folder/'check')],check=True,timeout=30)
        outputs = []
        for command in [['qemu-x86_64','-cpu','max',str(folder/'oracle')],[str(folder/'check')]]:
            output = subprocess.run(command,input=payload,capture_output=True,check=True,timeout=30).stdout
            assert output == expected, 'main-context bitmap mismatch'
            outputs.append(hashlib.sha256(output).hexdigest())
    return {'driver_sha256':DIGEST,'leaf_range':[hex(START),hex(END)],
            'leaf_sha256':hashlib.sha256(code).hexdigest(),'cases_passed':len(cases),
            'original_and_rust_output_sha256':outputs,'compiler_pipeline_invoked':False,
            'native_inference_verified':False,'vm_inference_verified':False,
            'scope':'MainRegisterMap leaf mask only; scheduler-added bits and sub context excluded.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver',type=Path)
    parser.add_argument('--rust-library',type=Path,required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.driver,args.rust_library),indent=2))
