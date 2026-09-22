#!/usr/bin/env python3
"""Decode direct route bytes using isolated original formatter instructions.

Only field extraction/dispatch is executed, not the formatting runtime or
compiler pipeline. All four selectors and their enum-name tables are checked.
Requires pyelftools, Unicorn, rustc and a built polytime_machine_npu rlib.
"""
import argparse
import hashlib
import itertools
import json
import struct
import subprocess
import tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_RBX, UC_X86_REG_RSP, UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RIP

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
START, END = 0x6c88261, 0x6c88496
CALLS = [0x6c882cf,0x6c88342,0x6c883b9,0x6c8842a]
FIELDS = ['ve_data_io_source','gacc_out_source','reduce_unit_source','arith_unit_source']
NAMES = ['Null','FromDataPath','FromReduceChannel','FromDistributeChannel','FromVRU','FromVAU']
STACK, INPUT = 0x20000000, 0x20001000


def verify(path, library):
    assert hashlib.sha256(path.read_bytes()).hexdigest() == DIGEST
    with path.open('rb') as f:
        elf = ELFFile(f)
        sections = [(s['sh_addr'],s.data()) for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS']
        reloc = {r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    def read(a,n):
        for base,data in sections:
            if base<=a and a+n<=base+len(data): return data[a-base:a-base+n]
        raise ValueError(hex(a))
    assert reloc[0x71e5258]==0x6c87bd0
    assert reloc[0x7242260]==0x6c88240
    assert reloc[0x71e3458]==0x6c88550
    lengths=struct.unpack('<6Q',read(0x15aa410,48))
    offsets=struct.unpack('<6i',read(0x15aa440,24))
    assert [read(0x15aa440+o,n).decode() for o,n in zip(offsets,lengths)]==NAMES
    source='''use std::io::Write;
use polytime_machine_npu::arch::furiosa::rngd::vector::{RouteSource::*, RouteSources};
fn main() {
 let sources=[Null,FromDataPath,FromReduceChannel,FromDistributeChannel,FromVru,FromVau];
 for &a in &sources { for &b in &sources { for &c in &sources { for &d in &sources {
  std::io::stdout().write_all(&RouteSources{ve_data_io:a,gacc_out:b,reduce_unit:c,arith_unit:d}.encode()).unwrap();
 }}}}
}'''
    with tempfile.TemporaryDirectory(prefix='rngd-vector-route-') as d:
        folder=Path(d); (folder/'check.rs').write_text(source)
        subprocess.run(['rustc','--edition','2024',str(folder/'check.rs'),'--extern',f'polytime_machine_npu={library.resolve()}','-o',str(folder/'check')],check=True,timeout=30)
        output=subprocess.run([str(folder/'check')],capture_output=True,check=True,timeout=10).stdout
    combos=list(itertools.product(range(6),repeat=4))
    assert len(output)==len(combos)*2
    uc=Uc(UC_ARCH_X86,UC_MODE_64)
    uc.mem_map(0x6c88000,4096,UC_PROT_READ|UC_PROT_EXEC)
    uc.mem_write(START,read(START,END-START))
    uc.mem_map(0x15a9000,8192,UC_PROT_READ)
    uc.mem_write(0x15a9db0,read(0x15a9db0,96))
    uc.mem_map(STACK,4096,UC_PROT_READ|UC_PROT_WRITE)
    uc.mem_map(INPUT,4096,UC_PROT_READ)
    captures=[]
    def step(u,address,size,_):
        assert START<=address<END
        if address in CALLS:
            field=read(u.reg_read(UC_X86_REG_RSI),u.reg_read(UC_X86_REG_RDX)).decode()
            assert field==FIELDS[len(captures)]
            ptr=u.reg_read(UC_X86_REG_RCX)
            tag=u.reg_read(UC_X86_REG_R8)
            value=u.mem_read(ptr,1)[0]
            assert tag==(0x71e3440 if value<6 else 0x71e33a0)
            captures.append(value)
            u.reg_write(UC_X86_REG_RIP,address+size)
    def write_guard(u,access,address,size,value,_):
        assert STACK<=address and address+size<=STACK+4096
    uc.hook_add(UC_HOOK_CODE,step)
    uc.hook_add(UC_HOOK_MEM_WRITE,write_guard)
    cases=[(values,output[2*i:2*i+2]) for i,values in enumerate(combos)]
    for index,value in itertools.product(range(4),range(6,16)):
        values=[0]*4; values[index]=value
        cases.append((tuple(values),bytes([values[0]|values[1]<<4,values[2]|values[3]<<4])))
    for values,data in cases:
        captures.clear(); uc.mem_write(INPUT,data)
        uc.reg_write(UC_X86_REG_RBX,INPUT)
        uc.reg_write(UC_X86_REG_RSP,STACK+2048)
        uc.emu_start(START,0x6c88430,count=160)
        assert uc.reg_read(UC_X86_REG_RIP)==0x6c88430
        assert tuple(captures)==values
    return {'driver_sha256':DIGEST,'formatter':'0x6c88240','fields':FIELDS,
            'selectors':dict(enumerate(NAMES)),'rust_roundtrip_cases':len(combos),
            'invalid_decode_cases':40,'rust_output_sha256':hashlib.sha256(output).hexdigest(),
            'compiler_pipeline_invoked':False,'native_inference_verified':False,
            'scope':'Original decoder branches and enum names; formatting calls skipped; routing hardware untested.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver',type=Path)
    parser.add_argument('--rust-library',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(verify(args.driver,args.rust_library),indent=2))
