#!/usr/bin/env python3
"""Verify the original fetch-volume group selection and dimension product.

Unicorn executes isolated code; allocation/free are bounded harness hooks.
Only nonrecursive dimension records (tag 4) are tested. No vendor compiler.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_RAX, UC_X86_REG_RIP

DIGEST = '32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049'
STACK, DATA, HEAP, STUBS, STOP = 0x20000000, 0x30000000, 0x31000000, 0x40000000, 0x40001000


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError('unidentified driver ELF')
    with path.open('rb') as f:
        elf = ELFFile(f)
        sections = [(s['sh_addr'], s.data()) for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS']
        rs = elf.get_section_by_name('.rela.dyn')
        sy = elf.get_section(rs['sh_link'])
        reloc = {r['r_offset']: r['r_addend'] for r in rs.iter_relocations() if r['r_info_type'] == 8}
        dynamic = {r['r_offset']: sy.get_symbol(r['r_info_sym']).name for r in rs.iter_relocations() if r['r_info_type'] == 6}
    def read(a, n):
        for base, data in sections:
            if base <= a and a+n <= base+len(data):
                return data[a-base:a-base+n]
        raise ValueError(f'unmapped range {a:#x}')
    slots = {0x7240dd0: 0x6bdd6e0, 0x7240ab0: 0x6bdccd0,
             0x7240ab8: 0x6bd86a0, 0x7240b20: 0x6bd1730,
             0x723f340: 0x6a0c5f0, 0x723f230: 0x6a0a2d0,
             0x723c018: 0x63ad7e0}
    for slot, target in slots.items():
        assert reloc[slot] == target
    external = {0x72463d0: STUBS, 0x7245c60: STUBS+16, 0x7245cc8: STUBS+32}
    # These hooks replace only Rust's allocation shim, allocation and deallocation.
    for slot, suffix in [(0x72463d0, '35___rust_no_alloc_shim_is_unstable_v2'),
                         (0x7245c60, '12___rust_alloc'), (0x7245cc8, '14___rust_dealloc')]:
        assert dynamic[slot] == '_RNvCs7urVXOUFJf8_7___rustc' + suffix
    assert reloc[0x72425e8] == 0x6cbbfb0
    ranges = [(0x63ad7e0,0x63ad859), (0x6a0c5f0,0x6a0c64c),
              (0x6a0c659,0x6a0c666), (0x6a0a2d0,0x6a0a300),
              (0x6bdd6e0,0x6bdd6eb), (0x6bdccd0,0x6bdce2b),
              (0x67e5a80,0x67e5beb), (0x6bd86a0,0x6bd8854),
              (0x6bd1730,0x6bd1c27)]
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    mapped = set()
    def map_range(start, end, protection):
        for page in range(start & ~4095, (end+4095)&~4095, 4096):
            if page not in mapped:
                uc.mem_map(page, 4096, protection)
                mapped.add(page)
    for start,end in ranges:
        map_range(start,end,UC_PROT_READ|UC_PROT_EXEC)
        uc.mem_write(start,read(start,end-start))
    for slot,target in {**slots,**external,0x72425e8:STUBS+48}.items():
        map_range(slot,slot+8,UC_PROT_READ)
        uc.mem_write(slot,struct.pack('<Q',target))
    map_range(0x15a3fc0,0x15a3fe0,UC_PROT_READ)
    uc.mem_write(0x15a3fc0,read(0x15a3fc0,32))
    map_range(0x159e0a8,0x159e108,UC_PROT_READ)
    uc.mem_write(0x159e0a8,read(0x159e0a8,96))
    for address in (0x63ad859,0x63ad866,0x6a0c64c):
        map_range(address,address+1,UC_PROT_READ|UC_PROT_EXEC)
        uc.mem_write(address,b'\xcc')
    for start,protection in [(STACK,UC_PROT_READ|UC_PROT_WRITE),(DATA,UC_PROT_READ),
                             (HEAP,UC_PROT_READ|UC_PROT_WRITE),(STUBS,UC_PROT_READ|UC_PROT_EXEC),
                             (STOP,UC_PROT_READ|UC_PROT_EXEC)]:
        map_range(start,start+4096,protection)
    for address in [*external.values(),STUBS+48]:
        uc.mem_write(address,b'\xcc')
    allocation = []
    errors = []
    def guard(_uc,address,size,_user):
        if address in (0x63ad859,0x63ad866,0x6a0c64c):
            errors.append(address)
            uc.emu_stop()
        elif address in [*external.values(),STUBS+48]:
            if address == STUBS+48:
                uc.reg_write(UC_X86_REG_RAX,DATA+0xf00)
            if address == STUBS+16:
                assert not allocation
                assert uc.reg_read(UC_X86_REG_RDI) == 64
                assert uc.reg_read(UC_X86_REG_RSI) == 8
                allocation.append(True)
                uc.reg_write(UC_X86_REG_RAX,HEAP)
            elif address == STUBS+32:
                assert allocation == [True]
                assert uc.reg_read(UC_X86_REG_RDI) == HEAP
                allocation.append(False)
            sp=uc.reg_read(UC_X86_REG_RSP)
            target=struct.unpack('<Q',uc.mem_read(sp,8))[0]
            uc.reg_write(UC_X86_REG_RSP,sp+8)
            uc.reg_write(UC_X86_REG_RIP,target)
        elif not any(a<=address and address+size<=b for a,b in ranges):
            raise AssertionError(f'escaped fragment {address:#x}')
    def write_guard(_uc,_access,address,size,_value,_user):
        assert (STACK<=address and address+size<=STACK+4096) or (HEAP<=address and address+size<=HEAP+64)
    uc.hook_add(UC_HOOK_CODE,guard)
    uc.hook_add(UC_HOOK_MEM_WRITE,write_guard)
    cases=[]
    for tag in range(8):
        for position in range(3):
            for dimensions in ([],[7],[2,3,5],[1,1,1],[256,256]):
                # Other groups have tag 9 and deliberately different extents.
                data=bytearray(4096)
                struct.pack_into('<QQQ',data,0,3,DATA+0x100,3)
                for group in range(3):
                    offset=0x100+group*40
                    ds=dimensions if group==position else [11,13]
                    records=0x200+group*0x200
                    struct.pack_into('<QQQ',data,offset,len(ds),DATA+records,len(ds))
                    data[offset+32]=tag if group==position else 9
                    for index,extent in enumerate(ds):
                        struct.pack_into('<Q',data,records+index*128,4)
                        struct.pack_into('<Q',data,records+index*128+0x68,extent)
                uc.mem_write(DATA,bytes(data))
                uc.mem_write(STACK+2048,struct.pack('<Q',STOP))
                uc.reg_write(UC_X86_REG_RDI,DATA)
                uc.reg_write(UC_X86_REG_RSP,STACK+2048)
                allocation.clear()
                uc.emu_start(0x6bdd6e0,STOP,count=4096)
                expected=1
                if tag==5:
                    for extent in dimensions: expected*=extent
                assert uc.reg_read(UC_X86_REG_RIP)==STOP
                assert uc.reg_read(UC_X86_REG_RAX)==expected
                assert uc.reg_read(UC_X86_REG_RSP)==STACK+2056
                assert allocation==([True,False] if tag==5 else [])
                cases.append({'group_tag':tag,'position':position,'dimensions':dimensions,'volume':expected})
    flit_cases=[]
    for tag,bits in [(0,32),(1,16),(3,8),(5,4)]:
        for channels in (0,1,2):
            for volume in (0,1,8,16,32,64,128,1024,1<<40):
                data=bytearray(4096)
                struct.pack_into('<Q',data,0,tag)
                struct.pack_into('<QQQ',data,0x178,1,DATA+0x500,1)
                struct.pack_into('<Q',data,0x360,channels)
                struct.pack_into('<QQQ',data,0x500,1,DATA+0x800,1)
                data[0x520]=5
                struct.pack_into('<Q',data,0x800,4)
                struct.pack_into('<Q',data,0x868,volume)
                struct.pack_into('<I',data,0xf70,32)
                uc.mem_write(DATA,bytes(data))
                uc.mem_write(STACK+2048,struct.pack('<Q',STOP))
                uc.reg_write(UC_X86_REG_RDI,DATA)
                uc.reg_write(UC_X86_REG_RSP,STACK+2048)
                allocation.clear()
                errors.clear()
                uc.emu_start(0x63ad7e0,STOP,count=4096)
                denominator=channels*256//bits
                invalid=denominator==0 or volume%denominator!=0
                assert errors==([0x63ad859] if invalid else [])
                assert allocation==[True,False]
                row={'type_tag':tag,'channels':channels,'selected_volume':volume,'fetch_network_width':32}
                if invalid:
                    row['error']='non_integral_or_zero_divisor'
                else:
                    assert uc.reg_read(UC_X86_REG_RIP)==STOP
                    assert uc.reg_read(UC_X86_REG_RAX)==volume//denominator
                    assert uc.reg_read(UC_X86_REG_RSP)==STACK+2056
                    row['flit_count']=volume//denominator
                flit_cases.append(row)
    return {'driver_sha256':DIGEST,'entry':'0x6bdd6e0','selected_group_tag':5,
            'cases_passed':len(cases),'cases':cases,
            'flit_cases_passed':len(flit_cases),'flit_cases':flit_cases,
            'parameter_getter_substitution':'read-only fixture pointer at 0x30000f00','external_hooks':{hex(s):dynamic[s] for s in external},
            'compiler_pipeline_invoked':False,'native_inference_verified':False,
            'limitations':'At most one matching group, nonrecursive dimension tag 4. '
            'No sorting, recursive mapping, overflow or tensor execution covered.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('driver',type=Path)
    print(json.dumps(verify(parser.parse_args().driver),indent=2))
