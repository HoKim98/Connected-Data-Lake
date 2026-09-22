#!/usr/bin/env python3
"""Emit bounded TUC research fixtures; only nop/stall has an established expected result.

Failed Add and ParallelMemSet candidates are retained to reproduce observations,
not advertised as supported schedules. GNU as assembles independently authored ARM
control; TUC words are packed here without a vendor compiler.
"""
import argparse
import json,subprocess
from pathlib import Path
parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('output',type=Path);root=parser.parse_args().output;root.mkdir(parents=True,exist_ok=True)
manifest=[]
def fixture(name,regs,commands,memory=False,expected=None):
 assert len(regs)==64 and len(commands)<63
 text=['.text','.global _start','_start:','mov x10, #0xc000000','ldr x11, [x10,#0x20]','ldr x12, [x10,#0x28]','cmp x11,x12','b.ne busy','adr x3, registers','add x4,x10,#0x200','mov x5,#64','1: ldr x6,[x3],#8','str x6,[x4],#8','subs x5,x5,#1','b.ne 1b']
 if memory:
  text+=['mov x3,#0x10000000','add x3,x3,#0x2000','mov x5,#16','mov x6,#0','2: str x6,[x3],#8','subs x5,x5,#1','b.ne 2b']
 text+=['adr x3,commands','mov x5,#'+str(len(commands)),'add x4,x10,#0x100','3: ldr w6,[x3],#4','str w6,[x4,x12,lsl #2]','add x12,x12,#1','and x12,x12,#63','subs x5,x5,#1','b.ne 3b','dsb sy','str x12,[x10,#0x28]','mov x15,#0x100000','4: ldr x11,[x10,#0x20]','cmp x11,x12','b.eq done','subs x15,x15,#1','b.ne 4b','mov x0,#2','b exit','done:','dsb sy','mov x4,#0x400000','movk x4,#0xc010,lsl #32']
 # address c010400000 = low 0x10400000, high 0xc0, not c010 <<32.
 text[-2:]=['mov x4,#0x10400000','movk x4,#0xc0,lsl #32']
 text+= ['mov x3,#0x10000000','add x3,x3,#0x2000','mov x5,#16'] if memory else ['add x3,x10,#0x200','mov x5,#64']
 text+=['5: ldr x6,[x3],#8','str x6,[x4],#8','subs x5,x5,#1','b.ne 5b','mov x4,#0x10400000','movk x4,#0xc0,lsl #32','mov x5,#'+str(2 if memory else 8),'6: dc cvac,x4','add x4,x4,#64','subs x5,x5,#1','b.ne 6b','dsb sy','mov x0,#0','b exit','busy: mov x0,#1','exit: mov x9,#0x10c0','movk x9,#1,lsl #16','br x9','.balign 8','registers:']
 text+=['.quad '+str(r) for r in regs]+['commands:']+['.word '+str(c) for c in commands]
 (root/(name+'.S')).write_text('\n'.join(text)+'\n')
 subprocess.run(['aarch64-linux-gnu-as',str(root/(name+'.S')),'-o',str(root/(name+'.o'))],check=True)
 subprocess.run(['aarch64-linux-gnu-objcopy','-O','binary','-j','.text',str(root/(name+'.o')),str(root/(name+'.bin'))],check=True)
 row=dict(name=name,output_bytes=128 if memory else 512,registers=regs,commands=commands)
 if expected is not None:row['expected_u64']=expected
 manifest.append(row)
def op(code,*r):return (code<<25)|sum(x<<s for x,s in zip(r,[19,13,7,1]))
regs=[0]*64;regs[0]=2;regs[1]=7;regs[2]=11
fixture('nop-stall',regs,[0,op(7,0)],expected=regs)
for a,b in [(7,11),(0xffffffff,1),(0xffffffffffffffff,1),(0x8000000000000000,0x8000000000000000)]:
 r=regs.copy();r[1]=a;r[2]=b
 fixture('add-'+str(a)+'-'+str(b),r,[op(32,3,1,2)])
for imm in [0,1,4095,4096,8191]:
 fixture('add-immediate-'+str(imm),regs,[op(33,3,1)|imm])
for length in [4,32]:
 r=[0]*64;r[0]=0x2000|((0x2000+length)<<32);r[1]=0x12345678;r[2]=1
 fixture('memset-'+str(length),r,[op(8,0,1,2)],True)
(root/'manifest.json').write_text(json.dumps(manifest,indent=2))
print(len(manifest),'fixtures',root)
