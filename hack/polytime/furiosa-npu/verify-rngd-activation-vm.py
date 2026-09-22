#!/usr/bin/env python3
"""Run an emitted ARM numerical task with a bounded RNGD device model.

Unicorn executes ARM code. This model implements the verified single-packet
DMA, SFR, FP32 ReLU/BF16 and wrapping integer arithmetic subset, rejecting other semantics. It is neither
a cycle-accurate NPU nor proof of general model-level inference support.
"""
import argparse, hashlib, json, struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_PC, UC_ARM64_REG_X0

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--task',required=True,type=Path)
p.add_argument('--kind',choices=['relu','bf16','add','mul','affine','pipeline'],default='relu')
args=p.parse_args()
task=args.task.read_bytes()
integer=args.kind not in ['relu','bf16']
pipeline=args.kind=='pipeline'
layers=len(task)//2816 if pipeline else 1
assert (layers in [2,3] and len(task)==layers*2816) if pipeline else len(task)==(2816 if integer else 1792)
BASE=0xc000000
SOURCE,DEST,SCRATCH=0xc010300000,0xc010400000,0xc010500000

class Unsupported(Exception): pass

def run(program, tail, inputs, expected, stall_after=None, busy=False):
 u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
 # Only a small control task is translated; bound cache memory in the guest.
 u.ctl_set_tcg_buffer_size(8 * 1024 * 1024)
 for addr,size in [(0x200000,(len(program)+4095)&~4095),(0x2ff000,4096),(BASE,4096),(0x11000,4096),
                   (SOURCE,4096),(DEST,4096),(SCRATCH,4096),(0x10000000,8192)]:u.mem_map(addr,size)
 u.mem_write(0x200000,program)
 u.mem_write(SOURCE,struct.pack('<8i' if integer else '<8f',*inputs))
 u.mem_write(SCRATCH,b"\x3c"*32)
 u.mem_write(DEST,b'\xa5'*32)
 u.mem_write(0x10000000,b'\x5a'*8192)
 u.mem_write(BASE+0x20,struct.pack('<QQ',(tail+1)&63 if busy else tail,tail))
 u.reg_write(UC_ARM64_REG_SP,0x300000)
 config=None;tu_done=False;dma_done=False;trace=[];publications=0
 def read(a,n):return bytes(u.mem_read(a,n))
 def reg(n):return struct.unpack('<Q',read(BASE+0x200+8*n,8))[0]
 def execute(word):
  nonlocal config,tu_done,dma_done
  trace.append(hex(word))
  op=word>>25
  if op==22:
   registers=[(word>>shift)&63 for shift in [19,13,7,1]]
   descriptor=reg(registers[0])
   if descriptor&255 or any(reg(r)!=0xffffffff for r in registers[1:]):raise Unsupported('DMA operand')
   d=read(descriptor,256)
   if d[:16]!=bytes(16) or d[128:]!=bytes(128):raise Unsupported('DMA mode')
   if any(struct.unpack_from('<8H',d,o)!=(1,)*8 for o in [32,80]):raise Unsupported('DMA shape')
   if any(struct.unpack_from('<8i',d,o)!=(32,0,0,0,0,0,0,0) for o in [48,96]):raise Unsupported('DMA stride')
   src,dst=struct.unpack_from('<QQ',d,16)
   if (src,dst) not in [(DEST,0x10001000),(SOURCE,0x10000000),(0x10001000,DEST)]+([(SCRATCH,0x10001000),(SCRATCH,0x10000000),(0x10001000,SCRATCH)] if pipeline else []):raise Unsupported('DMA window')
   u.mem_write(dst,read(src,32));dma_done=True
  elif op==4:
   arg=reg((word>>19)&63)
   if arg>>32!=0xff1000 or (arg>>24)&255!=(165 if integer else 44):raise Unsupported('SFR destination or length')
   config=read(arg&0xffffff,1320 if integer else 352)
  elif op==16:
   if word!=(0x2000002b if integer else 0x20000023) or config is None:raise Unsupported('EXEC mask/context')
   c=config
   if c[0x80]!=(10 if integer else 8) or c[0x84]!=0:raise Unsupported('data route')
   if c[:8]!=bytes(8) or int.from_bytes(c[8:16],'little')!=0x8000000000:raise Unsupported('fetch mode')
   if c[16:24]!=b'\xff'*8 or c[0x1c]!=8:raise Unsupported('fetch format')
   if struct.unpack_from('<8H8i',c,32)!=(4,1,1,1,1,1,1,1,8,0,0,0,0,0,0,0):raise Unsupported('fetch loop')
   if struct.unpack_from('<IH',c,0x50)!=(1,4) or c[0x58:0x60]!=bytes([0,6,0,0,1,0,0,0]):raise Unsupported('fetch network')
   if c[0x100]!=(0 if integer else 1 if args.kind=='bf16' else 2) or c[0x10c:0x10e]!=bytes([32,32 if integer else 16]):raise Unsupported('commit conversion')
   if struct.unpack_from('<8H8i',c,0x110)!=(1,1,1,1,1,1,1,1,32 if integer else 16,0,0,0,0,0,0,0):raise Unsupported('commit loop')
   if c[0x140:0x160]!=b'\xff'*32:raise Unsupported('commit bitmap')
   src=0x10000000+int.from_bytes(c[24:28],'little')
   dst=0x10000000+int.from_bytes(c[0x108:0x10c],'little')
   if src!=0x10000000 or dst!=0x10001000:raise Unsupported('SRAM window')
   output=bytearray()
   if integer:
    route=bytearray(104);route[:2]=bytes([5,16]);route[4]=255
    if c[0x160:0x1c8]!=route or int.from_bytes(c[0x1c8:0x1d0],'little')!=0x50000 or any(c[0x1d0:0x230]):raise Unsupported('vector route')
    arithmetic=bytearray(c[0x230:]);routes=int.from_bytes(arithmetic[0xa0:0xa3],'little')
    if routes not in [0x10005,0x30500,0x10503,0x30105]:raise Unsupported('integer cluster route')
    active={1} if routes==0x10005 else {3} if routes==0x30500 else {1,3}
    immediates={}
    for unit,offset,mode in [(1,0xa8,0xf0000101),(3,0xd8,0xf0000102)]:
     if unit in active:
      if int.from_bytes(arithmetic[offset:offset+8],'little')!=mode:raise Unsupported('integer operation/predicate')
      immediates[unit]=struct.unpack_from('<i',arithmetic,offset+8)[0]
      arithmetic[offset:offset+12]=bytes(12)
    arithmetic[0xa0:0xa3]=bytes([0,0,5])
    defaults=bytearray(760)
    for offset,value in [(0x20,0x600000),(0xa0,0x50000),(0x108,0x600000),(0x1c8,0x4000)]:struct.pack_into('<Q',defaults,offset,value)
    if arithmetic!=defaults:raise Unsupported('unverified arithmetic fields')
    for value, in struct.iter_unpack('<i',read(src,32)):
     def evaluate(unit,seen):
      if unit==5:return value
      if unit not in active or unit in seen:raise Unsupported('integer route cycle or inactive source')
      source=(routes>>(0 if unit==1 else 8))&7
      operand=evaluate(source,seen|{unit})
      result=operand+immediates[unit] if unit==1 else operand*immediates[unit]
      return ((result+(1<<31))&0xffffffff)-(1<<31)
     output+=struct.pack('<i',evaluate((routes>>16)&7,set()))
   else:
    for bits, in struct.iter_unpack('<I',read(src,32)):
     # Avoid inventing rounding or NaN semantics: exact finite BF16 only.
     if args.kind=='bf16':
      if bits&0x7f800000==0x7f800000:raise Unsupported('unverified conversion special value')
      output+=struct.pack('<H',((bits+0x7fff+((bits>>16)&1))&0xffffffff)>>16)
     else:
      if bits&0xffff or bits&0x7f800000==0x7f800000 or bits==0x80000000:raise Unsupported('unverified floating-point input')
      output+=struct.pack('<H',0 if bits>>31 else bits>>16)
   u.mem_write(dst,bytes(output));tu_done=True
  elif op==17:
   if word==0x22010000:
    if not dma_done:raise Unsupported('DMA wait before transfer')
    dma_done=False
   elif word==0x22000000:
    if not tu_done:raise Unsupported('TU wait before execute')
    tu_done=False
   else:raise Unsupported('wait mode')
  else:raise Unsupported('command opcode')
 def write(u,access,address,size,value,data):
  nonlocal publications
  if not (0x2ff000<=address and address+size<=0x300000 or BASE<=address and address+size<=BASE+4096):
   raise Unsupported('ARM write outside stack/TUC')
  if address==BASE+0x28:
   assert size==8
   head=struct.unpack('<Q',read(BASE+0x20,8))[0]
   count=(value-head)&63
   assert count==9
   publications+=1
   for index in range(count):execute(struct.unpack('<I',read(BASE+0x100+((head+index)&63)*4,4))[0])
   if publications!=stall_after:u.mem_write(BASE+0x20,struct.pack('<Q',value))
 u.hook_add(UC_HOOK_MEM_WRITE,write)
 u.emu_start(0x200000,0x110c0,count=10000)
 assert u.reg_read(UC_ARM64_REG_PC)==0x110c0 and u.reg_read(UC_ARM64_REG_X0)==(2 if stall_after else 1 if busy else 0)
 assert u.reg_read(UC_ARM64_REG_SP)==0x300000
 output=read(DEST,32)
 if busy:
  assert publications==0 and output==b'\xa5'*32
  return {'tail':tail,'status':1,'published_layers':0,'case':'busy_before_first_layer'}
 if stall_after:
  assert publications==stall_after and output==b'\xa5'*32
  return {'tail':tail,'stalled_layer':stall_after,'status':2,'published_layers':publications}
 assert publications==layers
 assert output==(struct.pack('<8i',*expected) if integer else struct.pack('<8H',*expected)+b'\xa5'*16)
 return {'tail':tail,'input':inputs,'output':expected,'commands':trace}

fixtures=[([-4.,-1.,-.5,.25,.5,1.,2.,8.],[0,0,0,0x3e80,0x3f00,0x3f80,0x4000,0x4100]),
          ([16.,-8.,4.,-2.,1.,-.25,.125,32.],[0x4180,0,0x4080,0,0x3f80,0,0x3e00,0x4200])]
if args.kind=='bf16':
 fixtures=[([1.00390625,1.01171875,-1.00390625,-1.01171875,0.33333334,100.25,-100.25,0.0],[16256,16258,49024,49026,16043,17096,49864,0])]
if integer:
 fixtures=[([-7,-1,0,1,2,3,16,127],{
  'add':[-5,1,2,3,4,5,18,129],
  'mul':[-14,-2,0,2,4,6,32,254],
  'affine':[-12,0,2,4,6,8,34,256],
  'pipeline':[-22,2,6,10,14,18,70,514] if layers==2 else [-42,6,14,22,30,38,142,1030]}[args.kind])]
if integer and not pipeline:
 fixtures.append(([-2147483648,-2147483647,-1073741825,-1073741824,
                    1073741823,1073741824,2147483646,2147483647],{
  'add':[-2147483646,-2147483645,-1073741823,-1073741822,1073741825,1073741826,-2147483648,-2147483647],
  'mul':[0,2,2147483646,-2147483648,2147483646,-2147483648,-4,-2],
  'affine':[2,4,-2147483648,-2147483646,-2147483648,-2147483646,-2,0]}[args.kind]))
cases=[run(task,tail,inputs,expected) for inputs,expected in fixtures for tail in [0,1,62,63]]
rejections=[]
for name,offset,value in [('route',1024+0x80,0),('conversion',1024+0x100,0 if args.kind=='bf16' else 1),('fetch_width',1024+0x1c,32)]:
 altered=bytearray(task);altered[offset]=value
 try:run(bytes(altered),0,*fixtures[0])
 except Unsupported as error:rejections.append({'case':name,'reason':str(error)})
 else:raise AssertionError('unsupported task accepted')
if integer:
 for name,offset,value in [('cluster_route',1024+0x230+0xa0,0x77),('predicate',1024+0x230+(0xd9 if args.kind=='mul' else 0xa9),0)]:
  altered=bytearray(task);altered[offset]=value
  try:run(bytes(altered),0,*fixtures[0])
  except Unsupported as error:rejections.append({'case':name,'reason':str(error)})
  else:raise AssertionError('unsupported arithmetic accepted')
 if args.kind=='affine':
  altered=bytearray(task);altered[1024+0x2d0:1024+0x2d3]=bytes([5,1,3])
  # Reversing the order is a valid circuit but a different function.
  cases.append(run(bytes(altered),0,fixtures[0][0],[-10,2,4,6,8,10,36,258]))
failures=[]
if pipeline:
 failures.append(run(task,63,*fixtures[0],busy=True))
 for stalled in range(1,layers):
  altered=bytearray(task)
  # Shorten the real polling loop to 32 iterations for bounded fault tests.
  for layer in range(layers):struct.pack_into('<I',altered,layer*2816+0x19c,0xd280040f)
  failures.append(run(bytes(altered),63,*fixtures[0],stall_after=stalled))
print(json.dumps({'layers':layers,'failure_cases':failures,'kind':args.kind,'task_sha256':hashlib.sha256(task).hexdigest(),'cases_passed':len(cases),
 'cases':cases,'rejections':rejections,'execution':'Unicorn ARM64 plus bounded RNGD command model',
 'native_inference_verified':False,'scope':'Bounded numerical tasks and sequential integer layers; not general model inference. The outer runner determines host or guest placement.'},indent=2))
