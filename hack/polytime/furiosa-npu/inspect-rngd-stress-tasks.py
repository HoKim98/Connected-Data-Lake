#!/usr/bin/env python3
"""Extract pinned installed stress-tool task maps without executing the tool.

Requires cbor2 and pyelftools. Optional dumps are research inputs, not
independently generated kernels or proof that this version runs on hardware.
"""
import argparse
import collections
import hashlib
import io
import json
import math
import re
import struct
from pathlib import Path
import cbor2
from elftools.elf.elffile import ELFFile

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('tool',type=Path)
p.add_argument('--dump-dir',type=Path)
a=p.parse_args()
b=a.tool.read_bytes()
sha=hashlib.sha256(b).hexdigest()
assert sha=='d4ec5e851d549b4a033089a7e5f3a25c8c4a5f420a5342a7a68d5c28463c448f'
e=ELFFile(io.BytesIO(b));ro=e.get_section_by_name('.rodata')
lo,hi=ro['sh_offset'],ro['sh_offset']+ro['sh_size']
if a.dump_dir:a.dump_dir.mkdir(parents=True,exist_ok=True)
maps=[]
for match in re.finditer(b'qtask_binaries_map',b[lo:hi]):
 start=lo+match.end();stream=io.BytesIO(b[start:hi]);obj=cbor2.load(stream)
 assert set(obj)=={'binaries','binary_shape','binary_info'}
 shape=obj['binary_shape'];blob=obj['binaries']
 assert len(shape)==4 and shape[:3]==[1,2,1]
 assert isinstance(blob,bytes) and len(blob)==math.prod(shape)
 records=[]
 for cluster in range(2):
  info,=obj['binary_info'][f'chip0_cluster{cluster}']
  actual=info['actual_binary_size'];stride=shape[3]
  assert 0<actual<=stride and actual%4==0
  code=blob[cluster*stride:cluster*stride+actual]
  word=int.from_bytes(code[:4],'little')
  assert word>>26==5 # AArch64 unconditional immediate branch.
  immediate=word&0x3ffffff
  if immediate&(1<<25):immediate-=1<<26
  entry=4*immediate
  assert 0<=entry<actual and entry%4==0
  if len(maps)==1 and cluster==0:
   config=code[0x11c18:0x11c18+352]
   assert config[0x80]==8 and config[0x59]==8
   assert struct.unpack_from('<IH',config,0x50)==(4,16)
   assert config[0x1c]==32 and config[0x10c:0x10e]==bytes([32,32])
   assert struct.unpack_from('<8H',config,0x20)==(4,1,1,1,1,1,1,1)
   assert struct.unpack_from('<8H',config,0x110)==(4,1,1,1,1,1,1,1)
   assert struct.unpack_from('<8i',config,0x30)==(32,0,0,0,0,0,0,0)
   assert struct.unpack_from('<8i',config,0x120)==(32,0,0,0,0,0,0,0)
   if a.dump_dir:(a.dump_dir/'map1-fetch-commit-config.bin').write_bytes(config)
  traces=info['backtraces']['inner']
  records.append({'cluster':cluster,'actual_bytes':actual,'entry_offset':hex(entry),
   'code_sha256':hashlib.sha256(code).hexdigest(),'backtrace_records':len(traces),
   'notes':dict(collections.Counter(t['notes'] for t in traces))})
  if a.dump_dir:
   name=f'map{len(maps)}-cluster{cluster}'
   (a.dump_dir/(name+'.bin')).write_bytes(code)
   (a.dump_dir/(name+'.json')).write_text(json.dumps(info,indent=2)+'\n')
 maps.append({'file_offset':hex(start),'encoded_bytes':stream.tell(),
              'shape':shape,'records':records})
assert len(maps)==3
print(json.dumps({'tool_sha256':sha,'maps':maps,'compiler_pipeline_invoked':False,
 'native_execution_verified':False,
 'scope':'Static extraction and structural checks of shipped tasks; no numerical validation.'},indent=2))
