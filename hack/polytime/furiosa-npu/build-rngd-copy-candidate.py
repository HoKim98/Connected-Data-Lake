#!/usr/bin/env python3
"""Build fetch/commit research tasks for the pinned RNGD firmware.

Requires GNU AArch64 binutils. Native 32-byte copy is verified with
--layout commit32 --data-route 8 --poison-output. The default diagnostic
still stalls at WAIT_TU. DPE flags are research controls; the verified
fixed geometry is implemented in rngd::dot and documented in REVERSE_ENGINEERING.md.
Use rngd-boot copy-task-probe to stage and check the 32-byte pattern.
"""
from pathlib import Path
import argparse
import struct, subprocess, tempfile
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--report-head', action='store_true',
                    help='Return 16 + TUC head on timeout instead of status 2')
parser.add_argument('--subunits', type=int, choices=(0, 3, 32, 35), default=35,
                    help='Isolation mask: none, fetch, commit, or both')
parser.add_argument('--sfr-readback', action='store_true',
                    help='Load only, then compare all 352 slice-0 SFR bytes')
parser.add_argument('--layout', choices=('original', 'input32', 'commit32', 'packet32', 'single8', 'shipped128', 'shipped32'), default='original')
parser.add_argument('--clock-cycle', action='store_true',
                    help='Replay the observed firmware clock-register write pair')
parser.add_argument('--context', type=int, choices=(0, 1), default=0,
                    help='Matched SFR bank and EXEC/WAIT context bit')
parser.add_argument('--all-slices', action='store_true',
                    help='With --sfr-readback, compare every active physical slice')
parser.add_argument('--flits', type=int, choices=(1, 64), default=1,
                    help='Diagnostic flit count; 64 has not resolved the stall')
parser.add_argument('--drain-without-tu-wait', action='store_true',
                    help='Publish through EXEC, delay, then DMA readback without WAIT_TU')
parser.add_argument('--poison-output', action='store_true',
                    help='DMA the host-poisoned output DRAM into output SRAM before EXEC')
parser.add_argument('--broadcast-data', action='store_true',
                    help='Repeat input/poison DMA into all 64 logical SRAM slices')
parser.add_argument('--read-input-slice', type=int, choices=range(64),
                    help='DMA-only control: read back input SRAM on one logical slice')
parser.add_argument('--base-space', choices=('local', 'pe'), default='local',
                    help='Research comparison of local offsets and PE-visible SRAM bases')
parser.add_argument('--full-map', action='store_true',
                    help='Initialize the full main map including recovered arithmetic defaults')
parser.add_argument('--integer-add', type=int, help='Research integer adder immediate using recovered vector fields')
parser.add_argument('--integer-mul', type=int, help='Research integer multiplier immediate using recovered vector fields')
parser.add_argument('--commit-conversion', type=int, choices=(0,1,2), default=0,
                    help='Recovered commit conversion: none, BF16, BF16 with ReLU')
parser.add_argument('--data-route', type=int, choices=(0,8), help='Override recovered main data-path byte for isolation')
parser.add_argument('--network-log-slices', type=int, choices=(6,8), help='Override direct-network field for isolation')
parser.add_argument('--vector-direct', action='store_true',
                    help='Research direct vector route: source 1, slice field 63, enable bit 8')
parser.add_argument('--sfr-stall', type=int, choices=range(2,256),
                    help='Insert recovered Stall between SFR load and EXEC using register 9')
parser.add_argument('--dot-basic', action='store_true', help='Research minimal BF16 DPE with an explicit TRF load')
parser.add_argument('--trf-only', action='store_true', help='Research TRF load before the verified copy operation')
parser.add_argument('--dot-iterations', type=int, choices=[1,2], default=1)
parser.add_argument('--dot-flits', type=int, choices=[1,2], default=2)
parser.add_argument('--dot-rows', type=int, choices=[1,2,8], default=8)
parser.add_argument('--dot-acc-cols', type=int, choices=[1,2,8,32], default=1)
parser.add_argument('--dot-acc-limit', type=int, choices=[1,2], default=1)
parser.add_argument('--dot-transpose', type=int, choices=[0,1], default=1)
parser.add_argument('--dot-separate-weights', action='store_true', help='Fetch 64 input bytes; TRF reads weights from local SRAM +32')
parser.add_argument('--dot-distinct-slices', action='store_true', help='Read a separate 64-byte input/weight block for every SRAM slice')
parser.add_argument('--dot-split-weights', action='store_true', help='Separate broadcast input DMA and per-slice weight DMA')
args = parser.parse_args()
if (args.dot_basic or args.trf_only) and (not args.full_map or args.layout!='commit32'):
 parser.error('DPE/TRF experiments require --full-map --layout commit32')
if args.vector_direct and (not args.full_map or args.subunits != 35):
 parser.error('--vector-direct requires --full-map and --subunits 35')
if args.integer_add is not None and (not args.full_map or not -(1<<31)<=args.integer_add<(1<<31)):
 parser.error("--integer-add requires --full-map and a signed 32-bit immediate")
if args.integer_mul is not None and (not args.full_map or not -(1<<31)<=args.integer_mul<(1<<31)):
 parser.error('--integer-mul requires --full-map and a signed 32-bit immediate')
config_size=0x528 if args.full_map else 352
stack_size=(config_size+15)&~15
if args.drain_without_tu_wait and (args.dot_basic or args.trf_only):
 parser.error('drain diagnostic is not defined for TRF/DPE command sequences')
if args.dot_distinct_slices and args.dot_split_weights:
 parser.error('distinct and split weight DMA layouts are mutually exclusive')
if args.drain_without_tu_wait and args.sfr_readback:
 parser.error('drain diagnostic cannot use --sfr-readback')
if args.poison_output and args.sfr_readback:
 parser.error('--poison-output cannot use --sfr-readback')
if args.all_slices and not args.sfr_readback:
 parser.error('--all-slices requires --sfr-readback')
if args.read_input_slice is not None and (args.subunits != 0 or not args.drain_without_tu_wait or not args.broadcast_data):
 parser.error('--read-input-slice requires --subunits 0 --drain-without-tu-wait --broadcast-data')
work = tempfile.TemporaryDirectory(prefix='rngd-copy-candidate-')
base = Path(work.name)
assembly, obj, binary = [base / ('candidate' + ext) for ext in ('.S', '.o', '.bin')]
lines=['.text','.global _start','_start:','mov x10,#0xc000000','ldr x11,[x10,#0x20]','ldr x12,[x10,#0x28]','cmp x11,x12','b.ne busy',f'sub sp,sp,#{stack_size}','mov x3,sp','lsr x4,x3,#24','cbnz x4,bad','adr x5,config',f'mov x6,#{config_size//8}','copy:','ldr x7,[x5],#8','str x7,[x3],#8','sub x6,x6,#1','cbnz x6,copy','mov x3,sp',f'mov x6,#{(config_size+126)//64}','clean:','dc cvac,x3','add x3,x3,#64','subs x6,x6,#1','b.ne clean','dsb sy','mov x3,sp',f'mov x1,#{(config_size//8)<<24}',f'movk x1,#{0x1000 | (args.context << 11)},lsl #32','movk x1,#0xff,lsl #48','orr x1,x1,x3','str x1,[x10,#0x240]']
dma_registers=[(0,0x200),(1,0x220)] + ([(2,0x260)] if args.poison_output else []) + ([(3,0x280)] if args.dot_split_weights else [])
for n,base in dma_registers:
 lines += [f'adr x1,desc{n}',f'str x1,[x10,#{base}]','mov x1,#0xffffffff']+[f'str x1,[x10,#{base+offset}]' for offset in [8,16,24]]
if args.sfr_stall:
 lines += [f'mov x1,#{args.sfr_stall}','str x1,[x10,#0x248]']
if args.dot_basic or args.trf_only:
 for register,value in [(9,(32<<24)|(32 if args.dot_separate_weights else 0)),(10,0x10106040809),(11,0x1000180020000)]:
  lines += [f'movz x1,#{value&65535}']
  lines += [f'movk x1,#{(value>>shift)&65535},lsl #{shift}' for shift in [16,32,48]]
  lines += [f'str x1,[x10,#{0x200+8*register}]']
lines+=['add x13,x10,#0x100']
commands = [0x08400000] if args.sfr_readback else [0x2c002106,0x22010000,0x08400000,0x20000000 | (args.context << 24) | args.subunits | (8 if args.vector_direct or args.integer_mul is not None or args.integer_add is not None else 0),0x22000000 | (args.context << 24),0x2c20a30e,0x22010000]
if args.dot_basic or args.trf_only:
 commands.insert(2,0x18000000|(9<<19)|(10<<13)|(11<<7))
 if args.dot_basic:commands[4]=0x20000027
if args.dot_split_weights:
 if not (args.dot_basic and args.dot_separate_weights and args.broadcast_data):parser.error('split weights requires DPE, separate weights and broadcast DMA')
 commands[2:2]=[(22<<25)|(16<<19)|(17<<13)|(18<<7)|(19<<1),0x22010000]
if args.drain_without_tu_wait:
 commands.pop(4)
if args.sfr_stall:
 commands.insert(commands.index(0x08400000)+1,0x0e480000)
if args.poison_output:
 commands[:0]=[0x2c61a71e,0x22010000]
for index,op in enumerate(commands):
 if args.drain_without_tu_wait and index == (6 if args.poison_output else 4) + bool(args.sfr_stall):
  lines+=['dsb sy','str x12,[x10,#0x28]','mov x15,#0x100000','execpoll:',
          'ldr x11,[x10,#0x20]','cmp x11,x12','b.eq execaccepted',
          'subs x15,x15,#1','b.ne execpoll','mov x0,#2','b restore',
          'execaccepted:','mov x15,#0x100000','settle:','subs x15,x15,#1','b.ne settle']
 lines += [f'movz w1,#{op&65535}',f'movk w1,#{op>>16},lsl #16','add x14,x13,x12,lsl #2','str w1,[x14]','add x12,x12,#1','and x12,x12,#63']
lines+=['dsb sy','str x12,[x10,#0x28]','mov x15,#0x100000','poll:','ldr x11,[x10,#0x20]','cmp x11,x12','b.eq done','subs x15,x15,#1','b.ne poll','mov x0,#2','b restore','bad:','mov x0,#3','b restore','done:','dsb sy','mov x0,#0','restore:',f'add sp,sp,#{stack_size}','b exit','busy:','mov x0,#1','exit:','mov x9,#0x10c0','movk x9,#1,lsl #16','br x9','.balign 512','desc0:','.space 256','desc1:','.space 256','config:',f'.space {config_size}']
if args.sfr_readback:
 at=lines.index('done:')+2
 lines[at:at]=['mov x3,sp','mov x5,#0xe000000','add x5,x5,#0x1000',f'add x5,x5,#{args.context << 11}',
               f'mov x6,#{config_size}','compare:','ldrb w7,[x3],#1',
               'ldrb w8,[x5],#1','cmp w7,w8','b.ne mismatch',
               'subs x6,x6,#1','b.ne compare','b matched',
               'mismatch:','mov x0,#4','b restore','matched:']
if args.clock_cycle:
 at=lines.index('add x13,x10,#0x100')
 lines[at:at]=['mov x16,#0x800000','add x16,x16,#0xc18','mov w17,#0xa601','str w17,[x16]',
              'ldr x17,[x10,#0x90]','mov x18,#65535','clockwait:',
              'ldr x1,[x10,#0x90]','sub x1,x1,x17','cmp x1,#1500','b.hs clockdone',
              'subs x18,x18,#1','b.ne clockwait','clockdone:',
              'mov w17,#0xa001','str w17,[x16]','dsb sy']
if args.all_slices:
 at=lines.index('done:')+2
 lines[at:at]=['mov x16,#0xe000000','mov x17,#65','nextslice:',
              'ldrb w18,[x16]','cmp w18,#64','b.eq skipslice']
 at=lines.index('mov x5,#0xe000000')
 lines[at]='mov x5,x16'
 at=lines.index('matched:')+1
 lines[at:at]=['skipslice:','add x16,x16,#0x10000','subs x17,x17,#1','b.ne nextslice']
if args.poison_output:
 lines+=['.balign 256','desc2:','.space 256']
if args.dot_split_weights:
 lines+=['.balign 256','desc3:','.space 256']
assembly.write_text('\n'.join(lines)+'\n')
subprocess.run(['aarch64-linux-gnu-as',str(assembly),'-o',str(obj)],check=True)
subprocess.run(['aarch64-linux-gnu-objcopy','-O','binary',str(obj),str(binary)],check=True)
symbols={line.split()[2]:int(line.split()[0],16) for line in subprocess.check_output(
 ['aarch64-linux-gnu-nm',str(obj)],text=True).splitlines() if len(line.split())==3}
b=bytearray(binary.read_bytes())
descriptors=[(symbols['desc0'],0xc010300000,0x10000000),(symbols['desc1'],0x10001000,0xc010400000)]
if args.read_input_slice is not None:
 descriptors[1]=(symbols['desc1'],0x10000000+args.read_input_slice*0x400000,0xc010400000)
if args.poison_output:
 descriptors.append((symbols['desc2'],0xc010400000,0x10001000))
if args.dot_split_weights:
 descriptors.append((symbols['desc3'],0xc010600000,0x10000020))
for off,src,dst in descriptors:
 struct.pack_into('<QQ',b,off+16,src,dst)
 for k in [32,80]:struct.pack_into('<8H',b,off+k,*([1]*8))
 for k in [48,96]:struct.pack_into('<i',b,off+k,32)
 if args.broadcast_data and dst in (0x10000000, 0x10001000, 0x10000020):
  # Repeat the same 32-byte DRAM word into each 4 MiB logical slice.
  for k in [34,82]:struct.pack_into('<H',b,off+k,64)
  struct.pack_into('<i',b,off+52,32 if dst==0x10000020 else 0)
  struct.pack_into('<i',b,off+100,0x400000)
o=symbols['config']
struct.pack_into('<Q',b,o+8,0x8000000000);struct.pack_into('<Q',b,o+16,0xffffffffffffffff)
b[o+0x1c]=8
struct.pack_into('<8H',b,o+0x20,4,1,1,1,1,1,1,1);struct.pack_into('<i',b,o+0x30,8)
struct.pack_into('<IH',b,o+0x50,args.flits,4);b[o+0x59]=6;b[o+0x5c]=1
struct.pack_into('<I',b,o+0x108,0x1000);b[o+0x10c:o+0x10e]=bytes([8,8]);struct.pack_into('<8H',b,o+0x110,4,1,1,1,1,1,1,1);struct.pack_into('<i',b,o+0x120,8);b[o+0x140:o+0x160]=bytes([255]*32)
if args.full_map:
 b[o+0x164]=63
 struct.pack_into('<Q',b,o+0x1c8,0x50000)
 for off,value in [(0x20,0x600000),(0xa0,0x50000),(0x108,0x600000),(0x1c8,0x4000)]:
  struct.pack_into('<Q',b,o+0x230+off,value)
if args.vector_direct:
 b[o+0x160]=1
 b[o+0x164]=63
if args.layout not in ('original', 'single8'):
 b[o+0x10c]=32
if args.layout in ('commit32', 'packet32'):
 b[o+0x10d]=32
 struct.pack_into('<H',b,o+0x110,1)
 struct.pack_into('<i',b,o+0x120,32)
if args.layout == 'packet32':
 b[o+0x1c]=32
 struct.pack_into('<H',b,o+0x20,1)
 struct.pack_into('<i',b,o+0x30,32)
 struct.pack_into('<H',b,o+0x54,1)
if args.layout in ('shipped128', 'shipped32'):
 b[o+0x1c]=32
 struct.pack_into('<8H',b,o+0x20,4,1,1,1,1,1,1,1)
 struct.pack_into('<i',b,o+0x30,32)
 struct.pack_into('<IH',b,o+0x50,4,16)
 b[o+0x59]=8
 b[o+0x80]=8
 b[o+0x10c:o+0x10e]=bytes([32,32])
 struct.pack_into('<8H',b,o+0x110,4,1,1,1,1,1,1,1)
 struct.pack_into('<i',b,o+0x120,32)
if args.layout == 'shipped32':
 struct.pack_into('<H',b,o+0x20,1)
 struct.pack_into('<IH',b,o+0x50,1,4)
 struct.pack_into('<H',b,o+0x110,1)
if args.data_route is not None:b[o+0x80]=args.data_route
if args.network_log_slices is not None:b[o+0x59]=args.network_log_slices
if args.layout == 'single8':
 for off in [0x20,0x54,0x110]:
  struct.pack_into('<H',b,o+off,1)
if args.base_space == 'pe':
 struct.pack_into('<I',b,o+0x18,0x10000000)
 struct.pack_into('<I',b,o+0x108,0x10001000)
if args.report_head:
 end=symbols['desc0']
 b[:end]=b[:end].replace(bytes.fromhex('400080d2'),(0x91004160).to_bytes(4,'little'))
if args.integer_mul is not None:
 b[o+0x80]=10
 struct.pack_into('<H',b,o+0x160,0x1005)
 b[o+0x164]=255
 for off,value in [(0xa0,0x30500),(0xd8,0xf0000102),(0xe0,args.integer_mul & 0xffffffff)]:
  struct.pack_into('<Q',b,o+0x230+off,value)
if args.integer_add is not None:
 b[o+0x80]=10
 struct.pack_into('<H',b,o+0x160,0x1005)
 b[o+0x164]=255
 for off,value in [(0xa0,0x10005),(0xa8,0xf0000101),(0xb0,args.integer_add & 0xffffffff)]:
  struct.pack_into('<Q',b,o+0x230+off,value)
if args.integer_add is not None and args.integer_mul is not None:
 struct.pack_into("<Q",b,o+0x230+0xa0,0x10503)
if args.commit_conversion:
 if args.layout != 'commit32':parser.error('commit conversion diagnostic requires --layout commit32')
 b[o+0x100]=args.commit_conversion
 b[o+0x10d]=16
 struct.pack_into('<i',b,o+0x120,16)
if args.dot_basic:
 b[o+0x80]=9
 b[o+0x1c]=32
 struct.pack_into('<8H',b,o+0x20,args.dot_iterations,*([1]*7))
 struct.pack_into('<8i',b,o+0x30,32,*([0]*7))
 struct.pack_into('<IH',b,o+0x50,args.dot_iterations,8)
 b[o+0x88:o+0xf8]=bytes(112)
 b[o+0x90:o+0x98]=bytes([args.dot_flits,args.dot_transpose,8,1,args.dot_transpose,args.dot_transpose,0,3])
 struct.pack_into('<8H',b,o+0xa0,args.dot_iterations,*([1]*7))
 struct.pack_into('<8i',b,o+0xb0,16,*([0]*7))
 struct.pack_into('<I',b,o+0xe0,args.dot_acc_limit|(args.dot_acc_cols<<16)|(args.dot_transpose<<28))
 b[o+0xe8:o+0xf0]=bytes([0,4,4,args.dot_rows,0,0,0,0])
 b[o+0xf0:o+0xf4]=bytes([3,4,0,0])
if args.dot_separate_weights:
 if not args.dot_basic:parser.error('--dot-separate-weights requires --dot-basic')
 for off in [32,80]:struct.pack_into('<H',b,symbols['desc0']+off,1 if args.dot_split_weights else 2)
if args.dot_distinct_slices:
 if not (args.dot_separate_weights and args.broadcast_data):parser.error('distinct slices requires separate weights and broadcast DMA')
 struct.pack_into('<i',b,symbols['desc0']+52,64)
args.output.write_bytes(b)
work.cleanup()
