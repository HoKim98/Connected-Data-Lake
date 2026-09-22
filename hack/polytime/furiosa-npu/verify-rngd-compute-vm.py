#!/usr/bin/env python3
"""Execute emitted FP32 graphs in ARM64 Unicorn with a bounded RNGD model.

Decodes actual DMA, SFR and vector instructions. This is a functional model
of the native-checked four-value FP path, not a cycle/performance simulator.
Reference outputs are independent FFT/CSR/SGD formulas supplied by fixtures.
"""
import argparse, ctypes, hashlib, json, math, struct
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_PC, UC_ARM64_REG_X0

TUC, ARENA, CODE, STACK = 0xc000000, 0xc010800000, 0x200000, 0x2ff000
class Unsupported(Exception): pass
def require(condition, reason):
    if not condition: raise Unsupported(reason)
def f32(v):
    try: return struct.unpack('<f',struct.pack('<f',v))[0]
    except OverflowError: return math.copysign(math.inf,v)
_fmaf = ctypes.CDLL('libm.so.6').fmaf
_fmaf.argtypes = [ctypes.c_float, ctypes.c_float, ctypes.c_float]
_fmaf.restype = ctypes.c_float
def normalize_unary_float(value):
    value = f32(value)
    bits = struct.unpack('<I', struct.pack('<f', value))[0]
    if bits & 0x7f800000 == 0:
        return math.copysign(0.0, value)
    if math.isnan(value):
        return struct.unpack('<f', struct.pack('<I', 0x7fc00000))[0]
    return value

def evaluate(unit, mode, x, immediate, second=0.0):
    unary = unit == 0x148 or unit == 0x130 and mode in (2, 5, 6, 7, 8, 9, 10)
    if unary:
        x = normalize_unary_float(x)
        if unit == 0x130 and mode in (9, 10):
            bits = struct.unpack('<I', struct.pack('<f', x))[0] & 0x7fffffff
            if bits > 0x40c90fda:
                return normalize_unary_float(math.nan)
        return normalize_unary_float(evaluate_raw(unit, mode, x, immediate, second))
    return evaluate_raw(unit, mode, x, immediate, second)

def evaluate_raw(unit, mode, x, immediate, second=0.0):
    if unit == 0x1d0: return x+immediate
    if unit == 0x1e8: return max(x, immediate)
    if unit == 0x200: return min(x, immediate)
    if unit == 0x110:
        if mode==4: return _fmaf(x, immediate, second)
        if mode==3: return x*immediate
        return x+immediate if mode==1 else x-immediate
    if unit in (0x150, 0x168): return x*immediate
    if unit == 0x148:
        try: return math.exp(x if mode==1 else -x)
        except OverflowError: return math.inf
    if mode==1:
        if immediate==0: return math.nan if x==0 else math.copysign(math.inf,x*math.copysign(1,immediate))
        return x/immediate
    if mode==2: return math.sqrt(x) if x>=0 else math.nan
    if mode==5: return math.tanh(x)
    if mode==6: return 1/(1+math.exp(-x)) if x>=0 else math.exp(x)/(1+math.exp(x))
    if mode==7: return math.erf(x)
    if mode==8: return math.log(x) if x>0 else -math.inf if x==0 else math.nan
    if mode==9: return math.sin(x)
    if mode==10: return math.cos(x)
    raise Unsupported('FP mode')

def evaluate_word(ar, raw):
    # Mathematical model of encoded modes. New fixed-point modes follow the
    # pinned public semantic source; their native receipts are separate.
    layouts = [
        (0x20, 0x100006, 0x28, [1], 'and'),
        (0x20, 0x200060, 0x40, [1], 'or'),
        (0x20, 0x300600, 0x58, [1], 'xor'),
        (0x20, 0x406000, 0x70, [1], 'left'),
        (0x20, 0x560000, 0x88, [1,2], 'right'),
        (0xa0, 0x20050, 0xc0, [1,2], 'fxpleft'),
        (0xa0, 0x45000, 0xf0, [1,2,3], 'fxpright'),
        (0xa0, 0x30500, 0xd8, [1,2], 'multiply'),
        (0xa0, 0x10005, 0xa8, [1,2,3,4], 'addsub'),
        (0x1c8, 0x1004, 0x1d0, [1,2], 'addsub'),
        (0x1c8, 0x3400, 0x200, [1], 'min'),
        (0x1c8, 0x2040, 0x1e8, [1], 'max'),
    ]
    for cluster,route,unit,modes,kind in layouts:
        if int.from_bytes(ar[cluster:cluster+8],'little')!=route: continue
        word=int.from_bytes(ar[unit:unit+8],'little');mode=word&15
        if cluster==0x1c8 and mode==3: return None
        require(mode in modes and word&~15==0xf0000100,'word mode/predicate')
        immediate=struct.unpack_from('<i',ar,unit+8)[0]
        clean=bytearray(ar);clean[unit:unit+12]=bytes(12)
        defaults=bytearray(760)
        for offset,value in [(0x20,0x600000),(0xa0,0x50000),(0x108,0x600000),(0x1c8,0x4000)]:
            struct.pack_into('<Q',defaults,offset,value)
        clean[cluster:cluster+8]=defaults[cluster:cluster+8]
        require(clean==defaults,'unverified word arithmetic field')
        if kind in ['left','right','fxpleft','fxpright']: require(0<=immediate<32,'word shift count')
        def sat(v): return max(-(1<<31),min((1<<31)-1,v))
        result=[]
        for x in struct.unpack('<8i',raw):
            if kind=='and': y=x&immediate
            elif kind=='or': y=x|immediate
            elif kind=='xor': y=x^immediate
            elif kind=='left': y=x<<immediate
            elif kind=='fxpleft': y=sat(x<<immediate) if mode==1 else x<<immediate
            elif kind=='right': y=(x&0xffffffff)>>immediate if mode==1 else x>>immediate
            elif kind=='fxpright':
                if mode==3: y=(x&0xffffffff)>>immediate
                elif mode==2: y=x>>immediate
                else:
                    mask=(1<<immediate)-1
                    y=(x>>immediate)+int((x&mask)>((mask>>1)+int(x<0)))
            elif kind=='multiply':
                if mode==2: y=x*immediate
                elif x==immediate==-(1<<31): y=(1<<31)-1
                else: y=(((x*immediate)>>30)+1)>>1
            elif kind=='addsub': y=x+immediate if mode==1 else sat(x+immediate) if mode==2 else x-immediate if mode==3 else sat(x-immediate)
            elif kind=='min': y=min(x,immediate)
            else: y=max(x,immediate)
            result.append(((y+(1<<31))&0xffffffff)-(1<<31))
        return struct.pack('<8i',*result)
    return None

def execute(program, initial, tail, busy=False, stall_after=None):
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.ctl_set_tcg_buffer_size(8*1024*1024)
    for address,size in [(CODE,(len(program)+4095)&~4095),(STACK,4096),(TUC,4096),(0x11000,4096),
                         (ARENA,(len(initial)+4095)&~4095),(0x10000000,8192)]:u.mem_map(address,size)
    u.mem_write(CODE,program);u.mem_write(ARENA,initial)
    u.mem_write(TUC+0x20,struct.pack('<QQ',(tail+1)&63 if busy else tail,tail))
    u.reg_write(UC_ARM64_REG_SP,STACK+4096)
    config=None;dma_done=False;tu_done=False;publications=0
    def read(address,size): return bytes(u.mem_read(address,size))
    def reg(n): return struct.unpack('<Q',read(TUC+0x200+8*n,8))[0]
    def arena(address,size=32):return ARENA<=address and address+size<=ARENA+len(initial) and address%32==0
    def command(word):
        nonlocal config,dma_done,tu_done
        op=word>>25
        if op==22:
            registers=[(word>>shift)&63 for shift in [19,13,7,1]]
            descriptor=reg(registers[0]);require(descriptor%256==0 and all(reg(r)==0xffffffff for r in registers[1:]),'DMA operands')
            d=read(descriptor,256);require(d[:16]==bytes(16) and d[128:]==bytes(128),'DMA mode')
            require(all(struct.unpack_from('<8H',d,o)==(1,)*8 for o in [32,80]),'DMA shape')
            require(all(struct.unpack_from('<8i',d,o)==(32,0,0,0,0,0,0,0) for o in [48,96]),'DMA strides')
            src,dst=struct.unpack_from('<QQ',d,16)
            require(arena(src) and dst in [0x10000000,0x10001000] or src==0x10001000 and arena(dst),'DMA arena')
            u.mem_write(dst,read(src,32));dma_done=True
        elif op==4:
            arg=reg((word>>19)&63);require(arg>>32==0xff1000 and (arg>>24)&255==165,'SFR operand')
            config=read(arg&0xffffff,1320)
        elif op==16:
            require(word==0x2000002b and config is not None,'EXEC mask/context')
            c=config
            require(c[0x80]==10 and c[0x84]==0,'data route')
            require(c[:8]==bytes(8) and int.from_bytes(c[8:16],'little')==0x8000000000 and c[16:24]==b'\xff'*8,'fetch mode')
            require(c[24:28]==bytes(4) and c[0x1c]==8,'fetch format')
            require(struct.unpack_from('<8H8i',c,32)==(4,1,1,1,1,1,1,1,8,0,0,0,0,0,0,0),'fetch loops')
            require(struct.unpack_from('<IH',c,0x50)==(1,4) and c[0x58:0x60]==bytes([0,6,0,0,1,0,0,0]),'fetch network')
            require(c[0x100]==0 and int.from_bytes(c[0x108:0x10c],'little')==0x1000 and c[0x10c:0x10e]==bytes([32,32]),'commit format')
            require(struct.unpack_from('<8H8i',c,0x110)==(1,1,1,1,1,1,1,1,32,0,0,0,0,0,0,0) and c[0x140:0x160]==b'\xff'*32,'commit loops')
            route=bytearray(104);route[:2]=bytes([5,16]);route[4]=255
            require(c[0x160:0x1c8]==route and int.from_bytes(c[0x1c8:0x1d0],'little')==0x50000 and not any(c[0x1d0:0x230]),'vector route')
            ar=bytearray(c[0x230:])
            word_output=evaluate_word(ar,read(0x10000000,32))
            if word_output is not None:
                u.mem_write(0x10001000,word_output);tu_done=True
            else:
                routes=int.from_bytes(ar[0x108:0x110],'little')
                fields={0x100006:(0x110,[1,2,3,4]),0x200060:(0x130,[1,2,5,6,7,8,9,10]),0x300600:(0x148,[1,2]),0x406000:(0x150,[1]),0x560000:(0x168,[1])}
                clip=int.from_bytes(ar[0x1c8:0x1d0],'little')
                if routes==0x600000 and clip in [0x1004,0x2040,0x3400]:
                    unit,modes={0x1004:0x1d0,0x2040:0x1e8,0x3400:0x200}[clip],[3]
                    ar[0x1c8:0x1d0]=(0x4000).to_bytes(8,'little')
                else:
                    require(routes in fields,'FP cluster route');unit,modes=fields[routes]
                word=int.from_bytes(ar[unit:unit+8],'little');mode=word&15
                require(mode in modes and word&~15==0xf0000100,'FP mode/predicate')
                immediate=0.0 if unit==0x148 else struct.unpack_from('<f',ar,unit+8)[0]
                second=0.0
                if unit==0x110 and mode==4:
                    second=struct.unpack_from('<f',ar,unit+20)[0]
                    ar[unit+20:unit+24]=bytes(4)
                ar[unit:unit+(8 if unit==0x148 else 12)]=bytes(8 if unit==0x148 else 12)
                ar[0x108:0x110]=(0x600000).to_bytes(8,'little')
                defaults=bytearray(760)
                for offset,value in [(0x20,0x600000),(0xa0,0x50000),(0x108,0x600000),(0x1c8,0x4000)]:struct.pack_into('<Q',defaults,offset,value)
                require(ar==defaults,'unverified arithmetic field')
                values=struct.unpack('<4f',read(0x10000000,16))
                output=[f32(evaluate(unit,mode,x,immediate,second)) for x in values]
                u.mem_write(0x10001000,struct.pack('<4f',*output)+bytes(16));tu_done=True
        elif op==17:
            if word==0x22010000:require(dma_done,'DMA wait without completion');dma_done=False
            elif word==0x22000000:require(tu_done,'TU wait without completion');tu_done=False
            else:raise Unsupported('wait mode')
        else:raise Unsupported('opcode')
    def on_write(u,access,address,size,value,data):
        nonlocal publications
        require(STACK<=address and address+size<=STACK+4096 or TUC<=address and address+size<=TUC+4096,'ARM wrote tensor data')
        if address==TUC+0x28:
            require(size==8,'tail width');head=struct.unpack('<Q',read(TUC+0x20,8))[0];count=(value-head)&63
            require(count==9,'command count');publications+=1
            for index in range(count):command(struct.unpack('<I',read(TUC+0x100+((head+index)&63)*4,4))[0])
            if publications!=stall_after:u.mem_write(TUC+0x20,struct.pack('<Q',value))
    u.hook_add(UC_HOOK_MEM_WRITE,on_write)
    u.emu_start(CODE,0x110c0,count=2000*(len(program)//2816)+10000)
    require(u.reg_read(UC_ARM64_REG_PC)==0x110c0,'task failed to exit')
    require(u.reg_read(UC_ARM64_REG_X0)==(1 if busy else 2 if stall_after else 0),'task status')
    require(u.reg_read(UC_ARM64_REG_SP)==STACK+4096,'stack restore')
    if busy:require(publications==0 and read(ARENA,len(initial))==initial,'busy changed tensor state')
    elif stall_after:require(publications==stall_after,'error failed to abort graph')
    else:require(publications==len(program)//2816,'kernel count')
    return read(ARENA,len(initial)),publications

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--artifacts',type=Path,required=True);args=parser.parse_args()
    results=[];rejections=[];failures=[]
    for directory in sorted(args.artifacts.iterdir()):
        if not directory.is_dir():continue
        metadata=json.loads((directory/'expected.json').read_text());initial=(directory/'initial.bin').read_bytes()
        chunks=[p.read_bytes() for p in sorted(directory.glob('chunk-*.bin'),key=lambda p:int(p.stem.split('-')[-1]))]
        for tail in [0,63]:
            memory=initial;publications=0
            for chunk in chunks:memory,count=execute(chunk,memory,tail);publications+=count
            output=[struct.unpack_from('<i' if metadata.get('dtype')=='i32' else '<f',memory,offset)[0] for offset in metadata['output_offsets']]
            require(len(output)==len(metadata['expected']) and all(v==f32(e) if metadata.get('exact') else v==e if metadata.get('dtype')=='i32' else abs(v-e)<=2e-5*(1+abs(e)) for v,e in zip(output,metadata['expected'])),'numerical reference mismatch '+metadata['name'])
            require(publications==metadata['operations'],'graph operation count')
            results.append(dict(name=metadata['name'],tail=tail,outputs=output,operations=publications,chunks=len(chunks),task_sha256=[hashlib.sha256(c).hexdigest() for c in chunks]))
        for name,offset,value in [('route',1024+0x80,0),('FP route',1024+0x338,0xff),('commit conversion',1024+0x100,1)]:
            broken=bytearray(chunks[0]);broken[offset]=value
            try:execute(bytes(broken),initial,63)
            except Unsupported as e:rejections.append(dict(graph=metadata['name'],fault=name,reason=str(e)))
            else:raise AssertionError('invalid encoding accepted')
        execute(chunks[0],initial,63,busy=True);failures.append(dict(graph=metadata['name'],status=1))
        if metadata['operations']<2: continue
        broken=bytearray(chunks[0])
        for start in range(0,len(broken),2816):struct.pack_into('<I',broken,start+0x19c,0xd280040f)
        execute(bytes(broken),initial,63,stall_after=2);failures.append(dict(graph=metadata['name'],status=2))
    print(json.dumps(dict(execution='ARM64 Unicorn with bounded RNGD FP model',cases_passed=len(results),cases=results,rejections=rejections,failure_cases=failures),indent=2))
if __name__=='__main__':main()
