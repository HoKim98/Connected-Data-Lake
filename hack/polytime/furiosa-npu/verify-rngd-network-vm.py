#!/usr/bin/env python3
"""Execute variable dense BF16 network artifacts with the native-checked DPE model."""
import argparse,hashlib,json,math,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_SP,UC_ARM64_REG_PC,UC_ARM64_REG_X0
TUC=0xc000000
SOURCE,TENSORS,WEIGHTS=0xc010300000,0xc010800000,0xc012000000
class Unsupported(Exception):pass
def require(condition,reason):
    if not condition:raise Unsupported(reason)
def bf16(value):
    bits,=struct.unpack('<I',struct.pack('<f',value))
    require(math.isfinite(value) and bits&65535==0,'unverified BF16 rounding')
    return struct.pack('<H',bits>>16)
def unpack_bf16(data):return [struct.unpack('<f',struct.pack('<I',x<<16))[0] for x, in struct.iter_unpack('<H',data)]

def run(program, tail, inputs, weights, initial, busy=False, stall_after=None):
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.ctl_set_tcg_buffer_size(8*1024*1024)
    for addr, size in [(0x200000,(len(program)+4095)&~4095),(0x2ff000,4096),
                       (TUC,4096),(0x11000,4096),(SOURCE,(len(inputs)+4095)&~4095),
                       (TENSORS,(len(initial)+4095)&~4095),(WEIGHTS,max(4096,(len(weights)+4095)&~4095))]:u.mem_map(addr,size)
    u.mem_write(0x200000,program);u.mem_write(SOURCE,inputs)
    if weights:u.mem_write(WEIGHTS,weights)
    u.mem_write(TENSORS,initial)
    u.mem_write(TUC+0x20, struct.pack('<QQ',(tail+1)&63 if busy else tail,tail))
    u.reg_write(UC_ARM64_REG_SP,0x300000)
    sram = [bytearray(b'\x5a'*8192) for _ in range(64)]
    trf = None
    config = None
    dma_done = tu_done = False
    publications = 0
    trace = []
    def read(addr, size):
        if 0x10000000 <= addr < 0x20000000:
            relative = addr - 0x10000000
            slice_id, offset = divmod(relative,0x400000)
            require(offset+size<=8192,'SRAM range')
            return bytes(sram[slice_id][offset:offset+size])
        return bytes(u.mem_read(addr,size))
    def write_data(addr, data):
        if 0x10000000 <= addr < 0x20000000:
            slice_id, offset = divmod(addr-0x10000000,0x400000)
            require(offset+len(data)<=8192,'SRAM range')
            sram[slice_id][offset:offset+len(data)] = data
        else: u.mem_write(addr,data)
    def reg(n): return struct.unpack('<Q',read(TUC+0x200+8*n,8))[0]
    def execute(word):
        nonlocal config, trf, dma_done, tu_done
        trace.append(hex(word))
        op = word >> 25
        if op == 22:
            regs = [(word>>shift)&63 for shift in [19,13,7,1]]
            pointer = reg(regs[0])
            require(pointer&255==0 and all(reg(r)==0xffffffff for r in regs[1:]),'DMA operands')
            d=read(pointer,256)
            require(d[:16]==bytes(16) and d[128:]==bytes(128),'DMA mode')
            src,dst=struct.unpack_from('<QQ',d,16)
            sl,dl=[struct.unpack_from('<8H',d,o) for o in [32,80]]
            ss,ds=[struct.unpack_from('<8i',d,o) for o in [48,96]]
            require(sl==dl and sl[0]==1 and sl[1] in [1,64] and sl[2:]==(1,)*6,'DMA shape')
            require(ss[0]==ds[0]==32 and ss[2:]==ds[2:]==(0,)*6,'DMA stride')
            if dst in [0x10000000,0x10000020,0x10001000]:
                require(SOURCE<=src and src+32<=SOURCE+len(inputs) or TENSORS<=src and src+32<=TENSORS+len(initial) or WEIGHTS<=src and src+2048<=WEIGHTS+len(weights),'DMA input window')
                require(ss[1]==(32 if WEIGHTS<=src<WEIGHTS+len(weights) else 0),'DMA source stride')
                require(ds[1]==(0x400000 if sl[1]==64 else 0),'DMA slice stride')
            else:
                require(src==0x10001000 and TENSORS<=dst and dst+32<=TENSORS+len(initial) and sl[1]==1 and ss[1]==ds[1]==0,'DMA output window')
            for j in range(sl[1]): write_data(dst+j*ds[1],read(src+j*ss[1],32))
            dma_done=True
        elif op == 12:
            args=[reg((word>>shift)&63) for shift in [19,13,7]]
            require(args==[0x20000020,0x10106040809,0x1000180020000],'TRF geometry')
            trf=[read(0x10000020+j*0x400000,32) for j in range(64)]
        elif op == 4:
            arg=reg((word>>19)&63); count=(arg>>24)&255
            require(arg>>32==0xff1000 and count in [44,165],'SFR destination/length')
            config=read(arg&0xffffff,count*8)
        elif op == 16:
            require(config is not None,'EXEC before SFR')
            c=config; dot=word==0x20000027
            require(dot or word==0x20000023,'EXEC mask/context')
            require(c[0x80]==(9 if dot else 8) and c[0x84]==0,'data route')
            require(c[:8]==bytes(8) and int.from_bytes(c[8:16],'little')==0x8000000000 and c[16:24]==b'\xff'*8,'fetch mode')
            require(int.from_bytes(c[24:28],'little')==0 and c[0x1c]==(32 if dot else 8),'fetch format')
            require(struct.unpack_from('<8H8i',c,32)==((1 if dot else 4),1,1,1,1,1,1,1,(32 if dot else 8),0,0,0,0,0,0,0),'fetch loop')
            require(struct.unpack_from('<IH',c,0x50)==(1,8 if dot else 4) and c[0x58:0x60]==bytes([0,6,0,0,1,0,0,0]),'fetch network')
            require(c[0x100] in ([0] if dot else [1,2]) and int.from_bytes(c[0x108:0x10c],'little')==0x1000 and c[0x10c:0x10e]==bytes([32,32 if dot else 16]),'commit conversion')
            require(struct.unpack_from('<8H8i',c,0x110)==(1,1,1,1,1,1,1,1,32 if dot else 16,0,0,0,0,0,0,0),'commit loop')
            require(c[0x140:0x160]==b'\xff'*32,'commit bitmap')
            if dot:
                require(trf is not None and len(c)==1320,'DPE missing TRF/full map')
                require(c[0x88:0x90]==bytes(8) and c[0x90:0x98]==bytes([2,1,8,1,1,1,0,3]) and c[0x98:0xa0]==bytes(8),'DPE input format')
                require(struct.unpack_from('<8H8i',c,0xa0)==(1,1,1,1,1,1,1,1,16,0,0,0,0,0,0,0),'DPE register indexing')
                require(c[0xd0:0xe0]==bytes(16) and int.from_bytes(c[0xe0:0xe4],'little')==0x10010001,'DPE accumulator')
                require(c[0xe8:0xf8]==bytes([0,4,4,8,0,0,0,0,3,4,0,0,0,0,0,0]),'DPE MAC/register type')
                output=[]
                for row in range(8):
                    x=unpack_bf16(read(0x10000000+2*row*0x400000,32))
                    w=unpack_bf16(trf[2*row])
                    require(all(math.isfinite(v) for v in x+w),'DPE nonfinite input')
                    # Physical pairs interleave the lower and upper input halves.
                    output.append(struct.unpack_from('<f',c,0xe4)[0]+sum(w[k]*x[k//2+8*(k%2)] for k in range(16)))
                write_data(0x10001000,struct.pack('<8f',*output))
                trf=None
            else:
                values=struct.unpack('<8f',read(0x10000000,32))
                write_data(0x10001000,b''.join(bf16(max(v,0.0) if c[0x100]==2 else v) for v in values))
            tu_done=True
        elif op == 17:
            if word==0x22010000:
                require(dma_done,'DMA wait without transfer');dma_done=False
            elif word==0x22000000:
                require(tu_done,'TU wait without execution');tu_done=False
            else: raise Unsupported('wait context')
        else: raise Unsupported('command opcode')
    def on_write(u,access,address,size,value,data):
        nonlocal publications
        require(0x2ff000<=address and address+size<=0x300000 or TUC<=address and address+size<=TUC+4096,'ARM writes tensor data')
        if address==TUC+0x28:
            require(size==8,'tail width')
            head=struct.unpack('<Q',read(TUC+0x20,8))[0]
            count=(value-head)&63
            require(count in [9,12],'queue length')
            publications+=1
            for j in range(count):execute(struct.unpack('<I',read(TUC+0x100+((head+j)&63)*4,4))[0])
            if publications!=stall_after:u.mem_write(TUC+0x20,struct.pack('<Q',value))
    u.hook_add(UC_HOOK_MEM_WRITE,on_write)
    u.emu_start(0x200000,0x110c0,count=2000*(len(program)//1792)+10000)
    assert u.reg_read(UC_ARM64_REG_PC)==0x110c0
    assert u.reg_read(UC_ARM64_REG_X0)==(1 if busy else 2 if stall_after else 0)
    assert u.reg_read(UC_ARM64_REG_SP)==0x300000
    memory=read(TENSORS,len(initial))
    if busy:require(publications==0 and memory==initial,'busy changed tensors')
    if stall_after:require(publications==stall_after,'error failed to abort network')
    return memory,publications

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--artifacts',required=True,type=Path);a=p.parse_args()
    results=[]
    for directory in sorted(a.artifacts.iterdir()):
        if not directory.is_dir():continue
        m=json.loads((directory/'expected.json').read_text());inputs=(directory/'input.bin').read_bytes();weights=(directory/'weights.bin').read_bytes();initial=(directory/'initial.bin').read_bytes()
        chunks=[f.read_bytes() for f in sorted(directory.glob('chunk-*.bin'),key=lambda f:int(f.stem.split('-')[-1]))]
        for tail in [0,63]:
            memory=initial;count=0
            for chunk in chunks:memory,n=run(chunk,tail,inputs,weights,memory);count+=n
            offset=m['output_address']-TENSORS
            output=[unpack_bf16(memory[offset+j*32:offset+j*32+2])[0] if m['bf16'] else struct.unpack_from('<f',memory,offset+j*32)[0] for j in range(len(m['expected']))]
            require(output==m['expected'],'network numerical mismatch '+m['name'])
            require(count==m['kernels'],'kernel count')
            results.append(dict(name=m['name'],tail=tail,kernels=count,outputs=output,task_sha256=[hashlib.sha256(c).hexdigest() for c in chunks]))
    print(json.dumps(dict(cases_passed=len(results),cases=results,execution='ARM64 Unicorn with native-checked scalar DPE and conversion model'),indent=2))
if __name__=='__main__':main()
