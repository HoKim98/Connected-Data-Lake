#!/usr/bin/env python3
"""Build the owned RNGD runtime and verify caller-file inference over SSH.

Uses an idle, authorized RNGD host and the pinned external signed images.
Builds no vendor compiler. Expected results are independently calculated from
row-major BF16 fixtures, then compared with all NPU readback bytes.
"""
import argparse, hashlib, json, shlex, shutil, struct, subprocess, tempfile
from pathlib import Path

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--host',required=True)
p.add_argument('--chip',type=int,default=2)
p.add_argument('--bootloader',required=True,help='Remote signed bootloader path')
p.add_argument('--firmware',required=True,help='Remote service firmware path')
a=p.parse_args()
repo=Path(__file__).resolve().parents[3]
reference=json.loads((repo/'contrib/polytime-machine-npu/tests/reference/rngd-neural-native.json').read_text())
def command(argv,**kwargs):return subprocess.run(argv,check=True,**kwargs)
def ssh(argv,**kwargs):return command(['ssh','-o','BatchMode=yes',a.host,shlex.join(argv)],**kwargs)
def decode(words):return [struct.unpack('<f',struct.pack('<I',v<<16))[0]for v in words]
inputs=decode(reference['inputs']['bf16_words'])
first=decode(reference['first_weights']['bf16_words'])
second=decode(reference['second_weights']['bf16_words'])
expected={kind:bytearray()for kind in ['dot','mlp']}
for offset in range(0,len(inputs),16):
    x=inputs[offset:offset+16]
    hidden=[sum(first[r*16+j]*x[j]for j in range(16))for r in range(8)]
    output=[sum(second[r*8+j]*max(hidden[j],0)for j in range(8))for r in range(8)]
    expected['dot']+=struct.pack('<8f',*hidden)
    expected['mlp']+=struct.pack('<8f',*output)
built=command(['cargo','build','--locked','-p','polytime-machine-npu','--features','linux',
               '--example','rngd-infer','--message-format=json'],cwd=repo,text=True,stdout=subprocess.PIPE)
artifacts=[json.loads(line)for line in built.stdout.splitlines()]
executables=[m['executable']for m in artifacts if m.get('reason')=='compiler-artifact' and m.get('executable') and m.get('target',{}).get('name')=='rngd-infer']
assert len(executables)==1
remote=ssh(['mktemp','-d','/tmp/polytime-native-XXXXXXXX'],text=True,stdout=subprocess.PIPE).stdout.strip()
assert remote.startswith('/tmp/polytime-native-') and '/' not in remote[len('/tmp/'):]
try:
    with tempfile.TemporaryDirectory(prefix='polytime-native-')as directory:
        work=Path(directory)
        binary=work/'rngd-infer';shutil.copy2(executables[0],binary)
        command(['strip','--strip-debug',str(binary)])
        files=[binary]
        for key,name in [('inputs','inputs'),('first_weights','first'),('second_weights','second')]:
            words=reference[key]['bf16_words']
            path=work/(name+'.bf16');path.write_bytes(struct.pack('<'+'H'*len(words),*words));files.append(path)
        command(['scp','-q',*[str(f)for f in files],f'{a.host}:{remote}/'])
        results=[]
        for kind in ['dot','mlp']:
            argv=['timeout','35s',remote+'/rngd-infer',str(a.chip),a.bootloader,a.firmware,kind,
                  remote+'/inputs.bf16',remote+'/first.bf16']
            if kind=='mlp':argv.append(remote+'/second.bf16')
            argv.append(remote+'/'+kind+'.f32')
            ssh(argv)
            local=work/(kind+'.f32')
            command(['scp','-q',f'{a.host}:{remote}/{kind}.f32',str(local)])
            actual=local.read_bytes()
            if actual!=expected[kind]:raise RuntimeError(f'{kind}: native output differs from independent reference')
            results.append({'kind':kind,'records':len(inputs)//16,'outputs':[list(row)for row in struct.iter_unpack('<8f',actual)],
                            'output_sha256':hashlib.sha256(actual).hexdigest(),'all_bytes_match':True})
        print(json.dumps({'native_inference_passed':True,'compiler':'direct Rust bytecode emitter','results':results},indent=2))
finally:
    ssh(['rm','-rf','--',remote])
