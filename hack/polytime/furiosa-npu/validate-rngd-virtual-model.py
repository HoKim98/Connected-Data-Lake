#!/usr/bin/env python3
"""One end-to-end synthetic model across direct codegen, ARM VM and RNGD.

No isolated instruction tests or old component suites execute here. The output
of the projection becomes the spectral classifier's input in both environments.
A single final verdict compares the trained model output against independent
DFT, activation and sparse SGD equations. This model does not cover the complete
hardware ISA or every architecture in the Ollama inventory.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import shlex
import signal
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


def reference(model):
    projected = [sum(w*x for w,x in zip(row, model['input'])) for row in model['projection_weights']]
    def transform(values, inverse):
        n=len(values); sign=1 if inverse else -1
        return [sum(value*complex(math.cos(sign*2*math.pi*j*k/n),math.sin(sign*2*math.pi*j*k/n)) for j,value in enumerate(values))/(n if inverse else 1) for k in range(n)]
    spectrum=transform(projected,False); restored=transform(spectrum,True)
    features=[]
    for frequency,value in zip(spectrum,restored):
        root=math.sqrt(math.log(1.25+frequency.real**2+frequency.imag**2))
        bounded=math.tanh(root)
        gelu=0.5*bounded*(1+math.erf(bounded/math.sqrt(2)))
        mish=gelu*math.tanh(math.log1p(math.exp(gelu)))
        silu=mish/(1+math.exp(-mish))
        features.append(0.125*(silu+math.cos(math.sin(value.real))*math.exp(-root))+0.0625)
    weights=list(model['initial_sparse_weights'])
    rows=model['row_offsets']; columns=model['columns']; targets=model['targets']
    def logits():
        return [sum(weights[i]*features[columns[i]] for i in range(a,b)) for a,b in zip(rows,rows[1:])]
    for _ in range(model['training_steps']):
        values=logits(); gradients=[0.0]*len(weights)
        for row,(a,b) in enumerate(zip(rows,rows[1:])):
            for i in range(a,b): gradients[i]=2*(values[row]-targets[row])*features[columns[i]]/len(targets)
        weights=[w-model['learning_rate']*g for w,g in zip(weights,gradients)]
    values=logits(); exps=[math.exp(x-max(values)) for x in values]
    probabilities=[x/sum(exps) for x in exps]
    objective=sum((x-y)**2 for x,y in zip(values,targets))/len(targets)
    return values+probabilities+weights+[objective]


def module(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result)
    return result


def vm(root):
    model=json.loads((root/'model.json').read_text())
    neural=module('rngd_neural_model',HERE/'verify-rngd-neural-vm.py')
    floating=module('rngd_float_model',HERE/'verify-rngd-compute-vm.py')
    fixture=(model['input'],model['projection_weights'],[[0.0]*16 for _ in range(8)],[0.0]*8)
    projected=neural.run((root/'projection.bin').read_bytes(),0,0,model_fixture=fixture,check_output=False)['output']
    memory=bytearray((root/'initial.bin').read_bytes())
    for i,value in enumerate(projected):struct.pack_into('<f',memory,i*32,value)
    publications=0
    for path in sorted(root.glob('chunk-*.bin'),key=lambda p:int(p.stem.split('-')[-1])):
        memory,count=floating.execute(path.read_bytes(),bytes(memory),0);publications+=count
    if publications!=model['operations']:raise RuntimeError('incomplete model graph')
    return [struct.unpack_from('<f',memory,offset)[0] for offset in model['output_offsets']]


def main():
    if len(sys.argv) == 3 and sys.argv[1] == '--evaluate-artifacts':
        root = Path(sys.argv[2])
        model = json.loads((root / 'model.json').read_text())
        print(json.dumps({'expected': reference(model), 'vm_output': vm(root),
                          'model': model, 'scope': 'whole spectral classifier'}))
        return
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host',required=True)
    parser.add_argument('--chip',type=int,default=2)
    parser.add_argument('--bootloader',required=True)
    parser.add_argument('--firmware',required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--deadline',required=True)
    args=parser.parse_args();deadline=datetime.datetime.fromisoformat(args.deadline)
    if deadline.tzinfo is None:parser.error('deadline requires timezone')
    args.output.mkdir(parents=True,exist_ok=True)
    report={'passed':False,'whole_task_complete':False,'all_hardware_isa_covered':False,'test_unit':'synthetic end-to-end signal classifier'}
    report_path=args.output/'result.json'
    def run(name,argv):
        remaining=(deadline-datetime.datetime.now(datetime.timezone.utc)).total_seconds()
        if remaining<=0:raise RuntimeError('user deadline reached')
        path=args.output/(name+'.log')
        with path.open('w') as log:
            process=subprocess.Popen([str(x) for x in argv],cwd=REPO,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            try:code=process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                os_kill=signal.SIGKILL
                import os
                os.killpg(process.pid,os_kill);process.wait();raise RuntimeError('user deadline reached')
        if code:raise RuntimeError(f'{name} failed, exit {code}: {path}')
        return path
    try:
        run('build',['cargo','build','--locked','-p','polytime-machine-npu','--features','linux','--example','rngd-virtual-model'])
        binary=REPO/'target/debug/examples/rngd-virtual-model'
        artifacts=args.output/'artifacts'
        run('emit',[binary,'--emit',artifacts])
        model=json.loads((artifacts/'model.json').read_text())
        expected=reference(model)
        simulated=vm(artifacts)
        remote='/tmp/polytime-virtual-model-'+str(time.time_ns())
        run('upload',['scp',binary,args.host+':'+remote])
        remaining=max(1,int((deadline-datetime.datetime.now(datetime.timezone.utc)).total_seconds()))
        log=run('native',['ssh','-o','BatchMode=yes',args.host,shlex.join(['timeout','--signal=TERM','--kill-after=2',str(remaining),remote,str(args.chip),args.bootloader,args.firmware])])
        native=json.loads(log.read_text().splitlines()[-1])
        outputs={'ARM64_VM':simulated,'RNGD':native['output']}
        errors={name:max((abs(a-b) for a,b in zip(values,expected)),default=math.inf) for name,values in outputs.items()}
        passed=all(len(values)==len(expected) and all(math.isfinite(a) and abs(a-b)<=2e-5*(1+abs(b)) for a,b in zip(values,expected)) for values in outputs.values())
        report.update(passed=passed,model=model,expected=expected,outputs=outputs,max_absolute_errors=errors,native_elapsed_us=native['elapsed_us'],binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),compiler='direct Rust ARM/TUC bytecode, no vendor compiler')
        if not passed:raise RuntimeError('end-to-end model output mismatch')
    except Exception as error:
        report['error']=str(error)
    report_path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    raise SystemExit(0 if report['passed'] else 1)


if __name__=='__main__':main()
