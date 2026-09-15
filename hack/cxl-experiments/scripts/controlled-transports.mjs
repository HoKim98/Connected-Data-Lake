// Invoked by examples/cxl's controlled-transports export via wasm-direct bench.
// Existing endpoints own transport and integrity; this driver owns trial order,
// monotonic timing, raw observations, and paired analysis. No shell/Git/Python.
import fs from 'node:fs';
import path from 'node:path';
import {spawn,spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
const out=process.env.CXL_CONTROLLED_OUT;
const bin=process.env.CXL_CONTROLLED_BIN;
if(!out||!bin)throw Error('CXL_CONTROLLED_OUT and CXL_CONTROLLED_BIN required');
fs.mkdirSync(out,{recursive:true});
const lock=fs.openSync(path.join(out,'campaign.started'),'wx');fs.closeSync(lock);
const smoke=process.env.CXL_CONTROLLED_SMOKE==='1';
const bytes=smoke?1048576:268435456;
const chunk=65536,credits=16,cpus='10,11';
const input=path.join(out,'input.bin');
let state=20260911;
const random=()=>{state^=state<<13;state^=state>>>17;state^=state<<5;return state>>>0;};
const fd=fs.openSync(input,'wx');
const digest=createHash('sha256');
for(let done=0;done<bytes;){const b=Buffer.alloc(Math.min(1048576,bytes-done));for(let i=0;i<b.length;i+=4)b.writeUInt32LE(random(),i);fs.writeSync(fd,b);digest.update(b);done+=b.length;}
fs.closeSync(fd);
const expected={};
const oracleCommands=[];
for(const fold of ['fnv','crc32c']){
 const file=fs.openSync(input,'r'),command=path.join(bin,fold==='fnv'?'exp-fnvfold':'exp-crc32cfold');
 const r=spawnSync(command,[],{stdio:[file,'pipe','pipe'],encoding:'utf8'});fs.closeSync(file);
 oracleCommands.push({command,status:r.status,signal:r.signal,stdout:r.stdout,stderr:r.stderr});
 if(r.status!==0)throw Error('Independent input fold failed');
 let value=BigInt('0x'+r.stdout.trim());if(fold==='crc32c')value=(~value)&0xffffffffn;
 expected[fold]=value.toString();
}
fs.writeFileSync(path.join(out,'input.json'),JSON.stringify({bytes,seed:20260911,sha256:digest.digest('hex'),expected,oracleCommands},null,2));
const rows=[];
const permutations=[['shared','window','pipe'],['shared','pipe','window'],['window','shared','pipe'],['window','pipe','shared'],['pipe','shared','window'],['pipe','window','shared']];
state=11092026;
const order=Array.from({length:smoke?1:30},(_,i)=>i%6);
for(let i=order.length-1;i>0;i--){const j=random()%(i+1);[order[i],order[j]]=[order[j],order[i]];}
const schedule=[];
for(let block=-(smoke?0:3);block<order.length;block++){
 for(const fold of block%2===0?['fnv','crc32c']:['crc32c','fnv']){
  const arms=block<0?permutations[(block+3)%6]:permutations[order[block]];
  for(const arm of arms)schedule.push({block,warmup:block<0,fold,arm});
 }
}
fs.writeFileSync(path.join(out,'schedule.json'),JSON.stringify(schedule,null,2));
const pread=()=>{const f=fs.openSync(input,'r'),b=Buffer.alloc(1048576);while(fs.readSync(f,b)>0){}fs.closeSync(f);};
let tag=1;
for(const condition of schedule){
 const index=rows.length,prefix=path.join(out,String(index).padStart(3,'0'));
 pread();
 const handles=[],cleanup=[],specs=[];
 const open=(p,flags)=>{const f=fs.openSync(p,flags);handles.push(f);return f;};
 const common=['--fold',condition.fold,'--chunk-size',String(chunk)];
 if(condition.arm==='shared'){
  const region=prefix+'.region';fs.closeSync(fs.openSync(region,'wx'));fs.truncateSync(region,16777216);cleanup.push(region);
  const geometry=['--path',region,'--size','16777216',...common,'--ring-capacity','16','--pool-min-chunks','16','--timeout-ms','30000'];
  specs.push({role:'producer',exe:'cxl-guest-runner',args:['produce','--input',input,...geometry],stdin:'ignore',stdout:'pipe'});
  specs.push({role:'consumer',exe:'cxl-guest-runner',args:['host-consume','--capability','23',...geometry],stdin:'ignore',stdout:'pipe'});
 }else if(condition.arm==='window'){
  specs.push({role:'window',exe:'exp-foldwindow',args:[...common,'--window-slots','16','--run-tag',String(tag)],stdin:open(input,'r'),stdout:'pipe'});
 }else{
  const fifo=prefix+'.fifo',ack=prefix+'.ack';
  const mk=spawnSync('mkfifo',[fifo,ack],{encoding:'utf8'});if(mk.status!==0)throw Error(mk.stderr);cleanup.push(fifo,ack);
  const pipe=open(fifo,fs.constants.O_RDWR);
  const credited=[...common,'--credit-chunks',String(credits),'--run-tag',String(tag)];
  specs.push({role:'producer',exe:'exp-foldpipe',args:['stamp',...credited,'--ack-read',ack],stdin:open(input,'r'),stdout:pipe});
  specs.push({role:'consumer',exe:'exp-foldpipe',args:['verify',...credited,'--ack-write',ack],stdin:pipe,stdout:'pipe'});
 }
 const records=[],children=[];
 let timedOut=false;
 const start=process.hrtime.bigint();
 const promises=specs.map(spec=>new Promise(resolve=>{
  const command=['taskset','-c',cpus,path.join(bin,spec.exe),...spec.args];
  const c=spawn(command[0],command.slice(1),{stdio:[spec.stdin,spec.stdout,'pipe']});children.push(c);
  const record={role:spec.role,command,pid:c.pid,stdout:'',stderr:'',code:null,signal:null};records.push(record);
  c.stdout?.on('data',b=>record.stdout+=b);c.stderr.on('data',b=>record.stderr+=b);
  c.on('error',e=>{record.error=e.message;resolve();});
  c.on('exit',(code,signal)=>{record.code=code;record.signal=signal;record.exitNs=process.hrtime.bigint().toString();resolve();});
 }));
 const timer=setTimeout(()=>{timedOut=true;for(const c of children)c.kill('SIGKILL');},30000);
 await Promise.all(promises);
 const stop=process.hrtime.bigint();clearTimeout(timer);
 // Drain captured pipes before evaluating terminal text, outside trial time.
 await Promise.all(children.map(c=>c.stdio.every(s=>!s||s.destroyed)?Promise.resolve():new Promise(r=>c.on('close',r))));
 handles.forEach(f=>fs.closeSync(f));cleanup.forEach(p=>fs.unlinkSync(p));
 const terminals=[];const errors=[];
 for(const record of records){
  for(const line of (record.stdout+'\n'+record.stderr).split('\n')){
   if(!line.includes('EPIPE_TERMINAL'))continue;
   if(!line.startsWith('EPIPE_TERMINAL ')){errors.push('prefixed-terminal');continue;}
   const fields=Object.fromEntries(line.slice(15).split(' ').map(s=>s.split('=')));
   terminals.push(fields);
  }
 }
 if(terminals.length!==2)errors.push('expected-two-terminal-records');
 for(const t of terminals){
  if(t.v!=='1'||t.terminal!=='success'||t.observed_bytes!==String(bytes)||t.fold!==condition.fold||t.fold_value!==expected[condition.fold])errors.push('terminal-or-input-mismatch');
  if(condition.arm!=='shared'&&t.run_tag!==String(tag))errors.push('run-tag-mismatch');
  if(condition.arm==='pipe'&&(t.requested!=='1048576'||t.effective!=='1048576'||t.set_ok!=='true'))errors.push('pipe-buffer-not-matched');
 }
 if(new Set(terminals.map(t=>t.run_tag)).size!==1)errors.push('endpoint-run-tag-disagreement');
 const roles=terminals.map(t=>t.role).sort().join(',');
 if(roles!==(condition.arm==='pipe'?'stamp,verify':'consumer,producer'))errors.push('endpoint-role-mismatch');
 if(records.some(r=>r.code!==0||r.signal||r.error)||timedOut)errors.push('process-failure');
 const row={...condition,index,startNs:start.toString(),stopNs:stop.toString(),elapsedNs:(stop-start).toString(),bytes,status:errors.length?'failed':'ok',errors,timedOut,terminals,records};
 rows.push(row);fs.appendFileSync(path.join(out,'trials.jsonl'),JSON.stringify(row)+'\n');
 console.log(JSON.stringify({index,...condition,status:row.status,seconds:Number(stop-start)/1e9,errors}));tag++;
}
const mean=a=>a.reduce((s,x)=>s+x,0)/a.length;
const statistics=[];
for(const fold of ['fnv','crc32c'])for(const control of ['pipe','window']){
 const pairs=[];
 for(let block=0;block<order.length;block++){
  const a=rows.find(r=>r.block===block&&r.fold===fold&&r.arm==='shared');
  const b=rows.find(r=>r.block===block&&r.fold===fold&&r.arm===control);
  if(a.status==='ok'&&b.status==='ok')pairs.push([Number(a.elapsedNs)/1e9,Number(b.elapsedNs)/1e9]);
 }
 if(pairs.length!==order.length||pairs.length<2){statistics.push({fold,control,complete:false,pairs:pairs.length});continue;}
 const logs=pairs.map(([a,b])=>Math.log(a/b)),delta=pairs.map(([a,b])=>a-b);
 const ci=a=>{const m=mean(a),sd=Math.sqrt(a.reduce((s,x)=>s+(x-m)**2,0)/(a.length-1)),h=2.045229642*sd/Math.sqrt(a.length);return {mean:m,low:m-h,high:m+h};};
 const l=ci(logs),d=ci(delta);
 statistics.push({fold,control,complete:true,pairs:pairs.length,sharedMeanSeconds:mean(pairs.map(p=>p[0])),controlMeanSeconds:mean(pairs.map(p=>p[1])),pairedRatio:{mean:Math.exp(l.mean),low:Math.exp(l.low),high:Math.exp(l.high)},pairedDifferenceSeconds:d});
}
fs.writeFileSync(path.join(out,'summary.json'),JSON.stringify({completedAt:new Date().toISOString(),smoke,rows:rows.length,failures:rows.filter(r=>r.status!=='ok').length,statistics},null,2));
if(rows.some(r=>r.status!=='ok'))process.exitCode=1;
