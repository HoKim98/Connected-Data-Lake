const $=id=>document.getElementById(id);
let catalog,records=[],page=0;
async function response(url,options){const r=await fetch(url,options);if(!r.ok){const e=await r.json();throw Error(e.error??`HTTP ${r.status}`);}return r;}
function render(){
 const start=page*25,end=Math.min(records.length,start+25);
 $('records').replaceChildren();
 for(let i=start;i<end;i++){
  const record=records[i],offset=Math.max(0,record.indexOf('ERROR')-60),details=document.createElement('details'),summary=document.createElement('summary'),pre=document.createElement('pre');
  summary.textContent=`${i+1}. ${offset?'…':''}${record.slice(offset,offset+170).trimEnd()}${record.length>offset+170?'…':''}`;
  pre.textContent=record;details.append(summary,pre);$('records').append(details);
 }
 $('page-label').textContent=records.length?`${start+1}–${end} of ${records.length} records`:'No matching records';
 $('previous').disabled=page===0;$('next').disabled=end>=records.length;
}
function selected(){return catalog.datasets.find(d=>d.id===$('dataset').value);}
function describe(){const d=selected();$('data-info').textContent=`Ready · ${d.bytes.toLocaleString()} input bytes`;$('snapshot-info').textContent=`Selected input SHA-256: ${d.sha256}`;}
$('dataset').onchange=describe;
$('next').onclick=()=>{page++;render();};$('previous').onclick=()=>{page--;render();};
$('run').onclick=async()=>{
 $('run').disabled=true;$('dataset').disabled=true;$('operation').disabled=true;window.caseObservation=null;$('download').hidden=true;$('execution-info').textContent='Search in progress.';$('verification-info').textContent='';records=[];page=0;render();$('result-info').textContent='';$('status').textContent='Reading selected snapshot and searching on its holder…';
 try{
  const d=selected(),params=new URLSearchParams({dataset:d.id,version:d.version,operation:$('operation').value,target:'native-rust'});
  const result=await (await response('/api/query?'+params,{method:'POST'})).json();
  $('status').textContent='Receiving and verifying every result byte…';
  const data=await (await response(result.download)).arrayBuffer();
  const digest=[...new Uint8Array(await crypto.subtle.digest('SHA-256',data))].map(x=>x.toString(16).padStart(2,'0')).join('');
  if(data.byteLength!==result.result.bytes||digest!==result.result.sha256)throw Error('Incomplete or changed result; do not use this download.');
  const text=new TextDecoder('utf-8',{fatal:true}).decode(data);records=text.match(/[^\n]*\n|[^\n]+$/g)??[];
  if(records.length!==result.result.records)throw Error('Result record count mismatch');
  page=0;render();$('result-info').textContent=`${records.length.toLocaleString()} matching records · ${data.byteLength.toLocaleString()} result bytes received from ${d.bytes.toLocaleString()} input bytes.`;
  $('execution-info').textContent=`${d.name}. ${result.execution}. Policy: ${result.policy.id}.`;$('verification-info').textContent=`Verified result SHA-256: ${digest}. Searched input SHA-256: ${d.sha256}.`;$('download').href=result.download;$('download').hidden=false;
  $('status').textContent='Complete result received and verified';
  // Read-only result observations for functional browser verification.
  window.caseObservation={datasetId:d.id,bytes:data.byteLength,sha256:digest,records:records.length,complete:true};
 }catch(e){$('status').textContent=`Search failed: ${e.message}`;window.caseObservation={complete:false,error:e.message};}
 finally{$('run').disabled=false;$('dataset').disabled=false;$('operation').disabled=false;}
};
try{
 catalog=await (await response('/api/datasets')).json();
 for(const d of catalog.datasets){const option=document.createElement('option');option.value=d.id;option.textContent=d.name;$('dataset').append(option);}
 $('policy').textContent='Search where the log is stored and transfer only matching records. The selection policy minimizes log data sent to you.';
 for(const r of catalog.research){const p=document.createElement('p'),b=document.createElement('strong');b.textContent=`${r.name} · ${r.kind}. `;p.append(b,document.createTextNode(r.role));$('research').append(p);}
 describe();$('run').disabled=false;$('status').textContent='Ready to search';
}catch(e){$('status').textContent='Could not load datasets: '+e.message;}
