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
 $('page-label').textContent=records.length?`${start+1}–${end} of ${records.length} records`:'0 matching records';
 $('previous').disabled=page===0;$('next').disabled=end>=records.length;
}
function selected(){return catalog.datasets.find(d=>d.id===$('dataset').value);}
function describe(){const d=selected();$('data-info').textContent=`Ready · ${d.bytes.toLocaleString()} input bytes`;}
$('dataset').onchange=describe;
$('next').onclick=()=>{page++;render();};$('previous').onclick=()=>{page--;render();};
$('run').onclick=async()=>{
 $('run').disabled=true;$('dataset').disabled=true;$('operation').disabled=true;$('download').hidden=true;$('execution-info').textContent='Search in progress.';records=[];page=0;render();$('result-info').textContent='';$('status').textContent='Reading the selected log and searching it…';
 try{
  const d=selected(),params=new URLSearchParams({dataset:d.id,operation:$('operation').value});
  const result=await (await response('/api/query?'+params,{method:'POST'})).json();
  $('status').textContent='Receiving every result byte…';
  const data=await (await response(result.download)).arrayBuffer();
  const text=new TextDecoder('utf-8',{fatal:true}).decode(data);records=text.match(/[^\n]*\n|[^\n]+$/g)??[];
  page=0;render();$('result-info').textContent=`${records.length.toLocaleString()} matching records · ${data.byteLength.toLocaleString()} result bytes received from ${d.bytes.toLocaleString()} input bytes.`;
  $('execution-info').textContent=`${d.name}. ${result.execution}.`;$('download').href=result.download;$('download').hidden=false;
  $('status').textContent='Complete result received';
 }catch(e){$('status').textContent=`Search failed: ${e.message}`;}
 finally{$('run').disabled=false;$('dataset').disabled=false;$('operation').disabled=false;}
};
try{
 catalog=await (await response('/api/datasets')).json();
 for(const d of catalog.datasets){const option=document.createElement('option');option.value=d.id;option.textContent=d.name;$('dataset').append(option);}
 describe();$('run').disabled=false;$('status').textContent='Ready to search';
}catch(e){$('status').textContent='Dataset loading failed: '+e.message;}
