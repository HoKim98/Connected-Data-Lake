// 교시: "영어 사용을 원칙으로 한다."
// 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
// One worker owns one module and its complete guest memory.
const WORD=4, LAYOUT_BYTES=6*WORD, OUTPUT_BYTES=65536*9/8+64, READY=1, OK=2;
const INPUT_BYTES=65536, PAGE_BYTES=65536, CONTEXT_BYTES=8388608, CONTEXT_ALIGNMENT=8;
const PREFIX='wasm-direct::guest::files::';
const align=(value,alignment)=>Math.ceil(value/alignment)*alignment;
const module=WebAssembly.instantiateStreaming(fetch(new URL('./file-work.wasm',import.meta.url)),{env:{
  'wasm-direct::runtime::current::id':()=>1,
  'wasm-direct::runtime::abort':()=>{throw Error('The file action ended.');},
  'wasm-direct::runtime::wake':()=>{},
  'wasm-direct::runtime::current::wake':()=>{}
}}).then(({instance})=>{
  // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
  // Reserve the complete host-owned extent beyond the linked guest heap.
  const exports=instance.exports,contextOffset=align(INPUT_BYTES+OUTPUT_BYTES+LAYOUT_BYTES,CONTEXT_ALIGNMENT);
  const input=exports.memory.grow(Math.ceil((contextOffset+CONTEXT_BYTES)/PAGE_BYTES))*PAGE_BYTES;
  return {exports,input,output:input+INPUT_BYTES,layout:input+INPUT_BYTES+OUTPUT_BYTES,context:input+contextOffset,frames:new Map()};
});
self.addEventListener('message',async event=>{
  try {
    const guest=await module;
    const {exports,input,output,layout}=guest,bytes=new Uint8Array(event.data.bytes);
    const prefix=PREFIX+event.data.operation+'::';
    new Uint8Array(exports.memory.buffer,input,bytes.length).set(bytes);
    // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    // The worker keeps each operation frame for its complete file command.
    // A completed start drops its future; the frame lasts until termination.
    let frame=guest.frames.get(prefix);
    if(!frame) {
      const state=exports[prefix+'alloc'](layout),data=new DataView(exports.memory.buffer);
      const futureSize=data.getUint32(layout,true),paramsSize=data.getUint32(layout+2*WORD,true);
      const params=state+align(futureSize,data.getUint32(layout+3*WORD,true));
      const result=state+align(params-state+paramsSize,data.getUint32(layout+5*WORD,true));
      frame={state,params,result};guest.frames.set(prefix,frame);
    }
    const {state,params,result}=frame,data=new DataView(exports.memory.buffer);
    const args=[input,bytes.length,output,OUTPUT_BYTES];
    if(event.data.operation==='decode')args.unshift(event.data.code,guest.context);
    args.forEach((value,index)=>data.setUint32(params+index*WORD,value,true));
    // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
    // A stream dictionary can grow guest memory during this call.
    const ready=exports[prefix+'start'](state),completed=new DataView(exports.memory.buffer);
    if(ready!==READY || completed.getUint8(result)!==OK)throw Error('The file action result is unreadable.');
    const length=completed.getUint32(result+WORD,true),answer=new Uint8Array(exports.memory.buffer,output,length).slice();
    self.postMessage({bytes:answer.buffer},[answer.buffer]);
  } catch(error) {self.postMessage({error:error.message});}
});
