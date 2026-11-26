// Queue entries follow the controller's FS-over-WebSocket operation set.
const SUBMISSION=64, COMPLETION=16, MAX_METADATA=512*1024, MAX_DATA=1024*1024;
const MAX_MESSAGE=SUBMISSION+MAX_METADATA+MAX_DATA;
// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지 검증해야 하며"
// An uploaded file carries the permission bits of a regular new file.
const FILE_MODE=0o644;
const encode=new TextEncoder(), decode=new TextDecoder('utf-8',{fatal:true});
// 교시: "영어 사용을 원칙으로 한다."
const reasons=new Map([[0x004,'Check the file action path and input.'],[0x10c,'The file failed to open.'],[0xe02,'File or folder missing.'],[0xe04,'An item with the same name exists.'],[0xe06,'Another file action is running. Run this one again shortly.'],[0xe08,'The file action connection expired.']]);

// 교시: "물론 감히 내 화면에 창 띄우지 마라고 했다."
// A download response accepts file queue chunks without a native picker or
// an in-memory copy of the complete file. Its scope covers only downloads.
export class DownloadStream {
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  static prepare() {
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    return this.preparing ??= (async()=>{
      const registration=await navigator.serviceWorker.register(new URL('./download.js',import.meta.url),{scope:new URL('./downloads/',import.meta.url).href});
      if(registration.active && !registration.installing && !registration.waiting)await registration.update();
      const worker=registration.installing || registration.waiting || registration.active;
      if(worker.state!=='activated')await new Promise((resolve,reject)=>{
        const changed=()=>{
          if(worker.state==='activated' || worker.state==='redundant'){
            worker.removeEventListener('statechange',changed);
            worker.state==='activated'?resolve():reject(Error('The file save connection failed to open.'));
          }
        };
        worker.addEventListener('statechange',changed);changed();
      });
      return registration;
    })().catch(error=>{this.preparing=undefined;throw error;});
  }
  static async open(name,size,registration) {
    const worker=registration.active,url=new URL(crypto.randomUUID(),registration.scope).href;
    const {readable,writable}=new TransformStream(),channel=new MessageChannel();
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    let finish;
    const complete=new Promise(resolve=>finish=resolve);
    await new Promise(resolve=>{
      channel.port1.onmessage=({data})=>{
        if(data.ready)resolve();
        else {channel.port1.close();finish(data);}
      };
      worker.postMessage({url,name,size,readable},[readable,channel.port2]);
    });
    // The download manager takes ownership asynchronously. Keep its initiating
    // frame for the page's lifetime even when the first chunk is the last.
    const frame=document.createElement('iframe');frame.hidden=true;frame.src=url;document.body.append(frame);
    return {writer:writable.getWriter(),complete};
  }
}

// Navigation reuses completed directory reads. Invalidation also separates
// older in-flight reads from requests made after a filesystem mutation.
export class DirectoryCatalog {
  constructor(read) {this.fetch=read;this.entries=new Map();this.queries=new Map();}
  key(location,path,order={key:'name',direction:1}) {return JSON.stringify([location.controller,location.id,path,order.key,order.direction]);}
  peek(location,path,order) {
    if(!location)return;
    const key=this.key(location,path,order),entry=this.entries.get(key);
    if(entry){this.entries.delete(key);this.entries.set(key,entry);return entry.value;}
  }
  read(location,path,refresh=false,order={key:'name',direction:1}) {
    const key=this.key(location,path,order),cached=this.entries.get(key);
    if(!refresh && cached && performance.now()-cached.at<2000)return Promise.resolve(this.peek(location,path,order));
    if(this.queries.has(key))return this.queries.get(key);
    const query=this.fetch(location,path,order).then(value=>{
      if(this.queries.get(key)===query){
        this.entries.delete(key);this.entries.set(key,{value,at:performance.now()});
        while(this.entries.size>32)this.entries.delete(this.entries.keys().next().value);
      }
      return value;
    }).finally(()=>{if(this.queries.get(key)===query)this.queries.delete(key);});
    this.queries.set(key,query);return query;
  }
  invalidate(location) {
    for(const map of [this.entries,this.queries])for(const key of map.keys()){
      const [controller,id]=JSON.parse(key);
      if(controller===location.controller && id===location.id)map.delete(key);
    }
  }
  clear(){this.entries.clear();this.queries.clear();}
}

// A directory entry owns its preview revision. A new listing or an explicit
// mutation cannot reuse bytes from the previous entry at the same path.
export class PreviewCatalog {
  constructor(read,limit=64*1024*1024) {this.fetch=read;this.limit=limit;this.bytes=0;this.entries=new Map();this.queries=new Map();}
  key(location,path) {return JSON.stringify([location.controller,location.id,path]);}
  peek(location,path,entry) {
    const key=this.key(location,path),cached=this.entries.get(key);
    if(cached?.entry!==entry)return;
    this.entries.delete(key);this.entries.set(key,cached);return cached.value;
  }
  remove(key) {const cached=this.entries.get(key);if(cached){this.bytes-=cached.value.size;this.entries.delete(key);}}
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  remember(location,path,entry,value) {
    const key=this.key(location,path);this.remove(key);
    if(value.size<=this.limit){
      this.entries.set(key,{entry,value});this.bytes+=value.size;
      while(this.bytes>this.limit || this.entries.size>32)this.remove(this.entries.keys().next().value);
    }
  }
  read(location,path,entry) {
    const cached=this.peek(location,path,entry);if(cached)return Promise.resolve(cached);
    const key=this.key(location,path),pending=this.queries.get(key);
    if(pending?.entry===entry)return pending.promise;
    this.remove(key);
    const query={entry};this.queries.set(key,query);
    const current=()=>this.queries.get(key)===query;
    query.promise=Promise.resolve().then(()=>this.fetch(location,path,entry,current)).then(value=>{
      if(!current())return;
      if(value)this.remember(location,path,entry,value);
      return value;
    }).finally(()=>{if(current())this.queries.delete(key);});
    return query.promise;
  }
  invalidate(location) {
    for(const key of new Set([...this.entries.keys(),...this.queries.keys()])){
      const [controller,id]=JSON.parse(key);
      if(controller===location.controller && id===location.id){this.remove(key);this.queries.delete(key);}
    }
  }
  clear(){this.entries.clear();this.queries.clear();this.bytes=0;}
}

// Retain table semantics and every row while limiting layout to the viewport.
export class ResourceTable {
  constructor({render,key,height,enabled,patch}) {
    Object.assign(this,{render,key,height,enabled,patch});
    this.schedule=()=>{if(!this.frame)this.frame=requestAnimationFrame(()=>{this.frame=0;this.paint();});};
    this.keyboard=event=>this.move(event);
  }
  capture() {
    const button=document.activeElement,row=button?.closest('[data-inventory-index]');
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    return row && this.element?.contains(row)?{key:this.key(this.items[Number(row.dataset.inventoryIndex)]),action:button.dataset.action,id:button.dataset.id,control:[...row.querySelectorAll('button:not(:disabled),a[href]')].indexOf(button)}:undefined;
  }
  detach() {
    if(this.frame)cancelAnimationFrame(this.frame);this.frame=0;
    this.observer?.disconnect();window.removeEventListener('scroll',this.schedule);
    this.element?.removeEventListener('keydown',this.keyboard);this.element=undefined;this.range=undefined;
  }
  attach(element,items,columns,focus) {
    if(!element){this.detach();return;}
    // 교시: "내가 마우스로 움직일 때마다 모든 것이 즉각 보여야 한다."
    const retained=this.element===element;
    if(this.element && !retained)this.detach();
    Object.assign(this,{element,items,columns});this.offsets=[0];
    for(const item of items)this.offsets.push(this.offsets.at(-1)+this.height(item));
    for(const column of element.parentElement.querySelectorAll('[data-inventory-width]'))column.style.width=`${column.dataset.inventoryWidth}%`;
    if(retained){this.paint(true,focus);return;}
    this.markup=undefined;this.identity=undefined;element.innerHTML=this.spacer(this.offsets.at(-1));this.size();this.paint();
    window.addEventListener('scroll',this.schedule,{passive:true});
    this.observer=new ResizeObserver(this.schedule);this.observer.observe(element.parentElement);
    element.addEventListener('keydown',this.keyboard);
    if(focus){const index=items.findIndex(item=>this.key(item)===focus.key);if(index>=0)this.focus(index,focus);}
  }
  spacer(height) {return height>0?`<tr aria-hidden="true" class="inventory-spacer"><td colspan="${this.columns}" data-inventory-height="${height}"></td></tr>`:'';}
  size() {
    // The console permits stylesheets and CSSOM, without inline style text.
    for(const element of this.element.querySelectorAll('[data-inventory-height]'))element.style.height=`${element.dataset.inventoryHeight}px`;
  }
  index(position) {
    let low=0,high=this.items.length;
    while(low<high){const middle=(low+high)>>>1;if(this.offsets[middle+1]<=position)low=middle+1;else high=middle;}
    return Math.min(this.items.length-1,low);
  }
  paint(force=false,selection) {
    if(!this.element?.isConnected || !this.items.length)return;
    const top=this.element.getBoundingClientRect().top+scrollY;
    this.top=top;
    const start=Math.max(0,this.index(Math.max(0,scrollY-top))-2),end=Math.min(this.items.length,this.index(Math.max(0,scrollY+innerHeight-top))+3);
    const focus=selection || this.capture(),active=focus?this.items.findIndex(item=>this.key(item)===focus.key):-1;
    const range=`${start}:${end}:${active}`;if(!force && range===this.range)return;this.range=range;
    const indices=Array.from({length:end-start},(_,i)=>start+i);
    if(active>=0 && (active<start || active>=end)){indices.push(active);indices.sort((a,b)=>a-b);}
    let previous=0,html='';
    for(const index of indices){html+=this.spacer(this.offsets[index]-previous)+`<tr data-inventory-index="${index}" aria-rowindex="${index+2}" data-inventory-height="${this.height(this.items[index])}">${this.render(this.items[index])}</tr>`;previous=this.offsets[index+1];}
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    const markup=html+this.spacer(this.offsets.at(-1)-previous);
    if(markup===this.markup)return;
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    const identity=JSON.stringify(indices.map(index=>[index,this.key(this.items[index])]));
    if(identity===this.identity)this.patch(this.element,markup);
    else this.element.innerHTML=markup;
    this.identity=identity;this.markup=markup;this.size();
    if(focus)this.button(active,focus)?.focus({preventScroll:true});
  }
  button(index,focus,last=false) {
    const buttons=[...this.element.querySelectorAll(`[data-inventory-index="${index}"] button:not(:disabled),[data-inventory-index="${index}"] a[href]`)];
    const matches=button=>focus && button?.dataset.action===focus.action && button?.dataset.id===focus.id,selected=buttons[focus?.control];
    return (matches(selected)?selected:buttons.find(matches)) || (last?buttons.at(-1):buttons[0]);
  }
  focus(index,selection,last=false) {
    const top=this.top+this.offsets[index],bottom=this.top+this.offsets[index+1];
    if(top<scrollY+84)window.scrollTo({top:Math.max(0,top-84),behavior:'instant'});
    else if(bottom>scrollY+innerHeight)window.scrollTo({top:bottom-innerHeight+16,behavior:'instant'});
    this.paint(true);this.button(index,selection,last)?.focus({preventScroll:true});
  }
  move(event) {
    const row=event.target.closest('[data-inventory-index]');if(!row)return;
    const current=Number(row.dataset.inventoryIndex),back=event.shiftKey;
    if(event.key==='Tab' && event.target!==this.button(current,undefined,!back))return;
    const offsets={ArrowUp:-1,ArrowDown:1,Tab:back?-1:1};
    let next=event.key==='Home'?0:event.key==='End'?this.items.length-1:current+offsets[event.key];
    if(!Number.isInteger(next))return;
    const direction=event.key==='Home'?1:event.key==='End'?-1:next<current?-1:1;
    while(next>=0 && next<this.items.length && !this.enabled(this.items[next]))next+=direction;
    if(next<0 || next>=this.items.length)return;
    event.preventDefault();this.focus(next,undefined,event.key==='Tab'&&back);
  }
}

// File rows keep their DOM identity while the viewport moves. A focused row
// and a file being dragged remain attached outside the visible range.
export class FileTable extends ResourceTable {
  constructor(options) {super(options);this.decorate=options.decorate;this.retained=options.retained;this.nodes=new Map();}
  detach() {super.detach();this.nodes.clear();}
  button(index) {return this.nodes.get(index);}
  paint(force=false) {
    if(!this.element?.isConnected || !this.items.length)return;
    this.top=this.element.getBoundingClientRect().top+scrollY;
    const start=Math.max(0,this.index(Math.max(0,scrollY-this.top))-2),end=Math.min(this.items.length,this.index(Math.max(0,scrollY+innerHeight-this.top))+3);
    const focus=this.capture(),active=focus?this.items.findIndex(item=>this.key(item)===focus.key):-1;
    const retained=this.retained?.(),held=retained===undefined?-1:this.items.findIndex(item=>this.key(item)===retained);
    const range=`${start}:${end}:${active}:${held}`;if(!force && range===this.range)return;this.range=range;
    const indices=new Set(Array.from({length:end-start},(_,index)=>start+index));
    if(active>=0)indices.add(active);if(held>=0)indices.add(held);
    for(const [index,node] of this.nodes)if(!indices.has(index)){node.remove();this.nodes.delete(index);}
    let cursor=this.element.firstChild,previous=0;
    const place=node=>{if(node===cursor)cursor=cursor.nextSibling;else this.element.insertBefore(node,cursor);};
    const spacer=height=>{
      if(!height)return;
      const row=cursor?.classList.contains('inventory-spacer')?cursor:document.createElement('tr');
      if(!row.firstChild){row.className='inventory-spacer';row.setAttribute('aria-hidden','true');row.append(document.createElement('td'));row.firstChild.colSpan=this.columns;}
      row.firstChild.style.height=`${height}px`;place(row);
    };
    for(const index of [...indices].sort((a,b)=>a-b)) {
      spacer(this.offsets[index]-previous);
      let row=this.nodes.get(index);
      if(!row){row=document.createElement('tr');row.dataset.inventoryIndex=index;row.setAttribute('aria-rowindex',index+2);row.style.height=`${this.height(this.items[index])}px`;row.innerHTML=this.render(this.items[index]);this.nodes.set(index,row);}
      this.decorate(row,this.items[index]);place(row);previous=this.offsets[index+1];
    }
    spacer(this.offsets.at(-1)-previous);
    while(cursor){const next=cursor.nextSibling;cursor.remove();cursor=next;}
    if(focus)this.button(active)?.focus({preventScroll:true});
  }
}

class Queue {
  constructor(session,id,token,onFailure) {
    this.id=id;this.depth=session.depth;this.limit=Math.min(session.depth,Math.floor(session.bytes/MAX_MESSAGE));this.pending=new Map();this.next=1;this.completed=0;this.closed=false;this.onFailure=onFailure;
    const ws=this.socket=new WebSocket(session.url);ws.binaryType='arraybuffer';
    this.ready=new Promise((resolve,reject)=>{
      this.rejectReady=reject;
      this.timer=setTimeout(()=>this.fail(Error('The device file connection timed out.')),45000);
      ws.onopen=()=>ws.send(JSON.stringify({role:'viewer',session:session.session,queue:id,token:token()}));
      ws.onmessage=event=>{
        try {
          if(typeof event.data==='string') {
            const value=JSON.parse(event.data);
            if(this.connected || value.type!=='connected' || value.queue!==id || value.protocol!=='fs-over-websocket')throw Error('The file connection is invalid.');
            this.connected=true;clearTimeout(this.timer);resolve();return;
          }
          if(!this.connected)throw Error('The file connection is still starting.');
          const bytes=new Uint8Array(event.data);
          if(bytes.length<COMPLETION || bytes.length>MAX_MESSAGE)throw Error('The file response size is invalid.');
          const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength),length=view.getUint32(0,true),head=view.getUint16(8,true),queue=view.getUint16(10,true),cid=view.getUint16(12,true),status=view.getUint16(14,true);
          const phase=1-(Math.floor(this.completed/this.depth)%2),entry=this.pending.get(cid);
          if(view.getUint32(4,true)!==0 || queue!==id || head>=this.depth || (status&1)!==phase || !entry || length>MAX_METADATA || COMPLETION+length>bytes.length || bytes.length-COMPLETION-length>MAX_DATA)throw Error('The file response order is invalid.');
          const metadata=JSON.parse(decode.decode(bytes.subarray(COMPLETION,COMPLETION+length)));
          this.completed++;this.pending.delete(cid);clearTimeout(entry.timer);
          if(status&~1)entry.reject(Object.assign(Error(reasons.get(status&~1)||'The device failed to complete the file action.'),{status:status&~1}));
          else entry.resolve({...metadata,data:bytes.subarray(COMPLETION+length)});
        }catch(error){this.fail(error);}
      };
      ws.onerror=()=>this.fail(Error('Check the device file connection.'));
      ws.onclose=()=>this.fail(Error('The device file connection closed.'));
    });
  }
  async submit(metadata,data=new Uint8Array()) {
    await this.ready;
    while(!this.closed && (this.pending.size>=this.limit || this.socket.bufferedAmount>MAX_MESSAGE*2))await new Promise(resolve=>setTimeout(resolve,5));
    if(this.closed)throw Error('The file connection closed. Open the filesystem again.');
    if(!(data instanceof Uint8Array))data=new Uint8Array(data);
    const header=encode.encode(JSON.stringify(metadata));
    if(header.length>MAX_METADATA || data.length>MAX_DATA)throw Error('A file transfer part exceeds the allowed size.');
    while(this.pending.has(this.next))this.next=(this.next+1)&0xffff;
    const cid=this.next;this.next=(cid+1)&0xffff;
    const frame=new Uint8Array(SUBMISSION+header.length+data.length),view=new DataView(frame.buffer);
    frame[0]=0xc1;view.setUint16(2,cid,true);view.setUint32(4,1,true);view.setUint32(40,header.length,true);view.setUint32(44,data.length,true);frame.set(header,SUBMISSION);frame.set(data,SUBMISSION+header.length);
    return new Promise((resolve,reject)=>{
      // 교시: "단일/다중 블록/파일시스템 스토리지 벤치마킹이 NVMe-over-WebSocket 및 FS-over-WebSocket 프로토콜로 지원되어야 한다."
      const timer=setTimeout(()=>this.fail(Error('The file action response timed out.')),['compress','benchmark'].includes(metadata.operation)?1800000:120000);
      this.pending.set(cid,{resolve,reject,timer});
      try{this.socket.send(frame);}catch(error){this.fail(error);}
    });
  }
  fail(error) {
    if(this.closed)return;
    this.closed=true;clearTimeout(this.timer);this.rejectReady(error);
    for(const entry of this.pending.values()){clearTimeout(entry.timer);entry.reject(error);}this.pending.clear();
    if(this.socket.readyState<2)this.socket.close();
    this.onFailure(error);
  }
}

export class FilesystemSession {
  constructor({request,token,controller,location}) {Object.assign(this,{request,token,controller,location});this.queues=[];this.next=0;this.closed=false;this.active=0;this.transfers=new Set();this.downloads=new Map();this.uploads=new Map();}
  // 교시: "모든 기능이 바로 수행되고"
  // A queue remains owned between transfer chunks and until every submitted
  // command completes. Leaving a page can release only an unowned session.
  get idle() {return !this.active && !this.transfers.size && !this.uploads.size;}
  // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
  get connected() {return !this.closed && this.queues.some(queue=>queue.connected && !queue.closed);}
  queue() {
    const queue=new Queue(this.session,this.queues.length+1,this.token,error=>this.close(error));
    queue.inflight=0;this.queues.push(queue);
    return queue;
  }
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  acquire(preferred) {
    const connected=this.queues.filter(queue=>queue.connected && !queue.closed);
    let queue=preferred || connected[this.next++%connected.length];
    if(!preferred){
      for(const candidate of connected)if(candidate.inflight<queue.inflight)queue=candidate;
      if(queue.inflight && this.queues.length<this.session.queues)queue=this.queue();
    }
    queue.inflight++;return queue;
  }
  async open() {
    // 교시: "리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
    const session=await this.request('/v1/files/sessions','POST',{controller:this.controller,location:this.location,queues:4,depth:16,bytes:8*1024*1024});
    if(session.protocol!=='fs-over-websocket' || !Number.isInteger(session.queues) || session.queues<1 || session.queues>64 || !Number.isInteger(session.depth) || session.depth<1 || session.depth>1024 || !Number.isInteger(session.bytes) || session.bytes<MAX_MESSAGE || session.bytes>64*1024*1024 || session.maxData!==MAX_DATA)throw Error('The file connection settings are invalid.');
    if(this.closed)throw Error('The file connection was cancelled.');
    this.session=session;
    this.queue();
    try{
      // Each queue can serve entries as soon as its own peer has joined.
      // Keep all negotiated handshakes active without holding navigation
      // behind another queue's connection.
      await Promise.race(this.queues.map(queue=>queue.ready));
    }catch(error){this.close(error);throw error;}
  }
  async call(operation,values={},data) {
    this.active++;
    try {
      // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에 없어야 한다."
      // Read cursors belong to this browser session. The controller reads
      // the selected file through its existing FS-over-WebSocket owner.
      const download=this.downloads.get(values.transfer),upload=this.uploads.get(values.transfer);
      if(operation==='cancel' && download){this.downloads.delete(values.transfer);return {cancelled:true};}
      if(!this.opening)this.opening=this.open().catch(error=>{this.close(error);throw error;});
      await this.opening;
      if(this.closed)throw Error('The file connection closed. Open the filesystem again.');
      // 교시: "즉, 내가 명시하지 않은 모든 기능, 분기와 예외 처리는 항상 제거해야 한다."
      // The download already owns its first read. Consuming those completed
      // bytes requires no additional native queue or pending handshake.
      if(operation==='read' && download && values.offset===0) {
        const first=await download.first;download.first=undefined;
        if(first?.error)throw first.error;
        const length=Math.min(values.length ?? MAX_DATA,MAX_DATA,download.size);
        if(first?.value?.data.length===length)return {...first.value,offset:0,end:length===download.size};
      }
      // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
      // Upload ranges have distinct offsets and native handles. The upload
      // owner keeps publication after every submitted range has completed.
      const queue=this.acquire(upload && operation!=='write'?upload.queue:undefined);
      try {
        // 교시: "모든 UI/UX 는 KISS 철학에 맞춰 최소화되어야 한다."
        // The submitting operation owns its queue handshake before creating
        // dependent reads or writes.
        await queue.ready;
        let result;
        // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에 없어야 한다."
        // The source filesystem owns uploaded bytes. This browser retains
        // only the cursor and its queue until the native file is published.
        if(operation==='stat') {
          // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
          result=await queue.submit({command:'stat',path:values.path});
        } else if(operation==='upload' && !values.extract) {
          const transfer=crypto.randomUUID(),parts=values.path.split('/');parts.pop();
          // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
          // Native creation resolves the existing parent directly. Folder
          // uploads create their missing ancestors before the same creation.
          if(!values.overwrite)await this.unoccupied(queue,values.path);
          const staged=[...parts,`.wasm-direct-${transfer}.tmp`].join('/');
          try{await queue.submit({command:'create',path:staged,mode:FILE_MODE});}
          catch(error){
            if(error.status!==0xe02)throw error;
            const missing=[];
            for(let end=parts.length;end>0;end--){
              const path=parts.slice(0,end).join('/');
              try{await queue.submit({command:'stat',path});break;}
              catch(error){if(error.status!==0xe02)throw error;missing.push(path);}
            }
            for(const path of missing.reverse())await queue.submit({command:'mkdir',path});
            await queue.submit({command:'create',path:staged,mode:FILE_MODE});
          }
          this.uploads.set(transfer,{queue,path:values.path,staged,overwrite:values.overwrite,received:0});
          result={transfer,size:values.size,partSize:MAX_DATA,name:values.path.split('/').at(-1)};
        } else if(operation==='save') {
          // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
          // 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지 검증해야 하며"
          // The existing native write owns flush and the final file length.
          // Empty and shorter edits replace the complete previous contents.
          const last=Math.max(0,Math.floor((data.length-1)/MAX_DATA)*MAX_DATA);
          let offset=0;
          const writes=Array.from({length:Math.min(4,last/MAX_DATA)},async()=>{
            while(offset<last){
              const position=offset;offset+=MAX_DATA;
              const writer=this.acquire(),part=data.subarray(position,position+MAX_DATA);
              try{
                const written=await writer.submit({command:'write',path:values.path,options:{offset:position}},part);
                if(written.written!==part.length)throw Error('The complete file contents failed to save.');
              }finally{writer.inflight--;}
            }
          });
          await Promise.allSettled(writes);await Promise.all(writes);
          // The final range owns truncation after every preceding write.
          const part=data.subarray(last),written=await queue.submit({command:'write',path:values.path,options:{offset:last},length:data.length},part);
          if(written.written!==part.length)throw Error('The complete file contents failed to save.');
          const metadata=written.metadata;
          // The editor receives bytes read back from the same native path.
          const chunks=new Array(Math.ceil(metadata.size/MAX_DATA));offset=0;
          const reads=Array.from({length:Math.min(4,chunks.length)},async()=>{
            while(offset<metadata.size){
              const position=offset;offset+=MAX_DATA;
              const reader=chunks.length===1?queue:this.acquire(),length=Math.min(MAX_DATA,metadata.size-position);
              try{
                const part=await reader.submit({command:'read',path:values.path,offset:position,length});
                if(part.data.length!==length)throw Error('The complete saved file failed to load.');
                chunks[position/MAX_DATA]=part.data;
              }finally{if(chunks.length!==1)reader.inflight--;}
            }
          });
          await Promise.allSettled(reads);await Promise.all(reads);
          result={complete:true,metadata,blob:new Blob(chunks)};
        } else if(upload && operation==='write') {
          const part=await queue.submit({command:'write',path:upload.staged,options:{offset:values.offset}},data);
          // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
          upload.received=Math.max(upload.received,values.offset+part.written);
          result={received:upload.received};
        } else if(upload && (operation==='finish' || operation==='cancel')) {
          // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
          // Publication follows both the completed flush and destination read.
          await Promise.all([queue.submit({command:'sync'}),operation==='finish'&&!upload.overwrite?this.unoccupied(queue,upload.path):undefined]);
          if(operation==='finish'){
            await queue.submit({command:'rename',path:upload.staged,destination:upload.path});
            result={complete:true,size:upload.received};
          }else{
            await queue.submit({command:'remove',path:upload.staged,directory:false});
            result={cancelled:true};
          }
          this.uploads.delete(values.transfer);
        } else if(operation==='download') {
          // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
          // Fresh metadata admits the remaining blocks while the first
          // bounded read is still owned by this browser's transfer cursor.
          const pending=queue.submit({command:'stat',path:values.path});
          // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
          // A connected idle queue reads the first range alongside metadata.
          const reader=values.prefetch?this.acquire(this.queues.find(candidate=>candidate.connected && !candidate.closed && candidate!==queue && !candidate.inflight) || queue):undefined;
          const first=reader?reader.submit({command:'read',path:values.path,offset:0,length:Math.min(values.prefetch,MAX_DATA)})
            .then(value=>({value}),error=>({error})).finally(()=>reader.inflight--):undefined;
          let metadata;
          try{metadata=await pending;}catch(error){await first;throw error;}
          if(metadata.directory)throw Error('Select a file to download.');
          const transfer=crypto.randomUUID();
          this.downloads.set(transfer,{path:values.path,size:metadata.size,first});
          result={transfer,size:metadata.size,partSize:MAX_DATA,name:values.path.split('/').at(-1)};
        } else if(operation==='read' && download) {
          const length=Math.min(values.length ?? MAX_DATA,MAX_DATA,download.size-values.offset);
          const part=await queue.submit({command:'read',path:download.path,offset:values.offset,length});
          result={...part,offset:values.offset,end:values.offset+part.data.length===download.size};
        } else {
          // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
          // The existing native owner handles complete tree mutations.
          result=await queue.submit({operation,location:this.location,...values},data);
        }
        if(result.transfer)this.transfers.add(result.transfer);
        return result;
      } finally {queue.inflight--;}
    } finally {if(operation==='finish' || operation==='cancel')this.transfers.delete(values.transfer);this.active--;}
  }
  // 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
  // Keep the caller's existing overwrite choice while publishing the file.
  async unoccupied(queue,path) {
    try{await queue.submit({command:'stat',path});}
    catch(error){if(error.status===0xe02)return;throw error;}
    throw Error('A file or folder with the same name exists.');
  }
  close(error=Error('File connection closed.')) {if(this.closed)return;this.closed=true;this.downloads.clear();this.uploads.clear();this.transfers.clear();for(const queue of this.queues)queue.fail(error);}
}
