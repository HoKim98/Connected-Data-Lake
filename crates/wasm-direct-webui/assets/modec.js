const stages = [
  {id:"judgment",name:"판단",icon:"list-checks",description:"요청의 의도와 적용할 규칙을 확인합니다.",budget:"1초 이내",min:1,max:1000},
  {id:"response",name:"응답",icon:"messages-square",description:"정보와 도구로 답변을 구성합니다.",budget:"10초 이내",min:1,max:10000},
  {id:"execution",name:"실행",icon:"workflow",description:"요청한 작업을 수행하고 결과를 전달합니다.",budget:"별도 실행 시간",min:10001,max:Number.MAX_SAFE_INTEGER},
];
const transports=Object.assign(Object.create(null),{console:{name:"콘솔",icon:"messages-square"},phone:{name:"전화",icon:"phone"},voice:{name:"전화",icon:"phone"},sms:{name:"문자",icon:"message-circle"},mms:{name:"문자",icon:"message-circle"},kakao:{name:"카카오톡",icon:"message-circle"},kakaotalk:{name:"카카오톡",icon:"message-circle"},discord:{name:"Discord",icon:"messages-square"},email:{name:"이메일",icon:"mail"},mail:{name:"이메일",icon:"mail"}});
const labels={caller:"발신자",role:"역할",account:"계정",sender:"발신 계정",conversation:"대화",text:"요청 내용",request:"요청",permissions:"허용된 작업",temperature:"다양성",top_p:"후보 확률",top_k:"후보 수",max_tokens:"최대 생성 길이",num_predict:"최대 생성 길이",num_ctx:"문맥 길이",seed:"재현 값",confidence:"확신도",confidence_threshold:"최소 확신도",unregistered_role:"미등록 연락처 역할",authorization:"실행 승인 조건",contact_target:"담당자 전달 도구",fallback:"다음 단계 조건",instruction:"안내",model:"모델",endpoint:"연결 주소",name:"이름",roles:"역할",read_only:"읽기 허용",read_write:"쓰기 허용",network:"네트워크 접근",input_schema:"입력 형식",output_schema:"출력 형식",type:"형식",properties:"항목",required:"필수 항목",description:"설명",title:"제목",enum:"선택값",items:"목록 항목",additionalProperties:"추가 항목",selected:"적용 여부",context:"요청 조건",condition:"적용 조건"};
const roles=Object.assign(Object.create(null),{owner:"소유자",service:"서비스",guest:"방문자",user:"사용자",member:"구성원",admin:"관리자"});
const receivedTimes=new WeakMap();
function receivedTime(row) {
  if(!receivedTimes.has(row)) {
    const millis=Date.parse(row.receivedAt),fraction=/\.(\d{1,9})(?:Z|[+-]\d{2}:\d{2})$/.exec(row.receivedAt)?.[1] || "";
    // Match the journal's instant ordering, including sub-millisecond times.
    receivedTimes.set(row,Number.isFinite(millis)?BigInt(millis)*1000000n+BigInt(fraction.slice(3).padEnd(6,"0")):0n);
  }
  return receivedTimes.get(row);
}
const newestFirst=(a,b)=>{const left=receivedTime(a),right=receivedTime(b);return left===right?b.id.localeCompare(a.id):left>right?-1:1;};
export class ModecWorkspace {
  constructor(options) {
    Object.assign(this,{visible:()=>false,hosts:()=>[],hostOnline:()=>false,hostName:id=>id},options);this.scope="";this.configs=new Map();this.channel="";this.pages=new Map();this.jobs=new Map();this.channels=[];this.forms=new Map();this.turn=0;this.scroll=new Map();
    this.drawerTurn=0;this.catalogs=new Map();this.services=new Map();this.providers=new Map();this.faults=new Map();this.pending=new Set();
    this.files=new Map();this.fileJobs=new Map();this.fileAbort=new AbortController();
    // 교시: "채널에는 응답을 시험할 기능이 존재해야 한다."
    this.draft="";this.trials=[];this.talkQueue=Promise.resolve();
    document.addEventListener("submit",event=>{
      if(!event.target.matches("[data-modec-talk]"))return;
      event.preventDefault();const input=event.target.elements.message,text=input.value.trim();
      if(!text)return;input.value="";this.draft="";this.send(text);
    });
    document.addEventListener("pointerover",event=>{const target=event.target.closest('[data-modec-channel]');if(target)this.activity(target.dataset.modecChannel).catch(()=>{});});
    document.addEventListener("focusin",event=>{const target=event.target.closest('[data-modec-channel]');if(target)this.activity(target.dataset.modecChannel).catch(()=>{});});
    for(const name of ["pointerover","focusin"])document.addEventListener(name,event=>{
      const target=event.target.closest('[data-action="modec-file"]');
      if(!target || target.contains(event.relatedTarget) || this.fileJobs.size>=2)return;
      const [id,index]=target.dataset.id.split("/"),row=this.message(id),file=row?.files?.[Number(index)];
      if(file && file.bytes<=8*1024*1024)this.fileBytes(row,Number(index)).catch(()=>{});
    });
  }
  get settings() {return this.configs.get(this.scope) || {revision:0,config:null};}
  get loaded() {return this.configs.has(this.scope);}
  get saving() {return this.forms.size!==0;}
  // 교시: "채널에는 응답을 시험할 기능이 존재해야 한다."
  capture(root) {const input=root.querySelector("[data-modec-talk] textarea");if(input){this.draft=input.value;this.typing=document.activeElement===input?[input.selectionStart,input.selectionEnd]:null;}const list=root.querySelector("[data-modec-list]");if(list)this.scroll.set(list.dataset.modecList,list.dataset.modecList==="talk"&&(this.followTalk||list.scrollHeight-list.scrollTop-list.clientHeight<=2)?Infinity:list.scrollTop);}
  attach(root) {const input=root.querySelector("[data-modec-talk] textarea");if(input){input.value=this.draft;if(this.typing){input.focus({preventScroll:true});input.setSelectionRange(...this.typing);}}const list=root.querySelector("[data-modec-list]");if(list){const top=this.scroll.get(list.dataset.modecList)??(list.dataset.modecList==="talk"?Infinity:0);list.scrollTop=top===Infinity?list.scrollHeight:top;if(list.dataset.modecList==="talk")this.followTalk=false;}}
  address(source,id) {return source?`${source}:${id}`:id;}
  split(id) {const parts=id.split(":");return parts.length===2?parts:["",id];}
  sourceName(source) {return this.hostName(source || this.local());}
  available(source) {return this.hostOnline(source || this.local());}
  // 교시: "응답체계, 채널 등 모든 것은 추가, 수정 등 사용자가 직접 관리하는 일이 전혀 없어야 한다고 했다."
  async call(source,operation,body={}) {return this.control(source || this.local(),{operation,...body});}
  acceptSettings(source,value) {
    const previous=this.configs.get(source);
    // A delayed reply cannot replace a newer result already acknowledged here.
    if(previous&&previous.revision>value.revision)return previous;
    this.configs.set(source,value);return value;
  }
  async load(source=this.scope) {return this.acceptSettings(source,await this.call(source,"settings"));}
  key(channel,after) {return `${channel || ""}/${after || ""}`;}
  rebuildChannels() {
    const rows=new Map();
    for(const [source,channels] of this.catalogs)for(const row of channels) {
      const id=this.address(source,row.id);rows.set(id,{...row,id,source,remoteId:row.id});
    }
    for(const [source,channels] of this.services)for(const service of channels) {
      const id=this.address(source,service.id);
      rows.set(id,{requests:0,delivered:0,attention:0,lastAt:"",...rows.get(id),id,remoteId:service.id,source,identity:service.identity,name:rows.get(id)?.name ?? service.name,service});
    }
    this.channels=[...rows.values()].sort((a,b)=>this.sourceName(a.source).localeCompare(this.sourceName(b.source)) || a.identity.account.localeCompare(b.identity.account));
  }
  acceptActivity(channel,after,value) {this.pages.set(this.key(channel,after),value);this.rebuildChannels();return value;}
  async sourceActivity(source,channel,after) {
    const value=await this.call(source,"activity",{channel:channel || null,after});
    this.catalogs.set(source,value.channels);this.faults.delete(source);
    return {...value,messages:value.messages.map(row=>({...row,id:this.address(source,row.id),channel:this.address(source,row.channel),source,remoteId:row.id}))};
  }
  async serviceStatus(source) {
    const value=await this.call(source,"status");this.providers.set(source,value.providers || ["discord"]);this.services.set(source,value.channels);this.faults.delete(source);this.rebuildChannels();return value;
  }
  async channelActivity(source,channel,after) {
    if(!this.catalogs.get(source)?.some(row=>row.id===channel)) {
      // A newly connected channel has no journal entries yet.
      const value=await this.sourceActivity(source,"",null);
      if(!value.channels.some(row=>row.id===channel))return {...value,messages:[],next:null};
    }
    return this.sourceActivity(source,channel,after);
  }
  async readActivity(channel,after) {
    if(channel==="talk") {
      const source=this.local(),value=await this.sourceActivity(source,"",after);
      const ids=new Set(value.channels.filter(row=>row.identity.transport==="console").map(row=>this.address(source,row.id)));
      return {...value,messages:value.messages.filter(row=>ids.has(row.channel))};
    }
    if(channel) {
      const [source,id]=this.split(channel);
      const values=await Promise.allSettled([this.channelActivity(source,id,after),source?this.serviceStatus(source):undefined]);
      for(const value of values)if(value.status==="rejected")throw value.reason;
      return values[0].value;
    }
    const cursors=after?JSON.parse(after):this.hosts().filter(source=>this.available(source)).map(source=>[source,null]);
    const messages=[],next=[];
    if(!after){const previous=this.pages.get(this.key("",null)),sources=new Set(cursors.map(([source])=>source));messages.push(...(previous?.messages || []).filter(row=>!sources.has(row.source || "")));}
    // Retain each source's cursor; account IDs and message IDs can coincide.
    const work=[...cursors],completed=new Set();let succeeded=0;
    await Promise.all(Array.from({length:Math.min(4,work.length)},async()=>{
      while(work.length) {
        const [source,cursor]=work.shift();
        try {
          if(source&&!after)await this.serviceStatus(source);
          const page=await this.sourceActivity(source,"",cursor);
          succeeded++;messages.push(...page.messages);if(page.next)next.push([source,page.next]);completed.add(source);
          if(!after&&!this.channel&&this.visible()) {
            const previous=this.pages.get(this.key("",null)),retained=(previous?.messages || []).filter(row=>!completed.has(row.source || ""));
            this.acceptActivity("",null,{messages:[...new Map([...retained,...messages].map(row=>[row.id,row])).values()].sort(newestFirst),next:null});
            if(!this.paintJob)this.paintJob=requestAnimationFrame(()=>{this.paintJob=0;if(!this.channel&&this.visible())this.render();});
          }
        }catch(error){
          this.faults.set(source,error.message);
          if(after)next.push([source,cursor]);
          else {const previous=this.pages.get(this.key("",null));messages.push(...(previous?.messages || []).filter(row=>(row.source || "")===source));}
        }
      }
    }));
    this.rebuildChannels();
    if(!succeeded && !messages.length)throw Error("채널을 확인할 수 없습니다. 기기 연결을 확인해 주세요.");
    messages.sort(newestFirst);
    return {channels:this.channels,messages,next:next.length?JSON.stringify(next):null};
  }
  async activity(channel="",after=null,refresh=false) {
    const key=this.key(channel,after);if(!refresh&&this.pages.has(key))return this.pages.get(key);
    if(!this.jobs.has(key))this.jobs.set(key,this.readActivity(channel,after).then(value=>this.acceptActivity(channel,after,value)).finally(()=>this.jobs.delete(key)));
    return this.jobs.get(key);
  }
  async enter(view) {
    const turn=++this.turn;
    try {
      if(view==="responses"&&!this.loaded)await this.load();
      if(view==="channels")await this.activity(this.channel,null,true);
      if(turn===this.turn)this.render();
    }catch(error){if(turn===this.turn)this.notice(error.message,true);}
  }
  channelInfo(id) {return this.channels.find(row=>row.id===id);}
  transport(name) {return transports[name] || {name,icon:"messages-square"};}
  contact(transport,id,source="") {return this.configs.get(source)?.config?.phonebook.find(contact=>contact.identity[transport]?.includes(id));}
  person(transport,id,source="") {return this.contact(transport,id,source)?.name || id;}
  // 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
  channelName(row) {
    const {transport,account}=row.identity,name=row.name ?? this.contact(transport,account,row.source)?.name;
    return name || (transport==="email" || transport==="sms" && /^\+?[0-9][0-9 -]{5,}$/.test(account)?account:this.transport(transport).name);
  }
  senderName(row) {return row.senderName===undefined?this.person(this.channelInfo(row.channel)?.identity.transport,row.sender,row.source):row.senderName || row.sender;}
  button(action,label,id="",kind="") {return `<button type="button" class="button ${kind}" data-action="modec-${action}" data-id="${this.escape(id)}">${label}</button>`;}
  time(value) {return value?new Date(value).toLocaleString("ko-KR",{month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"}):"";}
  clearFiles() {this.fileAbort.abort();this.fileAbort=new AbortController();this.files.clear();this.fileJobs.clear();}
  async fileRange(row,index,offset,length) {
    const file=row.files[index],key=`${row.id}/${index}`,cached=this.files.get(key);
    if(cached)return cached.slice(offset,offset+length);
    const bytes=new Uint8Array(length),signal=this.fileAbort.signal;
    for(let at=0;at<length;at+=1024*1024) {
      signal.throwIfAborted();
      const count=Math.min(1024*1024,length-at),result=await this.call(row.source,"attachment",{message:row.remoteId,index,offset:offset+at,length:count});
      signal.throwIfAborted();
      const part=Uint8Array.from(atob(result.contents),value=>value.charCodeAt(0));
      if(result.size!==file.bytes || result.offset!==offset+at || part.length!==count)throw Error("첨부파일 전송 범위를 확인할 수 없습니다.");
      bytes.set(part,at);
    }
    return bytes;
  }
  async fileBytes(row,index) {
    const key=`${row.id}/${index}`,file=row.files[index];
    if(this.files.has(key))return this.files.get(key);
    if(file.bytes>64*1024*1024)throw Error("이 파일은 파일시스템에 저장한 뒤 열어 주세요.");
    if(!this.fileJobs.has(key)) {
      const signal=this.fileAbort.signal;
      const job=this.fileRange(row,index,0,file.bytes).then(bytes=>{
        if(signal.aborted)throw new DOMException("취소됨","AbortError");
        if(file.bytes<=8*1024*1024) {
          this.files.set(key,bytes);
          while([...this.files.values()].reduce((total,value)=>total+value.byteLength,0)>32*1024*1024 || this.files.size>32)this.files.delete(this.files.keys().next().value);
        }
        return bytes;
      }).finally(()=>{if(this.fileJobs.get(key)===job)this.fileJobs.delete(key);});
      this.fileJobs.set(key,job);
    }
    return this.fileJobs.get(key);
  }
  attachments(files=[],message="") {
    if(!files.length)return "";
    return `<ul class="modec-attachments" aria-label="첨부파일">${files.map((file,index)=>{const kind=this.fileKind(file);return `<li><button data-action="modec-file" data-id="${this.escape(message)}/${index}"><span class="file-emoji" aria-hidden="true">${kind.emoji}</span><span><strong>${this.escape(file.name)}</strong><small>${this.escape(kind.label)} · ${this.bytes(file.bytes)}</small></span>${this.icon("chevron-right")}</button></li>`;}).join("")}</ul>`;
  }
  metadata(value,depth=0,field="") {
    if(value===null||value===undefined)return '<span class="muted">지정하지 않음</span>';
    if(Array.isArray(value))return value.length?`<ul class="modec-values">${value.map(item=>`<li>${this.metadata(item,depth+1,field)}</li>`).join("")}</ul>`:'<span class="muted">없음</span>';
    if(typeof value==="object")return `<dl class="modec-metadata">${Object.entries(value).map(([key,item])=>`<div><dt>${this.escape(labels[key] || key.replaceAll("_"," "))}</dt><dd>${this.metadata(item,depth+1,key)}</dd></div>`).join("")}</dl>`;
    if(typeof value==="string" && ["role","roles"].includes(field))value=roles[value] || value;
    if(typeof value==="string" && field==="type")value=({object:"항목 묶음",string:"텍스트",number:"숫자",integer:"정수",boolean:"예 · 아니요",array:"목록",null:"빈 값"})[value] || value;
    return `<span class="modec-value">${this.escape(typeof value==="boolean"?value?"허용":"허용하지 않음":value)}</span>`;
  }
  serviceBadge(row) {
    const service=row.service,color=!this.available(row.source)||this.faults.has(row.source)||service?.error?"red":service?.connected?"green":"amber";
    const label=color==="red"?"연결 확인":service?.connected?"연결됨":service?.enabled?"연결 확인":service?"중지됨":"대화 기록";
    return `<span class="status ${color}"><span class="status-dot ${color}"></span>${label}</span>`;
  }
  serviceDetails(id) {
    const row=this.channelInfo(id);if(!row)return;
    const provider=this.transport(row.identity.transport);
    this.drawer(`${provider.name} 채널`,`<div class="detail-summary"><span class="detail-symbol">${this.icon(provider.icon)}</span><div><h3>${this.escape(this.channelName(row))}</h3>${this.serviceBadge(row)}</div></div><dl class="modec-metadata"><div><dt>실행 기기</dt><dd>${this.escape(this.sourceName(row.source))}</dd></div><div><dt>받은 요청</dt><dd>${row.requests.toLocaleString("ko-KR")}개</dd></div><div><dt>전달 완료</dt><dd>${row.delivered.toLocaleString("ko-KR")}개</dd></div></dl><div class="drawer-actions">${this.button("channel",this.icon("messages-square")+"대화 보기",id)}</div>`);
  }
  async device(source) {
    const paint=()=>this.drawer(`${this.sourceName(source)} · 채널`,`<p class="detail-description" data-modec-device="${this.escape(source)}">이 기기에서 수신하고 응답하는 채널입니다.</p><div class="modec-contact-list">${this.channels.filter(row=>row.source===source).map(row=>`<button class="modec-rule" data-action="modec-service" data-id="${this.escape(row.id)}"><span class="modec-avatar">${this.icon(this.transport(row.identity.transport).icon)}</span><span><strong>${this.escape(this.channelName(row))}</strong><small>${this.escape(this.transport(row.identity.transport).name)}</small></span>${this.serviceBadge(row)}</button>`).join("")}</div>`);
    paint();const turn=this.drawerTurn;
    if(this.available(source)){await this.serviceStatus(source);if(turn===this.drawerTurn&&!document.querySelector('#detail-panel').hidden&&document.querySelector('#detail-body [data-modec-device]')?.dataset.modecDevice===source)paint();}
  }
  // 교시: "콘솔에서는 사용자가 직접 설정을 손봐야 할 불친절한 일이 없어야 한다."
  // 교시: "권한 제어나 접근 제한 기능이 존재하면 안 된다니까?"
  responseView() {
    const config=this.settings.config;
    if(!this.loaded)return `<div class="page-heading"><h1>응답체계</h1></div>`;
    const cards=stages.map((stage,index)=>{
      const value=config?.routing[stage.id];
      return `<article class="modec-stage"><div class="modec-stage-top"><span class="modec-stage-number">${index+1}</span><span class="modec-stage-icon">${this.icon(stage.icon)}</span><span class="modec-budget">${stage.budget}</span></div><h2>${stage.name}</h2><p>${stage.description}</p><div class="modec-stage-model">${value?`<strong>${this.escape(value.model)}</strong><span>${(value.deadline_ms/1000).toLocaleString("ko-KR")}초 · 규칙 ${value.patterns.length}개</span>`:this.icon("circle")}</div></article>`;
    }).join("");
    return `<div class="page-heading"><div><h1>응답체계</h1><p>${this.escape(this.sourceName(this.scope))} · 판단, 응답, 실행</p></div></div><div class="modec-stages">${cards}</div>${config?`<section class="panel"><div class="panel-head"><h2>응답 규칙</h2></div><div class="modec-rules">${stages.flatMap(stage=>config.routing[stage.id].patterns.map((pattern,index)=>`<button class="modec-rule" data-action="modec-pattern" data-id="${this.escape(pattern.id)}"><span class="modec-rule-icon">${this.icon(stage.icon)}</span><span><strong>${this.escape(pattern.description || pattern.id)}</strong><small>${stage.name} · 사례 ${pattern.checks.length}개</small></span>${this.icon("chevron-right")}</button>`)).join("") || '<p class="modec-empty-note">등록된 응답 규칙이 없습니다.</p>'}</div></section>`:""}`;
  }
  channelsView() {
    const retained=this.channel?this.pages.get(this.key("",null))?.messages.filter(row=>row.channel===this.channel):undefined;
    const page=this.pages.get(this.key(this.channel,null)) || (retained?.length?{messages:retained}:undefined),current=this.channelInfo(this.channel);

    const rows=this.channels;
    const totals=rows.reduce((sum,row)=>({requests:sum.requests+row.requests,delivered:sum.delivered+row.delivered,attention:sum.attention+row.attention}),{requests:0,delivered:0,attention:0});
    const filter=(id,label,icon,count,row)=>`<button class="modec-channel-filter ${id===this.channel?"active":""}" data-action="modec-channel" data-id="${this.escape(id)}" data-modec-channel="${this.escape(id)}">${this.icon(icon)}<span class="modec-channel-name"><strong>${this.escape(label)}</strong>${row?`<small>${this.escape(this.channelName(row))} · ${this.escape(this.sourceName(row.source))}</small>`:""}</span><span class="modec-channel-count">${row?this.serviceBadge(row):""}<small>${count}</small></span></button>`;
    return `<div class="page-heading"><div><h1>채널</h1><p>전화, 문자, 메신저와 이메일의 요청 및 전달 결과를 확인합니다.</p></div></div><div class="modec-summary">${[["받은 요청",totals.requests,"messages-square",""],["전달 완료",totals.delivered,"check","green"],["미전달",totals.attention,"bell",totals.attention?"red":"green"]].map(([label,count,icon,color])=>`<div><span class="modec-summary-icon ${color}">${this.icon(icon)}</span><span><small>${label}</small><strong>${count.toLocaleString("ko-KR")}</strong></span></div>`).join("")}</div>${this.faults.size?`<div class="modec-source-alerts">${[...this.faults.keys()].map(source=>`<span class="status"><span class="status-dot red"></span>${this.escape(this.sourceName(source))}</span>`).join("")}</div>`:""}<section class="panel modec-inbox"><div class="modec-channel-list" aria-label="채널">${filter("talk","응답 시험","message-circle","")}${filter("","전체 채널","messages-square",totals.requests)}${rows.map(row=>{const provider=this.transport(row.identity.transport);return filter(row.id,provider.name,provider.icon,row.requests,row);}).join("")}</div><div class="modec-conversations">${this.channel==="talk"?this.talkView(page):`<div class="panel-head"><div><h2>${current?this.escape(this.transport(current.identity.transport).name):"전체 대화"}</h2>${current?`<p>${this.escape(this.sourceName(current.source))} · ${this.escape(this.channelName(current))}</p>`:""}</div>${current?this.button("service",this.serviceBadge(current)+this.icon("settings-2"),current.id):'<span class="muted">수신 시각순</span>'}</div>${page?this.messages(page.messages)+(page.next?`<div class="panel-foot">${this.button("older","이전 대화",page.next)}</div>`:""):""}`}</div></section>`;
  }
  // 교시: "나는 호통치면서 점호에 대해 교시할 것이다. 그러면 스스로 응답규칙을 추가하고 기존 응답체계와의 통합이 잘 되었는지 검증하여 자기개선할 수 있어야 한다."
  talkView(page) {
    // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
    const recorded=page?.messages || [],seen=new Set(recorded.map(row=>row.messageId));
    const rows=[...recorded.map(row=>({id:row.remoteId,text:row.text,response:row.response ?? row.outcome?.text,fault:row.outcome?.reason,at:row.receivedAt})),...this.trials.filter(row=>!seen.has(row.message))].sort((a,b)=>a.at.localeCompare(b.at));
    return `<div class="panel-head"><h2>응답 시험</h2></div><div class="modec-talk" data-modec-list="talk" role="log" aria-label="응답 시험 대화">${rows.map(row=>`<section class="modec-bubble received"><p>${this.escape(row.text)}</p></section>${row.response?`<section class="modec-bubble sent"><p>${this.escape(row.response)}</p></section>`:""}${row.fault?`<section class="modec-bubble attention"><p>${this.escape(row.fault)}</p></section>`:""}`).join("")}</div><form class="modec-composer" data-modec-talk><textarea name="message" aria-label="명령 또는 교시" placeholder="명령 또는 교시" rows="2" required></textarea><button class="button primary" type="submit" aria-label="보내기">${this.icon("arrow-right")}</button></form>`;
  }
  send(text) {
    const row={message:crypto.randomUUID(),text,at:new Date().toISOString()},source=this.local();
    this.trials.push(row);this.followTalk=true;this.render();
    this.talkQueue=this.talkQueue.then(async()=>{
      try {
        const result=await this.call(source,"talk",{text,message:row.message});row.id=result.id;
        row.response=result.outcome.text;row.fault=result.outcome.reason;
        if(this.visible()&&this.channel==="talk") {
          this.render();await new Promise(resolve=>requestAnimationFrame(resolve));
          await this.call(source,"read",{message:result.id});
        }
        await Promise.all([this.activity("talk",null,true),this.load(source)]);
        if(this.visible())this.render();
      }catch(error){row.fault=error.message;console.error("modec talk",error);if(this.visible())this.render();}
    });
  }
  messages(messages) {
    if(!messages.length)return `<div class="modec-empty"><span>${this.icon("messages-square")}</span><h2>받은 대화가 없습니다</h2><p>채널에서 수신한 요청과 전달 결과가 여기에 모입니다.</p></div>`;
    return `<div class="modec-message-list" data-modec-list="${this.escape(this.channel)}" tabindex="0" aria-label="대화 목록">${messages.map(row=>{
      const channel=this.channelInfo(row.channel),provider=this.transport(channel?.identity.transport || "");
      const color=row.deliveredAt?"green":row.retrying?"amber":row.outcome?.status==="unable"?"red":"amber";
      const label=row.deliveredAt?"전달 완료":row.retrying?"재처리":row.outcome?.status==="unable"?"미전달":row.outcome?.status==="silent"?"응답 생략":"미전달";
      return `<button class="modec-message" data-action="modec-message" data-id="${this.escape(row.id)}"><span class="modec-avatar">${this.icon(provider.icon)}</span><span class="modec-message-body"><span class="modec-message-heading"><strong>${this.escape(this.senderName(row))}</strong><time>${this.time(row.receivedAt)}</time></span><span class="modec-message-text">${this.escape(row.text || (row.files?.length?row.files.map(file=>file.name).join(" · "):""))}</span><span class="modec-message-foot"><span>${this.escape(provider.name)}</span>${row.files?.length?`<span>첨부파일 ${row.files.length}개</span>`:""}<span class="status ${color}"><span class="status-dot ${color}"></span>${label}</span></span></span>${this.icon("chevron-right")}</button>`;
    }).join("")}</div>`;
  }
  message(id) {for(const page of this.pages.values()){const row=page.messages.find(row=>row.id===id);if(row)return row;}}
  recoveryHistory(row) {
    if(!row.retries?.length)return "";
    return `<section class="modec-detail-section"><h3>재처리 이력</h3><ol class="modec-recovery-list">${[...row.retries].reverse().map(retry=>`<li><div>${this.icon("refresh-cw")}<time>${this.time(retry.at)}</time></div><p>${this.escape(retry.reason)}</p></li>`).join("")}</ol></section>`;
  }
  pattern(id) {for(const stage of stages){const value=this.settings.config?.routing[stage.id].patterns.find(value=>value.id===id);if(value)return {stage:stage.id,value};}}
  async action(name,id) {
    name=name.replace(/^modec-/,"");++this.drawerTurn;
    if(name==="channel"){this.expanded=false;return this.navigate("channels",id);}
    if(name==="service")return this.serviceDetails(id);
    if(name==="device")return this.device(id);
    if(name==="file") {const [message,index]=id.split("/"),row=this.message(message);if(row)return this.inspectAttachment(row,Number(index));return;}
    if(name==="save-file") {const [message,index]=id.split("/"),row=this.message(message);if(row)return this.saveAttachment(row,Number(index));return;}
    if(name==="older") {
      const channel=this.channel,page=await this.activity(channel,id);if(channel!==this.channel)return;
      const first=this.pages.get(this.key(channel,null));if(first.next!==id)return;
      this.expanded=true;this.pages.set(this.key(channel,null),{...first,messages:[...new Map([...first.messages,...page.messages].map(row=>[row.id,row])).values()].sort(newestFirst),next:page.next});this.render();return;
    }
    if(name==="message") {
      const row=this.message(id);if(!row)return;
      const transport=this.channelInfo(row.channel)?.identity.transport;
      const outcome=row.outcome;
      return this.drawer(this.senderName(row),`<div class="modec-conversation-meta"><span>${this.escape(this.transport(transport).name)}</span><time>${this.time(row.receivedAt)}</time></div><section class="modec-bubble received"><h3>받은 내용</h3>${row.text?`<p>${this.escape(row.text)}</p>`:""}${this.attachments(row.files,row.id)}</section>${row.response!==null?`<section class="modec-bubble sent"><h3>전달한 답변</h3><p>${this.escape(row.response)}</p><time>${this.time(row.deliveredAt)}</time></section>`:outcome?.status==="unable"?`<section class="modec-bubble attention"><h3>확인할 사항</h3><p>${this.escape(outcome.reason)}</p></section>`:outcome?.status==="silent"?'<p class="detail-description">이 요청은 응답을 보내지 않고 처리했습니다.</p>':outcome?.text?`<section class="modec-bubble"><h3>작성된 답변</h3><p>${this.escape(outcome.text)}</p></section>`:""}${outcome?.evidence?.length?`<section class="modec-detail-section"><h3>판단 근거</h3><ul class="modec-evidence">${outcome.evidence.map(text=>`<li>${this.escape(text)}</li>`).join("")}</ul></section>`:""}${this.recoveryHistory(row)}`);
    }
    if(name==="pattern") {
      const found=this.pattern(id);if(!found)return;const {stage,value:pattern}=found;
      return this.drawer(pattern.description || pattern.id,`<p class="detail-description">${stages.find(value=>value.id===stage).name} 단계에서 적용하는 규칙입니다.</p><section class="modec-detail-section"><h3>${pattern.target.protocol==="context"?"처리 지침":"실행 도구"}</h3><p class="modec-value">${this.escape(pattern.target.instruction || pattern.target.name)}</p></section><section class="modec-detail-section"><h3>선택 사례</h3>${pattern.examples?.map(example=>`<div class="modec-example"><span class="badge ${example.selected?"":"gray"}">${example.selected?"적용":"제외"}</span><p>${this.escape(example.request)}</p></div>`).join("") || '<p>등록된 선택 사례가 없습니다.</p>'}</section><section class="modec-detail-section"><h3>검증 사례</h3>${pattern.checks.map((check,index)=>`<details class="modec-check"><summary><span>사례 ${index+1}</span><span class="badge ${check.selected?"":"gray"}">${check.selected?"적용":"제외"}</span></summary>${this.metadata(check.context)}<h4>답변 형식</h4>${this.metadata(check.output_schema)}</details>`).join("") || '<p>등록된 검증 사례가 없습니다.</p>'}</section>`);
    }

  }
}
