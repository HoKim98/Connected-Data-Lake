// Layout edits stay in this window until the user saves them.
export const widgets = {
  cpu:{name:"컴퓨팅",icon:"cpu",description:"전체 프로세서 사용량",w:3,h:3},
  memory:{name:"메모리",icon:"memory-stick",description:"사용 중인 메모리와 전체 용량",w:3,h:3},
  storage:{name:"스토리지",icon:"hard-drive",description:"사용량과 남은 저장 공간",w:3,h:3},
  traffic:{name:"트래픽",icon:"network",description:"네트워크 수신·송신 사용량",w:3,h:3},
  resources:{name:"리소스 요약",icon:"server",description:"노드·파일시스템·네트워크·실습 현황",w:12,h:2},
  topology:{name:"연결 지도",icon:"network",description:"기기와 리소스의 연결 그래프",w:6,h:7},
  attention:{name:"확인할 사항",icon:"bell",description:"연결과 여유 공간을 확인할 항목",w:3,h:7},
  volumes:{name:"스토리지 여유 공간",icon:"hard-drive",description:"파일시스템별 가용 용량",w:4,h:7},
  desktops:{name:"원격 실습",icon:"monitor",description:"기기 상태와 원격 화면 연결",w:5,h:7},
  security:{name:"접근 상태",icon:"shield-check",description:"계정에 연결된 기기의 접근 상태",w:3,h:7},
};
const copy=value=>structuredClone(value);
const clamp=(value,min,max)=>Math.max(min,Math.min(max,Math.round(value)));
const overlaps=(a,b)=>a.x<b.x+b.w&&b.x<a.x+a.w&&a.y<b.y+b.h&&b.y<a.y+a.h;
export function firstSpace(placed,w,h,start=0) {
  for(let y=start;y+h<=48;y++)for(let x=0;x+w<=12;x++) {
    const candidate={x,y,w,h};if(!placed.some(item=>overlaps(candidate,item)))return candidate;
  }
  throw Error("위젯을 더 배치할 공간이 없습니다. 크기를 줄이거나 다른 대시보드에 추가해 주세요.");
}
export function place(items,id,patch) {
  const result=copy(items),moved=result.find(item=>item.id===id);
  if(!moved)throw Error("위젯을 찾을 수 없습니다.");
  Object.assign(moved,patch);moved.w=clamp(moved.w,2,12);moved.h=clamp(moved.h,2,24);
  moved.x=clamp(moved.x,0,12-moved.w);moved.y=clamp(moved.y,0,48-moved.h);
  const placed=[moved];
  for(const item of result.filter(item=>item!==moved).sort((a,b)=>a.y-b.y||a.x-b.x)) {
    if(placed.some(other=>overlaps(item,other))) {
      try {Object.assign(item,firstSpace(placed,item.w,item.h,item.y));}
      catch {Object.assign(item,firstSpace(placed,item.w,item.h));}
    }
    placed.push(item);
  }
  return result;
}

export class DashboardStudio {
  constructor(options) {
    Object.assign(this,options);this.state={revision:0,default:"",menu:[],pages:[]};this.templates=[];this.loaded=false;
    document.addEventListener("submit",event=>this.submit(event));
    document.addEventListener("dragstart",event=>this.menuDrag(event));
    document.addEventListener("dragover",event=>this.menuOver(event));
    document.addEventListener("drop",event=>this.menuDrop(event));
    document.addEventListener("dragend",()=>this.clearMenuDrop());
    window.addEventListener("beforeunload",event=>{if(this.dirty){event.preventDefault();event.returnValue="";}});
  }
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  seed(value) {if(value && (!this.loaded || value.state.revision>=this.state.revision)){this.state=value.state;this.templates=value.templates;this.loaded=true;}}
  async load() {this.seed(await this.request("/api/dashboards"));}
  page(id) {return this.draft?.id===id?this.draft:this.state.pages.find(page=>page.id===id);}
  button(action,label,id="",variant="") {return `<button class="button ${variant}" data-action="dashboard-${action}" data-id="${this.escape(id)}"${this.saving?" disabled":""}>${label}</button>`;}
  preview(page) {
    const rows=Math.max(12,...page.widgets.map(item=>item.y+item.h));
    return `<svg class="dashboard-preview" viewBox="0 0 240 ${rows*10}" aria-hidden="true">${page.widgets.map(item=>`<rect x="${item.x*20+2}" y="${item.y*10+2}" width="${item.w*20-4}" height="${item.h*10-4}" rx="3" class="preview-${item.kind}"></rect>`).join("")}</svg>`;
  }
  sidebar(active) {
    const element=document.querySelector("#dashboard-menu");if(!element)return;
    const html=this.state.menu.map(id=>this.state.pages.find(page=>page.id===id)).filter(Boolean).map(page=>`<button class="nav ${page.id===active?"active":""}" draggable="true" data-dashboard-menu="${this.escape(page.id)}" data-action="dashboard-open" data-id="${this.escape(page.id)}">${this.icon("layout-dashboard")}<span>${this.escape(page.name)}</span></button>`).join("");
    if(this.menuElement!==element || this.menuMarkup!==html){element.innerHTML=html;this.menuElement=element;this.menuMarkup=html;}
    element.parentElement.hidden=!this.loaded;
    element.classList.toggle("empty",!this.state.menu.length);
    element.setAttribute("aria-label","대시보드를 끌어 놓아 메뉴에 추가하거나 순서를 변경합니다");
  }
  library() {
    if(!this.loaded)return this.failed();
    const card=(page,template=false)=>`<article class="dashboard-card" ${template?"":`draggable="true" data-dashboard-card="${this.escape(page.id)}"`}><button class="dashboard-card-open" data-action="dashboard-${template?"create":"open"}" data-id="${this.escape(page.id)}">${this.preview(page)}<span class="dashboard-card-title">${this.escape(page.name)}${!template&&this.state.default===page.id?'<small>기본</small>':""}</span><span class="muted">${page.widgets.length}개 위젯</span></button><div class="dashboard-card-actions">${template?this.button("create","사용하기",page.id,"small"):this.button("pin",this.state.menu.includes(page.id)?"메뉴에서 숨기기":"메뉴에 추가",page.id,"small")}${template?"":this.button("settings",this.icon("settings-2")+"설정",page.id,"small")}</div></article>`;
    return `<div class="page-heading"><div><h1>대시보드</h1><p>필요한 정보를 배치하고 왼쪽 메뉴에 끌어 놓으세요.</p></div>${this.button("create",this.icon("plus")+"새 대시보드","balanced","primary")}</div><section class="dashboard-library"><h2>내 대시보드</h2><div class="dashboard-gallery">${this.state.pages.map(page=>card(page)).join("") || `<div class="dashboard-empty">${this.icon("layout-dashboard")}<p>대시보드를 만들어 필요한 정보를 모아 보세요.</p>${this.button("create","대시보드 만들기","balanced","primary")}</div>`}</div><h2>템플릿</h2><div class="dashboard-gallery templates">${this.templates.map(page=>card(page,true)).join("")}</div></section>`;
  }
  failed() {return `<section class="panel"><div class="panel-body dashboard-empty">${this.icon("layout-dashboard")}<span class="status-dot amber" aria-label="연결 상태"></span></div></section>`;}
  toolbar(id) {
    return this.draft?.id===id?`<span class="dashboard-edit-label">배치 편집</span>${this.button("add",this.icon("plus")+"위젯 추가",id)}${this.button("copy","다른 이름으로 저장",id)}${this.button("cancel","취소",id)}${this.button("save","저장",id,"primary")}`:`${this.button("library","대시보드")}${this.button("settings",this.icon("settings-2")+"설정",id)}${this.button("edit",this.icon("pencil")+"배치 편집",id)}`;
  }
  layout(page,renderWidget) {
    const editing=this.draft?.id===page.id;
    return `<div class="dashboard-layout${editing?" editing":""}" data-dashboard-layout="${this.escape(page.id)}">${page.widgets.map(item=>`<section class="dashboard-widget widget-${item.kind}" data-widget="${this.escape(item.id)}">${editing?`<div class="widget-edit-bar"><button type="button" class="widget-move" data-widget-move aria-label="${this.escape(item.title || widgets[item.kind].name)} 이동. 방향키로 위치를 조절합니다."><span aria-hidden="true">⠿</span><span>${this.escape(item.title || widgets[item.kind].name)}</span></button><button type="button" class="widget-tool" data-action="dashboard-widget" data-id="${this.escape(item.id)}" aria-label="위젯 설정">${this.icon("settings-2")}</button><button type="button" class="widget-tool" data-action="dashboard-remove-widget" data-id="${this.escape(item.id)}" aria-label="위젯 삭제">${this.icon("x")}</button></div>`:""}<div class="dashboard-widget-content">${renderWidget(item)}</div>${editing?'<button class="widget-resize" data-widget-resize aria-label="위젯 크기 조절. 방향키로 크기를 조절합니다."></button>':""}</section>`).join("")}${!page.widgets.length?`<div class="dashboard-empty">${this.icon("layout-dashboard")}<h2>필요한 정보를 추가하세요</h2>${this.button(editing?"add":"edit",editing?"위젯 추가":"배치 편집",page.id,"primary")}</div>`:""}</div>`;
  }
  applyLayout(root,page) {
    const grid=root.querySelector("[data-dashboard-layout]");if(!grid)return;
    const rows=Math.max(12,...page.widgets.map(item=>item.y+item.h));
    grid.style.setProperty("--dashboard-rows",rows);grid.style.setProperty("--dashboard-scale",rows/12);
    root.classList.toggle("dashboard-overflow",rows>12);
    for(const element of grid.querySelectorAll("[data-widget]")) {
      const item=page.widgets.find(item=>item.id===element.dataset.widget);if(!item)continue;
      element.style.gridColumn=`${item.x+1} / span ${item.w}`;element.style.gridRow=`${item.y+1} / span ${item.h}`;
      element.dataset.width=item.w;element.dataset.height=item.h;
    }
  }
  attach(root,id) {
    this.mount?.abort();this.mount=new AbortController();const page=this.page(id);if(!page)return;
    this.applyLayout(root,page);if(this.draft?.id!==id)return;
    root.addEventListener("pointerdown",event=>this.pointer(event,root),{signal:this.mount.signal});
    root.addEventListener("keydown",event=>{
      if(this.saving||this.dragging)return;
      const move=event.target.closest("[data-widget-move]"),resize=event.target.closest("[data-widget-resize]");
      if(!(move||resize)||!event.key.startsWith("Arrow"))return;
      event.preventDefault();const id=event.target.closest("[data-widget]").dataset.widget;
      const item=this.draft.widgets.find(item=>item.id===id),dx=event.key==="ArrowRight"?1:event.key==="ArrowLeft"?-1:0,dy=event.key==="ArrowDown"?1:event.key==="ArrowUp"?-1:0;
      try {this.change(id,resize?{w:item.w+dx,h:item.h+dy}:{x:item.x+dx,y:item.y+dy});this.render();}
      catch(error){this.notice(error.message,true);}
      root.querySelector(`[data-widget="${CSS.escape(id)}"] [data-widget-${resize?"resize":"move"}]`)?.focus();
    },{signal:this.mount.signal});
  }
  change(id,patch) {this.draft.widgets=place(this.draft.widgets,id,patch);this.dirty=true;}
  pointer(event,root) {
    const handle=event.target.closest("[data-widget-move],[data-widget-resize]");
    // 교시: "맥OS 나 plank 패널을 쓰는 환경에서 콘솔 접속 시, 대시보드가 깨져보인다."
    if(!handle||this.saving||event.button!==0||matchMedia("(max-width:760px)").matches)return;
    event.preventDefault();const item=this.draft.widgets.find(item=>item.id===handle.closest("[data-widget]").dataset.widget),original=copy(this.draft.widgets),grid=root.querySelector("[data-dashboard-layout]");
    const box=grid.getBoundingClientRect(),gap=parseFloat(getComputedStyle(grid).gap),rows=Math.max(12,...original.map(item=>item.y+item.h)),sx=(box.width+gap)/12,sy=(box.height+gap)/rows,x=event.clientX,y=event.clientY,scroll=window.scrollY,resize=handle.hasAttribute("data-widget-resize");
    const events=new AbortController();this.dragging=true;handle.setPointerCapture(event.pointerId);handle.closest("[data-widget]").classList.add("widget-dragging");
    let changed=false,failure;
    handle.addEventListener("pointermove",e=>{
      const dx=Math.round((e.clientX-x)/sx),dy=Math.round((e.clientY-y+window.scrollY-scroll)/sy);
      if(!dx&&!dy&&!changed)return;
      try {this.draft.widgets=place(original,item.id,resize?{w:item.w+dx,h:item.h+dy}:{x:item.x+dx,y:item.y+dy});changed=true;failure=null;this.applyLayout(root,this.draft);}
      catch(error){failure=error;}
      handle.closest("[data-widget]").classList.toggle("widget-blocked",!!failure);
    },{signal:events.signal});
    const finish=e=>{if(e.type!=="pointerup")this.draft.widgets=original;else if(changed)this.dirty=true;this.dragging=false;events.abort();if(handle.hasPointerCapture(event.pointerId))handle.releasePointerCapture(event.pointerId);this.render();if(e.type==="pointerup"&&failure)this.notice(failure.message,true);};
    handle.addEventListener("pointerup",finish,{signal:events.signal});handle.addEventListener("pointercancel",finish,{signal:events.signal});
    handle.addEventListener("lostpointercapture",finish,{signal:events.signal});
    document.addEventListener("keydown",e=>{if(e.key==="Escape"){e.preventDefault();finish(e);}},{signal:events.signal});
  }
  async commit(edit) {
    if(this.saving)return;
    this.saving=true;
    try {this.seed(await this.request("/api/dashboards","PATCH",edit));}
    finally {this.saving=false;}
  }
  async action(name,id) {
    name=name.replace(/^dashboard-/,"");if(this.saving)return;
    if(name==="open")return this.navigate("dashboards",id);
    if(name==="library")return this.navigate("dashboards","");
    const page=this.page(id);
    if(name==="edit") {
      if(!page)return;if(this.draft?.id===id){this.render();return;}
      if(this.dirty)return this.drawer("편집 중인 대시보드",`<p class="detail-description">${this.escape(this.draft.name)}의 배치를 먼저 저장하거나 편집을 취소해 주세요.</p><div class="drawer-actions">${this.button("open","편집 화면으로",this.draft.id)}${this.button("save","저장",this.draft.id,"primary")}${this.button("cancel","편집 취소",this.draft.id)}</div>`);
      this.draft=copy(page);this.dirty=false;this.render();return;
    }
    if(name==="cancel"){this.draft=null;this.dirty=false;this.closeDrawer();this.render();return;}
    if(name==="save") {
      await this.commit({operation:"layout",id:this.draft.id,widgets:copy(this.draft.widgets)});this.draft=null;this.dirty=false;this.closeDrawer();this.render();this.notice("대시보드를 저장했습니다.");return;
    }
    if(name==="add") {return this.drawer("위젯 추가",`<p class="detail-description">대시보드에 표시할 정보를 선택하세요.</p><div class="widget-catalog">${Object.entries(widgets).map(([kind,item])=>`<button class="widget-choice" data-action="dashboard-add-widget" data-id="${kind}"><span>${this.icon(item.icon)}</span><span><strong>${item.name}</strong><small>${item.description}</small></span>${this.icon("plus")}</button>`).join("")}</div>`);}
    if(name==="add-widget") {
      if(!this.draft||!widgets[id])return;if(this.draft.widgets.length>=32)throw Error("한 대시보드에 위젯을 32개까지 추가할 수 있습니다.");
      const item=widgets[id];this.draft.widgets.push({id:crypto.randomUUID(),kind:id,title:"",...firstSpace(this.draft.widgets,item.w,item.h)});this.dirty=true;this.closeDrawer();this.render();return;
    }
    if(name==="remove-widget"){this.draft.widgets=this.draft.widgets.filter(item=>item.id!==id);this.dirty=true;this.render();return;}
    if(name==="widget") {
      const item=this.draft?.widgets.find(item=>item.id===id);if(!item)return;
      return this.drawer("위젯 설정",`<p class="detail-description">${widgets[item.kind].description}</p><form id="dashboard-widget-form" data-id="${this.escape(id)}"><label>제목<input name="title" maxlength="80" value="${this.escape(item.title)}" placeholder="${widgets[item.kind].name}"></label><label>너비<input type="range" name="w" min="2" max="12" value="${item.w}"><span class="range-labels"><span>좁게</span><span>넓게</span></span></label><label>높이<input type="range" name="h" min="2" max="24" value="${item.h}"><span class="range-labels"><span>낮게</span><span>높게</span></span></label><div class="drawer-form-actions"><button class="button primary" type="submit">적용</button></div></form>`);
    }
    if(name==="create"||name==="copy") {
      const template=name==="copy"?copy(page):copy(this.templates.find(item=>item.id===id)||this.templates[0]);
      if(!template)return;this.creating=template;this.creationId=crypto.randomUUID();this.copying=name==="copy";this.copiedDraft=this.copying&&this.draft?.id===template.id;
      return this.drawer(name==="copy"?"다른 이름으로 저장":"대시보드 만들기",`${this.preview(template)}<form id="dashboard-create-form"><label>이름<input name="name" required maxlength="80" value="${this.escape(template.name+(name==="copy"?" 사본":""))}"></label><label class="checkbox-field"><input name="pin" type="checkbox" checked><span>왼쪽 메뉴에 추가</span></label><div class="drawer-form-actions"><button class="button primary" type="submit">만들기</button></div></form>`);
    }
    if(name==="settings") {
      if(!page)return;const index=this.state.menu.indexOf(id);
      return this.drawer("대시보드 설정",`${this.preview(page)}<form id="dashboard-page-form" data-id="${this.escape(id)}"><label>이름<input name="name" required maxlength="80" value="${this.escape(page.name)}"></label><button class="button primary" type="submit">이름 저장</button></form><div class="drawer-actions">${this.button("pin",index>=0?"메뉴에서 숨기기":"메뉴에 추가",id)}${this.button("default",this.state.default===id?"기본 대시보드":"기본 대시보드로 설정",id)}${this.button("copy","복제",id)}${this.button("delete","삭제",id,"danger")}</div>${index>=0?`<section class="detail-section"><h3>메뉴 순서</h3><div class="actions">${this.button("menu-up","위로",id)}${this.button("menu-down","아래로",id)}</div></section>`:""}`);
    }
    if(name==="delete")return this.drawer("대시보드 삭제",`<p class="detail-description">${this.escape(page.name)}의 배치를 삭제합니다.</p><div class="drawer-actions">${this.button("delete-confirm","삭제",id,"danger")}</div>`);
    let edit;
    if(name==="pin")edit={operation:"pin",id,pinned:!this.state.menu.includes(id)};
    else if(name==="default")edit={operation:"default",id};
    else if(name==="menu-up"||name==="menu-down") {
      const menu=[...this.state.menu],from=menu.indexOf(id),to=clamp(from+(name==="menu-up"?-1:1),0,menu.length-1);if(from<0||from===to)return;
      menu.splice(from,1);menu.splice(to,0,id);edit={operation:"position",id,before:menu[to+1] || null};
    }else if(name==="delete-confirm") {
      edit={operation:"remove",id};
    }else return;
    await this.commit(edit);
    if(name==="delete-confirm") {if(this.draft?.id===id){this.draft=null;this.dirty=false;}this.closeDrawer();await this.navigate("dashboards","");}
    else {this.closeDrawer();this.render();}
    this.notice("대시보드 설정을 저장했습니다.");
  }
  async submit(event) {
    const form=event.target;if(!["dashboard-create-form","dashboard-widget-form","dashboard-page-form"].includes(form.id))return;
    event.preventDefault();if(this.saving)return;const data=new FormData(form),button=form.querySelector('[type="submit"]');button.disabled=true;
    try {
      if(form.id==="dashboard-widget-form") {
        const item=this.draft.widgets.find(item=>item.id===form.dataset.id);
        this.change(item.id,{w:Number(data.get("w")),h:Number(data.get("h")),title:data.get("title").trim()});this.closeDrawer();this.render();return;
      }
      const name=data.get("name").trim();if(!name)throw Error("대시보드 이름을 입력해 주세요.");
      if(form.id==="dashboard-create-form") {
        const page={...copy(this.creating),id:this.creationId,name};
        if(this.state.pages.length>=32)throw Error("대시보드는 32개까지 만들 수 있습니다.");
        await this.commit({operation:"create",page,pin:data.has("pin")});if(this.copiedDraft){this.draft=null;this.dirty=false;}
        this.closeDrawer();await this.navigate("dashboards",page.id);this.notice("대시보드를 만들었습니다.");
      }else {
        await this.commit({operation:"rename",id:form.dataset.id,name});if(this.draft?.id===form.dataset.id)this.draft.name=name;
        this.closeDrawer();this.render();this.notice("대시보드 이름을 저장했습니다.");
      }
    }catch(error){this.notice(error.message,true);}finally{button.disabled=false;}
  }
  menuDrag(event) {
    const item=event.target.closest("[data-dashboard-card],[data-dashboard-menu]");if(!item)return;
    const id=item.dataset.dashboardCard||item.dataset.dashboardMenu;this.menuDragging=id;
    event.dataTransfer.setData("application/x-wasm-direct-dashboard",id);event.dataTransfer.effectAllowed="copyMove";
    document.querySelector("#dashboard-menu")?.classList.add("accepting");
  }
  menuOver(event) {
    const target=event.target.closest("#dashboard-menu");if(!target||!this.menuDragging)return;
    event.preventDefault();event.dataTransfer.dropEffect="move";this.clearMenuDrop(false);target.classList.add("drop-target");
    const item=event.target.closest("[data-dashboard-menu]");if(item){const after=event.clientY>item.getBoundingClientRect().top+item.offsetHeight/2;item.classList.add(after?"insert-after":"insert-before");}
  }
  clearMenuDrop(end=true) {
    document.querySelectorAll("#dashboard-menu.drop-target,#dashboard-menu .insert-after,#dashboard-menu .insert-before").forEach(item=>item.classList.remove("drop-target","insert-after","insert-before"));
    if(end){this.menuDragging=null;document.querySelector("#dashboard-menu")?.classList.remove("accepting");}
  }
  async menuDrop(event) {
    if(!event.target.closest("#dashboard-menu")||!this.menuDragging)return;event.preventDefault();
    const id=this.menuDragging,target=event.target.closest("[data-dashboard-menu]"),after=target?.classList.contains("insert-after");this.clearMenuDrop();
    if(target?.dataset.dashboardMenu===id)return;
    if(this.saving||!this.state.pages.some(page=>page.id===id))return;
    const next=copy(this.state);next.menu=next.menu.filter(entry=>entry!==id);
    const at=target?next.menu.indexOf(target.dataset.dashboardMenu):-1;next.menu.splice(at<0?next.menu.length:at+(after?1:0),0,id);
    try {await this.commit({operation:"position",id,before:next.menu[next.menu.indexOf(id)+1] || null});this.render();this.notice("대시보드 메뉴를 저장했습니다.");}catch(error){this.notice(error.message,true);}
  }
}
