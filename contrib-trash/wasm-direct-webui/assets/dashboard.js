// Layout edits stay in this window until the user saves them.
// 교시: "영어 사용을 원칙으로 한다."
export const widgets = {
  cpu:{name:"Compute",icon:"cpu",description:"Total processor usage",w:3,h:3},
  memory:{name:"Memory",icon:"memory-stick",description:"Memory in use and total capacity",w:3,h:3},
  storage:{name:"Storage",icon:"hard-drive",description:"Usage and remaining space",w:3,h:3},
  traffic:{name:"Traffic",icon:"network",description:"Network receive and send usage",w:3,h:3},
  resources:{name:"Resource summary",icon:"server",description:"Nodes, filesystems, networks and remote desktops",w:12,h:2},
  topology:{name:"Connection map",icon:"network",description:"Graph of devices and resources",w:6,h:7},
  attention:{name:"Attention",icon:"bell",description:"Connections and free space to check",w:3,h:7},
  volumes:{name:"Free storage",icon:"hard-drive",description:"Available capacity per filesystem",w:4,h:7},
  desktops:{name:"Remote desktop",icon:"monitor",description:"Device state and remote screens",w:5,h:7},
  // 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다." "오직 로컬 컨트롤러 제어만 가능하다."
  security:{name:"Account",icon:"user",description:"Identity source and connected devices",w:3,h:7},
};
const copy=value=>structuredClone(value);
const clamp=(value,min,max)=>Math.max(min,Math.min(max,Math.round(value)));
const overlaps=(a,b)=>a.x<b.x+b.w&&b.x<a.x+a.w&&a.y<b.y+b.h&&b.y<a.y+a.h;
export function firstSpace(placed,w,h,start=0) {
  for(let y=start;y+h<=48;y++)for(let x=0;x+w<=12;x++) {
    const candidate={x,y,w,h};if(!placed.some(item=>overlaps(candidate,item)))return candidate;
  }
  throw Error("The dashboard is full. Make widgets smaller or add this one to another dashboard.");
}
export function place(items,id,patch) {
  const result=copy(items),moved=result.find(item=>item.id===id);
  if(!moved)throw Error("Widget missing.");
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
  // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
  load() {
    this.loading ??= this.request("/api/dashboards").then(value=>this.seed(value)).finally(()=>this.loading=undefined);
    return this.loading;
  }
  page(id) {return this.draft?.id===id?this.draft:this.state.pages.find(page=>page.id===id);}
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  button(action,label,id="",variant="") {return `<button class="button ${variant}" data-action="dashboard-${action}" data-id="${this.escape(id)}"${this.saving&&!["open","library"].includes(action)?" disabled":""}>${label}</button>`;}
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
    element.setAttribute("aria-label","Drop dashboards here to add them to the menu or reorder them");
  }
  library() {
    if(!this.loaded)return this.failed();
    const card=(page,template=false)=>`<article class="dashboard-card" ${template?"":`draggable="true" data-dashboard-card="${this.escape(page.id)}"`}><button class="dashboard-card-open" data-action="dashboard-${template?"create":"open"}" data-id="${this.escape(page.id)}">${this.preview(page)}<span class="dashboard-card-title">${this.escape(page.name)}${!template&&this.state.default===page.id?'<small>Default</small>':""}</span><span class="muted">${page.widgets.length} widgets</span></button><div class="dashboard-card-actions">${template?this.button("create","Use",page.id,"small"):this.button("pin",this.state.menu.includes(page.id)?"Hide from menu":"Add to menu",page.id,"small")}${template?"":this.button("settings",this.icon("settings-2")+"Settings",page.id,"small")}</div></article>`;
    return `<div class="page-heading"><div><h1>Dashboards</h1><p>Arrange the information you need and drag it to the left menu.</p></div>${this.button("create",this.icon("plus")+"New dashboard","balanced","primary")}</div><section class="dashboard-library"><h2>My dashboards</h2><div class="dashboard-gallery">${this.state.pages.map(page=>card(page)).join("") || `<div class="dashboard-empty">${this.icon("layout-dashboard")}<p>Create a dashboard to gather the information you need.</p>${this.button("create","Create dashboard","balanced","primary")}</div>`}</div><h2>Templates</h2><div class="dashboard-gallery templates">${this.templates.map(page=>card(page,true)).join("")}</div></section>`;
  }
  failed() {return `<section class="panel"><div class="panel-body dashboard-empty">${this.icon("layout-dashboard")}<span class="status-dot amber" aria-label="Connection state"></span></div></section>`;}
  toolbar(id) {
    return this.draft?.id===id?`<span class="dashboard-edit-label">Edit layout</span>${this.button("add",this.icon("plus")+"Add widget",id)}${this.button("copy","Save as",id)}${this.button("cancel","Cancel",id)}${this.button("save","Save",id,"primary")}`:`${this.button("library","Dashboards")}${this.button("settings",this.icon("settings-2")+"Settings",id)}${this.button("edit",this.icon("pencil")+"Edit layout",id)}`;
  }
  layout(page,renderWidget) {
    const editing=this.draft?.id===page.id;
    return `<div class="dashboard-layout${editing?" editing":""}" data-dashboard-layout="${this.escape(page.id)}">${page.widgets.map(item=>`<section class="dashboard-widget widget-${item.kind}" data-widget="${this.escape(item.id)}">${editing?`<div class="widget-edit-bar"><button type="button" class="widget-move" data-widget-move aria-label="Move ${this.escape(item.title || widgets[item.kind].name)}. Use the arrow keys to set the position."><span aria-hidden="true">⠿</span><span>${this.escape(item.title || widgets[item.kind].name)}</span></button><button type="button" class="widget-tool" data-action="dashboard-widget" data-id="${this.escape(item.id)}" aria-label="Widget settings">${this.icon("settings-2")}</button><button type="button" class="widget-tool" data-action="dashboard-remove-widget" data-id="${this.escape(item.id)}" aria-label="Remove widget">${this.icon("x")}</button></div>`:""}<div class="dashboard-widget-content">${renderWidget(item)}</div>${editing?'<button class="widget-resize" data-widget-resize aria-label="Resize widget. Use the arrow keys to set the size."></button>':""}</section>`).join("")}${!page.widgets.length?`<div class="dashboard-empty">${this.icon("layout-dashboard")}<h2>Add the information you need</h2>${this.button(editing?"add":"edit",editing?"Add widget":"Edit layout",page.id,"primary")}</div>`:""}</div>`;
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
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    name=name.replace(/^dashboard-/,"");
    if(name==="open")return this.navigate("dashboards",id);
    if(name==="library")return this.navigate("dashboards","");
    if(this.saving)return;
    const route=location.href,panel=document.querySelector("#detail-body")?.firstElementChild;
    const current=()=>panel?.isConnected&&!document.querySelector("#detail-panel").hidden;
    const page=this.page(id);
    if(name==="edit") {
      if(!page)return;if(this.draft?.id===id){this.render();return;}
      if(this.dirty)return this.drawer("Dashboard being edited",`<p class="detail-description">Save the layout of ${this.escape(this.draft.name)} first, or cancel editing.</p><div class="drawer-actions">${this.button("open","Back to editing",this.draft.id)}${this.button("save","Save",this.draft.id,"primary")}${this.button("cancel","Cancel editing",this.draft.id)}</div>`);
      this.draft=copy(page);this.dirty=false;this.render();return;
    }
    if(name==="cancel"){this.draft=null;this.dirty=false;this.closeDrawer();this.render();return;}
    if(name==="save") {
      await this.commit({operation:"layout",id:this.draft.id,widgets:copy(this.draft.widgets)});this.draft=null;this.dirty=false;if(current())this.closeDrawer();this.render();this.notice("Dashboard saved.");return;
    }
    if(name==="add") {return this.drawer("Add widget",`<p class="detail-description">Choose the information to show on the dashboard.</p><div class="widget-catalog">${Object.entries(widgets).map(([kind,item])=>`<button class="widget-choice" data-action="dashboard-add-widget" data-id="${kind}"><span>${this.icon(item.icon)}</span><span><strong>${item.name}</strong><small>${item.description}</small></span>${this.icon("plus")}</button>`).join("")}</div>`);}
    if(name==="add-widget") {
      if(!this.draft||!widgets[id])return;if(this.draft.widgets.length>=32)throw Error("A dashboard holds up to 32 widgets.");
      const item=widgets[id];this.draft.widgets.push({id:crypto.randomUUID(),kind:id,title:"",...firstSpace(this.draft.widgets,item.w,item.h)});this.dirty=true;this.closeDrawer();this.render();return;
    }
    if(name==="remove-widget"){this.draft.widgets=this.draft.widgets.filter(item=>item.id!==id);this.dirty=true;this.render();return;}
    if(name==="widget") {
      const item=this.draft?.widgets.find(item=>item.id===id);if(!item)return;
      return this.drawer("Widget settings",`<p class="detail-description">${widgets[item.kind].description}</p><form id="dashboard-widget-form" data-id="${this.escape(id)}"><label>Title<input name="title" maxlength="80" value="${this.escape(item.title)}" placeholder="${widgets[item.kind].name}"></label><label>Width<input type="range" name="w" min="2" max="12" value="${item.w}"><span class="range-labels"><span>Narrow</span><span>Wide</span></span></label><label>Height<input type="range" name="h" min="2" max="24" value="${item.h}"><span class="range-labels"><span>Short</span><span>Tall</span></span></label><div class="drawer-form-actions"><button class="button primary" type="submit">Apply</button></div></form>`);
    }
    if(name==="create"||name==="copy") {
      const template=name==="copy"?copy(page):copy(this.templates.find(item=>item.id===id)||this.templates[0]);
      if(!template)return;this.creating=template;this.creationId=crypto.randomUUID();this.copying=name==="copy";this.copiedDraft=this.copying&&this.draft?.id===template.id;
      return this.drawer(name==="copy"?"Save as":"Create dashboard",`${this.preview(template)}<form id="dashboard-create-form"><label>Name<input name="name" required maxlength="80" value="${this.escape(template.name+(name==="copy"?" copy":""))}"></label><label class="checkbox-field"><input name="pin" type="checkbox" checked><span>Add to left menu</span></label><div class="drawer-form-actions"><button class="button primary" type="submit">Create</button></div></form>`);
    }
    if(name==="settings") {
      if(!page)return;const index=this.state.menu.indexOf(id);
      return this.drawer("Dashboard settings",`${this.preview(page)}<form id="dashboard-page-form" data-id="${this.escape(id)}"><label>Name<input name="name" required maxlength="80" value="${this.escape(page.name)}"></label><button class="button primary" type="submit">Save name</button></form><div class="drawer-actions">${this.button("pin",index>=0?"Hide from menu":"Add to menu",id)}${this.button("default",this.state.default===id?"Default dashboard":"Set as default dashboard",id)}${this.button("copy","Duplicate",id)}${this.button("delete","Delete",id,"danger")}</div>${index>=0?`<section class="detail-section"><h3>Menu order</h3><div class="actions">${this.button("menu-up","Up",id)}${this.button("menu-down","Down",id)}</div></section>`:""}`);
    }
    if(name==="delete")return this.drawer("Delete dashboard",`<p class="detail-description">This deletes the layout of ${this.escape(page.name)}.</p><div class="drawer-actions">${this.button("delete-confirm","Delete",id,"danger")}</div>`);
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
    if(current())this.closeDrawer();
    if(name==="delete-confirm") {if(this.draft?.id===id){this.draft=null;this.dirty=false;}if(location.href===route)await this.navigate("dashboards","");else this.render();}
    else this.render();
    this.notice("Dashboard settings saved.");
  }
  async submit(event) {
    const form=event.target;if(!["dashboard-create-form","dashboard-widget-form","dashboard-page-form"].includes(form.id))return;
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    const current=()=>form.isConnected&&!document.querySelector("#detail-panel").hidden;
    event.preventDefault();if(this.saving)return;const data=new FormData(form),button=form.querySelector('[type="submit"]');button.disabled=true;
    try {
      if(form.id==="dashboard-widget-form") {
        const item=this.draft.widgets.find(item=>item.id===form.dataset.id);
        this.change(item.id,{w:Number(data.get("w")),h:Number(data.get("h")),title:data.get("title").trim()});this.closeDrawer();this.render();return;
      }
      const name=data.get("name").trim();if(!name)throw Error("Enter a dashboard name.");
      if(form.id==="dashboard-create-form") {
        const page={...copy(this.creating),id:this.creationId,name};
        if(this.state.pages.length>=32)throw Error("Create up to 32 dashboards.");
        await this.commit({operation:"create",page,pin:data.has("pin")});if(this.copiedDraft){this.draft=null;this.dirty=false;}
        if(current()){this.closeDrawer();await this.navigate("dashboards",page.id);}else this.render();this.notice("Dashboard created.");
      }else {
        await this.commit({operation:"rename",id:form.dataset.id,name});if(this.draft?.id===form.dataset.id)this.draft.name=name;
        if(current())this.closeDrawer();this.render();this.notice("Dashboard name saved.");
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
    try {await this.commit({operation:"position",id,before:next.menu[next.menu.indexOf(id)+1] || null});this.render();this.notice("Dashboard menu saved.");}catch(error){this.notice(error.message,true);}
  }
}
