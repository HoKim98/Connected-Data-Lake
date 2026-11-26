// 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
export class RoutingTable {
  constructor({request,escape,icon,dialog,notice,render,owner,interfaces}) {
    Object.assign(this,{request,escape,icon,dialog,notice,render,owner,interfaces});
    this.routes=[];
    this.reading=null;
    this.saving=false;
  }

  async load() {
    // 교시: "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
    const owner=this.owner();
    if(this.context!==owner){this.context=owner;this.routes=[];}
    if(this.saving?.owner===owner)return;
    if(this.reading?.owner===owner)return this.reading.promise;
    const query={owner};
    query.promise=this.request("GET").then(value=>{
      if(this.reading!==query || this.owner()!==owner)return false;
      const changed=JSON.stringify(this.routes)!==JSON.stringify(value.routes);
      this.routes=value.routes;
      return changed;
    }).finally(()=>{if(this.reading===query)this.reading=null;});
    this.reading=query;
    return query.promise;
  }

  view() {
    const {escape,icon}=this;
    // 교시: "라우팅 화면 정렬 상태 개판이네?"
    return `<section class="panel"><div class="table-wrap"><table class="routing-table" aria-label="Routes"><thead><tr><th>Destination</th><th>Next hop</th><th>Interface</th><th>Metric</th><th>Actions</th></tr></thead><tbody>${this.routes.map(route=>`<tr data-route-id="${escape(route.id)}"><td>${escape(route.prefix)}</td><td>${escape(route.nextHop)}</td><td>${escape(route.interfaceName)} <span class="muted">${route.interfaceIndex}</span></td><td>${route.metric}</td><td><div class="actions"><button class="button small icon-button" data-action="routing-edit" data-id="${escape(route.id)}" aria-label="Edit metric for ${escape(route.prefix)}">${icon("pencil")}</button><button class="button small icon-button" data-action="routing-delete" data-id="${escape(route.id)}" aria-label="Delete route ${escape(route.prefix)}">${icon("trash-2")}</button></div></td></tr>`).join("")}</tbody></table></div></section>`;
  }

  async change(operation,route,owner) {
    const current=()=>this.context===owner && this.owner()===owner;
    if(!current())throw Error("The route's controller connection changed.");
    await this.reading?.promise;
    if(!current())throw Error("The route's controller connection changed.");
    const saving=this.saving={owner};
    try {
      const value=await this.request("POST",{operation,...route});
      if(current()){this.routes=value.routes;this.render();}
      this.notice(operation==="delete"?"Route deleted.":operation==="add"?"Route added.":"Route metric applied.");
    }finally {if(this.saving===saving)this.saving=false;}
  }

  action(name,id) {
    const {escape}=this,owner=this.context,route=this.routes.find(value=>value.id===id);
    if(name==="routing-delete")return this.change("delete",route,owner);
    if(name==="routing-edit")return this.dialog("Route metric",`${escape(route.prefix)} on ${escape(route.interfaceName)}`,`<label>Metric<input name="metric" type="number" min="0" step="1" value="${route.metric}" required></label>`,data=>this.change("set",{...route,metric:Number(data.get("metric"))},owner));
    // 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다."
    const interfaces=[...new Map([...this.routes,...this.interfaces()].map(value=>[value.interfaceIndex,value])).values()].sort((left,right)=>left.interfaceIndex-right.interfaceIndex);
    this.dialog("Add route","",`<label>Destination prefix<input name="prefix" required spellcheck="false" autocomplete="off"></label><label>Next hop<input name="nextHop" value="0.0.0.0" required spellcheck="false" autocomplete="off"></label><label>Interface<select name="interfaceIndex">${interfaces.map(value=>`<option value="${value.interfaceIndex}">${escape(value.interfaceName)} (${value.interfaceIndex})</option>`).join("")}</select></label><label>Metric<input name="metric" type="number" min="0" step="1" value="0" required></label>`,data=>this.change("add",{prefix:data.get("prefix").trim(),nextHop:data.get("nextHop").trim(),interfaceIndex:Number(data.get("interfaceIndex")),metric:Number(data.get("metric"))},owner));
  }
}
