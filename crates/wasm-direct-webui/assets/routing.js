// 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
export class RoutingTable {
  constructor({request,escape,icon,dialog,notice,render}) {
    Object.assign(this,{request,escape,icon,dialog,notice,render});
    this.routes=[];
    this.reading=null;
    this.saving=false;
  }

  async load() {
    if(this.saving)return;
    this.reading ??= this.request("GET").then(value=>{
      const changed=JSON.stringify(this.routes)!==JSON.stringify(value.routes);
      this.routes=value.routes;
      return changed;
    }).finally(()=>this.reading=null);
    return this.reading;
  }

  view() {
    const {escape,icon}=this;
    return `<section class="panel"><div class="table-wrap"><table class="routing-table" aria-label="Windows routes"><thead><tr><th>Destination</th><th>Next hop</th><th>Interface</th><th>Metric</th><th>Actions</th></tr></thead><tbody>${this.routes.map(route=>`<tr data-route-id="${escape(route.id)}"><td>${escape(route.prefix)}</td><td>${escape(route.nextHop)}</td><td>${escape(route.interfaceName)} <span class="muted">${route.interfaceIndex}</span></td><td>${route.metric}</td><td><div class="actions"><button class="button small icon-button" data-action="routing-edit" data-id="${escape(route.id)}" aria-label="Edit metric for ${escape(route.prefix)}">${icon("pencil")}</button><button class="button small icon-button" data-action="routing-delete" data-id="${escape(route.id)}" aria-label="Delete route ${escape(route.prefix)}">${icon("trash-2")}</button></div></td></tr>`).join("")}</tbody></table></div></section>`;
  }

  async change(operation,route) {
    await this.reading;
    this.saving=true;
    try {
      const value=await this.request("POST",{operation,...route});
      this.routes=value.routes;
      this.render();
      this.notice(operation==="delete"?"Route deleted.":operation==="add"?"Route added.":"Route metric applied.");
    }finally {this.saving=false;}
  }

  action(name,id) {
    const {escape}=this,route=this.routes.find(value=>value.id===id);
    if(name==="routing-delete")return this.change("delete",route);
    if(name==="routing-edit")return this.dialog("Route metric",`${escape(route.prefix)} on ${escape(route.interfaceName)}`,`<label>Metric<input name="metric" type="number" min="0" step="1" value="${route.metric}" required></label>`,data=>this.change("set",{...route,metric:Number(data.get("metric"))}));
    const interfaces=[...new Map(this.routes.map(value=>[value.interfaceIndex,value])).values()];
    this.dialog("Add route","",`<label>Destination prefix<input name="prefix" required spellcheck="false" autocomplete="off"></label><label>Next hop<input name="nextHop" value="0.0.0.0" required spellcheck="false" autocomplete="off"></label><label>Interface<select name="interfaceIndex">${interfaces.map(value=>`<option value="${value.interfaceIndex}">${escape(value.interfaceName)} (${value.interfaceIndex})</option>`).join("")}</select></label><label>Metric<input name="metric" type="number" min="0" step="1" value="0" required></label>`,data=>this.change("add",{prefix:data.get("prefix").trim(),nextHop:data.get("nextHop").trim(),interfaceIndex:Number(data.get("interfaceIndex")),metric:Number(data.get("metric"))}));
  }
}
