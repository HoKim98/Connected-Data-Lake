import {names, symbols, platformName, stateName} from "./presentation.js";

const namespace = "http://www.w3.org/2000/svg";
// 교시: "영어 사용을 원칙으로 한다."
const categories = {machine:"Node",node:"Node",cluster:"Cluster",net_interface:"Network",network:"Network",class_device:"Peripheral",ib_port:"High-speed network",iommu_group:"Device group",memory:"Memory",module:"Driver",numa:"Processor",pci_function:"Expansion device",pci_port:"Expansion port",root_complex:"Expansion bus",router:"Router"};
const title = node => node.name || node.hostname || names[node.kind] || categories[node.kind] || "Linked resource";
// 교시: "웹사이트 로고, 아이콘, 패널 아이콘 등 대표 심볼은 이 PPT 에 있는 \"Data Pond\" (파란색에 물결표 3개 있는 것) 로 한다."
const symbol = node => node.kind === "workspace" ? "data-pond" : node.kind === "machine" ? "server" : node.kind === "group" ? node.symbol : symbols[node.kind] || "network";
// 교시: "토폴로지에 PC 와 DESKTOP-G1FCDN8 가 따로 있는게 정상으로 보이냐?"
const owner = node => node.host || node.controller;

// Repeated observations are folded by device and kind. The quotient graph retains
// every inter-group connection; opening a group restores its original nodes.
export function fold(data,expanded) {
  const groups=new Map(),aliases=new Map(),vertices=[];
  const hosts=data.vertices.filter(node=>node.id.startsWith("view:host:"));
  const owners=new Map(hosts.map(node=>[node.id,node]));
  const contained=new Map(hosts.map(node=>[node.id,[]]));
  if(hosts.length>8)for(const node of data.vertices) {
    const host=owners.get(owner(node));
    if(host && node!==host && !expanded.has(host.id)) {
      contained.get(host.id).push(node);aliases.set(node.id,host.id);
    }
  }
  for(const node of data.vertices) {
    if(aliases.has(node.id))continue;
    if(node.kind==="workspace" || node.id.startsWith("view:host:") || ["cluster","kubernetes"].includes(node.kind)){vertices.push(contained.get(node.id)?.length?{...node,children:contained.get(node.id)}:node);continue;}
    const key=`view:group:${owner(node) || "shared"}:${node.kind}`;
    if(!groups.has(key))groups.set(key,[]);
    groups.get(key).push(node);
  }
  for(const [id,members] of groups) {
    if(members.length<4 || expanded.has(id)){vertices.push(...members);continue;}
    const kind=members[0].kind;
    vertices.push({id,kind:"group",name:names[kind] || categories[kind] || "Linked device",controller:members[0].controller,host:owner(members[0]),members,symbol:symbols[kind] || (kind==="memory"?"memory-stick":kind==="numa"?"cpu":"network"),color:members.some(node=>node.color==="red")?"red":members.some(node=>node.color==="amber")?"amber":"green"});
    for(const member of members)aliases.set(member.id,id);
  }
  const edges=new Map();
  for(const edge of data.edges) {
    const from=aliases.get(edge.from)||edge.from,to=aliases.get(edge.to)||edge.to;
    if(from===to)continue;
    const key=JSON.stringify([from,to,edge.kind,edge.from,edge.to]);
    if(!edges.has(key))edges.set(key,{...edge,from,to});
  }
  return {vertices,edges:[...edges.values()]};
}

// 교시: "VPN 활성화 시 네트워크 토폴로지에도 점선으로 표기해야 한다."
// Ownership determines placement; VPN edges retain their observed route.
export function arrange(data, compact = false, aspect = 2) {
  const root = data.vertices.find(node => node.kind === "workspace");
  const hosts = data.vertices.filter(node => node.id.startsWith("view:host:"));
  const groups = new Map(hosts.map(node => [node.id,{node,children:[]}])) ;
  for (const node of data.vertices) {
    if (node === root || groups.has(node.id)) continue;
    const host = groups.has(owner(node)) ? owner(node) : "view:shared";
    if (!groups.has(host)) groups.set(host,{node:null,children:[]});
    groups.get(host).children.push(node);
  }
  const ordered = [...groups.values()];
  const collapsed=compact || ordered.every(group=>!group.children.length);
  const groupWidth = compact ? 164 : collapsed ? 272 : 488, gap = compact ? 20 : collapsed ? 24 : 40;
  const columns = Math.max(1,Math.min(ordered.length,ordered.length<=3?ordered.length:(compact?Math.ceil:Math.round)(Math.sqrt(ordered.length*aspect*(compact?64:collapsed?150:400)/(groupWidth+gap)))));
  const width = Math.max(360,columns * (groupWidth + gap) - gap + 64);
  const positions = new Map(), regions = [];
  if (root) positions.set(root.id,{x:width/2,y:44,width:compact?190:240,height:compact?44:56});
  let top = compact ? 108 : 154;
  for (let offset=0;offset<ordered.length;offset+=columns) {
    const row = ordered.slice(offset,offset+columns);
    const height = compact ? 48 : collapsed ? 96 : Math.max(144,...row.map(group => 130 + Math.ceil(group.children.length/2)*70));
    const left = (width - row.length*(groupWidth+gap)+gap)/2;
    row.forEach((group,index) => {
      const x=left+index*(groupWidth+gap),center=x+groupWidth/2;
      if (group.node) positions.set(group.node.id,{x:center,y:top,width:compact?164:260,height:compact?44:68,rail:offset?12:undefined,count:group.node.inventoryCount ?? group.node.children?.length ?? group.children.reduce((sum,node)=>sum+(node.members?.length || 1),0)});
      group.children.sort((a,b)=>(names[a.kind] || a.kind).localeCompare(names[b.kind] || b.kind) || title(a).localeCompare(title(b)));
      if (!compact) group.children.forEach((node,n) => positions.set(node.id,{x:center+(n===group.children.length-1 && n%2===0?0:n%2?124:-124),y:top+100+Math.floor(n/2)*70,width:216,height:52}));
      regions.push({key:group.node?.id || "view:shared",x:x-12,y:top-48,width:groupWidth+24,height,node:group.node,children:group.children});
    });
    top += height + (compact?12:54);
  }
  if(root)positions.get(root.id).root=true;
  return {positions,regions,width,height:Math.max(compact?240:320,top-40),root};
}

function route(from,to) {
  if(from.root && to.count!==undefined) {
    const start=from.y+from.height/2,end=to.y-to.height/2;
    return to.rail===undefined?`M${from.x},${start} V${(start+end)/2} H${to.x} V${end}`:`M${from.x},${start} V${start+16} H${to.rail} V${end-18} H${to.x} V${end}`;
  }
  if (from.count !== undefined && to.y > from.y && Math.abs(Math.abs(to.x-from.x)-124)<1) {
    const sign=to.x>from.x?1:-1,end=to.x-sign*to.width/2;
    return `M${from.x},${from.y+from.height/2} L${from.x},${to.y-12} Q${from.x},${to.y} ${from.x+sign*12},${to.y} L${end},${to.y}`;
  }
  if (Math.abs(from.y-to.y)<30) {
    const sign=to.x>from.x?1:-1,x1=from.x+sign*from.width/2,x2=to.x-sign*to.width/2;
    return `M${x1},${from.y} C${(x1+x2)/2},${from.y} ${(x1+x2)/2},${to.y} ${x2},${to.y}`;
  }
  const sign=to.y>from.y?1:-1,y1=from.y+sign*from.height/2,y2=to.y-sign*to.height/2;
  const mid=y1+(y2-y1)*.48;
  return `M${from.x},${y1} C${from.x},${mid} ${to.x},${mid} ${to.x},${y2}`;
}

export class Topology {
  constructor(svg,data,{compact=false,open,state={}}) {
    Object.assign(this,{svg,source:data,compact,open,state});
    this.state.expanded ??= new Set();
    this.data=compact?data:fold(data,this.state.expanded);
    this.abort=new AbortController();
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    this.layout=arrange(this.data,compact);
    this.nodes=new Map();this.edges=[];
    this.layer=this.element("g",{class:"graph-layer"});
    this.regionsLayer=this.element("g",{},this.layer);
    this.edgesLayer=this.element("g",{},this.layer);
    this.nodesLayer=this.element("g",{},this.layer);
    this.regions=new Map();
    this.render();this.bind();
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    this.resize=new ResizeObserver(([entry])=>this.resizeView(entry.contentRect));this.resize.observe(svg);
  }
  element(name,attributes,parent=this.svg) {
    const element=document.createElementNS(namespace,name);
    for (const [key,value] of Object.entries(attributes)) element.setAttribute(key,String(value));
    parent?.append(element);return element;
  }
  update(data) {
    if(data===this.source)return;
    this.source=data;
    this.data=this.compact?data:fold(data,this.state.expanded);
    this.layout=arrange(this.data,this.compact,this.aspect);
    this.render();this.resizeView();
  }
  render() {
    const {positions,regions}=this.layout;
    const oldRegions=this.regions,oldEdges=new Map(this.edges.map(item=>[item.key,item.path])),oldNodes=this.nodes;
    this.regions=new Map();this.edges=[];this.nodes=new Map();
    if (!this.compact) for (const region of regions) {
      const rect=oldRegions.get(region.key) || this.element("rect",{class:"graph-region",rx:24},this.regionsLayer);
      for(const attribute of ["x","y","width","height"])rect.setAttribute(attribute,region[attribute]);
      this.regions.set(region.key,rect);
    }
    const edgeCounts=new Map(),excluded=new Set(this.data.vertices.filter(vertex=>vertex.excluded).map(vertex=>vertex.id));
    for (const edge of this.data.edges) {
      const from=positions.get(edge.from),to=positions.get(edge.to);
      if (!from || !to) continue;
      const pair=JSON.stringify([edge.from,edge.to,edge.kind]),index=edgeCounts.get(pair) || 0;
      edgeCounts.set(pair,index+1);
      const key=`${pair}:${index}`;
      const path=oldEdges.get(key) || this.element("path",{"data-from":edge.from,"data-to":edge.to},this.edgesLayer);
      path.setAttribute("d",route(from,to));
      path.setAttribute("class",`graph-link${edge.kind==="vpn"?` vpn ${edge.line}`:edge.line==="solid"?"":" management"}${excluded.has(edge.from) || excluded.has(edge.to)?" excluded":""}`);
      const tooltip=path.firstElementChild || this.element("title",{},path);
      tooltip.textContent=edge.label;
      this.edges.push({key,edge,path});oldEdges.delete(key);
    }
    // 교시: "영어 사용을 원칙으로 한다."
    const nodeCount=this.data.vertices.filter(vertex=>vertex.id.startsWith("view:host:") && !vertex.excluded).length;
    for (const vertex of this.data.vertices) {
      const p=positions.get(vertex.id);if(!p)continue;
      const major=vertex.kind==="machine" || vertex.kind==="workspace",color=vertex.color || "amber";
      const node=oldNodes.get(vertex.id) || this.element("g",{tabindex:0,role:"button","data-node":vertex.id},this.nodesLayer);
      node.setAttribute("class",`graph-node ${major?"major ":""}${color}`);
      node.setAttribute("transform",`translate(${p.x} ${p.y})`);
      node.setAttribute("aria-label",`${title(vertex)}, ${stateName(color)}`);
      node.vertex=vertex;
      this.nodes.set(vertex.id,node);
      const contentKey=JSON.stringify([p.width,p.height,p.count,major,color,symbol(vertex),title(vertex),vertex.kind,vertex.platform,vertex.members?.length,nodeCount,!!vertex.excluded]);
      if(node.contentKey===contentKey)continue;
      node.contentKey=contentKey;
      node.replaceChildren();
      this.element("rect",{class:"graph-node-body",x:-p.width/2,y:-p.height/2,width:p.width,height:p.height,rx:major?12:9},node);
      if(!this.compact)this.element("rect",{class:"graph-node-symbol",x:-p.width/2+12,y:-16,width:32,height:32,rx:8},node);
      const glyph=this.element("svg",{x:-p.width/2+(this.compact?8:19),y:this.compact?-6:-9,width:this.compact?12:18,height:this.compact?12:18,class:"icon","aria-hidden":true},node);
      this.element("use",{href:`#cdl-icon-${symbol(vertex)}`},glyph);
      this.element("circle",{class:"graph-status",cx:p.width/2-(this.compact?8:15),cy:0,r:this.compact?3:4},node);
      const available=p.width-(this.compact?48:86),content=title(vertex);
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      const label=document.createElement("div");label.className="graph-title";
      label.textContent=content;
      this.element("foreignObject",{x:-available/2,y:major?-17:-16,width:available,height:20},node).append(label);
      const caption=vertex.members?`${vertex.members.length}`:vertex.kind==="workspace"?`${nodeCount} node${nodeCount===1?"":"s"}`:vertex.kind==="machine"?`${platformName(vertex.platform)}, ${vertex.excluded?"제외":p.count ?? 0}`:names[vertex.kind] || categories[vertex.kind] || "Linked resource";
      this.element("text",{class:"graph-caption",x:0,y:major?16:14,"text-anchor":"middle"},node).textContent=caption;
      this.element("title",{},node).textContent=`${content}, ${caption}, ${stateName(color)}`;
    }
    for(const [key,rect] of oldRegions)if(!this.regions.has(key))rect.remove();
    for(const path of oldEdges.values())path.remove();
    for(const [key,node] of oldNodes)if(!this.nodes.has(key))node.remove();
    const search=this.svg.closest(".topology-panel")?.querySelector("[data-graph-search]");
    if(search)search.value=this.state.query || "";
    this.search(this.state.query || "",false);
    this.highlight(this.nodes.has(this.state.selected)?this.state.selected:undefined);
  }
  resizeView(rect=this.svg.getBoundingClientRect()) {
    if(!rect.width || !rect.height)return;
    this.width=rect.width;this.height=rect.height;
    this.aspect=this.width/this.height;
    this.svg.setAttribute("viewBox",`0 0 ${this.width} ${this.height}`);
    if(!this.state.touched)this.fit();else this.transform();
  }
  transform() {
    const {x=0,y=0,scale=1}=this.state;
    this.layer.setAttribute("transform",`translate(${x} ${y}) scale(${scale})`);
    const label=this.svg.closest(".topology-panel")?.querySelector("[data-graph-scale]");
    if(label)label.textContent=`${Math.round(scale*100)}%`;
  }
  fit(ids) {
    const layout=arrange(this.data,this.compact,this.aspect);
    if(layout.width!==this.layout.width || layout.height!==this.layout.height) {
      this.layout=layout;
      this.render();
    }
    const points=ids?.map(id=>this.layout.positions.get(id)).filter(Boolean) || [...this.layout.positions.values()];
    if(!points.length)return;
    const bounds = ids ? null : this.layer.getBBox();
    const left=(bounds?.x ?? Math.min(...points.map(p=>p.x-p.width/2)))-28;
    const top=(bounds?.y ?? Math.min(...points.map(p=>p.y-p.height/2)))-24;
    const right=(bounds ? bounds.x+bounds.width : Math.max(...points.map(p=>p.x+p.width/2)))+28;
    const bottom=(bounds ? bounds.y+bounds.height : Math.max(...points.map(p=>p.y+p.height/2)))+24;
    const scale=Math.min(this.compact?1:1.2,this.width/(right-left),this.height/(bottom-top));
    Object.assign(this.state,{scale,x:this.width/2-(left+right)/2*scale,y:this.height/2-(top+bottom)/2*scale,touched:!!ids});this.transform();
  }
  zoom(factor,point={x:this.width/2,y:this.height/2}) {
    const old=this.state.scale || 1,scale=Math.max(.08,Math.min(3,old*factor));
    Object.assign(this.state,{scale,x:point.x-(point.x-this.state.x)*scale/old,y:point.y-(point.y-this.state.y)*scale/old,touched:true});this.transform();
  }
  highlight(id) {
    this.state.selected=id;
    const connected=new Set(id?[id]:[]);
    for(const {edge} of this.edges)if(edge.from===id || edge.to===id){connected.add(edge.from);connected.add(edge.to);}
    for(const [key,node] of this.nodes){node.classList.toggle("selected",key===id);node.classList.toggle("dimmed",!!id&&!connected.has(key));}
    for(const {edge,path} of this.edges){const active=edge.from===id||edge.to===id;path.classList.toggle("highlighted",!!id&&active);path.classList.toggle("dimmed",!!id&&!active);}
  }
  search(query,focus=true) {
    this.state.query=query;
    const words=query.trim().toLocaleLowerCase();
    const matches=words?this.data.vertices.filter(node=>[node,...(node.members || node.children || [])].some(member=>`${title(member)} ${names[member.kind] || categories[member.kind] || ""}`.toLocaleLowerCase().includes(words))).map(node=>node.id):[];
    if(focus)this.highlight();
    for(const [id,node] of this.nodes)node.classList.toggle("search-match",matches.includes(id));
    const feedback=this.svg.closest(".topology-panel")?.querySelector("[data-graph-results]");
    if(feedback)feedback.textContent=words?`${matches.length} matches`:"";
    if(focus){if(matches.length)this.fit(matches);else if(!words)this.fit();}
  }
  expand(id) {
    const vertex=this.data.vertices.find(node=>node.id===id),host=vertex && owner(vertex);
    this.state.expanded.add(id);this.state.touched=false;
    this.data=fold(this.source,this.state.expanded);this.layout=arrange(this.data,this.compact,this.aspect);
    this.render();this.resizeView();
    const ids=vertex?.members?vertex.members.map(node=>node.id):this.data.vertices.filter(node=>node.id===id || host&&owner(node)===host).map(node=>node.id);
    if(ids.length) {
      this.fit(ids);
      // Open a large device at a readable scale; the graph remains pannable.
      // Fitting hundreds of hardware observations at once erases every label.
      if(this.state.scale<.8) {
        const first=ids.map(id=>this.layout.positions.get(id)).filter(Boolean).sort((a,b)=>a.y-b.y || a.x-b.x)[0];
        Object.assign(this.state,{scale:.8,x:this.width/2-first.x*.8,y:80-first.y*.8,touched:true});this.transform();
      }
    }
  }
  collapse() {
    this.state.expanded.clear();this.state.touched=false;
    this.data=fold(this.source,this.state.expanded);this.layout=arrange(this.data,this.compact,this.aspect);
    this.render();this.resizeView();this.highlight();
  }
  bind() {
    const options={signal:this.abort.signal};
    const select=event=>{
      const node=event.target.closest("[data-node]");
      if(!node?.vertex)return;
      if(event.type==="keydown") {
        if(event.key==="Escape"){this.highlight();return;}
        if(!["Enter"," "].includes(event.key))return;
        event.preventDefault();
      }
      this.highlight(node.vertex.id);this.open(node.vertex);
    };
    this.svg.addEventListener("click",select,options);
    this.svg.addEventListener("keydown",select,options);
    if(this.compact)return;
    this.svg.addEventListener("wheel",event=>{event.preventDefault();const r=this.svg.getBoundingClientRect();this.zoom(Math.exp(-event.deltaY*.0015),{x:event.clientX-r.left,y:event.clientY-r.top});},{...options,passive:false});
    this.svg.addEventListener("pointerdown",event=>{
      if(event.button!==0 || event.target.closest(".graph-node"))return;
      this.drag={x:event.clientX,y:event.clientY};this.svg.setPointerCapture(event.pointerId);this.svg.classList.add("dragging");
    },options);
    this.svg.addEventListener("pointermove",event=>{if(!this.drag)return;this.state.x+=event.clientX-this.drag.x;this.state.y+=event.clientY-this.drag.y;this.state.touched=true;this.drag={x:event.clientX,y:event.clientY};this.transform();},options);
    for(const name of ["pointerup","pointercancel","lostpointercapture"])this.svg.addEventListener(name,()=>{this.drag=null;this.svg.classList.remove("dragging");},options);
    this.svg.addEventListener("keydown",event=>{
      if(event.target!==this.svg)return;
      if(event.key==="+"||event.key==="="){event.preventDefault();this.zoom(1.25);}
      if(event.key==="-"){event.preventDefault();this.zoom(.8);}
      if(event.key==="0"){event.preventDefault();this.fit();}
      const step={ArrowLeft:[40,0],ArrowRight:[-40,0],ArrowUp:[0,40],ArrowDown:[0,-40]}[event.key];
      if(step){event.preventDefault();this.state.x+=step[0];this.state.y+=step[1];this.state.touched=true;this.transform();}
    },options);
    const panel=this.svg.closest(".topology-panel");
    panel?.querySelector("[data-graph-search]")?.addEventListener("input",event=>this.search(event.target.value),options);
    panel?.querySelectorAll("[data-graph]").forEach(button=>button.addEventListener("click",()=>{
      if(button.dataset.graph==="fit"){this.fit();this.highlight();}
      else if(button.dataset.graph==="collapse")this.collapse();
      else this.zoom(button.dataset.graph==="in"?1.25:.8);
    },options));
  }
  dispose() {this.abort.abort();this.resize.disconnect();}
}
