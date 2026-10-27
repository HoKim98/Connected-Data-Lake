import { Topology } from "/assets/topology.js";
import { DesktopSession } from "/assets/desktop.js";
import { FilesystemSession, DirectoryCatalog, PreviewCatalog, FileTable, ResourceTable, DownloadStream } from "/assets/filesystem.js";
import { DashboardStudio } from "/assets/dashboard.js";
import { ModecWorkspace } from "/assets/modec.js";
import * as presentation from "/assets/presentation.js";
import { residentRequest } from "/assets/requests.js";
import { FileWork, FILE_WORK_CHUNK } from "/assets/file-work.js";
const {icon, status, stateOf, capacity, aggregate, gauge, platformName} = presentation;
const $ = (selector) => document.querySelector(selector);
const text = (element,value) => {value=String(value ?? "");if(element.textContent!==value)element.textContent=value;};
const main = $("#main");
const escape = (value) => String(value ?? "").replace(/[&<>"']/g, (character) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[character]);
const names = {node:"노드",network:"네트워크",kubernetes:"Kubernetes", "storage-class":"StorageClass", "persistent-volume":"PersistentVolume", "persistent-volume-claim":"PVC", "block-device":"블록 디바이스", cephfs:"CephFS", "wasm-direct-fs":"wasm-direct-fs"};
const views = {overview:"개요",dashboards:"대시보드",resources:"리소스",topology:"토폴로지",files:"파일시스템",profile:"사용자 설정",controllers:"기기",installation:"컨트롤러 설치",desktop:"원격 데스크톱",channels:"채널",responses:"응답체계"};
const symbols = {node:"▧",network:"⌘",kubernetes:"◈",cephfs:"▤","wasm-direct-fs":"▤","block-device":"▣"};
let config, user, profile = {}, tokens, doc = {resources:{},mounts:{},graph:{vertices:[],edges:[]}}, local;
let view = "overview", controller = false, search = "", groupBy = "category", busy = false;
let renewal, localInfo, localId = "", selected = "", historical, loadingWorkspace, detecting, connecting, enrolling;
// 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
let backendBase = "", relayMachine = "";
let relayAccount = "", installRedirected = false;
let localTelemetry, samplingLocal;
let starting, startupTimer, loadingDashboards, startupFailed=false, startupLogin=false;
let rendering;
let installationPlatform, installationPackages=[], installationCatalog="loading";
const projections=new Map();
const workspaceInventory=new presentation.WorkspaceInventory();
function project(key,inputs,compute) {
  const previous=projections.get(key);
  if(previous && previous.inputs.length===inputs.length && inputs.every((value,index)=>value===previous.inputs[index]))return previous.value;
  const value=compute();projections.set(key,{inputs,value});return value;
}
let topologyExpanded=false, topologyGraph, topologyGraphs=[];
const topologyViews=new Map();
const pendingActions = new Set();
const pendingSnapshots = new Map();
const pendingMounts = new Map();
const shareCatalog = new Map(), shareQueries = new Map();
const routes = {overview:"",dashboards:"dashboards",resources:"resources",topology:"topology",files:"filesystems",profile:"settings",controllers:"devices",installation:"devices/setup",desktop:"desktop",channels:"channels",responses:"response-system"};
// 교시: "Clap CLI 명령인자(환경변수도 지원) 로 명시적으로 특정 서브시스템만 활성화"
const viewSubsystems={overview:"inventory",dashboards:"inventory",resources:"inventory",topology:"inventory",files:"filesystem",desktop:"desktop",channels:"modec",responses:"modec"};
const subsystemCapabilities={inventory:"resources",filesystem:"filesystem-queues",desktop:"remote-control",vpn:"vpn",modec:"modec",lifecycle:"drivers"};
function subsystem(name) {
  const selected=localInfo?.subsystems ?? config?.subsystems;
  if(Array.isArray(selected))return selected.includes(name);
  return !localInfo?.capabilities || localInfo.capabilities.includes(subsystemCapabilities[name]);
}
const enabledView = name => !viewSubsystems[name] || subsystem(viewSubsystems[name]);
let fileRoute, fileRouteError="", routeRevision="", routeRequest=0, dashboardId="";
function routeURL(next=view,target=next==="dashboards"?dashboardId:selected,directory=fileRoute,revision=routeRevision) {
  const parts=routes[next].split("/");
  if(next==="files" && directory)parts.push(directory.controller,directory.id,...directory.path.split("/").filter(Boolean));
  else if((["dashboards","channels","responses"].includes(next)) && target)parts.push(target);
  else if(target && ["resources","topology","controllers"].includes(next)) {
    parts.push(target);
    if(next==="topology" && revision)parts.push("history",revision);
  }
  const params=new URLSearchParams();
  if(search)params.set("search",search);
  if(groupBy!==(profile.groupBy || "category"))params.set("group",groupBy);
  return "/"+parts.map(encodeURIComponent).join("/")+(params.size?`?${params}`:"");
}
function writeRoute(url,replace=false) {
  if(url!==location.pathname+location.search+location.hash)history[replace?"replaceState":"pushState"]({},"",url);
}
function routeState() {
  const params = new URLSearchParams(location.search);
  let parts,invalid=false;
  try {parts=location.pathname.split("/").slice(1).filter(Boolean).map(decodeURIComponent);}
  catch {parts=["filesystems"];invalid=true;}
  view=Object.keys(routes).find(key=>routes[key]===(parts[0] || "")) || "overview";
  // 교시: "환영 페이지, 컨트롤러 설치 안내 페이지에도 정렬을 준수하라. 이미지로 확인하라."
  if(view==="controllers" && parts[1]==="setup")view="installation";
  selected=["resources","topology","controllers"].includes(view)?parts[1] || "":"";
  dashboardId=view==="dashboards"?parts[1] || "":"";
  modec.channel=view==="channels"?parts[1] || "":"";
  // 교시: "컨트롤러 선택 따위의 형편없고 이해할 수 없는 오만한 사용자 경험을 삭제하라."
  modec.scope=view==="responses"?parts[1] || localId || records().find(row=>online(row.info.id))?.info.id || "":"";
  search = params.get("search") || "";
  groupBy=["category","group","machine"].includes(params.get("group"))?params.get("group"):profile.groupBy || "category";
  routeRevision=view==="topology" && parts[2]==="history" && /^\d+$/.test(parts[3])?parts[3]:"";
  fileRoute=undefined;fileRouteError=invalid?"파일시스템 주소를 확인해 주세요.":"";
  if(view==="files" && parts.length>1) {
    // The catalog ID is one encoded URL segment, not a filesystem path.
    // Volume IDs contain separators; only directory segments reject them.
    const pathParts=[...parts.slice(0,2),...parts.slice(3)];
    if(parts.length<3 || parts[2]?.includes("\0") || parts[2]?.length>1024 || pathParts.some(part=>/[\/\\\u0000]/.test(part) || part==="." || part===".."))fileRouteError="파일시스템 주소를 확인해 주세요.";
    else fileRoute={controller:parts[1],id:parts[2],path:parts.slice(3).join("/")};
  }
  historical = undefined;
}
function navigate(next=view, target=next==="dashboards"?dashboardId:selected, replace=false) {
  // 교시: "모든 UI/UX 는 KISS 철학에 맞춰 최소화되어야 한다."
  // A search belongs to its own page; history restores that page with its query.
  if(next!==view)search="";
  writeRoute(routeURL(next,target,null,""),replace);
  // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
  window.scrollTo(0,0);
  return restoreRoute();
}
async function restoreRoute() {
  const sequence=++routeRequest,previous=view;
  closeFileMenu();
  fileDrag=undefined;clearFileDrop();
  ++directoryRequest;++modec.turn;++modec.drawerTurn;closeDrawer();routeState();
  const leftDesktop=previous==="desktop" && view!=="desktop";
  fileLocation=fileRoute?(catalogLocations(fileRoute.controller).find(location=>location.id===fileRoute.id) || fileRoot(fileRoute.controller,{id:fileRoute.id,name:"파일시스템"})):undefined;
  fileDirectory=directoryCatalog.peek(fileLocation,fileRoute?.path || "",fileSort) || {path:fileRoute?.path || "",entries:[]};fileLoading=!!fileRoute;fileError=false;fileDirectoryLocation=fileLocation;
  if(leftDesktop) {
    stopDesktop();desktopTarget="";
  }
  releaseFileSessions();
  // A saved layout is needed only by its own page. Keep other routes and
  // local enrollment independent of that read, without replacing the layout.
  if(user && loadingDashboards && ["overview","dashboards"].includes(view)) {
    await loadingDashboards;if(sequence!==routeRequest)return;
  }
  render();
  if(!user)return;
  let redraw=false;
  try {
    if(leftDesktop)loadWorkspace().then(()=>{if(sequence===routeRequest)render();}).catch(error=>notice(error.message,true));
    const source=view==="files"?fileRoute?.controller:view==="responses"?modec.scope:view==="channels"?modec.split(modec.channel)[0]:"";
    // Only a route to an unavailable device depends on local enrollment.
    // Other devices and server pages can open while the browser probes this PC.
    if(source && !online(source) && enrolling) {
      await enrolling;if(sequence!==routeRequest)return;
      redraw=true;
    }
    if(subsystem("modec") && (view==="channels" || view==="responses")) {
      await modec.enter(view);
      redraw=true;
    }else if(view==="files" && fileRoute) {
      const destination=fileRoute;
      if(!online(destination.controller))throw Error("기기를 연결하면 파일시스템을 사용할 수 있습니다.");
      // The requested queue authenticates its location. Its directory read
      // can finish before the separate display name and capabilities arrive.
      fileLocation=catalogLocations(destination.controller).find(location=>location.id===destination.id) || fileLocation;
      // 교시: "새로고침을 해도 이 path 에 의해 현재 디렉토리 위치가 정상적으로 보여야 한다."
      await Promise.all([openDirectory(destination.path,false,false),fileRoots(destination.controller)]);
      redraw=true;
    }else if(routeRevision && selected) {
      const id=selected,value=await request(`/api/controllers/${encodeURIComponent(id)}/history/${routeRevision}`);
      if(sequence!==routeRequest)return;
      historical={controller:id,snapshot:value};
      redraw=true;
    }
  }catch(error) {
    if(sequence!==routeRequest)return;
    if(view==="files")fileRouteError=error.message;
    notice(error.message,true);
    redraw=true;
  }finally {if(sequence===routeRequest){fileLoading=false;if(redraw)render();}}
}
let notificationState = {entries:[], unread:0, readThrough:0, previousPage:null, total:0};
const notificationOutbox = new Map();
let savingNotifications, drawerReturnFocus, activityText = "", activityDismissed = false, activityTimer;
const desktopCapabilities = new Map();
const desktopCapabilityQueries = new Map();
const desktopCapabilityRevisions = new Map();
let desktopSession, desktopTarget = "", desktopStats = {}, desktopOptions;
const desktopClosures=new Set();
function stopDesktop() {
  const session=desktopSession;desktopSession=undefined;
  if(session) {
    const closing=session.disconnect(false).catch(error=>notice(error.message,true)).finally(()=>desktopClosures.delete(closing));
    desktopClosures.add(closing);
  }
  // 교시: "사용자가 직접 종료하거나 장소를 떠나기 전까진 반드시 연결되어있어야 한다."
  releaseFileSessions();
  return Promise.all(desktopClosures);
}
let fileLocation, fileDirectoryLocation, fileDirectory={path:"",entries:[]}, fileLoading=false, fileError=false, directoryRequest=0, fileCatalogJob;
// 교시: "상단에 \"원격으로 실행\" 옵션을 기본값으로 활성화해"
let fileRemoteExecution=true;
let fileTransfer, remoteClipboard, fileSyncJob, fileSyncTimer, fileCatalogAt=0;
let fileSort={key:"name",direction:1}, fileSelection, fileDrag, filePreview, fileInspector=0;
const fileCollator=new Intl.Collator("ko",{numeric:true,sensitivity:"base"});
const fileDate=new Intl.DateTimeFormat("ko-KR",{year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit"});
let fileCatalogItems=[],fileRows=[],fileMarkup="",fileMarkupLocation="";
// 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
let fileRootSort={key:"name",direction:1},fileRootSelection;
const fileCatalog=new FileTable({
  key:location=>`${location.controller}/${location.id}`,
  height:()=>88,enabled:()=>true,
  decorate:(row,location)=>{
    const id=JSON.stringify({controller:location.controller,id:location.id}),active=fileRootSelection===id&&!$("#detail-panel").hidden;
    row.tabIndex=0;row.dataset.fileRoot=id;row.setAttribute('aria-selected',active);row.classList.toggle('selected',active);
  },
  render:location=>`<td><span class="file-name"><span class="file-emoji" aria-hidden="true">📁</span><span>${escape(location.name)}</span></span></td><td><span class="file-host">${status(online(location.controller)?"green":"red","")}${escape(controllerName(location.controller))}</span></td><td>${capacity(location.totalBytes,location.availableBytes)}</td><td>${escape(location.filesystem || "파일시스템")}</td>`,
});
const filePath = entry => [fileDirectory.path,entry.name].filter(Boolean).join("/");
const fileEntry = path => fileDirectory.entries.find(entry=>filePath(entry)===path);
const fileWritable = () => fileLocation && online(fileLocation.controller) && !fileLocation.readOnly && !historical;
const fileTable=new FileTable({
  key:entry=>filePath(entry),height:()=>64,enabled:()=>true,
  retained:()=>fileDrag?.location===fileLocation?fileDrag?.path:undefined,
  decorate:(row,entry)=>{
    const path=filePath(entry),active=fileSelection?.location===fileLocation && fileSelection.path===path;
    row.tabIndex=0;row.dataset.file=path;if(entry.directory)row.dataset.folder=path;
    row.draggable=online(fileLocation.controller);row.setAttribute('aria-selected',active);row.classList.toggle('selected',active);
  },
  render:entry=>{const kind=fileKind(entry);return `<td><span class="file-name"><span class="file-emoji" aria-hidden="true">${kind.emoji}</span><span>${escape(entry.name)}</span></span></td><td>${entry.modified?fileDate.format(entry.modified):"—"}</td><td>${entry.directory || entry.size===null?"—":bytes(entry.size)}</td><td>${escape(kind.label)}</td>`;},
});
const fileKind = entry => {
  if(entry.directory)return {emoji:"📁",label:"폴더"};
  const extension=entry.name.split(".").at(-1).toLowerCase();
  for(const [extensions,emoji,label,mime] of [
    ["png jpg jpeg gif webp avif bmp ico svg","🖼️","이미지","image/"],
    ["mp4 webm mov mkv avi","🎞️","동영상","video/"],
    ["mp3 wav ogg opus m4a flac aac","🎵","오디오","audio/"],
    ["zip tar gz tgz bz2 xz 7z rar","📦","압축 파일"],
    ["pdf","📕","PDF 문서"],["doc docx odt txt md rtf","📝","문서"],
    ["xls xlsx ods csv parquet","📊","데이터"],["ppt pptx odp","📽️","프레젠테이션"],
    ["js ts jsx tsx rs py c h cpp go java sh yaml yml json html css toml","💻","소스 코드"],
    ["poly wasm safetensors onnx pt gguf","🧩","모델 · 프로그램"]
  ])if(extensions.split(" ").includes(extension))return {emoji,label,mime:mime?mime+({jpg:"jpeg",svg:"svg+xml",mp3:"mpeg",m4a:"mp4",mov:"quicktime"}[extension] || extension):undefined};
  return {emoji:"📄",label:extension?`${extension.toUpperCase()} 파일`:"파일"};
};
const fileLocations=new Map(), fileRequests=new Map(), fileSessions=new Map(), fileErrors=new Map(), fileDetailQueries=new Map();
const directoryCatalog=new DirectoryCatalog((location,path,order)=>fileCommand("list",{path,offset:0,sort:order.key,descending:order.direction===-1},undefined,location));
const previewCatalog=new PreviewCatalog(readFilePreview);
const dashboards=new DashboardStudio({request,render,navigate,drawer:openDrawer,closeDrawer,notice,icon,escape});
const modec=new ModecWorkspace({request,render,navigate,drawer:openDrawer,closeDrawer,notice,icon,escape,fileKind,bytes:value=>bytes(value),inspectAttachment,saveAttachment,
  control:(source,body)=>request("/v1/modec","POST",body,true,source),
  visible:()=>view==="channels",hosts:()=>[...new Set([...records().map(row=>row.info.id),...(controller&&localId?[localId]:[])])],
  local:()=>localId,hostName:id=>controllerName(id),hostOnline:id=>controller&&online(id)});
function activity(text,persist=true) {
  const element = $("#activity");
  if (!text) {clearTimeout(activityTimer);for(const animation of element.getAnimations())animation.cancel();element.replaceChildren(); activityText=""; activityDismissed=false; return;}
  if (activityText !== text) {activityText=text;if(persist)saveNotice(text,"info");}
  if (activityDismissed)return;
  if (!element.querySelector("[data-activity-text]")) {
    element.innerHTML=`<span class="spinner" aria-hidden="true"></span><span data-activity-text></span><button class="button small" data-transfer-cancel>취소</button><button class="toast-close" aria-label="진행 메시지 닫기">${icon("x")}</button>`;
    element.querySelector(".toast-close").onclick=()=>{activityDismissed=true;element.replaceChildren();};
    element.querySelector("[data-transfer-cancel]").onclick=()=>{if(fileTransfer)fileTransfer.cancelled=true;};
    // 교시: "새 알림은 10초 후 자동으로 화면 밖으로 나가게 한다."
    clearTimeout(activityTimer);activityTimer=setTimeout(()=>{activityDismissed=true;dismissNotice(element,false);},10000);
  }
  element.querySelector("[data-activity-text]").textContent=text;
  element.querySelector("[data-transfer-cancel]").hidden=!fileTransfer;
}
const records = () => {
  if(rendering?.records)return rendering.records;
  // 교시: "리소스, 토폴로지 등 UI 전체에서 연결이 끊겼거나 접근 불가능한 장치를 보이지 않게 한다"
  const list=Object.values(doc.controllers || {}).filter(item=>online(item.info.id)).sort((a,b)=>(a.label || a.info.name).localeCompare(b.label || b.info.name));
  if(rendering)rendering.records=list;
  return list;
};
const record = id => doc.controllers?.[id];
function deviceRecord(id) {
  const registered=record(id);
  if(!online(id))return;
  if(id!==localId || !local)return registered?{...registered,snapshot:snapshot(id)}:undefined;
  const direct=project("localDevice",[localId,localInfo,local,localTelemetry,user?.sub],()=>{
    const resources=Object.values(local.resources || {}),node=resources.find(resource=>resource.kind==="node" && resource.details?.platform===localInfo.platform);
    const sample=localTelemetry?.controller===id && localTelemetry.owner===user?.sub?localTelemetry.sample:undefined;
    return {info:{...localInfo,id:localId,name:node?.name || "이 PC",machine:node?.machine || ""},snapshot:snapshot(id),lastSeen:sample?.sampledAt || 0,
      telemetry:sample || {cpuCount:node?.details?.cpuCount,totalMemoryBytes:node?.details?.memoryBytes,disks:resources.filter(resource=>resource.details?.mountPoint).map(resource=>({...resource.details,name:resource.name}))}};
  });
  return registered?{...registered,info:{...registered.info,...direct.info},snapshot:direct.snapshot,lastSeen:direct.lastSeen || registered.lastSeen,
    telemetry:direct.lastSeen?direct.telemetry:registered.telemetry || direct.telemetry}:direct;
}
function devices() {
  const items=records().map(item=>deviceRecord(item.info.id)),current=!record(localId) && deviceRecord(localId);
  // 교시: "토폴로지에 PC 와 DESKTOP-G1FCDN8 가 따로 있는게 정상으로 보이냐?"
  const controllers=current?[current,...items]:items,hosts=new Map();
  for(const item of controllers){const host=presentation.deviceHost(item,controllers);hosts.set(host.info.id,host);}
  return [...hosts.values()];
}
const online = id => controller && (id===localId || !!(record(id) && !record(id).revoked && !record(id).stopped && Date.now()/1000-record(id).lastSeen<=90));
const controlAttributes = id => `data-control-target="${escape(id || "")}"${!id || !online(id) || historical?' disabled title="기기를 연결하면 사용할 수 있습니다"':""}`;
// 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
const mountController = () => controller ? localId : "";
const controllerName = id => (deviceRecord(id)?presentation.deviceName(presentation.deviceHost(deviceRecord(id),records())):null) || (id===localId ? localInfo?.name || "이 PC" : "공통 등록");
const time = value => value ? new Date(value*1000).toLocaleString("ko-KR") : "아직 조사하지 않음";
const snapshot = id => {
  const source=historical?.controller===id?historical.snapshot:id===localId && local?local:record(id)?.snapshot;
  return source?project(`visibleSnapshot:${id}`,[source],()=>({...source,resources:Object.fromEntries(Object.entries(source.resources || {}).filter(([,resource])=>presentation.resourceAvailable(resource))),graph:presentation.availableGraph(source.graph,source.resources)})):undefined;
};
// 교시: "토폴로지에 PC 와 DESKTOP-G1FCDN8 가 따로 있는게 정상으로 보이냐?"
function scopedRecords() {
  const list=records(),chosen=list.find(item=>item.info.id===selected),host=chosen && presentation.deviceHost(chosen,list).info.id;
  return list.filter(item=>!selected || item.info.id===selected || !historical && host===presentation.deviceHost(item,list).info.id);
}
const canControl = () => !historical && (selected ? online(selected) : controller || records().some(item=>online(item.info.id)));
function targetController(preferred="") {
  const id=preferred || selected || (controller ? localId : "") || records().find(item=>online(item.info.id))?.info.id;
  if(!id || !online(id) || historical) throw new Error("기기의 연결을 확인해 주세요. 연결되면 이 작업을 실행할 수 있습니다.");
  return id;
}
function rawResource(resource) {
  return {id:resource.sourceId || resource.id,uuid:resource.uuid,kind:resource.kind,name:resource.name,group:resource.group || "",namespace:resource.namespace || "default",machine:resource.machine || "",labels:resource.labels || {},details:resource.details || {}};
}
function resourceSources() {
  if(rendering?.resourceSources)return rendering.resourceSources;
  const sources=[undefined];
  for(const item of scopedRecords())sources.push(item.info.id,snapshot(item.info.id)?.resources);
  if(controller && local && !record(localId) && (!selected || selected===localId))sources.push(localId,snapshot(localId)?.resources);
  if(rendering)rendering.resourceSources=sources;
  return sources;
}
function resources() {
  if(rendering?.resources)return rendering.resources;
  const sources=resourceSources();
  // Reuse a projection only while its source rows are the same objects.
  // A new snapshot revision, scope change or local report replaces them.
  const list=project("resources",sources,()=>{
    const items=[],seen=new Set();
    for(let index=1;index<sources.length;index+=2) {
      const id=sources[index];
      for(const resource of Object.values(sources[index+1] || {})) {
        if(resource.details?.sourceController)continue;
        seen.add(resource.id);items.push({...resource,id:`${id}:${resource.id}`,sourceId:resource.id,controller:id});
      }
    }
    for(const resource of Object.values(sources[0] || {})) {
      if(!seen.has(resource.id))items.push({...resource,sourceId:resource.id,controller:""});
    }
    // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
    const controllers=records().map(item=>deviceRecord(item.info.id)),inventory=new Map();
    items.sort((a,b)=>Number(b.controller===localId)-Number(a.controller===localId) || Number(online(b.controller))-Number(online(a.controller)) || (record(b.controller)?.lastSeen || 0)-(record(a.controller)?.lastSeen || 0));
    for(const item of items){const uuid=presentation.resourceUUID(item,controllers);if(!inventory.has(uuid))inventory.set(uuid,item);}
    return [...inventory.values()].map(item=>({...item,name:presentation.resourceName(item)})).sort((a,b)=>a.name.localeCompare(b.name));
  });
  if(rendering)rendering.resources=list;
  return list;
}
function resourceCount() {
  return resources().length;
}
const resourceById = id => resources().find(resource=>resource.id===id);
function allMounts() {
  const result=[];
  for(const item of scopedRecords()) for(const mount of Object.values(snapshot(item.info.id)?.mounts || {})) {
    result.push({...mount,id:`${item.info.id}:${mount.id}`,sourceId:mount.id,controller:item.info.id});
  }
  if(controller && local && !record(localId) && (!selected || selected===localId)) {
    for(const mount of Object.values(local.mounts || {})) result.push({...mount,id:`${localId}:${mount.id}`,sourceId:mount.id,controller:localId});
  }
  return result;
}
const mounted = () => allMounts().filter(mount=>mount.state==="mounted");
function graphData(compact=false) {
  const key=compact?"compactGraph":"graph";
  if(rendering?.[key])return rendering[key];
  const list = scopedRecords().map(item=>({...deviceRecord(item.info.id), snapshot:snapshot(item.info.id), color:online(item.info.id)?"green":"red"}));
  if (controller && local && !record(localId) && (!selected || selected===localId)) list.push({...deviceRecord(localId),color:"green"});
  const inventory=resources(),base=null;
  const inputs=[inventory,base,...list.flatMap(item=>[item.info.id,item.info.name,item.info.machine,item.info.platform,item.snapshot?.graph])];
  const structure=project(key,inputs,()=>presentation.topology(list,inventory,base,undefined,compact));
  const data=project(`${key}State`,[structure,...list.flatMap(item=>[item.info.id,item.color,item.label])],()=>presentation.topologyState(structure,list));
  if(rendering)rendering[key]=data;
  return data;
}

async function loadWorkspace() {
  loadingWorkspace ??= request("/api/workspace").then(result=>{
    user=result.user;profile=result.profile;doc=workspaceInventory.update(result.document);
    for(const [id,preview] of pendingSnapshots) {
      if(!record(id) || record(id).snapshot.revision>=preview.revision) pendingSnapshots.delete(id);
      else record(id).snapshot=preview;
    }
    for(const [key,entry] of pendingMounts) {
      const state=record(entry.controller)?.snapshot;
      if(!state) {pendingMounts.delete(key);continue;}
      const reported=state.mounts?.[entry.mount.id];
      if(state.revision>entry.revision || reported?.state===entry.mount.state && reported?.resource===entry.mount.resource && entry.controller!==localId) pendingMounts.delete(key);
      else {state.mounts ??={};state.mounts[entry.mount.id]=entry.mount;}
    }
    // 교시: "모든 클릭 행위가 0.1초 안에 반응해야 한다고 했을텐데?"
    // Discover screen settings with the workspace, before its first click.
    if(subsystem("desktop"))for(const item of devices().filter(item=>online(item.info.id)))desktopCapability(item.info.id).catch(()=>{});
    return result;
  }).finally(()=>loadingWorkspace=undefined);
  return loadingWorkspace;
}
async function remoteRequest(id,path,method,body) {
  // 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다."
  const operations={"POST /v1/modec":"modec","GET /v1/resources":"resources","GET /v1/desktop":"desktop","POST /v1/desktop/start":"desktop-start","POST /v1/desktop/stop":"desktop-stop","POST /v1/mount":"mount","POST /v1/umount":"umount","GET /v1/shares":"shares","POST /v1/files":"files","POST /v1/shutdown":"shutdown"};
  // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
  operations["POST /v1/vpn"]="vpn";
  const operation=operations[`${method} ${path}`];if(!operation) throw new Error("이 원격 작업은 지원하지 않습니다.");
  // 교시: "리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
  return fetchRequest(backendBase+"/v1/remote","POST",{controller:id,operation,body:body ?? null},600000);
}

function updateNotificationCount() {
  const saved=new Set(notificationState.entries.map(entry=>entry.id));
  const badge=$("#notification-count"), count=notificationState.unread+[...notificationOutbox.keys()].filter(id=>!saved.has(id)).length;
  badge.textContent=count>99?"99+":count;
  badge.classList.toggle("hidden",!count);
}
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
function receiveNotifications(value,older=false) {
  const previous=notificationState,entries=new Map(previous.entries.map(entry=>[entry.sequence,entry]));
  for(const entry of value.entries)entries.set(entry.sequence,entry);
  const gap=value.entries.at(-1)?.sequence>(previous.entries[0]?.sequence ?? 0)+1;
  const total=Math.max(previous.total,value.total),readThrough=Math.max(previous.readThrough,value.readThrough);
  notificationState={entries:[...entries.values()].sort((a,b)=>b.sequence-a.sequence),total,readThrough,unread:Math.max(0,total-readThrough),
    previousPage:older || !previous.entries.length || gap?value.previousPage:previous.previousPage};
  updateNotificationCount();
}
function noticeMessage(value) {
  const message=String(value);
  return message.startsWith("이 PC는 연결됐지만 원격 등록을 완료하지 못했습니다:")
    ?"기기를 계정에 연결하지 못했습니다.":message;
}
function saveNotice(message, level) {
  const entry={id:crypto.randomUUID(),message:noticeMessage(message).slice(0,1600),level};
  notificationOutbox.set(entry.id,entry);updateNotificationCount();
  flushNotices();return entry;
}
async function flushNotices() {
  if(!user || !tokens || savingNotifications || !notificationOutbox.size)return;
  savingNotifications=true;
  try {
    for(const [id,entry] of notificationOutbox) {
      const saved=await request("/api/notifications","POST",entry);
      notificationOutbox.delete(id);
      receiveNotifications({...notificationState,entries:[saved],total:saved.sequence});
    }
  } catch { /* Keep unsent notices visible and retry on the next workspace update. */ }
  finally {savingNotifications=false;}
}
// 교시: "새 알림은 10초 후 자동으로 화면 밖으로 나가게 한다."
function dismissNotice(element,remove=true) {
  const distance=innerWidth-element.getBoundingClientRect().left+24;
  const animation=element.animate([{transform:"translateX(0)",opacity:1},{transform:`translateX(${distance}px)`,opacity:0}],{duration:180,easing:"ease-in",fill:"forwards"});
  animation.finished.then(()=>{if(remove)element.remove();else element.replaceChildren();animation.cancel();},()=>{});
}
// 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
function notice(message, error = false) {
  const entry=saveNotice(message,error?"error":"success");
  const toast=document.createElement("div");toast.className=`toast ${error?"error":"success"}`;toast.role=error?"alert":"status";
  toast.innerHTML=`<span class="status-dot ${error?"red":"green"}" aria-hidden="true"></span><span>${escape(entry.message)}</span><button class="toast-close" aria-label="알림 닫기">${icon("x")}</button>`;
  const close=toast.querySelector(".toast-close");close.onclick=()=>toast.remove();
  $("#notice").append(toast);
  // 교시: "새 알림은 10초 후 자동으로 화면 밖으로 나가게 한다."
  setTimeout(()=>dismissNotice(toast),10000);
  while($("#notice").children.length>4)$("#notice").firstElementChild.remove();
}
function openDrawer(title, body) {
  releaseFilePreview();fileInspector++;fileSelection=undefined;
  if($("#detail-panel").hidden || !$("#detail-panel").contains(document.activeElement))drawerReturnFocus=document.activeElement;
  $("#detail-title").textContent=title;$("#detail-body").innerHTML=body;
  $("#detail-panel").hidden=false;$("#detail-close").focus({preventScroll:true});
}
function closeDrawer() {++modec.drawerTurn;releaseFilePreview();fileInspector++;fileSelection=undefined;fileRootSelection=undefined;$("#detail-panel").hidden=true;fileCatalog.paint(true);drawerReturnFocus?.focus?.({preventScroll:true});}
function notificationContent() {
  return `<p class="detail-description">닫은 알림도 여기에서 다시 볼 수 있습니다.</p><div class="notification-history">${notificationState.entries.map(entry=>`<article class="notification-entry" data-notification="${escape(entry.id)}"><span class="status-dot ${entry.level==="error"?"red":entry.level==="warning"?"amber":"green"}"></span><div><p>${escape(noticeMessage(entry.message))}</p><time>${time(entry.createdAt)}</time></div></article>`).join("") || empty("새 알림이 없습니다","작업이 완료되면 이곳에서 확인할 수 있습니다.")}</div>${notificationState.previousPage!==null?button("older-notifications","이전 알림 보기","wide"):""}`;
}
async function refreshNotifications(older=false) {
  const sequence=fileInspector;
  await flushNotices();
  const path=older?`/api/notifications/pages/${notificationState.previousPage}`:"/api/notifications";
  const result=await request(path);
  receiveNotifications(result,older);
  if(sequence!==fileInspector || $("#detail-panel").hidden || !$(".notification-history"))return;
  const body=$("#detail-body"),scroll=body.scrollTop;
  body.innerHTML=notificationContent();body.scrollTop=scroll;
  const read=await request("/api/notifications/read","PUT",{sequence:notificationState.total});
  notificationState.readThrough=Math.max(notificationState.readThrough,read.readThrough);
  notificationState.unread=Math.max(0,notificationState.total-notificationState.readThrough);updateNotificationCount();
}
async function notificationPanel(older=false) {
  if(!older)openDrawer("알림",notificationContent());
  await refreshNotifications(older);
}

function encode(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/, "");
}

function claims(token) {
  const part = token.split(".")[1].replace(/-/g,"+").replace(/_/g,"/");
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(part), character => character.charCodeAt(0))));
}

function remember(value) {
  tokens = value;
  sessionStorage.setItem("cdl-session", JSON.stringify(value));
}

async function access(minimumLifetime=30000) {
  if (!tokens) throw new Error("로그인이 필요합니다.");
  if (claims(tokens.access_token).exp * 1000 < Date.now() + minimumLifetime) {
    const proxySession = !tokens.refresh_token && config.authProxyLogin;
    renewal ??= fetch(proxySession ? "/api/auth/session" : "/api/auth/token", proxySession ? {} : {method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({grant_type:"refresh_token",refresh_token:tokens.refresh_token})})
      .then(async response => {
        if (!response.ok) {
          const error=new Error(response.status===401?"로그인이 만료되었습니다. 다시 로그인해 주세요.":"로그인 서버에 연결하지 못했습니다. 다시 연결해 주세요.");
          error.status=response.status;throw error;
        }
        const next = await response.json();
        remember({...tokens,...next});
      }).finally(() => renewal = undefined);
    await renewal;
  }
  return tokens.access_token;
}

async function request(path, method="GET", body, locally=false, target="") {
  // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
  if(/^\/api\/(workspace|dashboards|notifications|profile|controllers)(?:\/|$)/.test(path)) {
    if(!controller)await detect();
    if(!controller)throw new Error("연결된 컨트롤러가 필요합니다.");
    return fetchRequest(backendBase+path.replace("/api/",path.startsWith("/api/controllers")?"/v1/catalog/":"/v1/"),method,body,120000);
  }
  if(locally) {
    const id=targetController(target);
    if(id!==localId) return remoteRequest(id,path,method,body);
  }
  return fetchRequest((locally?backendBase:"")+path,method,body,locally ? 600000 : 120000);
}

// 교시: "백엔드 전체 API 를 노출한다."
function backendResult(value,route) {
  if(!route?.machine || !value || typeof value!=="object")return value;
  if(typeof value.url==="string") {
    const source=new URL(value.url,route.base);
    if(["http:","https:","ws:","wss:"].includes(source.protocol) && source.pathname.startsWith("/v1/")) {
      const routed=new URL(route.base+source.pathname+source.search);
      if(source.protocol==="ws:" || source.protocol==="wss:")routed.protocol=routed.protocol==="https:"?"wss:":"ws:";
      routed.searchParams.set("relay_owner",route.owner);
      value.url=routed.href;
    }
  }
  for(const child of Object.values(value))if(child && typeof child==="object")backendResult(child,route);
  return value;
}

function backendContext() {
  return {base:backendBase,machine:relayMachine,owner:claims(tokens.access_token).sub,
    handoff:localInfo?.capabilities?.includes("request-handoff")?localInfo.requestHandoff:null};
}

function controllerSessionRequest() {
  const route=backendContext();
  return (path,method,body)=>fetchRequest(route.base+path,method,body,600000,undefined,route);
}

async function fetchRequest(url,method,body,timeout,signal,endpoint) {
  const deadline=signal?AbortSignal.any([signal,AbortSignal.timeout(timeout)]):AbortSignal.timeout(timeout);
  const route=endpoint || (backendBase && url.startsWith(backendBase+"/")?backendContext():null);
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  if(route?.handoff) {
    const prefix=new URL(route.base).pathname.replace(/\/$/,""),address=new URL(url);
    return backendResult(await residentRequest(route.base,route.handoff,address.pathname.slice(prefix.length)+address.search,method,body,access,deadline),route);
  }
  const authorization=await access();
  const response=await fetch(url,{
    method,headers:{Authorization:`Bearer ${authorization}`,"Content-Type":"application/json"},
    ...(body===undefined?{}:{body:JSON.stringify(body)}),
    signal:deadline,
  }).catch(cause=>{throw new Error("서버에 연결하지 못했습니다. 연결을 확인하고 다시 실행해 주세요.",{cause});});
  const result=await response.json().catch(()=>({}));
  if(!response.ok) {const error=new Error(result.error || `요청이 완료되지 않았습니다 (${response.status}).`);error.status=response.status;throw error;}
  return backendResult(result,route);
}

async function login() {
  const returnTo=location.pathname+location.search;
  if(config.authProxyLogin) {
    const url=new URL(config.authProxyLogin,location.origin);
    // The SSO callback may live on a different host. Keep the console origin
    // as well as the current directory instead of returning to the SSO host.
    url.searchParams.set("rd",location.origin+returnTo);
    return location.assign(url.href);
  }
  const verifier = encode(crypto.getRandomValues(new Uint8Array(64)));
  const challenge = encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  const state = encode(crypto.getRandomValues(new Uint8Array(32)));
  const nonce = encode(crypto.getRandomValues(new Uint8Array(32)));
  sessionStorage.setItem("cdl-login", JSON.stringify({verifier,state,nonce,returnTo,at:Date.now()}));
  const url = new URL(`${config.issuer}/protocol/openid-connect/auth`);
  url.search = new URLSearchParams({client_id:config.clientId,response_type:"code",scope:"openid profile email",
    redirect_uri:`${location.origin}/auth/callback`,state,nonce,code_challenge:challenge,code_challenge_method:"S256"});
  location.assign(url.href);
}

async function callback() {
  const query = new URLSearchParams(location.search);
  if (location.pathname !== "/auth/callback") return;
  const pending=sessionStorage.getItem("cdl-login");
  history.replaceState({}, "", "/");
  sessionStorage.removeItem("cdl-login");
  const rejected=message=>{const error=new Error(message);error.status=401;error.preserveSession=true;return error;};
  let saved;
  try {saved=JSON.parse(pending || "null");}
  catch {throw rejected("로그인 요청을 확인할 수 없습니다. 다시 로그인해 주세요.");}
  const age=Date.now()-saved?.at;
  if(!saved || typeof saved.state!=="string" || !saved.state || saved.state!==query.get("state") ||
     typeof saved.nonce!=="string" || !saved.nonce || typeof saved.verifier!=="string" || !/^[A-Za-z0-9._~-]{43,128}$/.test(saved.verifier) ||
     !Number.isFinite(saved.at) || age<0 || age>600000) {
    throw rejected("로그인 요청을 확인할 수 없습니다. 다시 로그인해 주세요.");
  }
  // Restore the validated local destination before exchanging the one-use
  // code, so cancellation or a server error cannot discard the file address.
  if(typeof saved.returnTo==="string" && saved.returnTo.startsWith("/") && !saved.returnTo.startsWith("//") && !/[\\\u0000-\u001f\u007f]/.test(saved.returnTo)) {
    try {
      const destination=new URL(saved.returnTo,location.origin);
      if(destination.origin===location.origin && destination.pathname!=="/auth/callback")history.replaceState({},"",destination.pathname+destination.search);
    }catch { /* An invalid destination remains at the console root. */ }
  }
  routeState();
  if(query.get("error"))throw rejected("로그인 요청이 취소되었습니다.");
  if(!query.get("code"))throw rejected("로그인 요청을 확인할 수 없습니다. 다시 로그인해 주세요.");
  const response=await fetch("/api/auth/token",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({grant_type:"authorization_code",code:query.get("code"),code_verifier:saved.verifier})})
    .catch(cause=>{const error=new Error("로그인 서버에 연결하지 못했습니다. 다시 로그인해 주세요.",{cause});error.reauthenticate=true;throw error;});
  if(!response.ok) {
    const error=new Error(response.status===401?"로그인을 완료할 수 없습니다. 다시 로그인해 주세요.":"로그인 서버에 연결하지 못했습니다. 다시 로그인해 주세요.");
    error.status=response.status;error.reauthenticate=true;error.preserveSession=true;throw error;
  }
  let result,identity;
  try {result=await response.json();identity=claims(result.id_token);}
  catch {throw rejected("로그인 응답의 사용자 정보를 확인할 수 없습니다.");}
  if(!identity || identity.nonce!==saved.nonce || identity.iss!==config.issuer || identity.aud!==config.clientId || typeof result.access_token!=="string" || !result.access_token) {
    throw rejected("로그인 응답의 사용자 정보를 확인할 수 없습니다.");
  }
  remember(result);
}

async function logout() {releaseFilePreview();modec.clearFiles();
  ++routeRequest;stopDesktop();desktopTarget="";
  projections.clear();workspaceInventory.clear();
  directoryCatalog.clear();previewCatalog.clear();fileLocations.clear();fileDetailQueries.clear();desktopCapabilities.clear();desktopCapabilityQueries.clear();desktopCapabilityRevisions.clear();
  for (const session of fileSessions.values()) session.close();
  fileSessions.clear();
  if (controller) await request("/v1/logout", "POST", {}, true).catch(() => {});
  const id = tokens?.id_token;
  tokens = undefined;
  sessionStorage.removeItem("cdl-session");
  sessionStorage.removeItem("cdl-login");
  const url = new URL(`${config.issuer}/protocol/openid-connect/logout`);
  url.search = new URLSearchParams({client_id:config.clientId,post_logout_redirect_uri:location.origin + "/",...(id ? {id_token_hint:id} : {})});
  if(config.authProxyLogout) {
    url.searchParams.delete("post_logout_redirect_uri");
    const proxy=new URL(config.authProxyLogout);proxy.searchParams.set("rd",url.href);
    return location.assign(proxy.href);
  }
  location.assign(url.href);
}

// 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
const browserPlatform = () => /Windows/i.test(navigator.userAgent)?"windows":/Mac/i.test(navigator.userAgent)?"macos":"linux";
async function detect() {
  detecting ??= (async()=>{
    const previous=localId;
    let available=false;
    let base=config.controllerUrl,machine="";
    try {
      // 교시: "실사용자는 다중컨트롤러를 절대 운용하지 않는다."
      // The installed resident retains its configured address across updates.
      const response=await fetch(config.controllerUrl+"/v1/info",{signal:AbortSignal.timeout(3500)});
      if(!response.ok)throw response.status;
      const info=await response.json();
      if(info.controller!==true)throw new Error("컨트롤러 연결을 확인하고 있습니다.");
      localInfo=info;localId=localInfo.controllerId;available=true;
    } catch { /* Automatic discovery retains the last inventory. */ }
    // 교시: "GET 으로 현재 사용자의 살아있는 컨트롤러를 조회한 다음, 그 중 하나를 활용하고, 하나도 없으면 설치 안내 페이지로 리디렉션한다."
    if(!available && tokens) {
      const authorization=await access();
      const response=await fetch("/relay",{headers:{Authorization:`Bearer ${authorization}`},signal:AbortSignal.timeout(10000)});
      if(!response.ok) {
        const error=new Error("컨트롤러 연결 목록을 불러오는 중입니다.");error.status=response.status;throw error;
      }
      const controllers=await response.json();
      if(!Array.isArray(controllers))throw new Error("컨트롤러 연결 목록을 불러오는 중입니다.");
      const candidates=[...controllers.filter(item=>item.machine===relayMachine),...controllers.filter(item=>item.machine!==relayMachine)];
      for(const remote of candidates) {
        if(typeof remote.machine!=="string" || !remote.machine)continue;
        const target=location.origin+"/relay/"+encodeURIComponent(remote.machine);
        const infoResponse=await fetch(target+"/v1/info",{headers:{Authorization:`Bearer ${authorization}`},signal:AbortSignal.timeout(5000)}).catch(()=>undefined);
        if(!infoResponse?.ok)continue;
        const info=await infoResponse.json().catch(()=>undefined);
        if(info?.controller!==true)continue;
        localInfo=info;localId=info.controllerId;base=target;machine=remote.machine;available=true;break;
      }
      if(!available && controllers.length)throw new Error("등록된 컨트롤러에 연결하는 중입니다.");
    }
    if(!available) {localInfo=undefined;localId="";relayAccount="";}
    if(previous!==localId) {local=undefined;localTelemetry=undefined;relayAccount="";}
    backendBase=base;relayMachine=machine;
    controller=available;
    if(controller && installRedirected) {installRedirected=false;view="overview";writeRoute(routeURL(view,""),true);}
    if(!controller && user) {installRedirected=true;view="installation";writeRoute(routeURL(view,""),true);}
    const indicator=$("#controller-indicator");
    indicator.className=`connection${controller?" connected":""}`;
    indicator.lastElementChild.textContent=controller?(relayMachine?"연결됨":"이 기기에 연결됨"):"이 기기";
  })().finally(()=>detecting=undefined);
  return detecting;
}
async function readLocalTelemetry() {
  if(!controller || !user || !localInfo?.capabilities?.includes("telemetry"))return false;
  samplingLocal ??= (async()=>{
    const id=localId,owner=user.sub;
    const sample=await request("/v1/telemetry","GET",undefined,true,id);
    if(id!==localId || owner!==user?.sub)return false;
    localTelemetry={controller:id,owner,sample};
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    const field=$('#dialog select[data-mount-controller]'),locations=sample.mountLocations || [];
    if(field?.dataset.mountController===id && [...field.options].map(option=>option.value).join()!==locations.join()) {
      const selected=field.value;
      field.replaceChildren(...locations.map(path=>new Option(path,path)));
      if(locations.includes(selected))field.value=selected;
    }
    return true;
  })().finally(()=>samplingLocal=undefined);
  return samplingLocal;
}
const desktop = () => !/Android|iPhone|iPad|iPod/i.test(navigator.userAgent);
const bytes = value => {
  const number = Number(value || 0);
  if (number < 1024) return `${number} B`;
  const exponent = Math.min(4, Math.floor(Math.log2(number) / 10));
  return `${(number / 1024 ** exponent).toFixed(exponent > 1 ? 1 : 0)} ${["B","KiB","MiB","GiB","TiB"][exponent]}`;
};
const heading = (title, subtitle, actions = "") => `<div class="page-heading"><div><h1>${title}</h1></div><div class="actions">${actions}</div></div>`;
const empty = (title, text, action = "") => `<div class="empty"><div class="empty-symbol">◫</div><h3>${title}</h3><p>${text}</p>${action}</div>`;
const button = (action, text, variant = "", data = "") => `<button class="button ${variant}" data-action="${action}" ${data}>${text}</button>`;

// 교시: "설치 안내 페이지엔 현재 OS 의 심볼 이미지를 적극 사용하라. 인터넷에서 다운받아 사용하라. OS 인식에 실패한 경우, Linux 를 기본값으로 한다."
// 교시: "컨트롤러 설치 안내 페이지는 소개 페이지이자, 홍보 페이지이기도 하다. 소개 정보를 포함하라."
function introduction() {
  const platform=installationPlatform || browserPlatform(),download=config.downloads?.[platform];
  const origin=new URL(config.releaseManifest).origin;
  const distributions={ubuntu:"Ubuntu",debian:"Debian",fedora:"Fedora",rhel:"Red Hat Enterprise Linux",rocky:"Rocky Linux",almalinux:"AlmaLinux",suse:"SUSE",opensuse:"openSUSE",arch:"Arch Linux",alpine:"Alpine Linux",windows:"Windows",macos:"macOS"};
  // 교시: "설치 안내 페이지에는 Windows 의 MSIX 를 사용자에게 노출하지 마라. 언급도 하지 마라."
  // 교시: "curl | sh 대신 winget 설치 명령어를 노출하며, winget 다운로드 링크도 제거한다."
  const packages=installationPackages.filter(item=>platform!=="windows" && item.platform===platform);
  const native=platform==="macos" && download && !packages.length?`<a class="button primary" href="${escape(download)}">${icon("download")}Download package</a>`:"";
  // 교시: "curl | bash 의 1줄짜리 설치 스크립트를 보여야 한다. 모든 주요 OS 를 지원해야 한다."
  // 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른 설치 과정이 일절 없어야 한다."
  const command=platform==="windows"?`<span class="command-program">winget</span> source add <span class="command-option">--name</span> DataPond <span class="command-option">--arg</span> <span class="command-url">${escape(origin)}/winget</span> <span class="command-option">--type</span> Microsoft.Rest <span class="command-option">--accept-source-agreements</span>\n<span class="command-program">winget</span> install <span class="command-option">--id</span> <span class="command-url">HoKim.DataPond</span> <span class="command-option">--exact --source</span> DataPond <span class="command-option">--silent --accept-package-agreements --accept-source-agreements</span>`:`<span class="command-program">curl</span> <span class="command-option">-fsSL</span> <span class="command-url">${escape(origin)}</span> <span class="command-pipe">|</span> <span class="command-program">sh</span>`;
  const shell=`<div class="installation-command"><code>${command}</code><button class="button" data-action="installation-copy" aria-label="Copy installation command">${icon("copy")}</button></div>`;
  const downloads=packages.map(item=>`<a class="button" href="${escape(item.url)}">${icon("download")}<span>${escape(distributions[item.distribution] || platformName(item.platform))}${item.release==="any"?"":` ${escape(item.release)}`} ${escape(item.arch)}</span><small>${escape(item.format==="pacman"?"pkg.tar.zst":item.format.toUpperCase())}</small></a>`).join("");
  // 교시: "모든 UI/UX 는 KISS 철학에 맞춰 최소화되어야 한다."
  const availability=platform!=="windows" && !downloads && !native?`<p class="installation-availability" role="status">${installationCatalog==="loading"?"Loading packages.":installationCatalog==="failed"?"Connecting to the package server.":"Preparing packages for this operating system."}</p>`:"";
  const guidance=platform==="linux"?"Choose a package for your distribution or run the installation command.":platform==="windows"?"Run these commands as administrator to install Data Pond.":"Use the installation command for your operating system.";
  const features=[
    ["folder","Files and drives","Browse files and mount them as drives."],
    ["server","Resource discovery","Find computing, storage and network resources automatically."],
    ["monitor","Remote access","Open your device screen and control it from the console."],
  ];
  return `<section class="installation"><header class="installation-intro">${icon("data-pond")}<h1>Data Pond</h1><p>Access your device's files and resources from the web.</p></header><ul class="installation-features">${features.map(([symbol,title,description])=>`<li>${icon(symbol)}<div><h2>${title}</h2><p>${description}</p></div></li>`).join("")}</ul><div class="installation-platforms" role="group" aria-label="Operating system">${["windows","macos","linux"].map(os=>`<button class="button" data-action="installation-platform" data-id="${os}" aria-pressed="${os===platform}"><img src="/assets/os-${os}.svg" alt="">${platformName(os)}</button>`).join("")}</div><div class="installation-download"><img class="installation-os" src="/assets/os-${platform}.svg" alt="${platformName(platform)}"><h2>${platformName(platform)} controller</h2><p>${guidance}</p>${native}${shell}<div class="installation-packages">${downloads}</div>${availability}</div></section>`;
}

async function readInstallationPackages() {
  const catalog=new URL("installers.tsv",config.releaseManifest);
  const response=await fetch(catalog,{cache:"no-cache",credentials:"omit"});
  if(!response.ok)throw Error("설치 파일 목록을 가져오지 못했습니다.");
  const seen=new Set(),packages=[];
  for(const line of (await response.text()).split(/\r?\n/)) {
    if(!line)continue;
    const columns=line.split("\t");
    if(columns.length!==7)throw Error("설치 파일 목록을 확인할 수 없습니다.");
    const [platform,distribution,release,arch,format,,file]=columns;
    const formats={linux:["deb","rpm","pacman","apk"],macos:["pkg"],windows:["msix","winget"]};
    if(!formats[platform]?.includes(format) || !file.match(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/))throw Error("설치 파일 목록을 확인할 수 없습니다.");
    const key=[platform,distribution,release,arch,format].join("/");
    if(seen.has(key))throw Error("설치 파일 목록을 확인할 수 없습니다.");
    seen.add(key);
    packages.push({platform,distribution,release,arch,format,url:new URL(file,catalog).href});
  }
  installationPackages=packages;
  installationCatalog="ready";
  if(user && view==="installation")render();
}

function overview() {
  if(!dashboards.loaded)return dashboards.failed();
  const page=dashboards.page(view==="dashboards"?dashboardId:dashboards.state.default);
  if(!page)return dashboardId?heading("대시보드를 찾을 수 없습니다","저장된 대시보드에서 선택해 주세요.",dashboards.button("library","대시보드 열기")):dashboards.library();
  const list=resources(), hosts=devices(), metric=aggregate(hosts), disks=metric.disks.sort((a,b)=>a.availableBytes/a.totalBytes-b.availableBytes/b.totalBytes);
  const inventory=presentation.inventoryCounts(hosts,list);
  const attention=[];
  for(const item of hosts)if(!online(item.info.id))attention.push({color:"red",title:controllerName(item.info.id),text:"기기 연결을 확인해 주세요",action:"device-details",id:item.info.id});
  for(const resource of list)if(resource.details?.discoveryError)attention.push({color:"amber",title:resource.name,text:"리소스 조사 상태를 확인해 주세요",action:"details",id:resource.id});
  for(const disk of disks)if(disk.availableBytes/disk.totalBytes<.1)attention.push({color:"amber",title:disk.host,text:`${presentation.volumeName(disk)} · 사용 가능 ${bytes(disk.availableBytes)}`,action:"device-details",id:disk.controller});
  const counts=[["server","노드",inventory.nodes,"resources"],["hard-drive","파일시스템",inventory.filesystems,"files"],["network","네트워크",inventory.networks,"topology"],["server","클러스터",inventory.clusters,"resources"],["shield-check","보안",hosts.filter(item=>item.revoked).length?`${hosts.filter(item=>item.revoked).length}개 해제`:"계정 인증","security-details"],["graduation-cap","수업 · 원격 실습",`${metric.sessions}개 세션`,"desktop"]];
  const widget=item=>{
    const title=fallback=>escape(item.title || fallback);
    if(item.kind==="cpu")return gauge(item.title || "컴퓨팅",metric.cores?`${metric.busyCores.toFixed(1)} / ${metric.cores} 코어`:"—","연결된 기기 합계",metric.cpuPercent,"blue","cpu");
    if(item.kind==="memory")return gauge(item.title || "메모리",metric.memory?bytes(metric.memory-metric.freeMemory):"—",metric.memory?`전체 ${bytes(metric.memory)}`:"",metric.memoryPercent,"violet","memory-stick");
    if(item.kind==="storage")return gauge(item.title || "스토리지",metric.storage?bytes(metric.storage-metric.freeStorage):"—",metric.storage?`사용 가능 ${bytes(metric.freeStorage)}`:"",metric.storagePercent,"teal","hard-drive");
    if(item.kind==="traffic")return gauge(item.title || "트래픽",metric.interfaces?`${((metric.received+metric.transmitted)*8/1e6).toFixed(1)} Mbps`:"—",metric.interfaces?`수신 ${bytes(metric.received)}/s · 송신 ${bytes(metric.transmitted)}/s`:"",metric.trafficPercent,"orange","network");
    if(item.kind==="resources")return `<div class="widget-resource-summary">${item.title?`<h2>${title("")}</h2>`:""}<div class="overview-categories">${counts.map(([symbol,label,count,action])=>`<button class="overview-category" data-action="${action}">${icon(symbol)}<span>${label}<strong>${escape(count)}</strong></span></button>`).join("")}</div></div>`;
    // 교시: "VPN 활성화 시 네트워크 토폴로지에도 점선으로 표기해야 한다."
    if(item.kind==="topology")return `<section class="panel widget-network"><div class="panel-head"><h2>${title("연결 지도")}</h2>${button("topology","전체 보기","small")}</div><div class="network-preview"><svg data-dashboard-graph class="topology" role="group" tabindex="0" aria-label="리소스 연결 그래프"></svg></div><div class="graph-legend"><span><i class="legend-line management"></i>워크스페이스 관리 연결</span>${list.some(resource=>resource.details?.vpn?.peers?.some(peer=>peer.connected))?'<span><i class="legend-line vpn"></i>VPN</span>':""}</div></section>`;
    if(item.kind==="attention")return `<section class="panel"><div class="panel-head"><h2>${title("확인할 사항")}</h2>${status(attention.some(item=>item.color==="red")?"red":attention.length?"amber":"green",`${attention.length}건`)}</div><div class="attention-list">${attention.map(item=>`<button class="attention-item" data-action="${item.action}" data-id="${escape(item.id)}"><span class="status-dot ${item.color}"></span><span><strong>${escape(item.title)}</strong><small>${escape(item.text)}</small></span>${icon("chevron-right")}</button>`).join("") || `<div class="all-clear">${status("green")}<strong>주의가 필요한 항목이 없습니다</strong></div>`}</div></section>`;
    if(item.kind==="volumes")return `<section class="panel"><div class="panel-head"><h2>${title("스토리지 여유 공간")}</h2>${button("files","전체 보기","small")}</div><div class="storage-summary">${disks.map(disk=>`<button class="storage-summary-row" data-action="device-details" data-id="${escape(disk.controller)}"><span>${escape(disk.host)} <small>${escape(presentation.volumeName(disk))}</small></span>${capacity(disk.totalBytes,disk.availableBytes)}</button>`).join("") || `<p class="widget-empty">연결된 파일시스템이 없습니다.</p>`}</div></section>`;
    if(item.kind==="desktops")return `<section class="panel"><div class="panel-head"><h2>${title("원격 실습")}</h2>${button("desktop","전체 보기","small")}</div><div class="widget-device-list">${hosts.map(device=>`<div class="widget-device-row"><button data-action="device-details" data-id="${escape(device.info.id)}">${status(online(device.info.id)?"green":"red")}<span><strong>${escape(controllerName(device.info.id))}</strong><small>${platformName(device.info.platform)} · ${Number(device.telemetry?.desktopSessions || 0)}개 세션</small></span></button>${button("desktop-connect","화면 열기","small",`data-id="${escape(device.info.id)}" ${controlAttributes(device.info.id)}`)}</div>`).join("") || `<p class="widget-empty">연결된 기기가 없습니다.</p>`}</div></section>`;
    if(item.kind==="security")return `<section class="panel"><div class="panel-head"><h2>${title("접근 상태")}</h2>${button("security-details","계정 보기","small")}</div><div class="widget-security-summary">${icon("shield-check")}<div><strong>${escape(user.username)}</strong><span>Keycloak 인증</span></div></div><div class="widget-device-list">${hosts.map(device=>`<div class="widget-device-row"><button data-action="device-details" data-id="${escape(device.info.id)}">${status(device.revoked?"red":online(device.info.id)?"green":"amber")}<span><strong>${escape(controllerName(device.info.id))}</strong><small>${device.revoked?"접근 해제됨":"접근 허용됨"}</small></span></button></div>`).join("")}</div></section>`;
    return "";
  };
  return heading(escape(page.name),"자원 사용 현황과 주의가 필요한 항목입니다.",dashboards.toolbar(page.id))+dashboards.layout(page,widget);
}

function storageCapacity(resource,mount=allMounts().find(item=>item.resource===resource.sourceId && item.controller===localId)) {
  const disks=deviceRecord(resource.controller)?.telemetry?.disks || [];
  const disk=disks.find(disk=>disk.mountPoint===(mount?.target || resource.details?.mountPoint)) || disks.find(disk=>disk.name===resource.name);
  return capacity(disk?.totalBytes ?? resource.details?.totalBytes,disk?.availableBytes ?? resource.details?.availableBytes);
}
let inventoryRows=[],inventoryColumns=4,inventoryMounts=[],inventoryAllMounts=[];
const inventoryTable=new ResourceTable({
  key:item=>item.groupTitle!==undefined?`group:${item.groupTitle}`:item.id,
  height:item=>item.groupTitle!==undefined?44:160,
  enabled:item=>item.groupTitle===undefined,
  render:item=>item.groupTitle!==undefined?`<th colspan="${inventoryColumns}" class="inventory-group" scope="rowgroup">${escape(item.groupTitle)} <span>${item.count}</span></th>`:resourceTableRow(item),
});
function resourceTableRow(resource) {
    const attached=inventoryMounts.find(mount=>mount.resource===resource.sourceId && !mount.path && mount.controller===localId);
    // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
    const removable=!attached && resource.controller===localId && resource.details?.filesystem==="wasm-direct-fs" && !!resource.details?.mountPoint;
    const unavailable=!!historical || !!resource.controller && !online(resource.controller), storage=["cephfs","wasm-direct-fs","block-device","persistent-volume"].includes(resource.kind);
    return `<td><div class="resource-icon"><span>${icon(presentation.symbols[resource.kind] || "server")}</span><div><button class="text-button resource-name" title="${escape(resource.name)}" data-action="details" data-id="${escape(resource.id)}">${escape(resource.name)}</button><div class="resource-meta">${presentation.names[resource.kind] || escape(resource.kind)}</div></div></div>${storage?storageCapacity(resource,inventoryAllMounts.find(mount=>mount.resource===resource.sourceId && !mount.path && mount.controller===localId) || null):""}</td><td><div class="resource-host" title="${escape(controllerName(resource.controller))}">${escape(controllerName(resource.controller))}</div><div class="resource-meta">${escape(resource.group || "공통")} · ${escape(resource.namespace || "default")}</div></td><td>${status(stateOf(resource,!unavailable),attached&&!unavailable?"마운트됨":undefined)}</td><td><div class="actions">${storage?button(attached?"umount":removable?"unmount-volume":"mount",attached||removable?"연결 해제":"마운트","small",`data-id="${escape(attached?.id || resource.id)}" ${controlAttributes(attached?.controller || mountController(resource))}`):""}${button("details","자세히 보기","small",`data-id="${escape(resource.id)}"`)}</div></td>`;
}
function table(list,groups) {
  if(!list.length)return empty("리소스가 없습니다","");
  inventoryAllMounts=allMounts();inventoryMounts=inventoryAllMounts.filter(mount=>mount.state==="mounted");
  inventoryRows=groups?[...groups].flatMap(([name,rows])=>[{groupTitle:name,count:rows.length},...rows]):list;
  return `<div class="table-wrap"><table id="inventory-table" class="inventory-table" aria-rowcount="${inventoryRows.length+1}"><colgroup>${[34,28,15,23].map(width=>`<col data-inventory-width="${width}">`).join("")}</colgroup><thead><tr aria-rowindex="1"><th>이름</th><th>기기 · 그룹</th><th>상태</th><th>관리</th></tr></thead><tbody id="inventory-rows"></tbody></table></div>`;
}

// 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다니까?"
function resourceView() {
  const list = resources().filter(resource => [resource.name,resource.kind,resource.group,resource.namespace,resource.machine].join(" ").toLowerCase().includes(search.toLowerCase()));
  // 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
  const groups = Map.groupBy(list, resource => groupBy === "category" ? names[resource.kind] || resource.kind : groupBy === "machine" ? controllerName(resource.controller) : resource[groupBy] || "Local");
  return heading("리소스", "") +
    `<section class="panel"><div class="toolbar"><input id="search" aria-label="리소스 검색" placeholder="리소스 검색…" value="${escape(search)}"><div><select id="group-by" aria-label="리소스 그룹화"><option value="category" ${groupBy === "category" ? "selected" : ""}>카테고리별</option><option value="group" ${groupBy === "group" ? "selected" : ""}>그룹별</option><option value="machine" ${groupBy === "machine" ? "selected" : ""}>기기별</option></select></div></div>${table(list,groups)}</section>`;
}

function topologyView() {
  const data=graphData(),counts={green:0,amber:0,red:0};
  for(const node of data.vertices)if(node.kind!=="workspace")counts[node.color || "amber"]++;
  return heading("토폴로지","")+
    `<section class="panel topology-panel"><div class="topology-toolbar"><div class="graph-summary"><strong>전체 연결</strong><span>${data.vertices.length-1}개 리소스 · ${data.edges.length}개 연결</span></div><div class="graph-states">${Object.entries(counts).map(([color,count])=>status(color,String(count))).join("")}</div><label class="graph-search">${icon("search")}<input data-graph-search aria-label="토폴로지 검색" placeholder="이름으로 연결 찾기"><span data-graph-results aria-live="polite"></span></label></div><div class="topology-stage"><svg id="topology" class="topology" role="group" tabindex="0" aria-label="네트워크와 리소스 연결 그래프. 방향키로 이동하고 더하기와 빼기로 확대합니다."></svg><div class="graph-controls"><button class="button icon-button" data-graph="out" aria-label="축소">−</button><output data-graph-scale aria-label="확대 비율">100%</output><button class="button icon-button" data-graph="in" aria-label="확대">+</button><span></span><button class="button" data-graph="collapse" aria-label="리소스 그룹 모두 접기">${icon("network")}모두 접기</button><button class="button" data-graph="fit">${icon("maximize")}화면 맞춤</button></div></div><div class="graph-legend"><span><i class="legend-line"></i>조사된 연결</span><span><i class="legend-line management"></i>관리·포함 관계</span>${data.edges.some(edge=>edge.kind==="vpn")?'<span><i class="legend-line vpn"></i>VPN</span>':""}<span class="graph-help">노드 선택 · 휠로 확대 · 드래그로 이동</span></div></section>`;
}
function graph() {
  for(const graph of topologyGraphs)graph.dispose();topologyGraphs=[];topologyGraph=undefined;
  const scope=`${selected}/${routeRevision}`;
  if(view==="topology"&&!topologyViews.has(scope))topologyViews.set(scope,{});
  for(const svg of main.querySelectorAll("#topology,[data-dashboard-graph]")) {
    const instance=new Topology(svg,graphData(view!=="topology"),{
      compact:view!=="topology",state:view==="topology"?topologyViews.get(scope):{},
      open:vertex=>{topologyGraph=instance;openTopologyNode(vertex);},
    });
    topologyGraphs.push(instance);topologyGraph ??= instance;
  }
}

function openTopologyNode(vertex) {
  if(vertex.members) {
    openDrawer(vertex.name,`<div class="detail-summary"><span class="detail-symbol">${icon(vertex.symbol)}</span><div><h3>${escape(vertex.name)}</h3>${status(vertex.color,`${vertex.members.length}개`)}</div></div><p class="detail-description">${escape(controllerName(vertex.controller))}</p><div class="topology-members">${vertex.members.map(node=>`<button class="attention-item" data-action="topology-node" data-id="${escape(node.id)}"><span class="status-dot ${node.color || "amber"}"></span><span>${escape(node.name || node.hostname || presentation.names[node.kind] || vertex.name)}</span>${icon("chevron-right")}</button>`).join("")}</div><div class="drawer-actions">${button("topology-expand","그래프에서 펼치기","primary",`data-id="${escape(vertex.id)}"`)}</div>`);return;
  }
  if(vertex.id.startsWith("view:host:")) {
    deviceDetails(vertex.controller);
    if(vertex.children?.length)$("#detail-body").insertAdjacentHTML("beforeend",`<div class="drawer-actions">${button("topology-expand",`연결된 자원 ${vertex.children.length}개 펼치기`,"primary",`data-id="${escape(vertex.id)}"`)}</div>`);
    return;
  }
  if(vertex.resource)return showDetails(vertex.resource);
  showDetails(vertex);
}

// 교시: "헤더 이름을 눌러 정렬할 수 있어야 한다."
const fileColumn=(order,key,label)=>`<th scope="col" aria-sort="${order.key===key?(order.direction===1?"ascending":"descending"):"none"}">${button("file-sort",`${label}<span aria-hidden="true">${order.key===key?(order.direction===1?"↑":"↓"):"↕"}</span>`,"sort-button",`data-id="${key}"`)}</th>`;
function filesView() {
  if(fileLocation) {
    const parts=fileDirectory.path.split("/").filter(Boolean), writable=fileWritable();
    const crumb=(label,path,current=false)=>button("file-folder",escape(label),"small",`data-id="${escape(path)}" data-folder="${escape(path)}" ${controlAttributes(fileLocation.controller)}${current?' aria-current="location"':""}`);
    const entries=fileDirectory.order?.key===fileSort.key && fileDirectory.order.direction===fileSort.direction?fileDirectory.entries:[...fileDirectory.entries].sort((a,b)=>Number(b.directory)-Number(a.directory) || fileSort.direction*(fileSort.key==="name"?fileCollator.compare(a.name,b.name):fileSort.key==="type"?fileCollator.compare(fileKind(a).label,fileKind(b).label):(a[fileSort.key] || 0)-(b[fileSort.key] || 0)) || fileCollator.compare(a.name,b.name));
    fileRows=entries;
    const column=(key,label)=>fileColumn(fileSort,key,label);
    return heading(escape(fileLocation.name),"",button("file-benchmark","성능 측정","small"))+
      `<section class="panel file-browser" aria-busy="${fileLoading}" data-folder="${escape(fileDirectory.path)}"><div class="file-toolbar"><nav class="file-breadcrumb" aria-label="파일시스템 경로">${button("file-home","/","small",'aria-label="모든 파일시스템"')}<span aria-hidden="true">›</span>${crumb(fileLocation.name,"",!parts.length)}${parts.map((part,index)=>`<span aria-hidden="true">›</span>${crumb(part,parts.slice(0,index+1).join("/"),index===parts.length-1)}`).join("")}</nav><div class="actions"><label class="file-execution"><input id="file-remote-execution" type="checkbox" ${fileRemoteExecution?"checked":""}>원격으로 실행</label>${button("file-mkdir",`${icon("folder-plus")}새 폴더`,"small",`${controlAttributes(fileLocation.controller)}${writable?"":" disabled"}`)}<label class="button small upload-button">${icon("file-up")}파일 업로드<input type="file" id="file-upload" multiple hidden ${writable?"":"disabled"}></label><label class="button small upload-button">${icon("upload")}폴더 업로드<input type="file" id="directory-upload" multiple webkitdirectory hidden ${writable?"":"disabled"}></label></div><div class="file-drop-hint" aria-live="polite" hidden></div></div><div class="table-wrap"><table class="file-table" aria-rowcount="${(fileDirectory.total ?? entries.length)+1}"><thead><tr>${column("name","이름")}${column("modified","수정한 날짜")}${column("size","크기")}${column("type","종류")}</tr></thead><tbody id="file-rows"></tbody></table></div>${!fileLoading&&!fileError&&!entries.length?empty("빈 폴더입니다","파일이나 폴더를 이곳에 끌어 놓으세요."):""}${fileError?`<div class="file-retry">${status("red")}</div>`:""}${fileDirectory.next!==null && fileDirectory.next!==undefined?`<div class="panel-foot">${button("file-more","더 보기","",`${controlAttributes(fileLocation.controller)}${fileLoading?" disabled":""}`)}</div>`:""}</section>`;
  }
  if(fileRoute || fileRouteError) return heading("파일시스템","파일과 폴더를 관리하세요.")+
    `<section class="panel file-browser" aria-busy="${fileLoading}"><nav class="file-toolbar file-breadcrumb" aria-label="파일시스템 경로">${button("file-home","/","small",'aria-label="모든 파일시스템"')}${fileRoute?.path.split("/").filter(Boolean).map((part,index,parts)=>`<span aria-hidden="true">›</span>${button("file-route-path",escape(part),"small",`data-id="${escape(parts.slice(0,index+1).join("/"))}"`)}`).join("") || ""}</nav>${fileRouteError?`<div class="file-retry">${status("red","")}<span>${escape(fileRouteError)}</span></div>`:""}</section>`;
  const ids=new Set([...fileLocations.keys(),...records().map(item=>item.info.id),...(controller?[localId]:[])]);
  const hosts=new Map([...ids].map(id=>[id,controllerName(id)])),needle=search.trim().toLocaleLowerCase();
  const root=location=>/^([a-z]:[\\/]?|\/|\/host\/?|\/System\/Volumes\/Data)$/i.test(location.mountPoint || "");
  // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
  const compare=(a,b)=>fileRootSort.direction*(fileRootSort.key==="size"?(a.availableBytes || 0)-(b.availableBytes || 0):fileCollator.compare(fileRootSort.key==="device"?hosts.get(a.controller):fileRootSort.key==="type"?a.filesystem:a.name,fileRootSort.key==="device"?hosts.get(b.controller):fileRootSort.key==="type"?b.filesystem:b.name));
  const locations=presentation.filesystemRoots([...ids].flatMap(catalogLocations),records(),localId).filter(location=>!needle || `${location.name} ${hosts.get(location.controller)} ${location.filesystem || ""}`.toLocaleLowerCase().includes(needle)).sort((a,b)=>Number(b.controller===localId)-Number(a.controller===localId) || compare(a,b) || Number(root(b))-Number(root(a)) || fileCollator.compare(hosts.get(a.controller),hosts.get(b.controller)));
  fileCatalogItems=locations;
  return heading("파일시스템","")+
    `<section class="panel file-browser"><div class="file-toolbar"><nav class="file-breadcrumb" aria-label="파일시스템 경로">${button("file-home","/","small",'aria-label="모든 파일시스템" aria-current="location"')}</nav><input type="search" id="search" aria-label="파일시스템 검색" placeholder="파일시스템 검색" value="${escape(search)}"></div><div class="table-wrap"><table class="file-table file-roots" aria-label="파일시스템" aria-rowcount="${locations.length+1}"><thead><tr>${fileColumn(fileRootSort,"name","이름")}${fileColumn(fileRootSort,"device","기기")}${fileColumn(fileRootSort,"size","용량")}${fileColumn(fileRootSort,"type","종류")}</tr></thead><tbody id="file-catalog"></tbody></table></div>`+
    (fileRequests.size || records().some(item=>online(item.info.id)&&!fileLocations.has(item.info.id)&&!fileErrors.has(item.info.id))?"":!locations.length&&!fileErrors.size?empty("파일시스템이 없습니다",""):"")+
    [...fileErrors.keys()].map(id=>`<div class="file-retry">${status("red")}<span>${escape(controllerName(id))}</span></div>`).join("")+`</section>`;
}
function releaseFilePreview() {
  if(filePreview?.url)URL.revokeObjectURL(filePreview.url);
  filePreview=undefined;
}
function paintFilePreview(type,url,name,preview=$("#file-preview")) {
  if(type.startsWith("image/")){const image=new Image();image.alt=name;image.src=url;image.draggable=false;preview.replaceChildren(image);}
  else if(/^(audio|video)\//.test(type)){const media=document.createElement(type.split("/")[0]);media.src=url;media.controls=true;media.preload="metadata";preview.replaceChildren(media);}
}
async function inspectAttachment(row,index) {
  const file=row.files[index],kind=fileKind(file),id=`${row.id}/${index}`,channel=modec.channelInfo(row.channel),provider=modec.transport(channel?.identity.transport);
  openDrawer(file.name,`<div class="file-preview" id="file-preview"><span class="file-hero-emoji" aria-hidden="true">${kind.emoji}</span></div><div class="detail-summary file-summary"><div><h3>${escape(file.name)}</h3><p>${escape(kind.label)}</p></div></div>${presentation.properties([["크기",bytes(file.bytes)],["받은 날짜",new Date(row.receivedAt).toLocaleString("ko-KR")],["채널",provider.name],["보낸 사람",modec.senderName(row)]])}<div class="drawer-actions file-actions">${button("modec-save-file",icon("folder")+"파일시스템에 저장","primary",`data-id="${id}"`)}${button("modec-message",icon("messages-square")+"대화 보기","",`data-id="${row.id}"`)}</div>`);
  const sequence=fileInspector;
  loadFileLocations().catch(()=>{});
  const text=/\.(txt|md|csv|log)$/i.test(file.name)&&file.bytes<=1024*1024;
  if((!kind.mime&&!text)||file.bytes>64*1024*1024)return;
  try {
    const bytes=await modec.fileBytes(row,index);
    if(sequence!==fileInspector)return;
    const preview=$("#file-preview");
    if(text){const content=document.createElement("pre");content.className="file-text-preview";content.textContent=new TextDecoder().decode(bytes);preview.replaceChildren(content);return;}
    const blob=new Blob([bytes],{type:kind.mime}),url=URL.createObjectURL(blob);filePreview={url,blob};
    paintFilePreview(kind.mime,url,file.name,preview);
  }catch(error){if(sequence===fileInspector)notice(error.message,true);}
}
async function saveAttachment(row,index) {
  const file=row.files[index];let destination,directory="",sequence=0,entries=[],offset,container,submit;
  const available=()=>destination&&online(destination.controller)&&!destination.readOnly;
  const roots=()=>presentation.filesystemRoots([...fileLocations.keys()].flatMap(catalogLocations),records(),localId).sort((a,b)=>Number(b.controller===localId)-Number(a.controller===localId)||controllerName(a.controller).localeCompare(controllerName(b.controller),"ko",{numeric:true})||a.name.localeCompare(b.name,"ko",{numeric:true}));
  const draw=(confirmed=false)=>{
    const parts=directory.split("/").filter(Boolean);
    submit.disabled=!available();
    container.innerHTML=`<nav class="file-breadcrumb" aria-label="저장할 폴더 경로"><button type="button" class="button small" data-attachment-home>/</button>${destination?`<span aria-hidden="true">›</span><button type="button" class="button small" data-attachment-folder="">${escape(destination.name)}</button>${parts.map((part,i)=>`<span aria-hidden="true">›</span><button type="button" class="button small" data-attachment-folder="${escape(parts.slice(0,i+1).join("/"))}"${i===parts.length-1?' aria-current="location"':""}>${escape(part)}</button>`).join("")}`:""}</nav><div class="folder-picker">${destination?entries.filter(entry=>entry.directory).map(entry=>`<button type="button" class="folder-choice" data-attachment-folder="${escape([directory,entry.name].filter(Boolean).join("/"))}"><span aria-hidden="true">📁</span><span>${escape(entry.name)}</span>${icon("chevron-right")}</button>`).join("")+(confirmed&&!entries.some(entry=>entry.directory)?'<p class="folder-empty">하위 폴더가 없습니다.</p>':"")+(offset!==undefined&&offset!==null?'<button type="button" class="button small folder-more" data-attachment-more>더 보기</button>':""):roots().map((location,i)=>`<button type="button" class="folder-choice" data-attachment-root="${i}"${!online(location.controller)||location.readOnly?' disabled':""}><span aria-hidden="true">📁</span><span><strong>${escape(location.name)}</strong><small>${escape(controllerName(location.controller))}</small></span>${status(online(location.controller)?"green":"red","")}</button>`).join("")+(confirmed&&!roots().length?'<p class="folder-empty">연결된 파일시스템이 없습니다.</p>':"")}</div>`;
    container.querySelector('[data-attachment-home]').onclick=()=>{++sequence;destination=undefined;directory="";entries=[];offset=undefined;draw(true);};
    container.querySelectorAll('[data-attachment-root]').forEach(button=>button.onclick=()=>{destination=roots()[Number(button.dataset.attachmentRoot)];paint("");});
    container.querySelectorAll('[data-attachment-folder]').forEach(button=>button.onclick=()=>paint(button.dataset.attachmentFolder));
    container.querySelector('[data-attachment-more]')?.addEventListener('click',()=>paint(directory,true));
  };
  const paint=async(path,more=false)=>{
    const current=++sequence,location=destination,cached=directoryCatalog.peek(location,path);directory=path;
    if(!more){entries=cached?.entries || [];offset=cached?.next;}
    draw(!!cached);container.querySelector('[data-attachment-more]')?.setAttribute('disabled','');
    try {
      const result=more?await fileCommand("list",{path,offset},undefined,location):await directoryCatalog.read(location,path);
      if(current!==sequence || !container.isConnected || !$("#dialog").open)return;
      entries=more?[...entries,...result.entries]:result.entries;offset=result.next;draw(true);
    }catch(error){if(current===sequence&&container.isConnected&&$("#dialog").open)notice(error.message,true);}
  };
  dialog("파일시스템에 저장",escape(file.name),'<div id="attachment-folders"></div>',async()=>{
    if(!available())throw Error("저장할 폴더를 선택해 주세요.");
    const location=destination,path=directory,name=file.name;
    if(fileTransfer)throw Error("진행 중인 파일 전송을 완료하거나 취소해 주세요.");
    fileTransfer={cancelled:false};busy=true;activity(`${name} · 저장`);let transfer;
    try {
      transfer=await fileCommand("upload",{path:[path,name].filter(Boolean).join("/"),size:file.bytes,overwrite:false},undefined,location);
      const partSize=Math.min(transfer.partSize,1024*1024);
      if(!Number.isInteger(partSize)||partSize<1)throw Error("파일 전송 크기를 확인할 수 없습니다.");
      for(let offset=0;offset<file.bytes;offset+=partSize){
        if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");
        const data=await modec.fileRange(row,index,offset,Math.min(partSize,file.bytes-offset));
        if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");
        await fileCommand("write",{transfer:transfer.transfer,offset},data,location);
        activity(`${name} · ${bytes(offset+data.length)} / ${bytes(file.bytes)}`,false);
      }
      if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");
      await fileCommand("finish",{transfer:transfer.transfer},undefined,location);transfer=undefined;
      notice(`${location.name}에 ${name}을 저장했습니다.`);
      writeRoute(routeURL("files","",{controller:location.controller,id:location.id,path},""));await restoreRoute();
      await inspectFile([path,name].filter(Boolean).join("/"));
    } finally {if(transfer)await fileCommand("cancel",{transfer:transfer.transfer},undefined,location).catch(()=>{});fileTransfer=undefined;busy=false;activity("");releaseFileSessions();}
  });
  container=$("#attachment-folders");submit=$('#dialog-form [type="submit"]');draw();
  await loadFileLocations();if(!destination&&container.isConnected&&$("#dialog").open)draw(true);
}
// 교시: "파일시스템에서 마운트가능한 디렉토리 및 장치는 우측 탭에 '열기' 뿐만 아니라 '마운트' 버튼도 추가한다."
function fileMountAction(location,path="") {
  const resource=resourceById(`${location.controller}:${location.id}`);
  if(!resource || !["cephfs","wasm-direct-fs","block-device","persistent-volume"].includes(resource.kind))return "";
  const attached=allMounts().find(mount=>mount.resource===resource.sourceId && (mount.path || "")===path && mount.controller===localId && mount.state==="mounted");
  const removable=!path && resource.controller===localId && resource.details?.filesystem==="wasm-direct-fs" && !!resource.details?.mountPoint;
  return button(attached?"umount":removable?"unmount-volume":"file-mount",attached||removable?"연결 해제":"마운트","",`data-id="${escape(attached?.id || (removable?resource.id:JSON.stringify({controller:location.controller,id:location.id,path})))}" ${controlAttributes(localId)}`);
}
function fileActions(entry,path,menu=false) {
  const location=fileLocation;
  const attr=`data-id="${escape(path)}" ${controlAttributes(location.controller)}`,write=attr+(location.readOnly?' disabled':"");
  const items=[...(entry.directory?[["file-folder","folder","폴더 열기",attr]]:[["file-download","download","다운로드",attr]]),["file-rename","pencil","이름 바꾸기",write],["file-move","folder","이동",write],...(location.operations?.includes("copy")?[["file-copy","copy","복사",write]]:[]),["file-compress","archive","압축 다운로드",attr],...(location.operations?.includes("extract")&&fileKind(entry).label==="압축 파일"?[["file-extract","archive","압축 풀기",write]]:[]),["file-delete","trash-2","삭제",write]];
  return items.map(([action,symbol,label,data])=>button(action,`${icon(symbol)}${label}`,menu?"menu-item":action==="file-delete"?"danger":"",`${data}${menu?' role="menuitem"':""}`)).join("")+(entry.directory&&!menu?fileMountAction(location,path):"");
}
async function inspectFile(path) {
  const entry=fileEntry(path),location=fileLocation;if(!entry)return;
  const kind=fileKind(entry);
  openDrawer(entry.name,`<div class="file-preview" id="file-preview"><span class="file-hero-emoji" aria-hidden="true">${kind.emoji}</span></div><div class="detail-summary file-summary"><div><h3>${escape(entry.name)}</h3><p>${escape(kind.label)}</p></div>${status(online(location.controller)?"green":"red","")}</div>${presentation.properties([["크기",entry.directory?undefined:bytes(entry.size)],["수정한 날짜",entry.modified?new Date(entry.modified).toLocaleString("ko-KR"):undefined],["파일시스템",location.name],["위치",[location.name,fileDirectory.path].filter(Boolean).join(" / ")],["기기",controllerName(location.controller)]])}<section class="detail-section" id="file-metadata" hidden></section><div class="drawer-actions file-actions">${fileActions(entry,path)}</div>`);
  fileSelection={path,location,entry};const sequence=fileInspector;
  main.querySelectorAll('[data-file]').forEach(row=>{const active=row.dataset.file===path;row.classList.toggle('selected',active);row.setAttribute('aria-selected',active);});
  if(!online(location.controller))return;
  loadFileMetadata(fileSelection);
  // 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지 검증해야 하며"
  const text=/\.(txt|md|csv|log)$/i.test(entry.name)&&entry.size<=1024*1024;
  // Preview and outward drag share the bytes read from the native file.
  if(!entry.directory && (kind.mime || text || !config.fileExport) && Number(entry.size)<=64*1024*1024) {
    try {
      const blob=previewCatalog.peek(location,path,entry) || await previewCatalog.read(location,path,entry);
      if(!blob || sequence!==fileInspector)return;
      const url=URL.createObjectURL(blob);filePreview={url,blob,path,location};
      if(text){const value=await blob.text();if(sequence!==fileInspector)return;const content=document.createElement("pre");content.className="file-text-preview";content.textContent=value;$("#file-preview").replaceChildren(content);return;}
      paintFilePreview(blob.type,url,entry.name);
    } catch(error){if(sequence===fileInspector)notice(error.message,true);}
  }
}
async function readFilePreview(location,path,entry,current) {
  if(!current())return;
  const transfer=await fileCommand("download",{path},undefined,location),chunks=[];
  try {
    if(transfer.size>64*1024*1024)return;
    for(let offset=0;offset<transfer.size;offset+=4*1024*1024) {
      if(!current())return;
      const positions=Array.from({length:Math.min(4,Math.ceil((transfer.size-offset)/1048576))},(_,i)=>offset+i*1048576);
      const parts=await Promise.all(positions.map(offset=>fileCommand("read",{transfer:transfer.transfer,offset},undefined,location)));
      for(let i=0;i<parts.length;i++){if(parts[i].offset!==positions[i] || parts[i].data.length!==Math.min(1048576,transfer.size-positions[i]))throw Error("파일 미리보기 전송을 확인할 수 없습니다.");chunks.push(parts[i].data);}
    }
    if(current())return new Blob(chunks,{type:fileKind(entry).mime || "application/octet-stream"});
  } finally {
    // Release the browser's read cursor after the preview bytes arrive.
    fileCommand("cancel",{transfer:transfer.transfer},undefined,location).catch(()=>{});
  }
}
function loadFileMetadata(selection) {
  if(!selection?.location.extendedMetadata || selection.metadata || selection.metadataQuery)return;
  const sequence=fileInspector;
  selection.metadataQuery=fileCommand("metadata",{path:selection.path},undefined,selection.location).then(result=>{
    if(sequence!==fileInspector || fileSelection!==selection)return;
    selection.metadata=result;renderFileMetadata();
  }).catch(error=>{if(sequence===fileInspector && fileSelection===selection)notice(error.message,true);}).finally(()=>{selection.metadataQuery=undefined;});
}
function renderFileMetadata() {
  const selection=fileSelection,section=$("#file-metadata");if(!selection?.metadata||!section)return;
  const entries=Object.entries(selection.metadata.attributes || {}),writable=fileWritable();section.hidden=false;
  section.innerHTML=`<div class="metadata-heading"><h3>추가 정보</h3>${button("file-metadata-add",`${icon("plus")}추가`,"small",writable?"":"disabled")}</div><dl class="metadata-fields">${entries.map(([key,value])=>`<div class="metadata-field"><dt>${escape(key)}</dt><dd><span>${escape(value)}</span><span class="actions">${button("file-metadata-edit",icon("pencil"),"small icon-button",`data-id="${escape(key)}" aria-label="${escape(key)} 수정"${writable?"":" disabled"}`)}${button("file-metadata-delete",icon("x"),"small icon-button",`data-id="${escape(key)}" aria-label="${escape(key)} 제거"${writable?"":" disabled"}`)}</span></dd></div>`).join("")}</dl>`;
}
function editFileMetadata(key) {
  const selection=fileSelection;if(!selection?.metadata)return;
  dialog(key===null?"추가 정보":"정보 수정","파일을 찾고 분류할 때 사용할 정보를 입력하세요.",`<label>항목 이름<input name="key" required maxlength="128" value="${escape(key || "")}" ${key===null?"":"readonly"}></label><label>내용<input name="value" required maxlength="4096" value="${escape(selection.metadata.attributes?.[key] || "")}"></label>`,data=>saveFileMetadata(data.get("key"),data.get("value"),selection));
}
async function saveFileMetadata(key,value,selection=fileSelection) {
  if(!selection)return;
  const result=await fileCommand("metadata-update",{path:selection.path,key,value,revision:selection.metadata.revision},undefined,selection.location);
  if(fileSelection===selection){selection.metadata=result;renderFileMetadata();}
  notice(value===null?"정보를 제거했습니다.":"정보를 저장했습니다.");
}
function fileDialog(title,text,fields,submit) {
  const location=fileLocation,directory=fileDirectory.path,selection=fileSelection;
  const command=(operation,values)=>fileCommand(operation,values,undefined,location);
  // History navigation can change the visible directory while a dialog is
  // open. Submit to the location selected when the action was opened.
  return dialog(title,text,fields,async data=>{
    const message=await submit(data,command,directory);
    if(view==="files" && fileLocation?.controller===location.controller && fileLocation?.id===location.id && fileDirectory.path===directory)
      await openDirectory(directory,false,false,false,fileSelection!==selection);
    if(message)notice(message);
  });
}
async function moveFile(path,directory,location=fileLocation,copy=false,entry=fileEntry(path),remote=fileRemoteExecution) {
  const destination=[directory,path.split("/").at(-1)].filter(Boolean).join("/");
  if(destination===path)return;
  if(directory===path || directory.startsWith(path+"/"))throw Error("폴더를 자기 안으로 이동할 수 없습니다.");
  // 교시: "브라우저에서 실행 시, 즉 \"원격으로 실행\" 옵션을 비활성화하면
  // 동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
  if(copy&&!remote)await copyFileInBrowser(path,destination,entry.directory,location);
  else await fileCommand(copy?"copy":"rename",{path,destination},undefined,location);
  if(fileLocation===location){closeDrawer();await openDirectory(fileDirectory.path);}
  notice(copy?"파일을 복사했습니다.":"파일을 이동했습니다.");
}

// 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이 가능해야 하며"
// The worker owns the copied bytes; file queues publish them to the same store.
async function copyFileInBrowser(path,destination,directory,location) {
  if(fileTransfer)throw Error("진행 중인 파일 전송을 완료하거나 취소해 주세요.");
  const command=(operation,values={},data)=>fileCommand(operation,values,data,location);
  const work=new FileWork(),pending=[{path,destination,directory}];
  const entries=async function*(path){
    let offset=0;
    do {const page=await command("list",{path,offset});yield* page.entries;offset=page.next;}while(offset!==null&&offset!==undefined);
  };
  const current=()=>{if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");};
  fileTransfer={cancelled:false};busy=true;activity(`${path.split('/').at(-1)} · 복사`);
  try {
    for await(const entry of entries(destination.split('/').slice(0,-1).join('/')))if(entry.name===destination.split('/').at(-1))throw Error("같은 이름의 파일이나 폴더가 있습니다.");
    while(pending.length) {
      current();const item=pending.pop();
      if(item.directory) {
        await command("mkdir",{path:item.destination});
        for await(const entry of entries(item.path))pending.push({path:`${item.path}/${entry.name}`,destination:`${item.destination}/${entry.name}`,directory:entry.directory});
      } else {
        let input,output;
        try {
          input=await command("download",{path:item.path});
          output=await command("upload",{path:item.destination,size:input.size,overwrite:false});
          for(let offset=0;offset<input.size;) {
            current();const part=await command("read",{transfer:input.transfer,offset});
            if(part.offset!==offset||part.data.length!==Math.min(input.partSize,input.size-offset))throw Error("파일 전송 내용을 확인할 수 없습니다.");
            for(let start=0;start<part.data.length;start+=FILE_WORK_CHUNK) {
              current();const data=await work.copy(part.data.subarray(start,start+FILE_WORK_CHUNK));
              await command("write",{transfer:output.transfer,offset:offset+start},data);
            }
            offset+=part.data.length;activity(`${item.path.split('/').at(-1)} · ${bytes(offset)} / ${bytes(input.size)}`,false);
          }
          current();await command("finish",{transfer:output.transfer});output=undefined;
        } finally {
          if(input)await command("cancel",{transfer:input.transfer}).catch(()=>{});
          if(output)await command("cancel",{transfer:output.transfer}).catch(()=>{});
        }
      }
      if(location.extendedMetadata) {
        const source=await command("metadata",{path:item.path});
        let target=await command("metadata",{path:item.destination});
        for(const [key,value] of Object.entries(source.attributes))target=await command("metadata-update",{path:item.destination,key,value,revision:target.revision});
      }
    }
  } finally {work.close();fileTransfer=undefined;busy=false;activity("");releaseFileSessions();}
}

async function movePicker(path,copy=false) {
  const location=fileLocation,entry=fileEntry(path),remote=fileRemoteExecution;let directory=fileDirectory.path,sequence=0,ready=false,entries=[],offset,container,submit;
  const draw=(next,confirmed,more=false,scroll=0)=>{
    const parts=next.split("/").filter(Boolean),folders=entries.filter(entry=>entry.directory);
    container.innerHTML=`<nav class="file-breadcrumb" aria-label="대상 폴더 경로"><button type="button" class="button small" data-move-folder="">/</button>${parts.map((part,i)=>`<span aria-hidden="true">›</span><button type="button" class="button small" data-move-folder="${escape(parts.slice(0,i+1).join("/"))}"${i===parts.length-1?' aria-current="location"':""}>${escape(part)}</button>`).join("")}</nav><div class="folder-picker">${folders.map(entry=>{const target=[next,entry.name].filter(Boolean).join("/");return `<button type="button" class="folder-choice" data-move-folder="${escape(target)}"${target===path||target.startsWith(path+"/")?" disabled":""}><span aria-hidden="true">📁</span><span>${escape(entry.name)}</span>${icon("chevron-right")}</button>`;}).join("")}${confirmed&&!folders.length?'<p class="folder-empty">하위 폴더가 없습니다.</p>':""}${offset!==null&&offset!==undefined?'<button type="button" class="button small folder-more" data-move-more>더 보기</button>':""}</div>`;
    container.querySelectorAll('[data-move-folder]').forEach(button=>button.onclick=()=>paint(button.dataset.moveFolder));
    container.querySelector('[data-move-more]')?.addEventListener('click',()=>paint(directory,true));
    if(more)container.querySelector('.folder-picker').scrollTop=scroll;
  };
  const paint=async(next,more=false)=>{
    const current=++sequence,scroll=container.querySelector('.folder-picker')?.scrollTop || 0;
    const cached=directoryCatalog.peek(location,next);directory=next;
    if(!more){entries=cached?.entries || [];offset=cached?.next;}
    draw(next,!!cached,more,scroll);ready=true;submit.disabled=false;
    const button=container.querySelector('[data-move-more]');if(button)button.disabled=true;
    try {
      const result=more?await fileCommand("list",{path:next,offset},undefined,location):await directoryCatalog.read(location,next);
      if(current!==sequence || !container.isConnected || !$("#dialog").open)return;
      entries=more?[...entries,...result.entries]:result.entries;offset=result.next;draw(next,true,more,scroll);
    }catch(error){
      if(current!==sequence || !container.isConnected || !$("#dialog").open)return;
      // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
      container.insertAdjacentHTML("beforeend",`<div class="file-retry">${status("red","")}</div>`);
      setTimeout(()=>{if(current===sequence && container.isConnected && $("#dialog").open)paint(next);},2000);
      notice(error.message,true);
    }
  };
  dialog(copy?"복사할 위치":"이동할 위치",escape(path.split("/").at(-1)),`<div id="move-folders"></div>`,()=>{if(ready)return moveFile(path,directory,location,copy,entry,remote);});
  container=$("#move-folders");submit=$('#dialog-form [type="submit"]');await paint(directory);
}

// 교시: "브라우저에서 실행 시, 즉 \"원격으로 실행\" 옵션을 비활성화하면
// 동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
async function extractFileInBrowser(path,destination,location) {
  if(fileTransfer)throw Error("진행 중인 파일 전송을 완료하거나 취소해 주세요.");
  const command=(operation,values={},data)=>fileCommand(operation,values,data,location);
  const work=new FileWork();let input,output;
  const current=()=>{if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");};
  fileTransfer={cancelled:false};busy=true;activity(`${path.split('/').at(-1)} · 압축 풀기`);
  try {
    input=await command("download",{path});
    output=await command("upload",{path:destination,extract:true,source:path});
    let written=0;
    const zipped=/\.zip$/i.test(path),tared=/\.tar$/i.test(path),format=/\.bz2$/i.test(path)?'bzip2':/\.xz$/i.test(path)?'xz':'gzip';
    if(zipped) {
      for await(const data of work.unzip(input.size,async(offset,length)=>{
        current();const part=await command("read",{transfer:input.transfer,offset,length});
        if(part.offset!==offset)throw Error("파일 전송 내용을 확인할 수 없습니다.");return part.data;
      })) {
        current();await command("write",{transfer:output.transfer,offset:written},data);written+=data.length;
        activity(`${input.name} · ${bytes(written)}`,false);
      }
    } else for(let offset=0;offset<input.size;) {
      current();const part=await command("read",{transfer:input.transfer,offset});
      if(part.offset!==offset||part.data.length!==Math.min(input.partSize,input.size-offset))throw Error("파일 전송 내용을 확인할 수 없습니다.");
      for(let start=0;start<part.data.length;start+=FILE_WORK_CHUNK) {
        const bytes=part.data.subarray(start,start+FILE_WORK_CHUNK);
        for await(const data of tared?[await work.copy(bytes)]:work.decompress(bytes,format)) {
          current();await command("write",{transfer:output.transfer,offset:written},data);written+=data.length;
        }
      }
      offset+=part.data.length;activity(`${input.name} · ${bytes(offset)} / ${bytes(input.size)}`,false);
    }
    if(!zipped&&!tared)await work.finishDecompression();current();
    await command("finish",{transfer:output.transfer});
  } finally {
    if(input)await command("cancel",{transfer:input.transfer}).catch(()=>{});
    if(output)await command("cancel",{transfer:output.transfer}).catch(()=>{});
    work.close();fileTransfer=undefined;busy=false;activity("");releaseFileSessions();
  }
}

function extractFile(path) {
  const location=fileLocation,remote=fileRemoteExecution;
  return fileDialog("압축 풀기","같은 위치에 새 폴더를 만듭니다.",`<label>폴더 이름<input name="name" required value="${escape(path.split("/").at(-1).replace(/\.(tar\.gz|tar\.bz2|tar\.xz|tgz|zip|tar|7z|gz|bz2|xz)$/i,""))}"></label>`,async(data,command)=>{
    const destination=[...path.split("/").slice(0,-1),data.get("name")].join("/");
    if(!remote&&/\.(gz|tgz|zip|tar|bz2|xz)$/i.test(path))await extractFileInBrowser(path,destination,location);
    else await command("extract",{path,destination});
    return "압축을 풀었습니다.";
  });
}
function closeFileMenu() {
  const menu=$('.file-context-menu');if(!menu)return;
  const focused=menu.contains(document.activeElement),origin=menu.fileOrigin;
  menu.remove();if(focused&&origin?.isConnected)origin.focus({preventScroll:true});
}
function warmFileTarget(event) {
  const target=event.target.closest('[data-file],[data-file-root],.file-breadcrumb [data-folder],[data-action="file-open"]');
  if(!target || target.contains(event.relatedTarget) || target.disabled)return;
  let location=fileLocation,path=target.dataset.folder;
  if(target.dataset.fileRoot || target.dataset.action==="file-open"){
    const item=JSON.parse(target.dataset.fileRoot || target.dataset.id);location=catalogLocations(item.controller).find(location=>location.id===item.id);path="";
  }
  if(!location || !online(location.controller))return;
  if(path!==undefined)directoryCatalog.warm(location,path,fileSort);
  else {
    const path=target.dataset.file,entry=fileEntry(path);
    if(entry && !entry.directory && fileKind(entry).mime)previewCatalog.warm(location,path,entry);
  }
}
main.addEventListener('pointerover',warmFileTarget);
main.addEventListener('focusin',warmFileTarget);
function showFileMenu(path,x,y) {
  const entry=fileEntry(path);if(!entry)return;closeFileMenu();
  const menu=document.createElement('div');menu.className='file-context-menu';menu.role='menu';menu.setAttribute('aria-label',`${entry.name} 작업`);menu.innerHTML=fileActions(entry,path,true);document.body.append(menu);
  menu.fileOrigin=[...fileTable.nodes.values()].find(row=>row.dataset.file===path);
  menu.style.left=Math.max(8,Math.min(x,innerWidth-menu.offsetWidth-8))+"px";menu.style.top=Math.max(8,Math.min(y,innerHeight-menu.offsetHeight-8))+"px";
  menu.querySelector('button:not(:disabled)')?.focus();
}
// 교시: "각 파일은 좌클릭 시 우측 탭이 열러 메타데이터 등을 자세히 보기를 할 수 있어야 하며"
function inspectFileRoot(id) {
  const item=JSON.parse(id),location=catalogLocations(item.controller).find(location=>location.id===item.id);
  openDrawer(location.name,`<div class="file-preview"><span class="file-hero-emoji" aria-hidden="true">📁</span></div><div class="detail-summary file-summary"><div><h3>${escape(location.name)}</h3><p>${escape(controllerName(location.controller))}</p></div>${status(online(location.controller)?"green":"red","")}</div><dl class="metadata-fields"><div class="metadata-field"><dt>종류</dt><dd>${escape(location.filesystem || "파일시스템")}</dd></div></dl>${capacity(location.totalBytes,location.availableBytes)}<div class="drawer-actions">${button("file-open","열기","primary",`data-id="${escape(id)}" ${controlAttributes(location.controller)}`)}${fileMountAction(location)}</div>`);
  fileRootSelection=id;fileCatalog.paint(true);
}
main.addEventListener('click',event=>{const root=event.target.closest('[data-file-root]');if(root)return inspectFileRoot(root.dataset.fileRoot);const row=event.target.closest('[data-file]');if(row&&!event.target.closest('[data-action]'))inspectFile(row.dataset.file).catch(error=>notice(error.message,true));});
main.addEventListener('dblclick',event=>{const root=event.target.closest('[data-file-root]');if(root)action("file-open",root.dataset.fileRoot).catch(error=>notice(error.message,true));});
main.addEventListener('dblclick',event=>{const row=event.target.closest('[data-file][data-folder]');if(row&&online(fileLocation?.controller))openDirectory(row.dataset.folder).catch(error=>notice(error.message,true));});
main.addEventListener('contextmenu',event=>{const row=event.target.closest('[data-file]');if(!row)return;event.preventDefault();showFileMenu(row.dataset.file,event.clientX,event.clientY);});
main.addEventListener('keydown',event=>{const root=event.target.closest('[data-file-root]');if(root){if(event.key==='Enter'){event.preventDefault();action("file-open",root.dataset.fileRoot).catch(error=>notice(error.message,true));}if(event.key===' '){event.preventDefault();inspectFileRoot(root.dataset.fileRoot);}return;}const row=event.target.closest('[data-file]');if(!row)return;
  if(event.key==='Enter'){event.preventDefault();(row.hasAttribute('data-folder')?openDirectory(row.dataset.folder):inspectFile(row.dataset.file)).catch(error=>notice(error.message,true));}
  if(event.key===' '){event.preventDefault();inspectFile(row.dataset.file).catch(error=>notice(error.message,true));}
  if(event.key==='ContextMenu'||event.shiftKey&&event.key==='F10'){event.preventDefault();const rect=row.getBoundingClientRect();showFileMenu(row.dataset.file,rect.left+40,rect.top+25);}
});
document.addEventListener('pointerdown',event=>{fileDrag=undefined;clearFileDrop();if(!event.target.closest('.file-context-menu'))closeFileMenu();});
document.addEventListener('keydown',event=>{const menu=$('.file-context-menu');if(!menu)return;
  if(event.key==='Escape'){event.preventDefault();closeFileMenu();return;}
  if(['ArrowDown','ArrowUp','Home','End','Tab'].includes(event.key)){event.preventDefault();const buttons=[...menu.querySelectorAll('button:not(:disabled)')],index=buttons.indexOf(document.activeElement);buttons[event.key==='Home'?0:event.key==='End'?buttons.length-1:(index+(event.key==='ArrowUp'?-1:1)+buttons.length)%buttons.length]?.focus();}
});

function catalogLocations(id) {
  if(!online(id))return [];
  if(fileLocations.has(id))return fileLocations.get(id).filter(location=>{const resource=(id===localId?local:record(id)?.snapshot)?.resources?.[location.id];return !resource || presentation.resourceAvailable(resource);}).map(location=>fileRoot(id,location));
  const document=snapshot(id),mounts=Object.values(document?.mounts || {});
  return Object.values(document?.resources || {}).flatMap(resource=>{
    const mount=mounts.find(mount=>mount.resource===resource.id&&!mount.path&&mount.state==="mounted"),data=resource.details || {};
    if(!mount && data.filesystemRoot===false)return [];
    if(!mount && !data.mountPoint && !(resource.kind==="wasm-direct-fs"&&data.root))return [];
    return [fileRoot(id,{id:resource.id,name:presentation.resourceName(resource),mountPoint:data.mountPoint,filesystem:data.filesystem || (resource.kind==="wasm-direct-fs"?"wasm-direct-fs":""),totalBytes:data.totalBytes,availableBytes:data.availableBytes,readOnly:!!mount?.readOnly,extendedMetadata:resource.kind==="wasm-direct-fs"&&!mount})];
  });
}
function fileRoot(id,location) {
  // 교시: "Windows 에서는 D: 와 같이 드라이브로"
  const document=snapshot(id),resource=document?.resources?.[location.id],mount=Object.values(document?.mounts || {}).find(item=>item.resource===location.id&&!item.path&&item.state==="mounted");
  const mountPoint=mount?.target || resource?.details?.mountPoint;
  // 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
  const name=mount && /^[a-z]:[\\/]?$/i.test(mountPoint)?presentation.volumeName({mountPoint}):resource?presentation.resourceName(resource):location.name;
  return {...location,name,mountPoint,mounted:!!mount,controller:id};
}
async function fileRoots(id,refresh=false) {
  if(!refresh && fileLocations.has(id))return fileLocations.get(id);
  if(fileRequests.has(id))return fileRequests.get(id);
  const query=(async()=>{
    if(id===localId && enrolling)await enrolling;
    return request("/v1/files","POST",{operation:"roots"},true,id);
  })().then(result=>{
    const locations=result.locations.map(location=>fileRoot(id,location));
    fileLocations.set(id,locations);fileErrors.delete(id);
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    if(fileLocation?.controller===id){
      const current=locations.find(location=>location.id===fileLocation.id);
      if(current)Object.assign(fileLocation,current);
    }
    for(const location of locations)if(snapshot(id)?.resources?.[location.id]?.details?.mountPoint)directoryCatalog.warm(location,"",fileSort);
    return locations;
  }).catch(error=>{fileErrors.set(id,error);throw error;}).finally(()=>fileRequests.delete(id));
  fileRequests.set(id,query);return query;
}
async function loadFileLocations(refresh=false) {
  if(fileCatalogJob)return fileCatalogJob;
  const ids=records().filter(item=>online(item.info.id)).map(item=>item.info.id);
  if(controller&&!ids.includes(localId))ids.push(localId);
  ids.sort((a,b)=>Number(b===localId)-Number(a===localId));
  for(const id of ids)for(const location of catalogLocations(id))if(snapshot(id)?.resources?.[location.id]?.details?.mountPoint)directoryCatalog.warm(location,"",fileSort);
  const pending=ids.filter(id=>refresh || !fileLocations.has(id)&&!fileErrors.has(id));
  if(!pending.length)return;
  fileCatalogJob=Promise.all(Array.from({length:Math.min(4,pending.length)},async()=>{
    while(pending.length) {
      const id=pending.shift();
      try {await fileRoots(id,refresh);}catch(error){notice(`${controllerName(id)} · ${error.message}`,true);}
      if(view==="files"&&!fileLocation)render();
    }
  })).finally(()=>{fileCatalogJob=undefined;if(view==="files"&&!fileLocation)render();});
  return fileCatalogJob;
}
// 교시: "모든 기능이 바로 수행되고"
// Submitted commands and complete transfers own their queues. A page that no
// longer uses files releases the remaining idle connections automatically.
function releaseFileSessions() {
  if(view==="files" || desktopSession&&!desktopSession.closed || fileTransfer)return;
  for(const [key,session] of fileSessions)if(session.closed || session.idle){session.close();fileSessions.delete(key);}
}
async function fileCommand(operation,values={},data,location=fileLocation) {
  if(!location)throw Error("파일시스템을 열어 주세요.");
  if(location.controller===localId && enrolling)await enrolling;
  if(!online(location.controller))throw Error("기기를 연결하면 파일시스템을 사용할 수 있습니다.");
  const key=`${location.controller}/${location.id}`;
  let session=fileSessions.get(key);
  if(!session || session.closed){
    session=new FilesystemSession({request:controllerSessionRequest(),token:()=>tokens.access_token,controller:location.controller,location:location.id});fileSessions.set(key,session);
  }
  try {
    const result=await session.call(operation,values,data);
    if(["mkdir","rename","copy","delete","extract","finish","metadata-update"].includes(operation)){directoryCatalog.invalidate(location);previewCatalog.invalidate(location);}
    return result;
  } finally {releaseFileSessions();}
}

// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
// 교시: "쓰레드의 수를 조정해 100GbE 이상의 고성능 환경에서의 벤치마킹과 대역폭 천장 도달이 가능해야 한다."
function openFileBenchmark() {
  const location=fileRoot(fileLocation.controller,fileLocation),path=fileDirectory.path;
  openDrawer("성능 측정",`<p class="detail-description">${escape(location.name)}${path?` · ${escape(path)}`:""}</p><form id="file-benchmark-form"><div class="benchmark-fields"><label>스레드<input name="threads" type="number" min="1" step="1" value="1" required></label><label>스레드당 MiB<input name="mib" type="number" min="1" step="1" value="64" required></label><label>블록 크기<select name="chunk"><option value="4096">4 KiB</option><option value="65536">64 KiB</option><option value="1048576" selected>1 MiB</option></select></label></div><div class="drawer-actions"><button class="button primary" type="submit">측정</button></div></form><div id="file-benchmark-result" aria-live="polite"></div>`);
  const revision=fileInspector,form=$("#file-benchmark-form");
  form.onsubmit=async event=>{
    event.preventDefault();const values=new FormData(form),submit=form.querySelector('[type="submit"]');submit.disabled=true;busy=true;
    const threads=Number(values.get("threads")),count=Number(values.get("mib"))*1024*1024,chunk=Number(values.get("chunk"));
    $("#file-benchmark-result").innerHTML=`<progress class="benchmark-progress" aria-label="성능 측정"></progress>`;
    try {
      const value=await fileCommand("benchmark",{path,threads,bytes:count,chunk},undefined,location);
      if(revision!==fileInspector || $("#detail-panel").hidden)return;
      const number=value=>Number(value).toLocaleString(undefined,{maximumFractionDigits:2});
      const section=(label,result)=>`<section class="benchmark-results"><h3>${label}</h3><table><thead><tr><th>작업</th><th>MiB/s</th><th>평균 µs</th><th>최대 µs</th></tr></thead><tbody>${["read","write"].map(kind=>{const sample=result[kind],seconds=(sample.finishedNs-sample.startedNs)/1e9;return `<tr><th>${kind==="read"?"읽기":"쓰기"}</th><td>${number(sample.bytes/1048576/seconds)}</td><td>${number(sample.latencyNs/sample.operations/1000)}</td><td>${number(sample.maximumNs/1000)}</td></tr>`;}).join("")}</tbody></table></section>`;
      $("#file-benchmark-result").innerHTML=`${value.baseline?section("원본",value.baseline):""}${section(value.mounted?"FS-over-WebSocket":"원본",value.measured)}<p class="support-note">${number(value.threads)}개 스레드 · ${bytes(value.bytesPerThread)} / 스레드 · ${bytes(value.chunk)} 블록<br>원본 OS 캐시 사용${value.mounted?" · 마운트 클라이언트 캐시 우회":""}<br>쓰기 대역폭에 마지막 동기화 시간 포함</p>`;
    } catch(error) {if(revision===fileInspector)$("#file-benchmark-result").replaceChildren();notice(error.message,true);}
    finally {submit.disabled=false;busy=pendingActions.size>0;}
  };
}

async function openDirectory(path="",more=false,update=true,refresh=false,retainDrawer=false) {
  const sequence=++directoryRequest,location=fileLocation,order={...fileSort};
  if(!location)throw Error("파일시스템을 열어 주세요.");
  closeFileMenu();
  if(update && !more) {
    ++routeRequest;fileRoute={controller:location.controller,id:location.id,path};fileRouteError="";
    writeRoute(routeURL("files","",fileRoute,""));
  }
  if(!more&&!retainDrawer)closeDrawer();
  fileLoading=true;fileError=false;
  if(!more)fileDirectory=directoryCatalog.peek(location,path,order) || (fileDirectoryLocation===location&&fileDirectory.path===path?fileDirectory:{path,entries:[]});
  fileDirectoryLocation=location;render();
  try {
    const listing=more?fileCommand("list",{path,offset:fileDirectory.next,sort:order.key,descending:order.direction===-1},undefined,location):directoryCatalog.read(location,path,refresh,order);
    // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼
    // 구성해야 한다." The native queue supplies the directory rows directly.
    const result=await listing;
    if(sequence===directoryRequest&&location===fileLocation) {
      fileDirectory={...result,entries:more?[...fileDirectory.entries,...result.entries]:result.entries};
    }
  }
  catch(error){if(sequence===directoryRequest)fileError=true;throw error;}
  finally {if(sequence===directoryRequest){fileLoading=false;render();}}
}
// 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다니까?"
// Keep the visible directory current without replacing unchanged rows or its drawer.
async function refreshFiles() {
  if(!user || view!=="files" || document.hidden || busy || fileLoading || fileSyncJob || fileDrag || $("#dialog").open || main.querySelector('.drop-target'))return;
  fileSyncJob=(async()=>{
    if(performance.now()-fileCatalogAt>15000){fileCatalogAt=performance.now();await loadFileLocations(true);}
    const location=fileLocation,sequence=directoryRequest,previous=fileDirectory,order={...fileSort};
    if(!location){if(fileRoute)await restoreRoute();return;}
    if(!online(location.controller))return;
    // 교시: "Windows 에서는 D: 와 같이 드라이브로"
    Object.assign(location,fileRoot(location.controller,location));
    let result=await directoryCatalog.read(location,previous.path,true,order);
    const entries=[...result.entries];
    while(result.next!==null && result.next!==undefined && entries.length<previous.entries.length){
      if(sequence!==directoryRequest || location!==fileLocation)return;
      result=await fileCommand("list",{path:previous.path,offset:result.next,sort:order.key,descending:order.direction===-1},undefined,location);
      entries.push(...result.entries);
    }
    if(sequence!==directoryRequest || location!==fileLocation || fileDrag || main.querySelector('.drop-target'))return;
    const retained=new Map(previous.entries.map(entry=>[entry.name,entry]));
    const rows=entries.map(entry=>{const current=retained.get(entry.name);return current && JSON.stringify(current)===JSON.stringify(entry)?current:entry;});
    fileDirectory={...previous,...result,entries:rows};fileError=false;
    render();
  })().catch(error=>{if(!fileError){fileError=true;notice(error.message,true);}}).finally(()=>fileSyncJob=undefined);
  return fileSyncJob;
}
async function downloadFile(path,compress=false,location=fileLocation) {
  if(fileTransfer)throw Error("진행 중인 파일 전송을 완료하거나 취소해 주세요.");
  const command=(operation,values={},data)=>fileCommand(operation,values,data,location);
  // 교시: "물론 감히 내 화면에 창 띄우지 마라고 했다."
  // Browser downloads consume the queue with bounded stream backpressure.
  fileTransfer={cancelled:false};busy=true;activity(`${path.split('/').at(-1)} · ${compress?"압축":"다운로드"}`);
  let writer,transfer,work,name;
  try {
    // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
    const browser=compress&&!fileRemoteExecution;
    if(browser)work=new FileWork();
    transfer=await command(compress?(browser?"archive":"compress"):"download",{path});
    name=browser?transfer.name+".gz":transfer.name;
    writer=await DownloadStream.open(name,browser?undefined:transfer.size);
    const partSize=1024*1024;
    for(let offset=0;offset<transfer.size;) {
      if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");
      const offsets=Array.from({length:Math.min(4,Math.ceil((transfer.size-offset)/partSize))},(_,index)=>offset+index*partSize);
      const batch=await Promise.all(offsets.map(offset=>command("read",{transfer:transfer.transfer,offset})));
      for(const part of batch) {
        const data=part.data;
        if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");
        if(part.offset!==offset || data.length!==Math.min(partSize,transfer.size-offset))throw Error("파일 전송 내용을 확인할 수 없습니다.");
        if(work){
          for(let start=0;start<data.length;start+=FILE_WORK_CHUNK)await writer.write(await work.compress(data.subarray(start,start+FILE_WORK_CHUNK)));
        }else await writer.write(data);
        offset+=data.length;activity(`${transfer.name} · ${bytes(offset)} / ${bytes(transfer.size)}`,false);
      }
    }
    await writer.close();
    notice(`${name} 다운로드를 완료했습니다.`);
  } catch(error){await writer?.abort(error).catch(()=>{});throw error;}
  finally {work?.close();if(transfer)await command("cancel",{transfer:transfer.transfer}).catch(()=>{});fileTransfer=undefined;busy=false;activity("");releaseFileSessions();}
}
async function uploadFiles(files,location=fileLocation,directory=fileDirectory.path,folders=[],announce=true) {
  if(fileTransfer)throw Error("진행 중인 파일 전송을 완료하거나 취소해 주세요.");
  if(!files.length&&!folders.length)return;
  if(location?.readOnly)throw Error("읽기 전용 파일시스템입니다. 다른 저장 위치를 선택해 주세요.");
  const command=(operation,values={},data)=>fileCommand(operation,values,data,location);
  busy=true;fileTransfer={cancelled:false};activity(`${files.length}개 파일 업로드를 시작합니다`);
  try {
    for(const folder of folders)await command("mkdir",{path:directory?`${directory}/${folder}`:folder});
    for(const file of files) {
      if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");
      const name=file.webkitRelativePath || file.relativePath || file.name;
      const path=directory?`${directory}/${name}`:name;
      const transfer=await command("upload",{path,size:file.size,overwrite:false});
      try {
        for(let offset=0;offset<file.size;offset+=transfer.partSize) {
          if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");
          const part=new Uint8Array(await file.slice(offset,offset+transfer.partSize).arrayBuffer());
          await command("write",{transfer:transfer.transfer,offset},part);
          activity(`${file.name} · ${bytes(Math.min(file.size,offset+part.length))} / ${bytes(file.size)}`,false);
        }
        if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");
        await command("finish",{transfer:transfer.transfer});
        if(fileTransfer.cancelled)throw Error("파일 전송을 취소했습니다.");
      } catch(error){await command("cancel",{transfer:transfer.transfer}).catch(()=>{});throw error;}
    }
    if(announce)notice(`${location.name}에 ${files.length?`${files.length}개 파일을`:"폴더를"} 업로드했습니다.`);
    if(view==="files"&&fileLocation===location)await openDirectory(fileDirectory.path);

  } finally {busy=false;fileTransfer=undefined;activity("");releaseFileSessions();}
}
function controllersView() {
  // 교시: "환영 페이지, 컨트롤러 설치 안내 페이지에도 정렬을 준수하라. 이미지로 확인하라."
  return heading("기기","",button("controller-install",`${icon("download")}설치 안내`))+
    `<div class="controller-grid">${devices().map(item=>`<section class="panel device-card"><div class="panel-head"><span class="device-symbol">${icon("monitor")}</span>${status(online(item.info.id)?"green":"red")}</div><div class="panel-body"><h2>${escape(controllerName(item.info.id))}</h2><p>${platformName(item.info.platform)} · ${escape(item.info.arch)}</p><div class="device-facts"><span><strong>${Object.keys(item.snapshot?.resources || {}).length}</strong> 리소스</span><span><strong>${item.telemetry?.cpuCount || "—"}</strong> 코어</span><span><strong>${bytes(item.telemetry?.totalMemoryBytes)}</strong> 메모리</span></div><div class="actions">${desktopEnabled(item.info.id)?button("desktop-connect","화면 열기","primary",`data-id="${item.info.id}"${online(item.info.id)?"":" disabled"}`):""}${button("device-details","자세히 보기","",`data-id="${item.info.id}"`)}</div>${item.lastSeen?`<p class="device-updated">최근 확인 ${time(item.lastSeen)}</p>`:""}</div></section>`).join("")}</div>`+(devices().length?"":empty("연결된 기기가 없습니다","이 기기를 연결하면 파일과 자원을 함께 사용할 수 있습니다."));
}
// 교시: "권한 제어나 접근 제한 기능이 존재하면 안 된다니까?"
function deviceDetails(id) {
  const item=deviceRecord(id);if(!item)return;
  const sample=item.telemetry;
  openDrawer(controllerName(id),`<div class="detail-summary"><span class="detail-symbol">${icon("monitor")}</span><div><h3>${escape(controllerName(id))}</h3>${status(online(id)?"green":"red")}</div></div>${presentation.properties([["시스템 이름",item.info.name],["운영체제",platformName(item.info.platform)],["아키텍처",item.info.arch],["프로세서",sample?`${sample.cpuCount} 코어`:undefined],["메모리",sample?bytes(sample.totalMemoryBytes):undefined],["등록 리소스",Object.keys(item.snapshot?.resources || {}).length],["최근 확인",item.lastSeen?time(item.lastSeen):undefined]])}<section class="detail-section"><h3>스토리지</h3>${presentation.volumes(sample?.disks).map(disk=>`<div class="detail-volume"><strong>${escape(presentation.volumeName(disk))}</strong>${capacity(disk.totalBytes,disk.availableBytes)}</div>`).join("") || status("amber")}</section><div class="drawer-actions">${desktopEnabled(id)?button("desktop-connect","원격 화면 열기","primary",`data-id="${id}"${online(id)?"":" disabled"}`):""}${subsystem("modec")?button("modec-device","채널","",`data-id="${id}"`):""}${button("view-controller","리소스 보기","",`data-id="${id}"`)}${button("controller-topology","연결 구조","",`data-id="${id}"`)}${record(id)?button("controller-history","변경 이력","",`data-id="${id}"`)+button("rename-controller","이름 변경","",`data-id="${id}"`):""}${button("stop-controller","기기 연결 종료","",`data-id="${id}"${online(id)?"":" disabled"}`)}</div>`);
}
function desktopView() {
  if(!desktopTarget) {
    const items=devices().filter(item=>desktopEnabled(item.info.id)),ready=items.filter(item=>online(item.info.id)),sessions=items.reduce((sum,item)=>sum+(item.telemetry?.desktopSessions || 0),0);
    return heading("원격 데스크톱","")+
      `<div class="desktop-summary"><span>${status("green",`${ready.length}대 연결됨`)}</span><span>${icon("monitor")}${sessions}개 진행 중인 세션</span><span>${icon("shield-check")}내 계정에 연결된 기기</span></div><div class="desktop-grid">${items.map(item=>`<article class="panel remote-card"><div class="remote-card-head"><div><h2>${escape(controllerName(item.info.id))}</h2><p>${platformName(item.info.platform)} · ${escape(item.info.arch)}</p></div>${status(online(item.info.id)?"green":"red","")}</div><div class="remote-card-screen"><span class="remote-display">${icon("monitor")}<span>${platformName(item.info.platform)}</span></span><div class="remote-capabilities"><span>${icon("keyboard")}키보드</span><span>${icon("mouse")}마우스</span><span>${icon("headphones")}오디오</span></div></div><div class="remote-card-foot"><p>${item.telemetry?.desktopSessions?`${item.telemetry.desktopSessions}개 세션 사용 중`:"화면 설정 후 바로 연결합니다"}</p><div class="actions">${button("desktop-connect",`${icon("play")}화면 열기`,"primary",`data-id="${item.info.id}"${online(item.info.id)?"":" disabled"}`)}${button("device-details","자세히 보기","",`data-id="${item.info.id}"`)}</div></div></article>`).join("")}</div>`+
      (items.length?"":empty("연결된 기기가 없습니다","기기를 연결하면 여기에서 화면을 열 수 있습니다."));
  }
  return heading(escape(controllerName(desktopTarget)),"화면을 클릭해 제어하세요. 파일이나 폴더를 끌어다 놓으면 바탕 화면에 업로드합니다.",button("desktop-settings",`${icon("settings-2")}화면 설정`)+button("desktop-disconnect",`${icon("square")}연결 종료`))+
    `<section class="desktop-workspace"><div class="desktop-toolbar"><div id="desktop-state">${status("amber","")}</div><div class="actions">${button("desktop-audio",icon("volume-2"),"small",'aria-label="오디오 끄기" aria-pressed="true"')}${button("desktop-input",icon("mouse"),"small",'aria-label="키보드·마우스 제어 끄기" aria-pressed="true"')}${button("desktop-pointer-lock",`${icon("mouse")}마우스 고정`,"small",'aria-pressed="false" disabled title="게임처럼 커서 이동 범위를 제한하지 않고 조작합니다. Esc로 해제합니다."')}${button("desktop-fullscreen",icon("maximize"),"small",'aria-label="전체 화면"')}</div></div><div class="desktop-screen"><canvas id="desktop-canvas" aria-label="원격 기기 화면"></canvas><div id="desktop-connecting" class="desktop-overlay">${icon("monitor")}<span>${escape(controllerName(desktopTarget))}</span></div></div><div class="desktop-status"><span id="desktop-quality"></span><span id="desktop-performance"></span><span>Esc · 마우스 고정·전체 화면 해제</span></div></section>`;
}
const encoderName = encoder => {
  const name=typeof encoder==="string"?encoder:encoder?.name || "";
  return /^(nv|nvd3d11)/.test(name)?"NVIDIA GPU":/qsv/.test(name)?"Intel GPU":/amf/.test(name)?"AMD GPU":/vtenc_/.test(name)?"Apple GPU":/^va/.test(name)?"GPU 가속":name==="auto"?"자동 · GPU 우선":"CPU 인코딩";
};
// 교시: "명시적으로 특정 서브시스템만 활성화하는 방식"
const desktopEnabled = id => subsystem("desktop") && desktopCapabilities.get(id)?.enabled!==false;
function desktopCapability(id) {
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  const revision=snapshot(id)?.revision;
  if(desktopCapabilities.has(id) && desktopCapabilityRevisions.get(id)===revision)return Promise.resolve(desktopCapabilities.get(id));
  if(desktopCapabilityQueries.has(id))return desktopCapabilityQueries.get(id);
  const query=request("/v1/desktop","GET",undefined,true,id).then(value=>{if(desktopCapabilityQueries.get(id)===query){const changed=(desktopCapabilities.get(id)?.enabled===false)!==(value.enabled===false);desktopCapabilities.set(id,value);desktopCapabilityRevisions.set(id,revision);if(changed)render();}return value;}).finally(()=>{if(desktopCapabilityQueries.get(id)===query)desktopCapabilityQueries.delete(id);});
  desktopCapabilityQueries.set(id,query);return query;
}
for(const type of ['pointerover','focusin'])main.addEventListener(type,event=>{
  const target=event.target.closest('[data-action="desktop-connect"]');
  if(target && !target.disabled && !target.contains(event.relatedTarget))desktopCapability(target.dataset.id).catch(()=>{});
});
function desktopSettings(id) {
  if(!desktopEnabled(id))return;
  let capabilities=desktopCapabilities.get(id);
  const previous=id===desktopTarget && desktopOptions || {monitor:"all",width:1920,height:1080,fps:60,bitrateKbps:12000,codec:"h264",encoder:"auto",audio:true,audioSource:"",input:true};
  const codecs=[...new Set((capabilities?.encoders || []).map(encoder=>encoder.codec))],monitors=[...(capabilities?.monitors || [])].sort((a,b)=>a.y-b.y || a.x-b.x);
  // 교시: "권한 제어나 접근 제한 기능이 존재하면 안 된다."
  const available=!capabilities || codecs.length>0 && monitors.length>0;
  if(!capabilities)codecs.push(previous.codec);
  openDrawer("화면 연결",`<div class="detail-summary"><span class="detail-symbol">${icon("monitor")}</span><div><h3>${escape(controllerName(id))}</h3>${status(online(id)?"green":"red","")}</div></div><form id="desktop-settings-form"><section class="desktop-settings-section"><h3>보여줄 모니터</h3><div class="monitor-picker"><label class="monitor-option"><input type="radio" name="monitor" value="all" ${previous.monitor==="all"?"checked":""}>${icon("monitor")}<span><strong>모든 모니터</strong><small>전체 작업 공간을 한 화면에</small></span></label>${monitors.map(monitor=>`<label class="monitor-option"><input type="radio" name="monitor" value="${escape(monitor.id)}" ${previous.monitor===monitor.id?"checked":""}>${icon("monitor")}<span><strong>${escape(monitor.name)}${monitor.primary?' <em>주 화면</em>':""}</strong><small>${monitor.width} × ${monitor.height}</small></span></label>`).join("")}</div></section><section class="desktop-settings-section"><h3>영상 품질</h3><div class="form-grid"><label>해상도<select name="resolution">${[[1280,720],[1920,1080],[2560,1440],[3840,2160]].map(([w,h])=>`<option value="${w}x${h}" ${previous.width===w?"selected":""}>${w} × ${h}</option>`).join("")}</select></label><label>프레임 속도<select name="fps">${[30,60,120].map(fps=>`<option value="${fps}" ${previous.fps===fps?"selected":""}>${fps} FPS</option>`).join("")}</select></label><label>코덱<select name="codec" id="desktop-codec">${codecs.map(codec=>`<option value="${codec}" ${previous.codec===codec?"selected":""}>${codec.toUpperCase()}</option>`).join("")}</select></label><label>전송 품질<select name="bitrateKbps">${[[4000,"절약 · 4 Mbps"],[12000,"균형 · 12 Mbps"],[25000,"선명 · 25 Mbps"],[50000,"최고 · 50 Mbps"]].map(([value,label])=>`<option value="${value}" ${previous.bitrateKbps===value?"selected":""}>${label}</option>`).join("")}</select></label><label class="span-two">인코딩<select name="encoder" id="desktop-encoder"></select></label></div></section><section class="desktop-settings-section"><h3>소리와 조작</h3><label>오디오 소스<select name="audioSource"><option value="">시스템 기본값</option>${(capabilities?.audioSources || []).map(source=>`<option value="${escape(source)}" ${previous.audioSource===source?"selected":""}>${escape(({"system-audio":"시스템 소리 · 스피커 음량과 독립","system-loopback":"스피커 출력","system-default":"시스템 기본값"})[source] || source)}</option>`).join("")}</select></label><label class="setting-switch"><span>${icon("volume-2")}오디오 재생</span><input type="checkbox" name="audio" ${previous.audio?"checked":""}></label><label class="setting-switch"><span>${icon("mouse")}키보드·마우스 제어</span><input type="checkbox" name="input" ${previous.input?"checked":""}></label></section><div class="drawer-form-actions"><button type="submit" class="button primary wide" ${available?"":"disabled"}>${icon("play")}${id===desktopTarget?"설정 적용":"화면 연결"}</button></div></form>`);
  const sequence=fileInspector,form=$("#desktop-settings-form");
  let submitting=false;
  const encoders=()=>{
    $("#desktop-encoder").innerHTML='<option value="auto">자동 · GPU 우선</option>'+(capabilities?.encoders || []).filter(encoder=>encoder.codec===$("#desktop-codec").value).map(encoder=>`<option value="${escape(encoder.name)}" ${previous.encoder===encoder.name?"selected":""}>${encoderName(encoder)}</option>`).join("");
  };
  $("#desktop-codec").onchange=encoders;encoders();
  $("#desktop-settings-form").onsubmit=async event=>{
    event.preventDefault();if(submitting)return;submitting=true;const submit=event.currentTarget.querySelector('[type="submit"]'),data=new FormData(event.currentTarget);submit.disabled=true;
    const [width,height]=data.get("resolution").split("x").map(Number);
    desktopOptions={monitor:data.get("monitor"),width,height,fps:Number(data.get("fps")),bitrateKbps:Number(data.get("bitrateKbps")),codec:data.get("codec"),encoder:data.get("encoder"),audio:data.has("audio"),audioSource:data.get("audioSource"),input:data.has("input")};
    try {await startDesktop(id,desktopOptions);}catch(error){submitting=false;notice(error.message,true);submit.disabled=false;}
  };
  desktopCapability(id).then(value=>{
    if(sequence!==fileInspector || $("#detail-panel").hidden)return;
    if(value.enabled===false){closeDrawer();return;}
    if(value===capabilities)return;
    capabilities=value;
    const monitor=form.elements.monitor.value,codec=form.elements.codec.value,encoder=form.elements.encoder.value,audio=form.elements.audioSource.value;
    const sorted=[...(value.monitors || [])].sort((a,b)=>a.y-b.y || a.x-b.x),picker=form.querySelector('.monitor-picker');
    for(const child of [...picker.children].slice(1))child.remove();
    picker.insertAdjacentHTML('beforeend',sorted.map(item=>`<label class="monitor-option"><input type="radio" name="monitor" value="${escape(item.id)}" ${monitor===item.id?"checked":""}>${icon("monitor")}<span><strong>${escape(item.name)}${item.primary?' <em>주 화면</em>':""}</strong><small>${item.width} × ${item.height}</small></span></label>`).join(""));
    if(!sorted.some(item=>item.id===monitor))form.querySelector('[name="monitor"][value="all"]').checked=true;
    const supported=[...new Set((value.encoders || []).map(item=>item.codec))];
    form.elements.codec.innerHTML=supported.map(item=>`<option value="${item}" ${item===codec?'selected':''}>${item.toUpperCase()}</option>`).join('');
    encoders();if([...form.elements.encoder.options].some(item=>item.value===encoder))form.elements.encoder.value=encoder;
    form.elements.audioSource.innerHTML='<option value="">시스템 기본값</option>'+(value.audioSources || []).map(source=>`<option value="${escape(source)}" ${source===audio?'selected':''}>${escape(({"system-audio":"시스템 소리 · 스피커 음량과 독립","system-loopback":"스피커 출력","system-default":"시스템 기본값"})[source] || source)}</option>`).join('');

    form.querySelector('[type="submit"]').disabled=submitting || !supported.length || !sorted.length;
  }).catch(error=>{if(sequence===fileInspector && !$("#detail-panel").hidden)notice(error.message,true);});
}

async function startDesktop(id,options) {
  // 교시: "원격 데스크톱은 끊기는 일이 없어야 한다."
  // Keep the current canvas until the new capture supplies its first picture.
  if(desktopTarget===id&&desktopSession&&!desktopSession.closed&&view==="desktop"){
    closeDrawer();await desktopSession.configure(options);return;
  }
  const closing=stopDesktop();desktopTarget=id;closeDrawer();
  const navigation=navigate("desktop",""),sequence=routeRequest;
  // Paint the selected screen immediately; a replacement session starts
  // only after the previous browser media resources have been released.
  await Promise.all([closing,navigation]);
  if(sequence!==routeRequest || view!=="desktop" || desktopTarget!==id)return;
  // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
  // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
  const session=new DesktopSession({request:controllerSessionRequest(),token:()=>tokens.access_token,notify:notice,platform:deviceRecord(id)?.info.platform,sharedClipboard:!!controller&&!relayMachine&&localId===id,onState:state=>{
    if(session!==desktopSession)return;
    if(state.state==="clipboard-local")return controller&&localId&&localId!==id?fileCommand("clipboard-poll",{version:state.version},undefined,{id:"clipboard",controller:localId}):null;
    if(state.state==="clipboard-send")return sendDesktopFiles(id,state.offer);
    if(state.state==="clipboard-write")return controller&&localId&&localId!==id?fileCommand("clipboard-text",{text:state.text,version:state.version},undefined,{id:"clipboard",controller:localId}):null;
    if(state.state==="clipboard-files")return receiveDesktopFiles(id,state.offer);
    if(state.state==="clipboard-reference"){remoteClipboard={controller:id,...state.offer};return;}
    if(state.state==="clipboard-expiry"){if(remoteClipboard?.controller===id&&remoteClipboard.id===state.offer.id)remoteClipboard.expires=state.offer.expires;return;}
    if(state.state==="clipboard-text"){if(remoteClipboard?.controller===id)remoteClipboard=undefined;return;}
    desktopStats={...desktopStats,...state};
    if(state.state==="pointer-lock"){const control=$('[data-action="desktop-pointer-lock"]');if(control){control.setAttribute("aria-pressed",String(state.locked));control.innerHTML=`${icon("mouse")}${state.locked?"마우스 고정 해제":"마우스 고정"}`;}return;}
    if(state.state==="statistics") {if($("#desktop-performance"))$("#desktop-performance").textContent=`${state.fps} FPS · ${state.mbps} Mbps · 네트워크 왕복 ${state.latency} ms${state.processingMs===undefined?"":` · 브라우저 처리 ${state.processingMs} ms`}`;return;}
    if(state.state==="upload")return droppedFiles(state.entries || [],state.files).then(({files,folders})=>uploadDesktop(files,folders,id,state.clipboard));
    if($("#desktop-state"))$("#desktop-state").innerHTML=status(state.state==="connected"?"green":["ended","unavailable"].includes(state.state)?"red":"amber","");
    if($("#desktop-connecting")) {
      const overlay=$("#desktop-connecting");overlay.hidden=state.state==="connected"||!!state.displayed;
    }
    const lock=$('[data-action="desktop-pointer-lock"]');if(lock)lock.disabled=state.state!=="connected"||!session.options.input||!state.capabilities?.relativePointer;
    // 교시: "원격 데스크톱 기능을 추가하라, KVM, 오디오 지원"
    for(const [name,option,label] of [["desktop-audio","audio","오디오"],["desktop-input","input","키보드·마우스 제어"]]) {
      const control=document.querySelector(`[data-action="${name}"]`);if(control){const enabled=session.options[option];control.disabled=state.state!=="connected";control.setAttribute("aria-pressed",String(enabled));control.setAttribute("aria-label",`${label} ${enabled?"끄기":"켜기"}`);}
    }
    if(state.state==="connected" && $("#desktop-quality"))$("#desktop-quality").textContent=`${state.options.width} × ${state.options.height} · ${state.options.codec.toUpperCase()} · ${encoderName(state.encoder)}`;
  }});
  desktopSession=session;
  for(const [name,enabled] of [["desktop-audio",options.audio],["desktop-input",options.input]]) {
    const control=document.querySelector(`[data-action="${name}"]`);control.setAttribute("aria-pressed",String(enabled));control.setAttribute("aria-label",`${name==="desktop-audio"?"오디오":"키보드·마우스 제어"} ${enabled?"끄기":"켜기"}`);control.disabled=true;
  }
  await session.connect(id,options,$("#desktop-canvas"));
}
async function uploadDesktop(files,folders=[],target=desktopTarget,clipboard=false) {
  if(target!==desktopTarget||!desktopSession||desktopSession.closed||!desktopSession.ready)throw Error("화면 연결이 변경되었습니다. 파일을 보낼 화면에 다시 놓아 주세요.");
  if(!clipboard)desktopSession.releasePointer();
  if(clipboard){
    const session=desktopSession;
    if(!session.ready.capabilities?.clipboardFiles)throw Error("파일 붙여넣기를 사용하려면 기기의 컨트롤러를 업데이트해 주세요.");
    const names=[...new Set([...folders,...files.map(file=>file.webkitRelativePath || file.relativePath || file.name)].map(path=>path.split('/')[0]))];
    if(!names.length||names.length>256)throw Error("한 번에 256개 항목까지 붙여넣을 수 있습니다.");
    const prepared=await request("/v1/files","POST",{operation:"clipboard-stage"},true,target),location={...prepared.location,controller:target};let committing=false;
    try{
      await uploadFiles(files,location,prepared.directory,folders,false);
      if(session!==desktopSession||session.closed||!session.options.input||target!==desktopTarget)throw Error("화면 연결이 변경되었습니다. 파일을 다시 붙여넣어 주세요.");
      committing=true;const copied=await fileCommand("clipboard",{paths:names.map(name=>`${prepared.directory}/${name}`)},undefined,location);
      if(copied.version===null)throw Error("새로 복사한 내용을 유지했습니다. 파일을 보내려면 다시 복사해 주세요.");
      notice("파일 전송을 완료했습니다.");
      return copied;
    }finally{if(!committing)await fileCommand("delete",{path:prepared.directory},undefined,location).catch(()=>{});}
    return;
  }
  // 교시: "파일 또한 드래그 앤 드롭으로 업로드할 수 있어야 하며"
  // The desktop queue resolves the native directory when it opens.
  await uploadFiles(files,{id:"desktop",name:"바탕 화면",controller:target},"",folders);
}

// Clipboard contents use the same bounded filesystem queues as ordinary file
// transfers. Keep only the expiring offer in browser memory.
async function receiveDesktopFiles(target,offer) {
  remoteClipboard={controller:target,...offer};
  if(!controller||!localId||localId===target)return;
  const source=remoteClipboard;
  return mirrorDesktopFiles(source,localId,()=>remoteClipboard===source);
}
async function sendDesktopFiles(target,offer) {
  if(!controller||!localId||localId===target)throw Error("이 기기의 연결을 확인해 주세요.");
  return mirrorDesktopFiles({controller:localId,...offer},target);
}
async function mirrorDesktopFiles(source,target,unchanged=()=>true) {
  const session=desktopSession,location={id:"clipboard",controller:target};
  const valid=()=>session===desktopSession&&!session.closed&&session.options.input&&unchanged();
  while(fileTransfer){if(!valid())return;await new Promise(resolve=>setTimeout(resolve,100));}
  if(!valid())return;
  const {version}=await fileCommand("clipboard-version",{},undefined,location);
  const prepared=await fileCommand("clipboard-stage",{},undefined,location);let committing=false;
  try{
    const names=await copyClipboardFiles(source,location,prepared.directory,valid);
    if(!valid())return;
    committing=true;
    try{return await fileCommand("clipboard",{paths:names.map(name=>`${prepared.directory}/${name}`),version},undefined,location);}
    // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
    // A newer native copy supersedes this transfer and enters the next poll.
    catch(error){if(error.status===0xe04){committing=false;return {version:null};}throw error;}
  }finally{
    // A timed-out commit may already own the native clipboard. Its lease
    // preserves those files; definite pre-commit cancellation is removed now.
    if(!committing)await fileCommand("delete",{path:prepared.directory},undefined,location).catch(()=>{});
  }
}
async function copyClipboardFiles(offer,destination,directory,valid=()=>true) {
  if(fileTransfer)throw Error("진행 중인 파일 전송을 완료하거나 취소해 주세요.");
  if(offer.expires<=Date.now()/1000)throw Error("복사할 파일을 원격 기기에서 다시 선택해 주세요.");
  const job={cancelled:false},source={controller:offer.controller,id:"clipboard-out"};
  fileTransfer=job;busy=true;activity("클립보드 파일 전송");let prepared;
  const check=()=>{if(job.cancelled||!valid())throw Error("파일 전송을 취소했습니다.");};
  try{
    prepared=await fileCommand("clipboard-export",{offer:offer.id},undefined,source);check();
    const pending=[{from:prepared.directory,to:directory}],files=[],names=[];
    while(pending.length){
      const {from,to}=pending.pop();let offset=0;
      do{
        check();const listing=await fileCommand("list",{path:from,offset},undefined,source);
        for(const entry of listing.entries){
          if(from===prepared.directory)names.push(entry.name);
          const path=[to,entry.name].filter(Boolean).join("/");
          if(entry.directory){await fileCommand("mkdir",{path},undefined,destination);pending.push({from:`${from}/${entry.name}`,to:path});}
          else files.push({from:`${from}/${entry.name}`,to:path,name:entry.name});
        }
        offset=listing.next;
      }while(offset!==null&&offset!==undefined);
    }
    let completed=0,totalBytes=0,index=0;
    const outcomes=await Promise.allSettled(Array.from({length:Math.min(4,files.length)},async()=>{
      while(index<files.length){
        const file=files[index++];let input,output;
        try{
          check();input=await fileCommand("download",{path:file.from},undefined,source);check();
          output=await fileCommand("upload",{path:file.to,size:input.size},undefined,destination);
          for(let offset=0;offset<input.size;){
            check();const part=await fileCommand("read",{transfer:input.transfer,offset},undefined,source);
            if(!part.data?.length||part.offset!==offset||offset+part.data.length>input.size)throw Error("전송된 파일의 크기를 확인할 수 없습니다.");
            check();await fileCommand("write",{transfer:output.transfer,offset},part.data,destination);offset+=part.data.length;totalBytes+=part.data.length;
            activity(`${completed}/${files.length}개 파일 · ${bytes(totalBytes)} 전송`);
          }
          check();await fileCommand("finish",{transfer:output.transfer},undefined,destination);check();completed++;
        }catch(error){job.cancelled=true;throw error;}
        finally{
          if(input)await fileCommand("cancel",{transfer:input.transfer},undefined,source).catch(()=>{});
          if(output)await fileCommand("cancel",{transfer:output.transfer},undefined,destination).catch(()=>{});
        }
      }
    }));
    const failed=outcomes.find(result=>result.status==="rejected");if(failed)throw failed.reason;check();return names;
  }finally{
    if(prepared)await fileCommand("clipboard-release",{directory:prepared.directory},undefined,source).catch(()=>{});
    if(fileTransfer===job){fileTransfer=undefined;busy=false;activity("");releaseFileSessions();}
  }
}

function profileView() {
  return heading("사용자 설정", "계정 정보와 화면 표시 방식을 변경합니다.") + `<section class="panel"><div class="panel-head"><h2>내 계정</h2><span class="badge blue">로그인됨</span></div><div class="panel-body"><div class="profile-form"><div class="info-row"><span>사용자 이름</span><span>${escape(user.username)}</span></div><div class="info-row"><span>이메일</span><span>${escape(user.email || "—")}</span></div><div class="info-row"><span>이름</span><span>${escape(user.name || "—")}</span></div><p class="support-note">이름, 이메일, 비밀번호를 변경할 수 있습니다.</p><a class="button" href="${escape(config.issuer + "/account")}" target="_blank" rel="noopener noreferrer">계정 설정 열기 ↗</a>
    <form id="profile-form"><label>표시 이름<input name="displayName" maxlength="128" value="${escape(profile.displayName)}" placeholder="${escape(user.name || user.username)}"></label><label>리소스 기본 분류<select name="groupBy"><option value="category" ${!profile.groupBy || profile.groupBy === "category" ? "selected" : ""}>카테고리</option><option value="group" ${profile.groupBy === "group" ? "selected" : ""}>그룹</option><option value="machine" ${profile.groupBy === "machine" ? "selected" : ""}>기기</option></select></label><div class="actions"><button class="button primary" type="submit">설정 저장</button></div></form></div></div></section>`;
}

function render() {
  const previous=rendering;rendering={};
  try {renderPage();}finally{rendering=previous;}
}
function patchDirectory(html) {
  const template=document.createElement("template");template.innerHTML=html;
  const patch=(parent,source)=>{
    let current=parent.firstChild;
    for(const next of source.childNodes) {
      if(!current){parent.append(next.cloneNode(true));continue;}
      const following=current.nextSibling;
      if(current.nodeName!==next.nodeName || current.nodeType!==next.nodeType)current.replaceWith(next.cloneNode(true));
      else if(current.nodeType===Node.TEXT_NODE) {
        if(current.nodeValue!==next.nodeValue)current.nodeValue=next.nodeValue;
      }else if(current.nodeType===Node.ELEMENT_NODE) {
        for(const attribute of [...current.attributes])if(!next.hasAttribute(attribute.name))current.removeAttribute(attribute.name);
        for(const attribute of next.attributes)if(current.getAttribute(attribute.name)!==attribute.value)current.setAttribute(attribute.name,attribute.value);
        // Visible rows belong to FileTable. Capability and heading updates
        // retain those nodes, including pointer and keyboard targets.
        if(current.id!=="file-rows")patch(current,next);
      }
      current=following;
    }
    while(current){const following=current.nextSibling;current.remove();current=following;}
  };
  patch(main,template.content);
}
function renderPage() {
  // 교시: "리소스, 토폴로지 등 UI 전체에서 연결이 끊겼거나 접근 불가능한 장치를 보이지 않게 한다"
  if(selected && !online(selected)){selected="";historical=undefined;routeRevision="";writeRoute(routeURL(view,""),true);}
  if(fileLocation && !online(fileLocation.controller)){fileLocation=undefined;fileRoute=undefined;fileDirectory={path:"",entries:[]};fileLoading=false;fileRouteError="";closeDrawer();writeRoute(routeURL(view,"",null),true);}
  if(!$("#detail-panel").hidden && [...$("#detail-body").querySelectorAll('[data-control-target],[data-action="stop-controller"]')].some(element=>!online(element.dataset.controlTarget || element.dataset.id)))closeDrawer();
  if(!enabledView(view)){view="controllers";selected="";writeRoute(routeURL(view,""),true);}
  if(user && loadingDashboards && !dashboards.loaded && ["overview","dashboards"].includes(view))return;
  if(dashboards.dragging || fileDrag || main.querySelector('.drop-target') || topologyGraphs.some(graph=>graph.drag))return;
  const directoryHTML=user && view==="files" && fileLocation?filesView():undefined;
  const directoryLocation=fileLocation?JSON.stringify([fileLocation.controller,fileLocation.id,fileDirectory.path]):"";
  // Background account and capability replies need not replace unchanged
  // directory rows underneath a pointer or an active keyboard selection.
  const keepDirectory=directoryHTML!==undefined && directoryLocation===fileMarkupLocation && fileTable.element?.isConnected && fileTable.items.length===fileRows.length && fileRows.every((entry,index)=>entry===fileTable.items[index]);
  const catalogFocus=fileCatalog.capture();fileCatalog.detach();
  const fileFocus=fileTable.capture();if(!keepDirectory)fileTable.detach();
  const inventoryFocus=inventoryTable.capture();inventoryTable.detach();
  const focus=document.activeElement,graphFocus=view==="topology"&&focus.closest?.('#topology')?focus.dataset.node || true:null;
  const graphSearch=view==="topology"&&focus.matches?.('[data-graph-search]')?{start:focus.selectionStart,end:focus.selectionEnd}:null;
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  const fields=main.contains(focus)&&focus.matches('input,select,textarea')?[...main.querySelectorAll('input,select,textarea')].filter(field=>field.type!=="file"&&(field.id||field.name&&field.form?.id)).map(field=>({
    selector:field.id?`#${CSS.escape(field.id)}`:`#${CSS.escape(field.form.id)} [name="${CSS.escape(field.name)}"]`,
    value:field.value,checked:field.checked,focused:field===focus,start:field.selectionStart,end:field.selectionEnd,direction:field.selectionDirection,
  })):[];
  const dashboardPage=view==="overview"?dashboards.state.default:view==="dashboards"?dashboardId:"";
  text($("#resource-count"),resourceCount());
  text($("#breadcrumb"),views[view]+(selected?` / ${controllerName(selected)}`:dashboardId?` / ${dashboards.page(dashboardId)?.name || ""}`:""));
  document.querySelectorAll("[data-view]").forEach(button => {button.hidden=!enabledView(button.dataset.view);button.classList.toggle("active", button.dataset.view === view && !(view==="dashboards" && dashboardId));});
  dashboards.sidebar(view==="dashboards"?dashboardId:"");
  $("#login").classList.toggle("hidden",!!user);
  $("#login").disabled=!config;
  $("#logout").classList.toggle("hidden",!user);
  text($("#user-name"),user ? profile.displayName || user.name || user.username : "");
  if(startupFailed && (!user || !controller)) {
    if(main.className)main.className="";
    // 교시: "모든 리소스 상태는 신호등 트리아지로 표현한다."
    main.innerHTML=`<section class="panel login-panel">${icon("data-pond")}${status("amber")}${startupLogin?button("login","로그인","primary"):""}</section>`;
    graph();return;
  }
  if (!user) {
    if(main.className)main.className="";
    main.innerHTML = `<section class="panel login-panel"><p class="eyebrow">CONNECTED DATA LAKE</p><h1>Connected Data Lake</h1><p>컴퓨팅, 스토리지, 네트워크를 한곳에서 관리하세요.</p>${button("login","로그인","primary")}</section>`;
    graph();
    return;
  }
  if (!controller && !records().length && !resources().length && desktop() && view === "overview") {if(main.className)main.className="";main.innerHTML = introduction();graph();return;}
  if(view==="desktop" && desktopSession && $("#desktop-canvas"))return;
  if(keepDirectory){
    if(directoryHTML!==fileMarkup){patchDirectory(directoryHTML);fileMarkup=directoryHTML;}
    fileTable.paint(true);return;
  }
  const className=dashboardPage&&dashboards.page(dashboardPage)?"overview-main":view==="topology"?"topology-main":view==="desktop"?"desktop-main":"";
  if(main.className!==className)main.className=className;
  modec.capture(main);
  main.innerHTML = directoryHTML ?? ({overview,dashboards:()=>dashboardId?overview():dashboards.library(),resources:resourceView,topology:topologyView,files:filesView,profile:profileView,controllers:controllersView,installation:introduction,desktop:desktopView,channels:()=>modec.channelsView(),responses:()=>modec.responseView()})[view]();
  fileMarkup=directoryHTML || "";fileMarkupLocation=directoryLocation;
  fileCatalog.attach($("#file-catalog"),fileCatalogItems,4,catalogFocus);
  fileTable.attach($("#file-rows"),fileRows,4,fileFocus);
  inventoryTable.attach($("#inventory-rows"),inventoryRows,inventoryColumns,inventoryFocus);
  dashboards.attach(main,dashboardPage);
  modec.attach(main);
  for(const saved of fields) {
    const field=main.querySelector(saved.selector);if(!field)continue;
    field.value=saved.value;if(saved.checked!==undefined)field.checked=saved.checked;
    if(saved.focused){field.focus({preventScroll:true});if(saved.start!=null)field.setSelectionRange(saved.start,saved.end,saved.direction);}
  }
  document.querySelectorAll("[data-percent]").forEach(element => element.style.width = `${Math.max(0,Math.min(100,Number(element.dataset.percent)))}%`);
  if(historical) {
    const context=document.createElement("div");context.className="history-context";
    context.innerHTML=`<span class="status-dot amber"></span><span>${time(historical.snapshot.capturedAt)} 시점</span><button class="button small" data-action="latest-state">현재 상태</button>`;
    main.prepend(context);
  }
  graph();
  if(graphFocus===true)$("#topology")?.focus({preventScroll:true});
  else if(graphFocus)topologyGraph?.nodes.get(graphFocus)?.focus({preventScroll:true});
  if(graphSearch){const input=$('[data-graph-search]');input?.focus({preventScroll:true});input?.setSelectionRange(graphSearch.start,graphSearch.end);}
  if(view==="files"&&!fileLocation&&!fileRoute&&!fileRouteError)loadFileLocations();
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  if(subsystem("desktop") && ["desktop","controllers"].includes(view))for(const item of devices().filter(item=>online(item.info.id)))desktopCapability(item.info.id).catch(()=>{});
}

function dialog(title, text, fields, submit) {
  $("#dialog-body").innerHTML = `<h2>${title}</h2><p>${text}</p>${fields}`;
  const form=$("#dialog-form"),handler=async event => {
    event.preventDefault();
    const data = new FormData(event.target), button = event.target.querySelector('[type="submit"]');
    button.disabled = true;
    try {const operation=submit(data);$("#dialog").close();await operation;if(!(view==="desktop" && desktopSession && !desktopSession.closed))render();} catch(error) {notice(error.message,true);} finally {if(form.onsubmit===handler){button.disabled=false;activity("");}}
  };
  form.onsubmit=handler;form.querySelector('[type="submit"]').disabled=false;
  $("#dialog").showModal();
}

// 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다니까?"
function showDetails(resource) {
  if(!resource)return;
  const attached=mounted().find(mount=>mount.resource===resource.sourceId && !mount.path && mount.controller===localId);
  const color=stateOf(resource,!resource.controller || online(resource.controller));
  const storage=["cephfs","wasm-direct-fs","block-device","persistent-volume"].includes(resource.kind);
  const updated=snapshot(resource.controller)?.capturedAt;
  const settings=vpnSettings(resource);
  const content=presentation.details(resource,{host:controllerName(resource.controller),color,updated:updated?time(updated):undefined,mount:attached,capacity:storage?storageCapacity(resource):"",vpnOptions:!!settings});
  // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
  const removable=!attached && resource.controller===localId && resource.details?.filesystem==="wasm-direct-fs" && !!resource.details?.mountPoint;
  openDrawer(resource.name || "리소스 상세",content+settings+`<div class="drawer-actions">${storage?button(attached?"umount":removable?"unmount-volume":"mount",attached||removable?"연결 해제":"마운트","primary",`data-id="${escape(attached?.id || resource.id)}" ${controlAttributes(attached?.controller || mountController(resource))}`):""}${subsystem("desktop") && resource.kind==="node" && resource.controller?button("desktop-connect","원격 화면 열기","primary",`data-id="${escape(resource.controller)}" ${controlAttributes(resource.controller)}`):""}</div>`);
  const form=$("#vpn-settings-form");
  if(form)form.onsubmit=async event=>{
    event.preventDefault();
    const data=new FormData(form),submit=form.querySelector('[type="submit"]');
    const options={mtu:Number(data.get("mtu")),keepalive:Number(data.get("keepalive")),peers:[...form.querySelectorAll('[data-vpn-peer]')].map(field=>{
      const controller=field.dataset.vpnPeer,peer=resource.details.vpn.peers.find(value=>value.controller===controller);
      const networks=[...form.querySelectorAll('[data-vpn-network-peer]')].filter(value=>value.dataset.vpnNetworkPeer===controller && value.checked).map(value=>value.value);
      return {controller,presharedKey:field.checked,...(Array.isArray(peer.networks)?{networks}:{})};
    })};
    submit.disabled=true;
    try {
      const applied=await request("/v1/vpn","POST",{operation:"configure",options},true,resource.controller);
      resource.details.vpn={...resource.details.vpn,...applied};
      if(form.isConnected)showDetails(resource);
      notice("VPN 설정을 적용했습니다.");
    } catch(error) {notice(error.message,true);} finally {submit.disabled=false;}
  };
}

// 교시: "Wireguard 를 응용하되, 전 구간 암호화가 보장되어야 하며,
// 암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
function vpnSettings(resource) {
  const vpn=resource.details?.vpn;
  if(!vpn || !resource.controller || historical || !subsystem("vpn"))return "";
  const networks=(vpn.peers || []).filter(peer=>Array.isArray(peer.networks)).map(peer=>{
    const prefixes=vpnNetworks(peer);
    return prefixes.length?`<section class="desktop-settings-section"><h3>${escape(controllerName(peer.controller))} · 네트워크</h3>${prefixes.map(prefix=>`<label class="setting-switch"><span>${icon("network")}${escape(prefix)}</span><input type="checkbox" data-vpn-network-peer="${escape(peer.controller)}" value="${escape(prefix)}" ${peer.networks.includes(prefix)?"checked":""}></label>`).join("")}</section>`:"";
  }).join("");
  return `<form id="vpn-settings-form"><section class="desktop-settings-section"><div class="form-grid"><label>MTU · 바이트<input name="mtu" type="number" min="576" max="9000" step="1" required value="${escape(vpn.mtu)}"></label><label>연결 유지 · 초<input name="keepalive" type="number" min="0" max="65535" step="1" required value="${escape(vpn.keepalive)}"><small>0이면 끕니다</small></label></div></section>${vpn.peers?.length?`<section class="desktop-settings-section"><h3>추가 공유키</h3>${vpn.peers.map(peer=>`<label class="setting-switch"><span>${icon("shield-check")}${escape(controllerName(peer.controller))}</span><input type="checkbox" data-vpn-peer="${escape(peer.controller)}" ${peer.presharedKey?"checked":""}></label>`).join("")}</section>`:""}${networks}<div class="drawer-form-actions"><button class="button primary wide" type="submit">${icon("check")}적용</button></div></form>`;
}

// 교시: "한 컨트롤러가 다른 컨트롤러의 망을 사용할 수 있어야 한다."
// The native inventory supplies the choices; no address registration form.
function vpnNetworks(peer) {
  const document=snapshot(peer.controller),prefixes=new Set(peer.networks);
  for(const vertex of document?.graph?.vertices || []) {
    if(vertex.kind!=="net_interface" || vertex.realm==="foreign" || vertex.link_kind==="wireguard" || document.resources?.[vertex.id]?.details?.vpn)continue;
    for(const value of vertex.addresses || []) {
      const [address,bits]=value.split("/"),octets=address.split(".").map(Number),prefix=Number(bits);
      if(octets.length!==4 || octets.some(value=>!Number.isInteger(value) || value<0 || value>255) || !Number.isInteger(prefix) || prefix<1 || prefix>=32 || !octets[0] || octets[0]===127 || octets[0]>=224 || octets[0]===169 && octets[1]===254)continue;
      const number=octets.reduce((total,value)=>(total<<8|value)>>>0,0),network=(number&(-1<<(32-prefix)))>>>0;
      prefixes.add(`${[network>>>24,network>>>16&255,network>>>8&255,network&255].join(".")}/${prefix}`);
    }
  }
  return [...prefixes].sort();
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
function connect({detection,status,opened}={}) {
  if(connecting)return connecting;
  const account=user?.sub;
  const enrollment=enrolling=(async()=>{
    await (detection || detect());
    if(!controller)return;
    if(user) {
      if(!relayMachine && localInfo?.subsystems?.includes("relay") && relayAccount!==`${localId}/${user.sub}`) {
        await request("/v1/login","POST",{background:true},true,localId);
        relayAccount=`${localId}/${user.sub}`;
      }
      const current=(await status) || await request("/v1/status","GET",undefined,true,localId);
      if(current.cloudLinked || current.localActive) {
        // Authentication opens local queues independently of the full
        // resource report and any console registration retry.
        return {existing:true,cloudLinked:current.cloudLinked,
          inventory:request("/v1/resources","GET",undefined,true,localId)};
      }
      const result=await request("/v1/login","POST",{background:true},true,localId);
      localId=result.controllerId || localId;receiveLocal(result.document);
      return result;
    }
  })();
  connecting=(async()=>{
    let result=await enrollment;
    if(result?.inventory) {
      const document=await result.inventory;
      if(user?.sub!==account)return;
      receiveLocal(document);
      if(!result.cloudLinked || subsystem("inventory") && !Object.keys(document.resources || {}).length) {
        // The active account can open its local queues before retrying a
        // console registration alongside that first directory request.
        if(opened && Object.keys(document.resources || {}).length)await opened;
        if(user?.sub!==account)return;
        result={registration:request("/v1/login","POST",{background:true},true,localId)};
      }
    }
    readLocalTelemetry().then(updated=>{
      if(updated && ["overview","dashboards","controllers","desktop"].includes(view))render();
    }).catch(error=>notice(error.message,true));
    if(result?.registration) {
      render();activity("");
      result=await result.registration;
      if(user?.sub!==account)return;
      if(result.document)receiveLocal(result.document);
    }
    if(result?.completion==="/v1/login") {
      render();activity("");
      result=await request("/v1/login","GET",undefined,true,result.controllerId || localId);
      if(user?.sub!==account)return;
      if(result.document)receiveLocal(result.document);
    }
    if(result && !result.existing)await loadWorkspace();
    // 교시: "내가 마우스로 움직일 때마다 모든 것이 즉각 보여야 한다."
    // Read the saved controller settings while the workspace is already open.
    if(controller && subsystem("modec") && !modec.configs.has(localId)) {
      const source=localId;
      modec.load(source).then(()=>{
        if(user?.sub!==account)return;
        if(view==="responses" && !location.pathname.split("/")[2])modec.scope=source;
        if(view==="responses" && modec.scope===source)render();
      }).catch(error=>notice(error.message,true));
    }
    render();activity("");
    if(view==="files" && fileRoute?.controller===localId && fileRouteError)await restoreRoute();
    if(subsystem("modec") && view==="channels" && !modec.catalogs.has(localId)) {
      const channel=modec.channel,turn=modec.turn;
      Promise.resolve(modec.jobs.get(modec.key(channel,null))).then(()=>{
        if(view==="channels" && turn===modec.turn && !modec.expanded)return modec.enter("channels");
      }).catch(error=>notice(error.message,true));
    }
  })().finally(()=>{connecting=undefined;if(enrolling===enrollment)enrolling=undefined;});
  return connecting;
}
// 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
function receiveLocal(value) {
  if(local && value.revision<local.revision)return;
  for(const [key,entry] of pendingMounts) {
    if(entry.controller!==localId)continue;
    const reported=value.mounts?.[entry.mount.id];
    // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
    // A newer census includes ejection performed outside this page.
    if(value.revision>entry.revision || reported?.state===entry.mount.state && reported?.resource===entry.mount.resource)pendingMounts.delete(key);
    else {value.mounts ??={};value.mounts[entry.mount.id]=entry.mount;}
  }
  local=value;
}
function rememberMount(id,mount) {
  pendingMounts.set(`${id}:${mount.id}`,{controller:id,mount,revision:snapshot(id)?.revision || 0});
  if(record(id)) {record(id).snapshot.mounts ??={};record(id).snapshot.mounts[mount.id]=mount;}
  if(id===localId && local) {local.mounts ??={};local.mounts[mount.id]=mount;}
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  // The completed operation changes drive availability before the next census.
  if(/^[a-z]:$/i.test(mount.target)) {
    const target=mount.target.toUpperCase();
    for(const sample of [id===localId?localTelemetry?.sample:undefined,record(id)?.telemetry]) {
      if(!sample?.mountLocations)continue;
      const locations=new Set(sample.mountLocations);
      if(mount.state==="mounted")locations.delete(target);else locations.add(target);
      sample.mountLocations=[...locations].sort();
    }
  }
  fileLocations.delete(id);fileErrors.delete(id);
}

async function updateAfterOperation(id,value) {
  if(value?.resources && id===localId) receiveLocal(value);
  if(value?.resources && record(id)) record(id).snapshot=value;
  await loadWorkspace();render();
}
async function action(name,id) {
  if(name==="login") return login();
  if(!user) throw new Error("로그인 후 사용할 수 있습니다.");
  if(name.startsWith("dashboard-"))return dashboards.action(name,id);
  if(name.startsWith("modec-"))return modec.action(name,id);
  if(name==="resources") return navigate("resources","");
  if(name==="controller-install")return navigate("installation","");
  if(name==="installation-platform" && ["windows","macos","linux"].includes(id)){installationPlatform=id;render();return;}
  if(name==="installation-copy"){
    // 교시: "curl | sh 대신 winget 설치 명령어를 노출하며, winget 다운로드 링크도 제거한다."
    await navigator.clipboard.writeText($(".installation-command code").textContent);
    notice("Installation command copied.");return;
  }
  if(["files","topology","desktop"].includes(name))return navigate(name,"");
  if(name==="notifications")return notificationPanel();
  if(name==="older-notifications")return notificationPanel(true);
  if(name==="device-details")return deviceDetails(id);
  if(name==="file-benchmark")return openFileBenchmark();
  if(name==="topology-expand"){topologyGraph?.expand(id);closeDrawer();return;}
  if(name==="topology-node"){const node=topologyGraph?.source.vertices.find(item=>item.id===id);if(node)openTopologyNode(node);return;}
  if(name==="graph-reset"){topologyGraph?.fit();return;}
  if(name==="security-details")return openDrawer("계정과 접근",`<p class="detail-description">연결된 기기와 계정의 접근 권한입니다.</p>${presentation.properties([["로그인 계정",user.username],["인증", "Keycloak"],["연결된 기기",devices().filter(item=>!item.revoked).length],["접근이 해제된 기기",devices().filter(item=>item.revoked).length]])}`);
  if(name==="attention-details")return openDrawer("확인할 사항",records().filter(item=>!online(item.info.id)).map(item=>`<button class="attention-item" data-action="device-details" data-id="${item.info.id}">${status("red")}<span>${escape(controllerName(item.info.id))}</span></button>`).join(""));
  if(name==="desktop-connect")return desktopSettings(id);
  if(name==="desktop-settings")return desktopSettings(desktopTarget);
  if(name==="desktop-disconnect"){stopDesktop();desktopTarget="";render();const sequence=routeRequest;await loadWorkspace();if(sequence===routeRequest)render();return;}
  if(name==="desktop-pointer-lock")return document.pointerLockElement?desktopSession?.unlockPointer():desktopSession?.lockPointer();
  if(name==="desktop-fullscreen")return document.fullscreenElement?document.exitFullscreen():$(".desktop-workspace").requestFullscreen();
  if(name==="desktop-audio" || name==="desktop-input") {
    const control=document.querySelector(`[data-action="${name}"]`),enabled=control.getAttribute("aria-pressed")!=="true";
    // 교시: "원격 데스크톱 기능을 추가하라, KVM, 오디오 지원"
    if(desktopOptions)desktopOptions[name==="desktop-audio"?"audio":"input"]=enabled;
    if(name==="desktop-audio")await desktopSession?.setAudio(enabled);else await desktopSession?.setInput(enabled);
    if(name==="desktop-input"){const lock=$('[data-action="desktop-pointer-lock"]');if(lock)lock.disabled=!enabled||!desktopSession?.ready?.capabilities?.relativePointer;}
    control.setAttribute("aria-pressed",String(enabled));control.setAttribute("aria-label",`${name==="desktop-audio"?"오디오":"키보드·마우스 제어"} ${enabled?"끄기":"켜기"}`);return;
  }
  if(name==="toggle-topology") {topologyExpanded=!topologyExpanded;render();return;}
  if(name==="controllers") return navigate("controllers","");
  if(name==="view-controller") return navigate("resources",id);
  if(name==="controller-topology") return navigate("topology",id);
  if(name==="details") return showDetails(resourceById(id));
  if(name==="rename-controller") return dialog("기기 이름","이 워크스페이스에서 표시할 이름을 설정합니다.",`<label>이름<input name="label" maxlength="256" required value="${escape(controllerName(id))}"></label>`,async data=>{await request(`/api/controllers/${id}`,"PUT",Object.fromEntries(data));await loadWorkspace();});
  if(name==="stop-controller") return dialog("기기 연결 종료",`${escape(controllerName(id))}의 원격 연결을 종료합니다. 다시 연결하려면 해당 기기에서 컨트롤러를 실행하세요.`,"",async()=>{await request("/v1/shutdown","POST",{},true,id);if(id===localId)controller=false;else if(record(id))record(id).stopped=true;closeDrawer();render();});
  if(name==="controller-history") {
    const list=await request(`/api/controllers/${id}/history`);
    return openDrawer("변경 이력",`<p class="detail-description">${escape(controllerName(id))}에서 확인한 리소스와 연결 구조를 시간별로 살펴보세요.</p><div class="history-list">${[...list].reverse().map(item=>`<button class="history-item" data-action="history-open" data-id="${escape(JSON.stringify({controller:id,revision:item.revision}))}">${icon("network")}<span>${time(item.capturedAt)}<small>이 시점의 연결 구조 보기</small></span></button>`).join("") || empty("확인된 이력이 없습니다","기기가 리소스를 조사하면 이력이 나타납니다.")}</div>`);
  }
  if(name==="history-open") {const item=JSON.parse(id);writeRoute(routeURL("topology",item.controller,null,String(item.revision)));return restoreRoute();}
  if(name==="latest-state")return navigate(view,selected);
  if(name==="file-home")return navigate("files","");
  if(name==="file-open"){const item=JSON.parse(id);if(!online(item.controller)||historical)return;fileLocation=catalogLocations(item.controller).find(location=>location.id===item.id);return openDirectory();}
  if(name==="file-folder")return openDirectory(id);
  if(name==="file-route-path"){writeRoute(routeURL("files","",{...fileRoute,path:id},""));return restoreRoute();}
  if(name==="file-more")return openDirectory(fileDirectory.path,true);
  if(name==="file-download")return downloadFile(id);
  if(name==="file-compress")return downloadFile(id,true);
  // 교시: "내가 명시하지 않은 모든 기능, 분기와 예외 처리는 항상 제거해야 한다."
  if(name==="file-mkdir")return fileDialog("새 폴더","폴더 이름을 입력하세요.",'<label>이름<input name="name" required maxlength="255"></label>',async(data,command,directory)=>{await command("mkdir",{path:[directory,data.get("name")].filter(Boolean).join("/")});});
  if(name==="file-rename")return fileDialog("이름 변경","파일 또는 폴더의 이름을 변경합니다.",`<label>이름<input name="name" required value="${escape(id.split("/").at(-1))}"></label>`,async(data,command)=>{await command("rename",{path:id,destination:[...id.split("/").slice(0,-1),data.get("name")].join("/")});return "이름을 변경했습니다.";});
  // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에 없어야 한다."
  if(name==="file-delete")return fileDialog("파일 삭제",`${escape(id.split("/").at(-1))}을 삭제합니다.`,"",async(data,command)=>{await command("delete",{path:id});return "파일을 삭제했습니다.";});
  if(name==="file-inspect")return inspectFile(id);
  if(name==="file-sort"){if(!fileLocation){fileRootSort={key:id,direction:fileRootSort.key===id?-fileRootSort.direction:1};render();return;}const order=fileSort={key:id,direction:fileSort.key===id?-fileSort.direction:1};openDirectory(fileDirectory.path,false,false,false,true).catch(error=>{if(fileSort===order)notice(error.message,true);});return;}
  if(name==="file-move")return movePicker(id);
  if(name==="file-copy")return movePicker(id,true);
  if(name==="file-extract")return extractFile(id);
  if(name==="file-metadata-add"||name==="file-metadata-edit")return editFileMetadata(name==="file-metadata-add"?null:id);
  if(name==="file-metadata-delete")return saveFileMetadata(id,null);
  // 교시: "컨트롤러는 무제한의 권한을 가지고 있어야 하므로"
  if(name==="mount" || name==="file-mount") {
    const item=name==="file-mount"?JSON.parse(id):null,path=item?.path || "";
    const resource=resourceById(item?`${item.controller}:${item.id}`:id),destination=mountController(resource);
    if(!destination || !online(destination) || historical)throw Error("기기를 연결하면 마운트할 수 있습니다.");
    const target=targetController(destination),device=deviceRecord(target),windows=device?.info.platform==="windows";
    // 교시: "Windows 에서는 D: 와 같이 드라이브로, Linux 에서는 gvfs 를 우선 사용하되 없으면 /run (root) 혹은 /run/user/<uid> (user) 등에서 적절한 하위 디렉토리 구성을 하여 마운트하라."
    // 교시: "이 UUID 는 마운트 시의 디렉토리명 등 충돌이 발생하지 않아야 하는 모든 곳에 사용하되, 별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
    const folder=resource.uuid;
    const locations=device?.telemetry?.mountLocations || [];
    const destinationField=windows?`<select name="target" data-mount-controller="${escape(target)}">${locations.map(path=>`<option value="${escape(path)}">${escape(path)}</option>`).join("")}</select>`:`<input name="target" value="${escape(locations[0]?`${locations[0]}/${folder}`:"")}">`;
    dialog("파일시스템 마운트",`${escape(path || resource.name)} → ${escape(controllerName(target))}`,`<label>마운트 위치${destinationField}</label>`,async data=>{
      if(!online(target) || historical)throw Error("기기를 연결하면 마운트할 수 있습니다.");
      const input={resource:resource.sourceId,path,target:data.get("target") || ""};
      // 교시: "애초에 모든 리소스는 로컬/원격을 구분할 필요조차 없다."
      if(resource.controller!==target) {
        input.source=rawResource(resource);
        input.source.details={...input.source.details,sourceController:resource.controller};
      }
      rememberMount(target,await request("/v1/mount","POST",input,true,target));
      // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
      render();if(item)fileRootSelection?inspectFileRoot(fileRootSelection):fileSelection&&inspectFile(fileSelection.path);notice("파일시스템이 마운트되었습니다.");
    });
    await samplingLocal;await readLocalTelemetry();
    return;
  }
  // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
  if(name==="unmount-volume") {
    const resource=resources().find(resource=>resource.id===id);
    await request("/v1/umount","POST",{id:resource.sourceId},true,targetController(resource.controller));
    await loadWorkspace();await readLocalTelemetry();render();
    return notice("마운트를 해제했습니다.");
  }
  if(name==="umount") {
    const mount=allMounts().find(mount=>mount.id===id),target=targetController(mount?.controller);
    rememberMount(target,await request("/v1/umount","POST",{id:mount.sourceId},true,target));
    render();fileRootSelection?inspectFileRoot(fileRootSelection):fileSelection&&inspectFile(fileSelection.path);return notice("마운트를 해제했습니다.");
  }
}

document.addEventListener("click",async event => {
  const navigation=event.target.closest("[data-view]");
  if(navigation){try{await navigate(navigation.dataset.view,"");}catch(error){notice(error.message,true);}return;}
  const trigger=event.target.closest("[data-action]");
  if(!trigger || trigger.disabled) return;
  closeFileMenu();
  const key=`${trigger.dataset.action}:${trigger.dataset.id || ""}`;
  if(pendingActions.has(key))return;
  pendingActions.add(key);busy=true;trigger.disabled=true;
  try {await action(trigger.dataset.action,trigger.dataset.id);}catch(error){notice(error.message,true);}finally{pendingActions.delete(key);busy=pendingActions.size>0;trigger.disabled=trigger.hasAttribute("data-control-target")&&(!online(trigger.dataset.controlTarget)||!!historical);if(!busy)activity("");}
});
$("#login").onclick=() => login().catch(error=>notice(error.message,true));
$("#logout").onclick=() => logout().catch(error=>notice(error.message,true));

window.addEventListener("popstate",()=>restoreRoute().catch(error=>notice(error.message,true)));
$("#detail-close").onclick=closeDrawer;
document.addEventListener("keydown",event=>{if(event.key==="Escape"&&!event.defaultPrevented){fileDrag=undefined;clearFileDrop();if(!$("#dialog").open)closeDrawer();}});
document.addEventListener("paste",event=>{
  if(view!=="files"||!fileWritable()||event.target.closest('input,textarea,[contenteditable="true"]'))return;
  const direct=[...(event.clipboardData?.files||[])],entries=[...(event.clipboardData?.items||[])].map(item=>item.webkitGetAsEntry?.()).filter(Boolean);
  const destination=fileLocation,directory=fileDirectory.path;
  if(entries.length||direct.length){event.preventDefault();droppedFiles(entries,direct).then(({files,folders})=>uploadFiles(files,destination,directory,folders)).catch(error=>notice(error.message,true));}
  else if(remoteClipboard){event.preventDefault();copyClipboardFiles(remoteClipboard,destination,directory).then(async()=>{if(view==="files"&&fileLocation===destination)await openDirectory(directory);notice("파일을 붙여넣었습니다.");}).catch(error=>notice(error.message,true));}
});
document.addEventListener("change",event=>{if(event.target.id==="file-remote-execution")fileRemoteExecution=event.target.checked;if(["file-upload","directory-upload"].includes(event.target.id))uploadFiles([...event.target.files]).catch(error=>notice(error.message,true));});
$("#cancel").onclick=() => $("#dialog").close();
document.addEventListener("input",event => {
  if(event.target.id === "search") {
    const position=event.target.selectionStart;search=event.target.value;
    writeRoute(routeURL(),true);render();$("#search").focus();$("#search").setSelectionRange(position,position);
  }
});
document.addEventListener("change",event => {if(event.target.id === "group-by"){groupBy=event.target.value;writeRoute(routeURL(),true);render();}});
document.addEventListener("submit",async event => {
  if(event.target.id!=="profile-form")return;
  event.preventDefault();const submit=event.target.querySelector('[type="submit"]');submit.disabled=true;
  try {
    const saved=await request("/api/profile","PUT",Object.fromEntries(new FormData(event.target)));
    // Profile writes return the persisted index. Retain the hydrated
    // controller reports that are already displayed.
    profile=saved.profile;doc.profile=profile;groupBy=profile.groupBy;render();notice("설정을 저장했습니다.");
  }
  catch(error){notice(error.message,true);}finally{submit.disabled=false;}
});
const desktopDrop = event => view==="desktop" && desktopSession?.ready && !desktopSession.closed && event.target.closest(".desktop-screen");
const filePayload = event => event.dataTransfer?.types?.some(type=>type==='Files'||type==='application/x-wasm-direct-file');
const fileDropTarget = event => {
  if(view!=="files" || !fileWritable() || !filePayload(event))return;
  const target=event.target.closest("[data-folder]");
  if(!target)return;
  if(event.dataTransfer.types.includes('application/x-wasm-direct-file') && (!fileDrag || fileDrag.location!==fileLocation || target.dataset.folder===fileDrag.path || target.dataset.folder.startsWith(fileDrag.path+'/')))return;
  return target;
};
function clearFileDrop(){main.querySelectorAll('.drop-target').forEach(element=>element.classList.remove('drop-target'));const hint=$('.file-drop-hint');if(hint)hint.hidden=true;}
main.addEventListener('dragstart',event=>{
  const row=event.target.closest('[data-file]');if(!row)return;
  if(!online(fileLocation?.controller)){event.preventDefault();return;}
  // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
  fileDrag={path:row.dataset.file,location:fileLocation,native:controller&&!relayMachine&&localInfo?.nativeFileDrag===true};event.dataTransfer.effectAllowed='copyMove';event.dataTransfer.setData('application/x-wasm-direct-file',row.dataset.file);
  const entry=fileEntry(fileDrag.path);
  if(fileDrag.native)return;
  if(fileDirectory.export?.expires>Date.now()/1000){const name=entry.name,address=new URL(fileDirectory.export.url,location.origin);address.pathname=address.pathname.replace(/\/$/,"")+`/${entry.directory?'archive/':''}${encodeURIComponent(name)}`;const url=address.href;event.dataTransfer.setData('DownloadURL',`application/octet-stream:${name.replace(/:/g,'_')}${entry.directory?'.tar.gz':''}:${url}`);event.dataTransfer.setData('text/uri-list',url);}
  else if(filePreview?.path===fileDrag.path && filePreview.location===fileDrag.location){const name=fileDrag.path.split('/').at(-1);event.dataTransfer.setData('DownloadURL',`${filePreview.blob.type}:${name.replace(/:/g,'_')}:${filePreview.url}`);event.dataTransfer.setData('text/uri-list',filePreview.url);}
});
main.addEventListener('dragend',event=>{
  const drag=fileDrag;fileDrag=undefined;clearFileDrop();
  if(!drag?.native || !event.isTrusted)return;
  const x=event.screenX,y=event.screenY;
  // Internal drops consume fileDrag. Outside, the browser may retain a stale
  // dropEffect; the native pointer state distinguishes Escape from release.
  // Browser chrome belongs to the window too, so test its outer screen bounds.
  if(!Number.isFinite(x)||!Number.isFinite(y)||(x===0&&y===0)||
      x>=window.screenX&&x<window.screenX+window.outerWidth&&y>=window.screenY&&y<window.screenY+window.outerHeight)return;
  request("/v1/files/drag","POST",{controller:drag.location.controller,location:drag.location.id,paths:[drag.path],x:Math.round(x),y:Math.round(y)},true,localId)
    .catch(()=>notice("파일을 전달하지 못했습니다. 파일 관리자에서 받을 폴더를 열고 다시 끌어 놓으세요.",true));
});
main.addEventListener('dragover',event=>{
  const target=fileDropTarget(event),desktop=filePayload(event)&&desktopDrop(event);clearFileDrop();
  if(target){event.preventDefault();const internal=event.dataTransfer.types?.includes('application/x-wasm-direct-file');event.dataTransfer.dropEffect=internal?'move':'copy';target.classList.add('drop-target');const hint=$('.file-drop-hint');if(hint){hint.hidden=false;hint.textContent=`${target.dataset.folder.split('/').at(-1) || fileLocation.name}에 ${internal?'이동':'업로드'}`;}}
  else if(desktop){event.preventDefault();event.dataTransfer.dropEffect='copy';$('.desktop-screen')?.classList.add('dragging');}
});
document.addEventListener('dragover',event=>{if(filePayload(event)&&!event.defaultPrevented){event.preventDefault();event.dataTransfer.dropEffect='none';clearFileDrop();}});
document.addEventListener('drop',event=>{if(filePayload(event)&&!event.defaultPrevented){event.preventDefault();fileDrag=undefined;clearFileDrop();}});
main.addEventListener('dragleave',event=>{const screen=$('.desktop-screen');if(screen&&!screen.contains(event.relatedTarget))screen.classList.remove('dragging');const target=event.target.closest('.drop-target');if(target&&!target.contains(event.relatedTarget))clearFileDrop();});
async function droppedFiles(entries,direct) {
  const files=[],folders=[];
  const walk=async(entry,prefix='')=>{
    if(entry.isFile){const file=await new Promise((resolve,reject)=>entry.file(resolve,reject));Object.defineProperty(file,'relativePath',{value:prefix+file.name});files.push(file);}
    else if(entry.isDirectory){const path=prefix+entry.name;folders.push(path);const reader=entry.createReader();while(true){const children=await new Promise((resolve,reject)=>reader.readEntries(resolve,reject));if(!children.length)break;for(const child of children)await walk(child,path+'/');}}
  };
  if(entries.length){for(const entry of entries)await walk(entry);}else files.push(...direct);
  return {files,folders};
}
main.addEventListener('drop',async event=>{
  const desktop=desktopDrop(event),folder=fileDropTarget(event);if(!desktop&&!folder)return;
  event.preventDefault();$('.desktop-screen')?.classList.remove('dragging');clearFileDrop();
  const location=fileLocation,directory=folder?.dataset?.folder ?? fileDirectory.path,target=desktopTarget;
  if(event.dataTransfer.types?.includes('application/x-wasm-direct-file')){
    const drag=fileDrag;fileDrag=undefined;if(!drag||desktop||drag.location!==location)return;
    try{await moveFile(drag.path,directory,location);}catch(error){notice(error.message,true);}return;
  }
  // Snapshot entries and destination before reading directories asynchronously.
  const entries=[...event.dataTransfer.items].map(item=>item.webkitGetAsEntry?.()).filter(Boolean),direct=[...event.dataTransfer.files];
  try{const {files,folders}=await droppedFiles(entries,direct);if(desktop)await uploadDesktop(files,folders,target);else await uploadFiles(files,location,directory,folders);}catch(error){notice(error.message,true);}
});

async function start() {
  startupFailed=false;startupLogin=false;
  routeState();
  const seed=$("#workspace-data") ? JSON.parse($("#workspace-data").textContent) : null;
  config=seed?.config;
  if(seed?.tokens) {user=seed.user;remember(seed.tokens);}
  if(!config) {
    const response=await fetch("/api/config");
    if(!response.ok) throw new Error("워크스페이스 설정을 불러올 수 없습니다.");
    config=await response.json();
  }
  config.releaseManifest ??= new URL("manifest.json",config.downloads?.["windows-submission"] || config.downloads?.windows || "https://get.mobilex.kr/downloads/").href;
  readInstallationPackages().catch(()=>{installationCatalog="failed";if(user && view==="installation")render();});
  await callback();
  tokens ??= JSON.parse(sessionStorage.getItem("cdl-session") || "null");
  if (!tokens && config.authProxyLogin) {
    const session=await fetch("/api/auth/session");
    if(session.ok)remember(await session.json());
    else if(session.status!==401)throw new Error("로그인 서버에 연결하지 못했습니다. 다시 연결해 주세요.");
  }
  const detection=tokens?detect():Promise.resolve();
  const destination=fileRoute;
  // Both reads address this PC. Only a matching controller identity can use
  // the authenticated status to prepare the directory from the URL.
  const statusProbe=tokens && destination?detection.then(()=>controller?fetchRequest(backendBase+"/v1/status","GET",undefined,3500):undefined).catch(()=>undefined):undefined;
  const localStatus=tokens && destination?detection.then(()=>{
    if(controller && destination.controller===localId)return statusProbe;
  }):undefined;
  // The requested local directory authenticates with its own controller.
  // Prepare that read alongside the workspace, using the same queue and
  // directory query that route restoration consumes.
  localStatus?.then(current=>{
    if(!(current?.localActive || current?.cloudLinked) || !localInfo?.capabilities?.includes("filesystem-queues"))return;
    if(destination.controller!==fileRoute?.controller || destination.id!==fileRoute?.id || destination.path!==fileRoute?.path)return;
    return directoryCatalog.read({controller:destination.controller,id:destination.id},destination.path,false,fileSort);
  }).catch(()=>{ /* Route restoration handles enrollment and read errors. */ });
  if(tokens) {
    await detection;
    if(!controller) {
      const identity=claims(tokens.access_token);
      user={sub:identity.sub,username:identity.preferred_username,name:identity.name,email:identity.email};
      installRedirected=true;view="installation";writeRoute(routeURL(view,""),true);render();
      startupTimer=setTimeout(initialize,5000);return;
    }
    await loadWorkspace();
  }
  if(user && subsystem("inventory") && !dashboards.loaded) {
    loadingDashboards ??= dashboards.load().catch(error=>notice(error.message,true)).finally(()=>{
      loadingDashboards=undefined;
      if(["overview","dashboards"].includes(view))render();
      else dashboards.sidebar("");
    });
  }
  let open;
  const opened=new Promise(resolve=>{open=resolve;});
  if(user && !routeRevision)connect({detection,status:localStatus,opened}).catch(error=>{notice(error.message,true);activity("");});
  try {await restoreRoute();}finally {open();}
  if(user)refreshNotifications().catch(()=>{});
  clearInterval(fileSyncTimer);fileSyncTimer=setInterval(refreshFiles,2000);
  setInterval(async()=>{
    if(!user || busy || dashboards.draft || dashboards.saving || document.hidden || historical)return;
    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
    if(subsystem("inventory")) {
      try {await dashboards.load();dashboards.sidebar(view==="dashboards"?dashboardId:"");}
      catch { /* The next census reads the same local workspace owner. */ }
    }
    try {await refreshNotifications();}catch { /* The local owner retains unread state for the next census. */ }
    if($("#dialog").open) {
      try {if($('#dialog select[data-mount-controller]'))await readLocalTelemetry();}catch{ /* The next census updates the same open picker. */ }
      return;
    }
    if(view==="desktop" && desktopSession && !desktopSession.closed) {
      const id=desktopTarget;
      try {
        const state=await request(`/api/controllers/${encodeURIComponent(id)}/status`);
        if(record(id))Object.assign(record(id),{lastSeen:state.lastSeen,stopped:state.stopped,revoked:state.revoked});
        flushNotices();
      }catch{ /* A failed status read must not extend the last heartbeat. */ }
      return;
    }
    try {const position=window.scrollY,route=location.href;await connect();await loadWorkspace();await readLocalTelemetry();if(subsystem("modec")&&view==="channels"&&!modec.expanded)await modec.activity(modec.channel,null,true);if(subsystem("modec")&&view==="responses"&&!modec.saving)await modec.load();flushNotices();render();if(location.href===route)window.scrollTo(0,position);}catch{render();}
  },15000);
}

function initialize() {
  clearTimeout(startupTimer);
  starting ??= start().catch(error=>{
    startupFailed=error.status!==401;
    startupLogin=!!error.reauthenticate;
    if(!startupFailed && !error.preserveSession) {tokens=undefined;sessionStorage.removeItem("cdl-session");}
    if(startupLogin || !startupFailed)notice(error.message,true);
    else console.warn("Workspace connection",error);
    render();
  }).finally(()=>{
    starting=undefined;
    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
    if(startupFailed && !startupLogin)startupTimer=setTimeout(initialize,5000);
  });
  return starting;
}
initialize();

window.addEventListener("pagehide",()=>{for(const session of fileSessions.values())session.close();});
