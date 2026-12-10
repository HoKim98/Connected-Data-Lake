import { accessExpiresAt, AccountWorkspace, accountDeadline } from "/assets/accounts.js";
import { DashboardStudio } from "/assets/dashboard.js";
import * as presentation from "/assets/presentation.js";
import { topologyCounts, topologyResource, workspacePeerIds } from "/assets/presentation.js";
import { requestText, residentRequest, waitForSignal } from "/assets/requests.js";
import { controllerHeaders, discoverInstallers, discoverLocal, probeController, takeLocalRead } from "/assets/discovery.js";
const editor = parent !== window && new URLSearchParams(location.search).get("vscode") === "1"
  ? (await import("/assets/editor.js")).editor
  : {active:false};
const {icon, status, stateOf, capacity, aggregate, gauge, platformName, formatDateTime} = presentation;
const $ = (selector) => document.querySelector(selector);
const text = (element,value) => {value=String(value ?? "");if(element.textContent!==value)element.textContent=value;};
const main = $("#main");
const escape = (value) => String(value ?? "").replace(/[&<>"']/g, (character) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[character]);
// 교시: "영어 사용을 원칙으로 한다."
const names = {node:"Node",network:"Network",kubernetes:"Kubernetes", "storage-class":"StorageClass", "persistent-volume":"PersistentVolume", "persistent-volume-claim":"PVC", "block-device":"Block device", cephfs:"CephFS", "wasm-direct-fs":"wasm-direct-fs"};
const views = {overview:"Overview",dashboards:"Dashboards",resources:"Resources",topology:"Topology",routing:"Routing",files:"Filesystems",profile:"User settings",controllers:"Devices",installation:"Install controller",desktop:"Remote desktop",channels:"Channels",responses:"Responses"};
const symbols = {node:"▧",network:"⌘",kubernetes:"◈",cephfs:"▤","wasm-direct-fs":"▤","block-device":"▣"};
let config, user, profile = {}, tokens, doc = {resources:{},mounts:{},graph:{vertices:[],edges:[]}}, local;
let view = "overview", controller = false, search = "", groupBy = "category", busy = false;
let renewal, localInfo, localId = "", selected = "", loadingWorkspace, detecting, connecting, enrolling;
// 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다."
const accounts = new AccountWorkspace({claims, escape, icon, linkOrigin:()=>config.anonymousLinkOrigin,
  // 교시: "물론 Dev 도 누군가의 Ops 일 수 있다. 두 관계는 다대다 관계이자 독립이다."
  owner:origin=>origin===backendBase && localId?JSON.stringify([origin,localId,accountOwner(tokens)]):null,
  headers:base=>bridgeHeaders(base),
  request:(url,method,body,authorization)=>{
  // 교시: "다시 말해, 모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
  const route=backendContext();
  if(route.handoff && url.startsWith(route.base+"/")) {
    const prefix=new URL(route.base).pathname.replace(/\/$/,""),address=new URL(url);
    const path=address.pathname.slice(prefix.length)+address.search;
    // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
    return method==="GET" && takeLocalRead(route.base,route.id,path,authorization)
      || residentRequest(route.base,route.handoff,path,method,body,()=>authorization,AbortSignal.timeout(120000))
        .then(value=>{receivedNative(route);return value;});
  }
  // 교시: "token 관리는 Ops 의 영역" "해당 URL 은 릴레이에 등록된 컨트롤러 하나의 UUID 에 대응하며"
  if(relayMachine && url.startsWith(route.base+"/"))return fetchRequest(url,method,body,120000,undefined,route);
}});
const routingOptions=()=>({escape,icon,dialog,notice,render:()=>{if(view==="routing")render();},
  // 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다."
  interfaces:()=>(snapshot(localId)?.graph?.vertices || []).filter(item=>item.kind==="net_interface" && item.if_index).map(item=>({interfaceId:item.id,interfaceIndex:item.if_index,interfaceName:item.name})),
  // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
  owner:()=>JSON.stringify([backendBase,localId,accountOwner(tokens)]),
  request:(method,body)=>controllerSessionRequest()("/v1/routing",method,body)});
// The routing and topology modules load on first use; the first screen needs neither.
let routingTable,Topology;
const routingLoad=()=>routingTable?Promise.resolve(routingTable):import("/assets/routing.js").then(module=>routingTable ??= new module.RoutingTable(routingOptions()));
const routing={view:()=>{if(!routingTable){routingLoad().then(()=>{if(view==="routing")render();}).catch(error=>notice(error.message,true));return "";}return routingTable.view();},load:async()=>(await routingLoad()).load(),action:async(name,id)=>(await routingLoad()).action(name,id)};
let routingTimer, refreshRouting;
// 교시: "숨겨진 탭의 갱신과 기존 로그인 세션을 유지한다."
const accountSessions=editor.active?null:new BroadcastChannel("cdl-account-sessions");
let sharedSession, expiredCredentials, credentialError, credentialTimer, workspaceTimer, workspaceUpdate, refreshWorkspace, accountUpdate;
// 교시: "Dev 가 사용자설정 탭에 들어가면 계정 연동 정보를 확인할 수 있다."
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
function readAccounts() {
  const origin=backendBase,id=localId,owner=accountOwner(tokens);
  if(accountUpdate?.origin===origin && accountUpdate.id===id && accountUpdate.owner===owner)return accountUpdate;
  const query=(async()=>accounts.read(origin,relayMachine?await access():""))()
    // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
    .catch(error=>{
      if(origin===backendBase && id===localId && owner===accountOwner(tokens))throw error;
      console.info("Previous controller account request retired",error.message);
    })
    .finally(()=>{if(accountUpdate===query)accountUpdate=undefined;});
  Object.assign(query,{origin,id,owner});accountUpdate=query;
  return query;
}
const accountOwner=session=>session?.provider && session?.user?`${session.provider.issuer}\n${session.provider.clientId}\n${session.user.sub}`:"";
if(accountSessions)accountSessions.onmessage=({data})=>{
  if(!config?.accounts)return;
  if(data?.type==="request") {
    if(tokens?.refresh_token)accountSessions.postMessage({type:"reply",request:data.request,session:tokens});
    return;
  }
  const next=data?.session,owner=accountOwner(next);
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  if(!owner || !next.refresh_token || next.access_token===expiredCredentials || tokens && accountOwner(tokens)!==owner)return;
  if(data.type==="reply" && data.request!==sharedSession?.id)return;
  if(data.type!=="reply" && (data.type!=="renewed" || data.previous!==tokens?.access_token))return;
  try {
    // 교시: "물론 Dev 도 누군가의 Ops 일 수 있다. 두 관계는 다대다 관계이자 독립이다."
    if(!tokens || data.type==="renewed" || claims(next.access_token).iat>claims(tokens.access_token).iat) {
      remember(tokens?{...next,provider:tokens.provider,invite:tokens.invite}:next,false);
    }
    if(data.type==="reply")sharedSession?.finish();
  }catch { /* The owner keeps its current credentials while a peer reconnects. */ }
};
function restoreAccountSession() {
  if(!accountSessions || !config.accounts)return Promise.resolve();
  if(sharedSession)return sharedSession.waiting;
  const id=crypto.randomUUID();
  let finish;
  const waiting=new Promise(resolve=>finish=resolve);
  const timer=setTimeout(finish,100);
  sharedSession={id,waiting,finish};
  accountSessions.postMessage({type:"request",request:id});
  return waiting.finally(()=>{clearTimeout(timer);if(sharedSession?.id===id)sharedSession=undefined;});
}
function scheduleCredentials(delay) {
  clearTimeout(credentialTimer);
  if(editor.active || !config?.accounts || !tokens || tokens.access_token===expiredCredentials)return;
  const expires=accessExpiresAt(tokens,claims);
  const lead=Math.min(30000,Math.max(1000,(Number(tokens.expires_in) || 60)*500));
  credentialTimer=setTimeout(async()=>{
    let retry;
    try {await access(lead,true);}
    catch {retry=5000;}
    scheduleCredentials(retry);
  },delay ?? Math.max(1000,expires-Date.now()-lead));
}
// 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
let backendBase = "", relayMachine = "", backendRequests, linking;
let relayAccount = "", installRedirected = false;
let localTelemetry, samplingLocal, telemetryQuery, telemetryError, workspaceError, nativeReply;
let starting, startupTimer, controllerRetry, loadingDashboards, startupFailed=false, startupLogin=false;
let watchingLoopback=false;
let rendering;
let installationPlatform, installationPackages=[], installationCatalog, installationMarkup="";
const projections=new Map();
const workspaceInventory=new presentation.WorkspaceInventory();
const workspaceCacheKey="cdl-workspace-inventory";
const workspaceCaches=new Map();
let workspaceDatabase;
let nativeWorkspacePrincipal;
function openWorkspaceDatabase() {
  return workspaceDatabase ??= new Promise((resolve,reject)=>{
    const request=indexedDB.open(workspaceCacheKey,1);
    request.onupgradeneeded=()=>request.result.createObjectStore("accounts");
    request.onsuccess=()=>resolve(request.result);
    request.onerror=()=>reject(request.error);
    request.onblocked=()=>reject(new Error("Opening the workspace cache was blocked."));
  });
}
function savedWorkspace(owner) {
  if(workspaceCaches.has(owner))return workspaceCaches.get(owner);
  try {
    const saved=JSON.parse(sessionStorage.getItem(workspaceCacheKey));
    const legacyOwner=presentation.workspacePrincipal(bridgeSignedIn())===owner?accountOwner(tokens):"";
    if(owner && (saved?.owner===owner || legacyOwner && saved?.owner===legacyOwner))return saved.controllers || {};
  } catch { /* Inventory remains usable without browser storage. */ }
  return {};
}
async function readWorkspaceCache(owner) {
  if(!owner || workspaceCaches.has(owner))return savedWorkspace(owner);
  try {
    const database=await openWorkspaceDatabase();
    const saved=await new Promise((resolve,reject)=>{
      const request=database.transaction("accounts").objectStore("accounts").get(owner);
      request.onsuccess=()=>resolve(request.result);
      request.onerror=()=>reject(request.error);
    });
    if(saved && !workspaceCaches.has(owner)) {
      const tab=savedWorkspace(owner);
      const replies=Object.entries(tab).map(([source,row])=>({status:"fulfilled",value:{source,document:{controllers:{[source]:row}}}}));
      workspaceCaches.set(owner,presentation.mergeWorkspaceControllers(replies,saved));
    }
  } catch { /* The tab copy remains available if durable storage is disabled. */ }
  return savedWorkspace(owner);
}
function saveWorkspace(owner,controllers) {
  workspaceCaches.set(owner,controllers);
  try {
    sessionStorage.setItem(workspaceCacheKey,JSON.stringify({owner,controllers}));
  } catch { /* The current document remains available until reload. */ }
  openWorkspaceDatabase().then(database=>{
    const store=database.transaction("accounts","readwrite").objectStore("accounts");
    const request=store.get(owner);
    request.onsuccess=()=>{
      const current=workspaceCaches.get(owner);
      if(current)store.put(presentation.mergeWorkspaceControllers(
        Object.entries(current).map(([source,row])=>({status:"fulfilled",value:{source,document:{controllers:{[source]:row}}}})),
        request.result
      ),owner);
    };
  }).catch(()=>{ /* The tab copy remains available if durable storage is disabled. */ });
}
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
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
const compareSnapshots=(left,right)=>left.capturedAt-right.capturedAt || left.revision-right.revision;
const shareCatalog = new Map(), shareQueries = new Map();
const routes = {overview:"",dashboards:"dashboards",resources:"resources",topology:"topology",routing:"topology/routing",files:"filesystems",profile:"settings",controllers:"devices",installation:"devices/setup",desktop:"desktop",channels:"channels",responses:"response-system"};
// 교시: "Clap CLI 명령인자(환경변수도 지원) 로 명시적으로 특정 서브시스템만 활성화"
const viewSubsystems={overview:"inventory",dashboards:"inventory",resources:"inventory",topology:"inventory",routing:"routing",files:"filesystem",desktop:"desktop",channels:"modec",responses:"modec"};
const subsystemCapabilities={inventory:"resources",routing:"routing",filesystem:"filesystem-queues",desktop:"remote-control",vpn:"vpn",modec:"modec",lifecycle:"drivers"};
function subsystem(name) {
  const selected=localInfo?.subsystems ?? config?.subsystems;
  if(Array.isArray(selected))return selected.includes(name);
  if(name==="desktop" && desktopCapabilities.get(localId)?.monitorRoutes)return true;
  return !localInfo?.capabilities || localInfo.capabilities.includes(subsystemCapabilities[name]);
}
const enabledView = name => !viewSubsystems[name] || subsystem(viewSubsystems[name]);
let fileRoute, fileRouteError="", routeRequest=0, dashboardId="", desktopRoute="", accountMarkup="";
// 교시: "즉, 내가 명시하지 않은 모든 기능, 분기와 예외 처리는 항상 제거해야 한다."
function routeURL(next=view,target=next==="dashboards"?dashboardId:selected,directory=fileRoute) {
  const parts=routes[next].split("/");
  if(next==="files" && directory)parts.push(directory.controller,directory.id,...directory.path.split("/").filter(Boolean));
  else if((["dashboards","channels","responses"].includes(next)) && target)parts.push(target);
  else if(target && ["resources","topology","controllers"].includes(next))parts.push(target);
  const params=new URLSearchParams();
  // 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
  if(next==="desktop" && target)params.set("device",target);
  if(editor.active)params.set("vscode","1");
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
  if(view==="topology" && parts[1]==="routing")view="routing";
  selected=["resources","topology","controllers"].includes(view)?parts[1] || "":"";
  dashboardId=view==="dashboards"?parts[1] || "":"";
  desktopRoute=view==="desktop"?params.get("device") || "":"";
  modecTarget=parts[1] || "";
  syncModecRoute();
  search = params.get("search") || "";
  groupBy=["category","group","machine"].includes(params.get("group"))?params.get("group"):profile.groupBy || "category";
  fileRoute=undefined;fileRouteError=invalid?"Check the filesystem address.":"";
  if(view==="files" && parts.length>1) {
    // The catalog ID is one encoded URL segment, not a filesystem path.
    // Volume IDs contain separators; only directory segments reject them.
    const pathParts=[...parts.slice(0,2),...parts.slice(3)];
    if(parts.length<3 || parts[2]?.includes("\0") || parts[2]?.length>1024 || pathParts.some(part=>/[\/\\\u0000]/.test(part) || part==="." || part===".."))fileRouteError="Check the filesystem address.";
    else fileRoute={controller:parts[1],id:parts[2],path:parts.slice(3).join("/"),file:params.get("file")};
  }
}
function navigate(next=view, target=next==="dashboards"?dashboardId:selected, replace=false) {
  // 교시: "모든 UI/UX 는 KISS 철학에 맞춰 최소화되어야 한다."
  // A search belongs to its own page; history restores that page with its query.
  if(next!==view)search="";
  writeRoute(routeURL(next,target,null),replace);
  // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
  window.scrollTo(0,0);
  return restoreRoute();
}
async function restoreRoute({telemetry,initialLocal=false}={}) {
  const sequence=++routeRequest,previous=view;
  closeFileMenu();
  fileDrag=undefined;clearFileDrop();
  ++directoryRequest;if(modec){++modec.turn;++modec.drawerTurn;}closeDrawer();routeState();
  const leftDesktop=previous==="desktop" && view!=="desktop";
  fileLocation=fileRoute?(catalogLocations(fileRoute.controller).find(location=>location.id===fileRoute.id) || fileRoot(fileRoute.controller,{id:fileRoute.id,name:"Filesystems"})):undefined;
  fileDirectory=directoryCatalog?.peek(fileLocation,fileRoute?.path || "",fileSort) || {path:fileRoute?.path || "",entries:[]};fileLoading=!!fileRoute;fileError=false;fileDirectoryLocation=fileLocation;
  if(leftDesktop) {
    stopDesktop();desktopTarget="";
  }
  releaseFileSessions();
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  // The first layout read owns initial entry. Background updates retain the
  // current layout and its navigation until the new response arrives.
  if(!initialLocal && user && loadingDashboards && !dashboards.loaded && ["overview","dashboards"].includes(view)) {
    await loadingDashboards;if(sequence!==routeRequest)return;
  }
  if(needsFilesystem() && !filesystem) {
    try {await loadFilesystem();}catch(error){if(sequence===routeRequest)notice(error.message,true);return;}
    if(sequence!==routeRequest)return;
    if(fileLocation)fileDirectory=directoryCatalog.peek(fileLocation,fileRoute?.path || "",fileSort) || fileDirectory;
  }
  render(initialLocal);
  if(!user)return;
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  if(view==="files" && subsystem("filesystem"))filesystem.DownloadStream.prepare().catch(error=>console.warn("Download connection",error));
  // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
  if(!telemetry && ["overview","dashboards","controllers","desktop"].includes(view))refreshLocalTelemetry();
  let redraw=false;
  try {
    if(leftDesktop)loadWorkspace().then(()=>{if(sequence===routeRequest)render();}).catch(error=>notice(error.message,true));
    if(isModecView() && subsystem("modec")) {
      await loadModec();if(sequence!==routeRequest)return;
    }
    const source=view==="files"?fileRoute?.controller:view==="responses"?modec?.scope:view==="channels"?modec?.split(modec.channel)[0]:"";
    // Only a route to an unavailable device depends on local enrollment.
    // Other devices and server pages can open while the browser probes this PC.
    if(source && !online(source) && enrolling) {
      await enrolling;if(sequence!==routeRequest)return;
      redraw=true;
    }
    if(config.accounts && view==="profile" && controller) {
      await readAccounts();
      redraw=true;
    }
    if(view==="routing") {
      await routing.load();
      redraw=true;
    }
    if(subsystem("modec") && (view==="channels" || view==="responses")) {
      await modec.enter(view);
      redraw=true;
    }else if(view==="files" && fileRoute && nativeController()) {
      const destination=fileRoute;
      // 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
      // The requested UUID and path belong to the invitation while the
      // account's real controller catalog arrives independently.
      if(!online(destination.controller)){redraw=true;return;}
      // The requested queue authenticates its location. The workspace owns
      // the selected UUID's name and capabilities.
      fileLocation=catalogLocations(destination.controller).find(location=>location.id===destination.id) || fileLocation;
      // 교시: "새로고침을 해도 이 path 에 의해 현재 디렉토리 위치가 정상적으로 보여야 한다."
      // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
      // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
      // One file queue opens this directory. Its existing workspace metadata
      // keeps a second root-catalog action out of the same connection setup.
      await openDirectory(destination.path,false,false);
      if(sequence!==routeRequest)return;
      await restoreRequestedFile(destination);
      redraw=true;
    }
  }catch(error) {
    if(sequence!==routeRequest)return;
    if(view==="files")fileRouteError=error.message;
    notice(error.message,true);
    redraw=true;
  }finally {if(sequence===routeRequest){fileLoading=!!fileRoute&&!fileLocation;if(redraw)render();}}
}
// 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
// Keep the requested file until its directory reply arrives. One completed
// selection consumes it, so later automatic reads preserve a closed panel.
async function restoreRequestedFile(destination=fileRoute) {
  if(!destination?.file)return;
  const path=[destination.path,destination.file].filter(Boolean).join("/");
  while(!fileEntry(path) && fileDirectory.next!==null && fileDirectory.next!==undefined) {
    await openDirectory(destination.path,true,false);
    if(destination!==fileRoute)return;
  }
  destination.file=null;
  await inspectFile(path);
}
let notificationState = {entries:[], unread:0, readThrough:0, previousPage:null, total:0};
const notificationOutbox = new Map();
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
const notificationQueries = new Map();
let savingNotifications, drawerReturnFocus, drawerUpdate, activityText = "", activityDismissed = false, activityTimer;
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
let fileTransfer, remoteClipboard, fileSyncJob, fileSyncTimer;
let fileSort={key:"name",direction:1}, fileSelection, fileDrag, filePreview, fileInspector=0;
let fileCollator;
let fileCatalogItems=[],fileRows=[],fileMarkup="",fileMarkupLocation="";
// 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
let fileRootSort={key:"name",direction:1},fileRootSelection;
const createFileCatalog=FileTable=>new FileTable({
  key:location=>`${location.controller}/${location.id}`,
  height:()=>88,enabled:()=>true,
  decorate:(row,location)=>{
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    const markup=fileCatalog.render(location);
    if(row.catalogMarkup!==markup){patchMarkup(row,markup);row.catalogMarkup=markup;}
    const id=JSON.stringify({controller:location.controller,id:location.id}),active=fileRootSelection===id&&!$("#detail-panel").hidden;
    row.tabIndex=0;row.dataset.fileRoot=id;row.setAttribute('aria-selected',active);row.classList.toggle('selected',active);
  },
  // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
  render:location=>`<td><span class="file-name"><span class="file-emoji" aria-hidden="true">📁</span><span>${escape(location.name)}<small class="file-host">${status(online(location.controller)?"green":"red","")}${escape(controllerName(location.controller))}</small></span></span></td><td>—</td><td>${capacity(location.totalBytes,location.availableBytes)}</td><td>${escape(location.filesystem || "Filesystems")}</td>`,
});
const filePath = entry => [fileDirectory.path,entry.name].filter(Boolean).join("/");
const fileEntry = path => fileDirectory.entries.find(entry=>filePath(entry)===path);
// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
// The open native queue owns its filesystem while workspace discovery updates.
const fileOnline = location => !!location && (online(location.controller) || !!fileSessions.get(`${location.controller}/${location.id}`)?.connected);
const fileWritable = () => nativeController() && fileOnline(fileLocation) && !fileLocation.readOnly;
// 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며, 사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
const fileControlAttributes = location => `data-file-controller="${escape(location.controller)}"${!nativeController() || !fileOnline(location)?" disabled":""}`;
const createFileTable=FileTable=>new FileTable({
  key:entry=>filePath(entry),height:()=>64,enabled:()=>true,
  retained:()=>fileDrag?.location===fileLocation?fileDrag?.path:undefined,
  decorate:(row,entry)=>{
    const path=filePath(entry),active=fileSelection?.location===fileLocation && fileSelection.path===path;
    row.tabIndex=0;row.dataset.file=path;if(entry.directory)row.dataset.folder=path;
    row.draggable=fileOnline(fileLocation);row.setAttribute('aria-selected',active);row.classList.toggle('selected',active);
  },
  render:entry=>{const kind=fileKind(entry);return `<td><span class="file-name"><span class="file-emoji" aria-hidden="true">${kind.emoji}</span><span>${escape(entry.name)}</span></span></td><td>${formatDateTime(entry.modified) || "—"}</td><td>${entry.directory || entry.size===null?"—":bytes(entry.size)}</td><td>${escape(kind.label)}</td>`;},
});
const fileKind = entry => {
  if(entry.directory)return {emoji:"📁",label:"Folder"};
  const extension=entry.name.split(".").at(-1).toLowerCase();
  for(const [extensions,emoji,label,mime] of [
    ["png jpg jpeg gif webp avif bmp ico svg","🖼️","Image","image/"],
    ["mp4 webm mov mkv avi","🎞️","Video","video/"],
    ["mp3 wav ogg opus m4a flac aac","🎵","Audio","audio/"],
    ["zip tar gz tgz bz2 xz 7z rar","📦","Archive"],
    ["pdf","📕","PDF document"],["doc docx odt txt md rtf","📝","Document"],
    ["xls xlsx ods csv parquet","📊","Data"],["ppt pptx odp","📽️","Presentation"],
    ["js ts jsx tsx rs py c h cpp go java sh yaml yml json html css toml","💻","Source code"],
    ["poly wasm safetensors onnx pt gguf","🧩","Model, Program"]
  ])if(extensions.split(" ").includes(extension))return {emoji,label,mime:mime?mime+({jpg:"jpeg",svg:"svg+xml",mp3:"mpeg",m4a:"mp4",mov:"quicktime"}[extension] || extension):undefined};
  return {emoji:"📄",label:extension?`${extension.toUpperCase()} file`:"File"};
};
const fileLocations=new Map(), fileRequests=new Map(), fileSessions=new Map(), fileErrors=new Map(), fileDetailQueries=new Map();
let filesystem, filesystemLoading, fileCatalog, fileTable, directoryCatalog, previewCatalog, inventoryTable;
function loadFilesystem() {
  return filesystemLoading ??= import("/assets/filesystem.js").then(module=>{
    fileCatalog=createFileCatalog(module.FileTable);
    fileTable=createFileTable(module.FileTable);
    inventoryTable=createInventoryTable(module.ResourceTable);
    directoryCatalog=new module.DirectoryCatalog((location,path,order)=>fileCommand("list",{path,offset:0,sort:order.key,descending:order.direction===-1},undefined,location));
    previewCatalog=new module.PreviewCatalog(readFilePreview);
    return filesystem=module;
  }).catch(error=>{filesystemLoading=undefined;throw error;});
}
const needsFilesystem=()=>view==="files" || view==="resources";
const dashboards=new DashboardStudio({request,render,navigate,drawer:openDrawer,closeDrawer,notice,icon,escape});
const modecOptions={request,render,navigate,drawer:openDrawer,closeDrawer,notice,icon,escape,fileKind,bytes:value=>bytes(value),inspectAttachment,saveAttachment,
  control:(source,body)=>request("/v1/modec","POST",body,true,source),
  visible:()=>view==="channels",hosts:()=>[...new Set([...records().map(row=>row.info.id),...(controller&&localId?[localId]:[])])],
  local:()=>localId,hostName:id=>controllerName(id),hostOnline:id=>controller&&online(id)};
const isModecView=()=>view==="channels" || view==="responses";
let modec,loadingModec,modecTarget="";
function syncModecRoute() {
  if(!modec)return;
  modec.channel=view==="channels"?modecTarget:"";
  // 교시: "컨트롤러 선택 따위의 형편없고 이해할 수 없는 오만한 사용자 경험을 삭제하라."
  modec.scope=view==="responses"?modecTarget || localId || records().find(row=>online(row.info.id))?.info.id || "":"";
}
function loadModec() {
  if (!document.querySelector('link[href="/assets/fonts.css"]')) {
    const fonts=document.createElement("link");
    fonts.rel="stylesheet";
    fonts.href="/assets/fonts.css";
    document.head.append(fonts);
  }
  if(modec)return Promise.resolve(modec);
  return loadingModec ??= import("/assets/modec.js").then(({ModecWorkspace})=>{
    modec=new ModecWorkspace(modecOptions);
    syncModecRoute();
    return modec;
  }).finally(()=>{loadingModec=undefined;});
}
function modecView() {
  if(modec)return view==="channels"?modec.channelsView():modec.responseView();
  if(!loadingModec)loadModec().then(()=>{if(isModecView())render();}).catch(error=>console.warn("Workspace module",error));
  return heading(views[view]);
}
function activity(text,persist=true) {
  const element = $("#activity");
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  if (!text) {clearTimeout(activityTimer);if(activityText || element.hasChildNodes()){for(const animation of element.getAnimations())animation.cancel();element.replaceChildren();}activityText="";activityDismissed=false;return;}
  if (activityText !== text) {activityText=text;if(persist)saveNotice(text,"info");}
  if (activityDismissed)return;
  if (!element.querySelector("[data-activity-text]")) {
    element.innerHTML=`<span class="spinner" aria-hidden="true"></span><span data-activity-text></span><button class="button small" data-transfer-cancel>Cancel</button><button class="toast-close" aria-label="Close progress message">${icon("x")}</button>`;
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
  const list=presentation.workspaceDevices(doc.controllers);
  if(rendering)rendering.records=list;
  return list;
};
const record = id => doc.controllers?.[id];
function deviceRecord(id) {
  const registered=record(id);
  if(registered?.revoked || (!registered && !online(id)))return;
  if(id!==localId || !nativeController())return registered?{...registered,snapshot:snapshot(id)}:undefined;
  const account=accountOwner(tokens);
  const direct=project("localDevice",[backendBase,localId,localInfo,local,localTelemetry,user?.sub,account],()=>{
    const resources=Object.values(local?.resources || {}),node=resources.find(resource=>resource.kind==="node" && resource.details?.platform===localInfo.platform);
    // 교시: "물론 Dev 도 누군가의 Ops 일 수 있다. 두 관계는 다대다 관계이자 독립이다."
    const sample=localTelemetry?.origin===backendBase && localTelemetry.controller===id && localTelemetry.owner===user?.sub && localTelemetry.account===account?localTelemetry.sample:undefined;
    const lastSeen=Math.floor((sample?.sampledAt || 0)/1000);
    return {info:{...localInfo,id:localId,name:node?.name || localInfo.name || "This PC",machine:node?.machine || localInfo.machine || ""},snapshot:snapshot(id),lastSeen,
      telemetry:sample?{...sample,sampledAt:lastSeen}:{cpuCount:node?.details?.cpuCount,totalMemoryBytes:node?.details?.memoryBytes,disks:resources.filter(resource=>resource.details?.mountPoint).map(resource=>({...resource.details,name:resource.name}))}};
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
const online = id => controller && (id===localId && nativeController() || !!(record(id) && !record(id).revoked && !record(id).stopped && Date.now()/1000-record(id).lastSeen<=90));
// 교시: "홀펀칭 강제라는 말은 로컬에 컨트롤러 없으면 사용불가인 것이다."
const nativeController = () => controller && !relayMachine;
const localControllerRequired = "Install Data Pond on this device to use remote desktop and files.";
const controlAttributes = id => `data-control-target="${escape(id || "")}"${!nativeController()?` disabled title="${localControllerRequired}"`:!id || !online(id)?' disabled title="Available once the device connects"':""}`;
function requireLocalController() {
  if(!nativeController())throw Error(localControllerRequired);
}
function localControllerNotice() {
  return nativeController()?"":`<div class="panel"><div class="panel-body"><p>${localControllerRequired}</p>${button("controller-install","Install controller","primary")}</div></div>`;
}
// 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
const mountController = () => controller && !relayMachine ? localId : "";
const controllerName = id => (deviceRecord(id)?presentation.deviceName(presentation.deviceHost(deviceRecord(id),records())):null) || (id===localId ? localInfo?.name || "This PC" : "Shared");
const time = value => (value && formatDateTime(value * 1000)) || "Not surveyed yet";
const snapshot = (id, topology = false) => {
  const registered=record(id)?.snapshot;
  const source=id===localId && local?local:registered;
  const vpn=source!==registered?registered?.resources?.[`${id}-vpn`]:undefined;
  return source?project(`${topology?"topology":"visible"}Snapshot:${id}`,[source,topology?registered:vpn],()=>{
    if(topology && source!==registered)return presentation.mergeTopologySnapshots(
      {...source,resources:{...source.resources,...(vpn?{[vpn.id]:vpn}:{})}},registered);
    const resources={...source.resources,...(vpn?{[vpn.id]:vpn}:{})};
    if(topology)return {...source,resources};
    return {...source,resources:Object.fromEntries(Object.entries(resources).filter(([,resource])=>presentation.resourceAvailable(resource))),graph:presentation.availableGraph(source.graph,resources)};
  }):undefined;
};
// 교시: "토폴로지에 PC 와 DESKTOP-G1FCDN8 가 따로 있는게 정상으로 보이냐?"
function scopedRecords() {
  const list=records(),chosen=list.find(item=>item.info.id===selected),host=chosen && presentation.deviceHost(chosen,list).info.id;
  return list.filter(item=>!selected || item.info.id===selected || host===presentation.deviceHost(item,list).info.id);
}
const canControl = () => selected ? online(selected) : controller || records().some(item=>online(item.info.id));
function targetController(preferred="") {
  const id=preferred || selected || (controller ? localId : "") || records().find(item=>online(item.info.id))?.info.id;
  if(!id || !online(id)) throw new Error("Check the device connection. This action runs once the device connects.");
  return id;
}
function rawResource(resource) {
  return {id:resource.sourceId || resource.id,uuid:resource.uuid,kind:resource.kind,name:resource.name,group:resource.group || "",namespace:resource.namespace || "default",machine:resource.machine || "",labels:resource.labels || {},details:resource.details || {}};
}
function resourceSources(topology) {
  const key=topology?"topologySources":"resourceSources";
  if(rendering?.[key])return rendering[key];
  const sources=[undefined];
  for(const item of scopedRecords())sources.push(item.info.id,snapshot(item.info.id,topology)?.resources);
  if(controller && local && !record(localId) && (!selected || selected===localId))sources.push(localId,snapshot(localId,topology)?.resources);
  if(rendering)rendering[key]=sources;
  return sources;
}
function resources(topology = false) {
  const key=topology?"topologyResources":"resources";
  if(rendering?.[key])return rendering[key];
  const sources=resourceSources(topology);
  // Reuse a projection only while its source rows are the same objects.
  // A new snapshot revision, scope change or local report replaces them.
  const list=project(key,sources,()=>{
    const items=[],seen=new Set();
    for(let index=1;index<sources.length;index+=2) {
      const id=sources[index];
      for(const resource of Object.values(sources[index+1] || {})) {
        const item=topologyResource(resource,id);
        if(!item)continue;
        seen.add(resource.id);items.push(item);
      }
    }
    for(const resource of Object.values(sources[0] || {})) {
      if(!seen.has(resource.id))items.push({...resource,sourceId:resource.id,controller:""});
    }
    // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
    if(topology)return items;
    const controllers=records().map(item=>deviceRecord(item.info.id)),inventory=new Map();
    items.sort((a,b)=>Number(b.controller===localId)-Number(a.controller===localId) || Number(online(b.controller))-Number(online(a.controller)) || (record(b.controller)?.lastSeen || 0)-(record(a.controller)?.lastSeen || 0));
    for(const item of items){const uuid=presentation.resourceUUID(item,controllers);if(!inventory.has(uuid))inventory.set(uuid,item);}
    return [...inventory.values()].map(item=>({...item,name:presentation.resourceName(item)})).sort((a,b)=>a.name.localeCompare(b.name));
  });
  if(rendering)rendering[key]=list;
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
  const unavailable=workspaceError?.origin===backendBase && workspaceError.id===localId && workspaceError.owner===accountOwner(tokens);
  const list = scopedRecords().map(item=>({...deviceRecord(item.info.id), snapshot:snapshot(item.info.id,true), color:online(item.info.id)?unavailable?"amber":"green":"red"}));
  if (nativeController() && localInfo && !record(localId) && (!selected || selected===localId)) list.push({...deviceRecord(localId),snapshot:snapshot(localId,true),color:"green"});
  const inventory=resources(true),base=null;
  const inputs=[inventory,base,...list.flatMap(item=>[item.info.id,item.info.name,item.info.machine,item.info.platform,item.snapshot,item.color])];
  const structure=project(key,inputs,()=>presentation.topology(list,inventory,base,undefined,compact));
  const data=project(`${key}State`,[structure,...list.flatMap(item=>[item.info.id,item.color,item.label])],()=>presentation.topologyState(structure,list));
  if(rendering)rendering[key]=data;
  return data;
}

async function loadWorkspace(requested) {
  // 교시: "물론 Dev 도 누군가의 Ops 일 수 있다. 두 관계는 다대다 관계이자 독립이다."
  const origin=backendBase,id=localId,owner=accountOwner(tokens);
  if(loadingWorkspace?.origin===origin && loadingWorkspace.id===id && loadingWorkspace.owner===owner)return loadingWorkspace;
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const loading=(requested || request("/api/workspace")).then(result=>{
    // 교시: "로컬 컨트롤러가 성공적으로 인식되면 즉시 사용 컨트롤러를 로컬의 것으로 한다."
    if(origin!==backendBase || id!==localId || owner!==accountOwner(tokens))return loadWorkspace();
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."
    // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
    if(nativeController() && !result.document.controllers?.[id])throw new Error("The local controller identity changed. Reconnecting.");
    workspaceError=undefined;
    user=result.user;profile=result.profile;doc=workspaceInventory.update(result.document,{liveResources:result.liveResources});
    if(result.cacheOwner)saveWorkspace(result.cacheOwner,doc.controllers);
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    $("#controller-indicator").className="connection connected";
    for(const [id,preview] of pendingSnapshots) {
      if(!record(id) || compareSnapshots(record(id).snapshot,preview)>=0) pendingSnapshots.delete(id);
      else record(id).snapshot=preview;
    }
    for(const [key,entry] of pendingMounts) {
      const state=record(entry.controller)?.snapshot;
      if(!state) {pendingMounts.delete(key);continue;}
      const reported=state.mounts?.[entry.mount.id];
      if(compareSnapshots(state,entry)>0 || reported?.state===entry.mount.state && reported?.resource===entry.mount.resource && entry.controller!==localId) pendingMounts.delete(key);
      else {state.mounts ??={};state.mounts[entry.mount.id]=entry.mount;}
    }
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    if(nativeController())receiveLocal(doc.controllers[id].snapshot);
    // 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수 시설과 UI/UX 외엔 아무 기능도 없어야 한다."
    // The local workspace refreshes local screen metadata. A remote screen's
    // Open action owns its connection preparation.
    const selected=localInfo?.subsystems ?? config?.subsystems;
    if(nativeController() && (!Array.isArray(selected) || selected.includes("desktop"))) {
      desktopCapability(id).catch(error=>console.warn("Local screen settings",error));
    }
    return result;
  }).catch(error=>{
    if(origin!==backendBase || id!==localId || owner!==accountOwner(tokens))return loadWorkspace();
    workspaceError={origin,id,owner,message:error.message};
    if(!nativeController())$("#controller-indicator").className="connection failed";
    throw error;
  }).finally(()=>{if(loadingWorkspace===loading)loadingWorkspace=undefined;});
  Object.assign(loading,{origin,id,owner});loadingWorkspace=loading;
  return loading;
}
async function remoteRequest(id,path,method,body) {
  requireLocalController();
  if(path==="/v1/files" && body?.operation==="roots")return {locations:bridgeDisks(id,await bridgeRead("/v1/workspace"))};
  // 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다."
  const operations={"POST /v1/modec":"modec","GET /v1/resources":"resources","POST /v1/desktop/start":"desktop-start","POST /v1/desktop/stop":"desktop-stop","POST /v1/mount":"mount","POST /v1/umount":"umount","GET /v1/shares":"shares","POST /v1/files":"files","POST /v1/shutdown":"shutdown"};
  // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
  operations["POST /v1/vpn"]="vpn";
  const operation=operations[`${method} ${path}`];if(!operation) throw new Error("This remote action is unavailable.");
  // 교시: "리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
  return fetchRequest(backendBase+"/v1/remote","POST",{controller:id,operation,body:body ?? null},600000);
}

function updateNotificationCount() {
  const saved=new Set(notificationState.entries.map(entry=>entry.id));
  const badge=$("#notification-count"), count=notificationState.unread+[...notificationOutbox.keys()].filter(id=>!saved.has(id)).length;
  badge.textContent=count>99?"99+":count;
  badge.classList.toggle("hidden",!count);
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  if(!$("#detail-panel").hidden && $(".notification-history"))patchMarkup($("#detail-body"),notificationContent());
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
    ?"The device could not join the account.":message;
}
function saveNotice(message, level) {
  const entry={id:crypto.randomUUID(),message:noticeMessage(message).slice(0,1600),level};
  notificationOutbox.set(entry.id,entry);updateNotificationCount();
  flushNotices();return entry;
}
async function flushNotices() {
  // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
  if(!user || savingNotifications || !notificationOutbox.size)return;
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
  toast.innerHTML=`<span class="status-dot ${error?"red":"green"}" aria-hidden="true"></span><span>${escape(entry.message)}</span><button class="toast-close" aria-label="Close notification">${icon("x")}</button>`;
  const close=toast.querySelector(".toast-close");close.onclick=()=>toast.remove();
  $("#notice").append(toast);
  // 교시: "새 알림은 10초 후 자동으로 화면 밖으로 나가게 한다."
  setTimeout(()=>dismissNotice(toast),10000);
  while($("#notice").children.length>4)$("#notice").firstElementChild.remove();
}
function openDrawer(title, body) {
  drawerUpdate=undefined;releaseFilePreview();fileInspector++;fileSelection=undefined;
  if($("#detail-panel").hidden || !$("#detail-panel").contains(document.activeElement))drawerReturnFocus=document.activeElement;
  $("#detail-title").textContent=title;$("#detail-body").innerHTML=body;
  $("#detail-panel").hidden=false;$("#detail-close").focus({preventScroll:true});
}
function closeDrawer() {drawerUpdate=undefined;if(modec)++modec.drawerTurn;releaseFilePreview();fileInspector++;fileSelection=undefined;fileRootSelection=undefined;$("#detail-panel").hidden=true;fileCatalog?.paint(true);drawerReturnFocus?.focus?.({preventScroll:true});}
function notificationContent() {
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const saved=new Set(notificationState.entries.map(entry=>entry.id)),entries=[...notificationOutbox.values()].reverse().filter(entry=>!saved.has(entry.id)).concat(notificationState.entries);
  return `<p class="detail-description">Closed notifications stay here.</p><div class="notification-history">${entries.map(entry=>`<article class="notification-entry" data-notification="${escape(entry.id)}"><span class="status-dot ${entry.level==="error"?"red":entry.level==="warning"?"amber":"green"}"></span><div><p>${escape(noticeMessage(entry.message))}</p>${entry.createdAt===undefined?"":`<time>${time(entry.createdAt)}</time>`}</div></article>`).join("") || empty("No new notifications","Completed actions appear here.")}</div>${notificationState.previousPage!==null?button("older-notifications","Show earlier notifications","wide"):""}`;
}
function refreshNotifications(older=false) {
  const path=older?`/api/notifications/pages/${notificationState.previousPage}`:"/api/notifications";
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const origin=backendBase,owner=user?.sub,key=JSON.stringify([origin,owner,path]);
  if(notificationQueries.has(key))return notificationQueries.get(key);
  const query=(async()=>{
    await flushNotices();
    if(origin!==backendBase || owner!==user?.sub)return;
    const result=await request(path);
    if(origin!==backendBase || owner!==user?.sub)return;
    receiveNotifications(result,older);
    if($("#detail-panel").hidden || !$(".notification-history"))return;
    const read=await request("/api/notifications/read","PUT",{sequence:notificationState.total});
    if(origin!==backendBase || owner!==user?.sub)return;
    notificationState.readThrough=Math.max(notificationState.readThrough,read.readThrough);
    notificationState.unread=Math.max(0,notificationState.total-notificationState.readThrough);updateNotificationCount();
  })().catch(error=>{console.warn("Notifications",error);throw error;}).finally(()=>notificationQueries.delete(key));
  notificationQueries.set(key,query);
  return query;
}
function notificationPanel(older=false) {
  if(!older)openDrawer("Notifications",notificationContent());
  // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  // The notification queue keeps its read while workspace updates continue.
  if(user)refreshNotifications(older).catch(error=>notice(error.message,true));
}

function encode(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/, "");
}

function claims(token) {
  const part = token.split(".")[1].replace(/-/g,"+").replace(/_/g,"/");
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(part), character => character.charCodeAt(0))));
}

function remember(value,publish=true) {
  const previous=tokens;
  tokens = value;
  if(previous?.access_token!==value.access_token)credentialError=undefined;
  // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다."
  if(previous?.access_token!==value.access_token)relayAccount="";
  if(!editor.active)sessionStorage.setItem(config?.accounts?"cdl-accounts":"cdl-session", JSON.stringify(value));
  scheduleCredentials();
  if(publish && config?.accounts && previous && accountOwner(previous)===accountOwner(value)) {
    accountSessions?.postMessage({type:"renewed",previous:previous.access_token,session:value});
  }
}

async function access(minimumLifetime=30000, requireRenewal=false) {
  // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
  if(config.accounts && !tokens)return "";
  if (!tokens) throw new Error("Sign-in required.");
  if (accessExpiresAt(tokens,claims) <= Date.now() + minimumLifetime) {
    // 교시: "여기서 대시보드는 콘솔의 것과 그대로 연동"
    if(editor.active) {
      renewal ??= editor.access().then(access_token=>remember({access_token})).finally(()=>renewal=undefined);
      await renewal;return tokens.access_token;
    }
    if(config.accounts) {
      // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
      const signal=accountDeadline();
      const refresh=async()=>{
        await restoreAccountSession();
        const session=tokens;
        if(!session || accessExpiresAt(session,claims)>Date.now()+minimumLifetime)return;
        if(session.access_token===expiredCredentials)throw credentialError ?? new Error("The sign-in expired.");
        try {
          if(!session.refresh_token)throw Object.assign(new Error("The sign-in expired."),{code:"invalid_grant"});
          const next=await accounts.renew(session,signal);
          if(tokens===session) {
            const recovering=!!credentialError;
            remember({...session,...next});
            if(recovering && user)render();
          }
        }catch(error) {
          if(tokens!==session)return;
          credentialError=error;
          if(error.code==="invalid_grant")expiredCredentials=session.access_token;
          if(user)render();
          throw error;
        }
      };
      renewal ??= (navigator.locks?navigator.locks.request("cdl-account-renewal",{signal},refresh):refresh()).finally(()=>renewal=undefined);
      try {await renewal;}
      catch (error) {
        if(error.name==="TimeoutError" && !credentialError) {
          credentialError=error;
          if(user)render();
        }
        if(requireRenewal || accessExpiresAt(tokens,claims)<=Date.now())throw error;
      }
      return tokens?.access_token || "";
    }
    const session=tokens,proxySession = !session.refresh_token && config.authProxyLogin;
    renewal ??= fetch(proxySession ? "/api/auth/session" : "/api/auth/token", proxySession ? {} : {method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({grant_type:"refresh_token",refresh_token:session.refresh_token})})
      .then(async response => {
        if (!response.ok) {
          const error=new Error(response.status===401?"The sign-in expired. Sign in again.":"The sign-in server connection failed. Connect again.");
          error.status=response.status;error.session=session;if(tokens===session)throw error;return;
        }
        const next = await response.json();
        if(tokens===session)remember({...session,...next});
      }).finally(() => renewal = undefined);
    await renewal;
  }
  return tokens.access_token;
}

async function request(path, method="GET", body, locally=false, target="") {
  // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
  if(/^\/api\/(workspace|dashboards|notifications|profile|controllers)(?:\/|$)/.test(path)) {
    if(!controller)await detect();
    if(!controller)throw new Error("A connected controller is required.");
    return fetchRequest(backendBase+path.replace("/api/",path.startsWith("/api/controllers")?"/v1/catalog/":"/v1/"),method,body,120000);
  }
  if(locally) {
    const id=targetController(target);
    if(id!==localId) return remoteRequest(id,path,method,body);
  }
  return fetchRequest((locally?backendBase:"")+path,method,body,locally ? 600000 : 120000);
}

// 교시: "릴레이 서버는 수많은 사용자가 서로를 안전하게 발견하는 공간으로, 데이터 플레인이 아니다."
function backendContext() {
  // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
  const owner=JSON.stringify([backendBase,localId,accountOwner(tokens)]);
  if(backendRequests?.owner!==owner) {
    backendRequests?.cancel.abort();
    backendRequests={owner,cancel:new AbortController()};
  }
  return {base:backendBase,id:localId,
    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다."
    namespace:relayMachine && config.accounts?tokens?.user?.sub || "":"",
    signal:relayMachine?backendRequests.cancel.signal:undefined,
    handoff:nativeController() && localInfo?.capabilities?.includes("request-handoff")?localInfo.requestHandoff:null};
}

function controllerSessionRequest() {
  requireLocalController();
  const route=backendContext();
  return async(path,method,body)=>{
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    // The selected resident owns its actual resource catalog before a new
    // file queue resolves the same resource UUID after reconnection.
    if(path==="/v1/files/sessions")await fetchRequest(route.base+"/v1/workspace","GET",undefined,600000,undefined,route);
    return fetchRequest(route.base+path,method,body,600000,undefined,route);
  };
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
// Only a completed operation from the current native endpoint renews its reply.
function receivedNative(route) {
  if(nativeController() && route.base===backendBase && route.id===localId)nativeReply={origin:route.base,id:route.id,at:performance.now()};
}

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이 정보는 로컬 컨트롤러에 있다."
// One link per local controller and account session precedes its bearer requests.
function linkLocal(origin) {
  const owner=accountOwner(tokens);
  if(linking?.origin===origin && linking.owner===owner)return linking.done;
  const current={origin,owner};
  current.done=accounts.link(origin,tokens).catch(error=>{if(linking===current)linking=undefined;throw error;});
  linking=current;
  return current.done;
}

// 교시: "기존디자인그대로쓰라고" "쓰레기통에쳐넣은게기존이잖아"
// The original console reads the controller API of today: a path of the
// original API answers from its counterpart, in the shape the original reads.
async function bridgeRead(path,method="GET",body,signal) {
  const response=await bridgeFetch(backendBase+path,{method,signal:signal ?? (path==="/v1/account"?accountDeadline():undefined),...(body===undefined?{}:{headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})});
  const text=await response.text();
  let value;
  try {value=JSON.parse(text);}catch {value={};}
  if(!response.ok){const error=new Error(value.error || `The request failed (${response.status}).`);error.status=response.status;throw error;}
  return value;
}
// The headers of a request of the bridge to `base`: the account namespace
// and the access token of the sign-in toward the controller the relay
// reaches (`/remote/<key>`), none toward the local controller.
async function bridgeHeaders(base) {
  return base===backendBase && relayMachine?controllerHeaders(await access(),backendContext().namespace):{};
}
// 교시: "Authorization Bearer token 헤더 값이 없으면 모든 종류의 요청을 거절한다."
// Each request of the bridge to the selected controller, under the headers
// of its selection.
async function bridgeFetch(url,init={}) {
  const headers=url.startsWith(backendBase+"/")?await waitForSignal(bridgeHeaders(backendBase),init.signal):{};
  return fetch(url,{...init,headers:{...headers,...init.headers}});
}
let bridgeBoards;
// The account of the sign-in of this page in the form of the controller
// (`User`): the user and the provider of an account session, else the
// claims of the identity token; none without a sign-in.
function bridgeSignedIn() {
  const signed=tokens?.user ?? (tokens?.id_token?claims(tokens.id_token):undefined);
  const issuer=signed?.issuer ?? signed?.iss ?? tokens?.provider?.issuer;
  if(!signed?.sub || !issuer)return undefined;
  return {sub:signed.sub,issuer,email:signed.email ?? null,name:signed.name ?? null,username:signed.username ?? signed.preferred_username ?? null};
}
function devicePrincipal(id,info) {
  return {sub:id,issuer:"local",email:null,name:info.name,username:info.name};
}
// 교시: "대시보드어디갔냐고" An edit of the dashboards applies the fields the
// action names alone, the way the original controller applies it
// (contrib-trash/wasm-direct-controller/src/workspace/dashboards.rs), on a
// copy of the state with the next revision.
function bridgeBoardsEdit(state,edit) {
  const next=structuredClone(state),page=next.pages.find(row=>row.id===edit.id);
  if(edit.operation==="create") {
    const previous=next.pages.find(row=>row.id===edit.page?.id);
    if(previous && JSON.stringify(previous)!==JSON.stringify(edit.page))throw new Error("The dashboard address is already in use.");
    if(!previous)next.pages.push(edit.page);
    if(edit.pin && !next.menu.includes(edit.page.id))next.menu.push(edit.page.id);
    if(!next.default)next.default=edit.page.id;
  } else if(edit.operation==="remove") {
    next.pages=next.pages.filter(row=>row.id!==edit.id);
    next.menu=next.menu.filter(id=>id!==edit.id);
    if(next.default===edit.id)next.default=next.pages[0]?.id || "";
  } else {
    if(!page)throw new Error("The dashboard is missing.");
    if(edit.operation==="layout")page.widgets=edit.widgets;
    else if(edit.operation==="rename")page.name=edit.name;
    else if(edit.operation==="pin"){if(!edit.pinned)next.menu=next.menu.filter(id=>id!==edit.id);else if(!next.menu.includes(edit.id))next.menu.push(edit.id);}
    else if(edit.operation==="default")next.default=edit.id;
    else if(edit.operation==="position") {
      if(edit.before===edit.id)throw new Error("Check where the menu entry moves.");
      next.menu=next.menu.filter(id=>id!==edit.id);
      const at=edit.before==null?next.menu.length:next.menu.indexOf(edit.before);
      if(at<0)throw new Error("The dashboard is missing.");
      next.menu.splice(at,0,edit.id);
    }
    else throw new Error("The dashboard edit is unknown.");
  }
  next.revision=state.revision+1;
  return next;
}
// The folder of this machine a file of another machine lands in before its drop.
const bridgeDragFolder="/tmp/data-pond-drag";
// 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
// The server of the console answers /auth/callback with 303 to "/" under the
// same query (crates/wasm-direct-webui/src/lib.rs), and this page signs in at
// /auth/callback alone, so a sign-in it holds takes that path back and ends
// at the page the link named.
if(location.pathname==="/"&&sessionStorage.getItem("cdl-login")){const query=new URLSearchParams(location.search);if(query.get("state")&&(query.get("code")||query.get("error")))history.replaceState({},"","/auth/callback"+location.search);}
// 교시: "VPN 활성화 시 네트워크 토폴로지에도 점선으로 표기해야 한다."
// The state of the network of each controller (GET /v1/vpn/state, release
// 496 on), read beside the workspace at most every 30 s; an earlier
// controller answers 404 and shows no network.
const vpnPolls=new Map();
const vpnPollInterval=30000;
// The address of a controller in the network of the account, as its
// controller makes it of its identity (vpn/mod.rs address).
function vpnAddress(id) {
  const low=Number(BigInt(`0x${id.replace(/-/g,"")}`)&0xffffffffn),bits=(0x64400000|low%4194302+1)>>>0;
  return [bits>>>24,bits>>>16&255,bits>>>8&255,bits&255].join(".");
}
function vpnDetails(state) {
  return {protocol:state.protocol,address:state.address,port:state.port,mtu:state.mtu,keepalive:state.keepalive,
    peers:state.peers.map(peer=>({address:peer.address,endpoint:peer.endpoint || "",connected:peer.connected,transport:peer.path ?? peer.transport,viaAddress:peer.via,presharedKey:peer.presharedKey}))};
}
async function bridgeVpnRead(controllers,owner,read) {
  const ids=Object.keys(controllers);
  const observed=new Map(ids.filter(id=>/^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i.test(id)).map(id=>[vpnAddress(id),id]));
  await Promise.all(ids.map(async id=>{
    const row=controllers[id];
    if(row.revoked)return;
    const key=JSON.stringify([owner,id]),resourceId=`${id}-vpn`;
    const previous=row.snapshot?.resources?.[resourceId];
    let poll=vpnPolls.get(key);
    if(!poll || Date.now()-poll.at>=vpnPollInterval) {
      poll={at:Date.now(),result:read(id,"/v1/vpn/state").catch(()=>undefined)};
      vpnPolls.set(key,poll);
    }
    const state=await poll.result,reported=state?.address && Array.isArray(state.peers);
    if(!reported && !previous?.details?.vpn)return;
    const vpn=reported?vpnDetails(state):{...previous.details.vpn,peers:[]};
    vpn.peers=presentation.mergeVpnPeers(vpn.peers,previous?.details?.vpn?.peers).map(peer=>({
      ...peer,controller:observed.get(peer.address) || peer.controller || "",
    }));
    row.snapshot ??= {revision:0,capturedAt:0,resources:{}};
    row.snapshot.resources[resourceId]={id:resourceId,uuid:resourceId,kind:"network",name:"VPN",group:"Local network",machine:row.info.machine,
      details:{linkUp:true,observationStale:!reported || row.stopped,addresses:[`${vpn.address}/10`],vpn}};
  }));
}
function bridgeDisks(id,document) {
  // The operations the original controller names on each root (copy,
  // compress and extract), carried by the bridge of the files.
  return (document?.controllers?.[id]?.telemetry?.disks || []).filter(disk=>disk.mountPoint).map(disk=>({...disk,operations:["copy","compress","extract"]}));
}
async function relayControllers(headers,signal,authorization) {
  const {response,body}=await requestText("/remote",{headers,signal});
  if(!response.ok) {
    const error=new Error("Loading the controller connections.");error.status=response.status;error.authorization=authorization;throw error;
  }
  const keys=JSON.parse(body);
  if(!Array.isArray(keys))throw new Error("Loading the controller connections.");
  return [...new Set(keys.filter(key=>typeof key==="string" && key))].sort();
}
function normalizeWorkspace(document) {
  if(!document?.controllers || typeof document.controllers!=="object" || Array.isArray(document.controllers))
    throw new Error("The controller returned an invalid workspace.");
  for(const row of Object.values(document.controllers)) {
    if(!row?.info)continue;
    if(row.lastSeen)row.lastSeen=Math.floor(row.lastSeen/1000);
    if(row.telemetry?.sampledAt)row.telemetry.sampledAt=Math.floor(row.telemetry.sampledAt/1000);
    row.snapshot ??= {revision:0,capturedAt:0};
    if(row.snapshot.capturedAt)row.snapshot.capturedAt=Math.floor(row.snapshot.capturedAt/1000);
    row.snapshot.resources={...Object.fromEntries((row.telemetry?.disks || []).map(disk=>[disk.id,{id:disk.id,uuid:disk.id,kind:"block-device",
      name:disk.mountPoint || disk.name,machine:row.info.machine,details:{device:disk.name,filesystem:disk.filesystem,mountPoint:disk.mountPoint,totalBytes:disk.totalBytes,availableBytes:disk.availableBytes,operations:["copy","compress","extract"]}}])),...row.snapshot.resources};
  }
  return document;
}
async function peerWorkspaces(source,keys,read) {
  const [identities,workspaces]=await Promise.all([
    Promise.allSettled(keys.map(async source=>{
      const info=await read(source,"/v1/info");
      if(info?.controller!==true || (info.controllerId ?? info.id)!==source || typeof info.name!=="string")
        throw new Error("The peer identity did not match the relay directory.");
      return {source,info:{...info,id:source},lastSeen:Date.now()};
    })),
    Promise.allSettled(keys.filter(key=>key!==source).map(async source=>({
      source,document:normalizeWorkspace(await read(source,"/v1/workspace")),
    }))),
  ]);
  return {workspaces,identities:identities.flatMap(reply=>reply.status==="fulfilled"?[reply.value]:[])};
}
async function bridge(url,method,body) {
  if(!backendBase || !url.startsWith(backendBase+"/"))return;
  const path=url.slice(backendBase.length).split("?")[0];
  if(path==="/v1/status") {
    const info=localInfo || await bridgeRead("/v1/info");
    // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다." A Linux
    // controller drops the files a viewer drags out of the page on its screen
    // (POST /v1/desktop/drop, release 500 on); elsewhere they leave as
    // downloads of the export.
    return {...info,capabilities:[],subsystems:["desktop","filesystem","inventory","routing","vpn"],nativeFileDrag:info.platform==="linux"};
  }
  // The files dragged out of the page land on the screen of this machine
  // (POST /v1/desktop/drop), those of another machine first copied into its
  // temporary folder through the peers.
  if(path==="/v1/files/drag" && method==="POST") {
    const location=catalogLocations(body.controller).find(value=>value.id===body.location);
    const root=location?.mountPoint || "",separator=root.includes("\\")?"\\":"/";
    let paths=body.paths.map(name=>!name?root:root.endsWith(separator)?root+name:root+separator+name);
    if(body.controller!==localId) {
      const prefix=`/v1/peers/${encodeURIComponent(body.controller)}`,copied=[];
      await bridgeFetch(`${backendBase}/v1/files/change?op=mkdir&path=${encodeURIComponent(bridgeDragFolder)}`,{method:"POST"});
      for(const source of paths) {
        const response=await bridgeFetch(`${backendBase}${prefix}/v1/files/content?path=${encodeURIComponent(source)}`);
        if(!response.ok)throw new Error(`The request failed (${response.status}).`);
        const target=`${bridgeDragFolder}/${source.split(/[\\/]/).filter(Boolean).at(-1)}`;
        const written=await bridgeFetch(`${backendBase}/v1/files/change?op=write&path=${encodeURIComponent(target)}`,{method:"POST",body:await response.arrayBuffer()});
        if(!written.ok)throw new Error(`The request failed (${written.status}).`);
        copied.push(target);
      }
      paths=copied;
    }
    return bridgeRead("/v1/desktop/drop","POST",{paths,x:body.x,y:body.y});
  }
  if(path==="/v1/workspace") {
    const origin=backendBase,source=localId,identity=localInfo,remote=relayMachine,signed=bridgeSignedIn();
    // A new local owner may be absent from the workspace. Start its sample
    // beside the account and workspace reads, while also sharing it with startup.
    const sample=starting && nativeController() && identity?.capabilities?.includes("telemetry")
      ? queryLocalTelemetry().catch(()=>undefined) : undefined;
    const route=backendContext();
    const deadline=()=>AbortSignal.any([AbortSignal.timeout(8000),...(route.signal?[route.signal]:[])]);
    const primaryRead=bridgeRead("/v1/workspace","GET",undefined,deadline())
        .then(normalizeWorkspace).then(document=>({status:"fulfilled",value:{source,document}}),
          reason=>({status:"rejected",reason}));
    const account=await bridgeRead("/v1/account","GET",undefined,deadline()).catch(()=>undefined);
    if(!remote && account?.sub && account.issuer && origin===backendBase && source===localId)nativeWorkspacePrincipal={origin,source,account};
    const previousAccount=nativeWorkspacePrincipal?.origin===origin && nativeWorkspacePrincipal.source===source
      ? nativeWorkspacePrincipal.account : undefined;
    const resident=account===undefined?previousAccount:account;
    const principal=remote?signed ?? account:resident?.sub && resident?.issuer?resident:signed;
    const cacheOwner=presentation.workspacePrincipal(principal);
    const savedRead=waitForSignal(readWorkspaceCache(cacheOwner),deadline()).catch(()=>savedWorkspace(cacheOwner));
    let authorization="";
    if(remote) {
      try {authorization=await waitForSignal(access(),deadline());}
      catch (error) {
        const saved=await savedRead;
        if(!Object.keys(saved).length)throw error;
        return {document:{controllers:presentation.mergeWorkspaceControllers([],saved)},user:principal,profile:{},liveResources:true};
      }
    }
    const headers=remote?controllerHeaders(authorization,route.namespace):
      cacheOwner?{Authorization:`Bearer ${principal.sub}`}:{};
    const keysRead=cacheOwner?relayControllers(headers,deadline(),authorization).catch(()=>[]):[];
    const peerRead=async(id,path)=>{
      const prefix=remote?`/remote/${encodeURIComponent(id)}`:
        id===source?origin:`${origin}/v1/peers/${encodeURIComponent(id)}`;
      const signal=deadline();
      const request=fetch(prefix+path,{headers:remote?headers:{},signal,
        priority:path==="/v1/workspace"?"low":"high"}).then(response=>{
        if(!response.ok)throw new Error(`Loading a peer observation (${response.status}).`);
        return response.json();
      });
      return waitForSignal(request,signal);
    };
    const [primary,keys,saved]=await Promise.all([primaryRead,keysRead,savedRead]);
    const directory=workspacePeerIds(keys,primary.value?.document.controllers,saved);
    const {workspaces,identities}=await peerWorkspaces(source,cacheOwner?directory:[],peerRead);
    const replies=[primary,...workspaces];
    const known=new Set(replies.flatMap(reply=>reply.status==="fulfilled"?Object.keys(reply.value.document.controllers):[]));
    const identityReplies=await Promise.all(identities.map(async ({source,info,lastSeen})=>{
      const telemetry=!known.has(source)?await peerRead(source,"/v1/telemetry").catch(()=>undefined):undefined;
      return {status:"fulfilled",value:{source,document:normalizeWorkspace({controllers:{[source]:{info,lastSeen,telemetry,stopped:false}}})}};
    }));
    if(!identityReplies.length && !replies.some(reply=>reply.status==="fulfilled") && !Object.keys(saved).length)throw primary.reason;
    const document=primary.value?.document || {};
    document.controllers=presentation.mergeWorkspaceControllers([...replies,...identityReplies],saved);
    // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다." A controller
    // without an account, a fresh install among them, stands outside the
    // workspace of the relay, so the page takes it from its own identity and
    // telemetry.
    if(!remote && source && identity && source===localId && origin===backendBase && !document.controllers?.[source]) {
      const telemetry=await waitForSignal(sample ?? queryLocalTelemetry(),deadline()).catch(()=>undefined);
      const localDocument=normalizeWorkspace({controllers:{[source]:{info:{...identity,id:source},lastSeen:Date.now(),stopped:false,telemetry:telemetry && {...telemetry},snapshot:null}}});
      Object.assign(document.controllers,localDocument.controllers);
    }
    if(!remote && document.controllers[source] && !document.controllers[source].revoked && identity) {
      const row=document.controllers[source];
      row.info={...row.info,...identity,id:source,subsystems:[...new Set([...(row.info.subsystems || []),...(identity.subsystems || [])])].sort()};
    }
    await bridgeVpnRead(document.controllers,cacheOwner || origin,peerRead);
    // A controller without an account answers the user of the sign-in of
    // this page, so the page goes on to register that account with it
    // (POST /v1/login).
    // A page without a sign-in beside a controller without an account (a
    // fresh install) takes this machine itself as its user, so the
    // dashboard of this machine shows in place of the installation.
    const info=document.controllers?.[source]?.info;
    const local=info?devicePrincipal(source,info):undefined;
    return {document,user:principal ?? local,profile:{},liveResources:true,cacheOwner};
  }
  // The controller keeps the notices from release 484 on; an earlier one
  // answers 404, and the page keeps its notices for itself.
  if(path==="/v1/notifications" || path==="/v1/notifications/read") {
    const response=await bridgeFetch(url,{method,...(body===undefined?{}:{headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})});
    if(response.ok)return response.json();
    if(path.endsWith("/read"))return {readThrough:0};
    return method==="GET"?{entries:[],total:0,readThrough:0,unread:0,previousPage:null}:body;
  }
  if(path==="/v1/dashboards") {
    // The controller keeps the state of the dashboards from release 485 on;
    // before its first state, or on an earlier release, the first template
    // stands as the original initial() makes it.
    bridgeBoards ??= fetch("/assets/dashboard-templates.json").then(response=>response.json())
      .then(templates=>({state:{revision:0,default:"overview",menu:[],pages:[{...templates[0],id:"overview"}]},templates}));
    // A read that reaches no controller (a fault of the connection or an
    // answer other than 404, the handover of an update among them) stands
    // apart from a controller that holds none, so the state the controller
    // keeps never takes the template of this page in place of its own (the
    // menu of DataPond-ARM read empty during the roll onto 539).
    let reached=true;
    const keptRequest=bridgeFetch(url).then(response=>{
      if(!response.ok && response.status!==404)reached=false;
      return response.ok?response.json():undefined;
    },()=>{reached=false;return undefined;});
    const [boards,kept]=await Promise.all([bridgeBoards,keptRequest]);
    if(!reached && method!=="GET")throw new Error("Saving the dashboards failed (the controller stands unreached).");
    if(Array.isArray(kept?.pages) && Array.isArray(kept?.menu) && kept.revision>=boards.state.revision)boards.state=kept;
    // An edit (PATCH) or a whole state (PUT) goes to the controller as the
    // state it keeps; a controller that holds none, a fresh install among
    // them, takes the one this page holds, so its next read answers it.
    const state=method==="PATCH"?bridgeBoardsEdit(boards.state,body):method==="PUT"?body:reached && !Array.isArray(kept?.pages)?boards.state:undefined;
    if(state) {
      const response=await bridgeFetch(url,{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify(state)});
      if(!response.ok && method!=="GET")throw new Error(`Saving the dashboards failed (${response.status}).`);
      boards.state=state;
    }
    return boards;
  }
  if(path==="/v1/profile")return body;
  // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다." A
  // local controller without the account of this sign-in, a fresh install
  // among them, takes it at POST /v1/account: the claims of the sign-in
  // beside its access token.
  if(path==="/v1/login") {
    const identity=bridgeSignedIn();
    if(method==="POST" && identity && tokens?.access_token) {
      const kept=await bridgeRead("/v1/account");
      if(kept?.sub!==identity.sub || kept?.issuer!==identity.issuer) {
        const authorization=await access();
        const current=bridgeSignedIn();
        if(authorization && current?.sub===identity.sub && current.issuer===identity.issuer) {
          await bridgeRead("/v1/account","POST",{...identity,access_token:authorization});
        }
      }
    }
    return {};
  }
  // The status of one controller of the account, from today's workspace.
  const status=path.match(/^\/v1\/catalog\/controllers\/([^/]+)\/status$/);
  if(status) {
    const row=(await bridgeRead("/v1/workspace")).controllers?.[decodeURIComponent(status[1])];
    return {lastSeen:Math.floor((row?.lastSeen || 0)/1000),stopped:!!row?.stopped,revoked:false};
  }
  // 교시: "제거 과정엔 종료 과정이 당연히 포함된다." Disconnect stops the controller.
  if(path==="/v1/shutdown" && method==="POST")return bridgeRead("/v1/stop","POST").catch(()=>({}));
  if(path==="/v1/remote" && body?.operation==="shutdown")return bridgeRead(`/v1/peers/${encodeURIComponent(body.controller)}/v1/stop`,"POST").catch(()=>({}));
  // 교시: "암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고" The options
  // of the network of a controller (release 496 on): the peers with an extra
  // preshared key by their addresses.
  const vpn=path==="/v1/vpn" && body?.operation==="configure"?{id:localId,options:body.options}:path==="/v1/remote" && body?.operation==="vpn"?{id:body.controller,options:body.body?.options}:undefined;
  if(vpn) {
    const bridgeVpn=vpnCache();
    const {mtu,keepalive,peers=[]}=vpn.options || {};
    const preshared=peers.filter(peer=>peer.controller && peer.presharedKey).map(peer=>vpnAddress(peer.controller));
    const via=Object.fromEntries(peers.filter(peer=>peer.address && peer.viaAddress).map(peer=>[peer.address,peer.viaAddress]));
    const state=await bridgeRead(vpnRoute(vpn.id),"POST",{mtu,keepalive,preshared,via});
    bridgeVpn.states.set(vpn.id,{state,sampledAt:Date.now()});
    return vpnDetails(state,Object.keys((await bridgeRead("/v1/workspace")).controllers || {}));
  }
  // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
  if(path==="/v1/umount" && method==="POST") {
    const response=await bridgeFetch(`${backendBase}/v1/mounts?resource=${encodeURIComponent(body.id)}`,{method:"DELETE"});
    if(!response.ok)throw new Error(`The request failed (${response.status}).`);
    return {id:body.id,resource:body.id,state:"unmounted",target:"",path:""};
  }
  // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
  if(path==="/v1/mount" && method==="POST") {
    const peer=body.source?.details?.sourceController,root=body.source?.details?.mountPoint ?? "";
    const query=peer?`?resource=${encodeURIComponent(body.resource)}&peer=${encodeURIComponent(peer)}&root=${encodeURIComponent(root)}`:`?resource=${encodeURIComponent(body.resource)}`;
    const response=await bridgeFetch(`${backendBase}/v1/mounts${query}`,{method:"POST"});
    if(!response.ok)throw new Error(response.status===501?"Unsupported":`The request failed (${response.status}).`);
    return {id:body.resource,resource:body.resource,state:"mounted",target:"",path:body.path || ""};
  }
  const modec=path==="/v1/modec"?body:path==="/v1/remote" && body?.operation==="modec"?body.body:undefined;
  if(modec)return {settings:{revision:0},activity:{channels:[],messages:[]},status:{providers:["discord"],channels:[]}}[modec.operation] ?? {};
  if(path==="/v1/resources")return (await bridgeRead("/v1/workspace")).controllers?.[localId]?.snapshot ?? {};
  if(path==="/v1/files" && body?.operation==="roots")return {locations:bridgeDisks(localId,await bridgeRead("/v1/workspace"))};
}
// A download holds the bytes of GET /v1/files/content until its cancel; each
// read answers one part of them, the way the original queue answers it.
const bridgeTransfers=new Map();
async function bridgeFile(operation,location,{path="",offset=0,transfer,destination,size},data) {
  const root=fileRoot(location.controller,location).mountPoint || "";
  const separator=root.includes("\\")?"\\":"/";
  const at=path=>!path?root:root.endsWith(separator)?root+path:root+separator+path;
  const full=at(path);
  const prefix=location.controller===localId?"":`/v1/peers/${encodeURIComponent(location.controller)}`;
  // Today's files API: each change is one POST of /v1/files/change, which
  // the peers of the local controller carry to another machine.
  const change=async(op,target,body,to)=>{
    const query=`?op=${op}&path=${encodeURIComponent(target)}${to===undefined?"":`&to=${encodeURIComponent(to)}`}`;
    let response=await bridgeFetch(`${backendBase}${prefix}/v1/files/change${query}`,{method:"POST",...(body===undefined?{}:{body})});
    // A local controller of release 483 or 484 takes each change by its own
    // method on the routes of the files.
    if(response.status===404 && !prefix) {
      const path=`?path=${encodeURIComponent(target)}`;
      const form={mkdir:["POST","/v1/files"+path],move:["PATCH",`/v1/files${path}&to=${encodeURIComponent(to ?? "")}`],
        delete:["DELETE","/v1/files"+path],write:["PUT","/v1/files/content"+path]}[op];
      response=await bridgeFetch(`${backendBase}${form[1]}`,{method:form[0],...(body===undefined?{}:{body})});
    }
    if(!response.ok)throw new Error(`The request failed (${response.status}).`);
    return {};
  };
  if(operation==="mkdir")return change("mkdir",full);
  if(operation==="rename")return change("move",full,undefined,at(destination));
  if(operation==="delete")return change("delete",full);
  // The original answers a save with the metadata and the bytes it wrote.
  if(operation==="save") {
    await change("write",full,data);
    return {metadata:{size:data.byteLength,modifiedMs:Date.now()},blob:new Blob([data])};
  }
  // 교시: "파일시스템의 경우 파일 관리, 디렉토리 업로드, 압축 등이 가능해야 하며"
  // The browser reads each file through the files API: a copy writes its
  // bytes again, an archive packs them as ustar (IEEE Std 1003.1) under gzip
  // (CompressionStream), and an extract inflates a gzip stream or the members
  // of a ZIP archive (APPNOTE 6.3.10) through DecompressionStream, while the
  // controller unpacks each TAR archive; bzip2, xz and 7z stay unavailable.
  const content=async target=>{
    const response=await bridgeFetch(`${backendBase}${prefix}/v1/files/content?path=${encodeURIComponent(target)}`);
    if(!response.ok)throw new Error(`The request failed (${response.status}).`);
    return new Uint8Array(await response.arrayBuffer());
  };
  const listing=target=>bridgeRead(`${prefix}/v1/files?path=${encodeURIComponent(target)}`);
  const flow=(parts,stream)=>new Response(new Blob(parts).stream().pipeThrough(stream)).arrayBuffer().then(buffer=>new Uint8Array(buffer));
  const below=(base,name)=>base.endsWith(separator)?base+name:base+separator+name;
  // Each entry of a listing names its kind; the selected entry names its own.
  const kind=async()=>fileEntry(path)?.directory ?? await listing(full).then(()=>true,()=>false);
  if(operation==="copy") {
    const copy=async(source,target,directory)=>{
      if(!directory)return change("write",target,await content(source));
      await change("mkdir",target);
      for(const entry of await listing(source))await copy(below(source,entry.name),below(target,entry.name),entry.directory);
    };
    await copy(full,at(destination),await kind());
    return {};
  }
  if(operation==="compress") {
    const text=new TextEncoder(),blocks=[];
    const header=(name,size,kind)=>{
      const block=new Uint8Array(512),put=(offset,value)=>block.set(typeof value==="string"?text.encode(value):value,offset);
      const bytes=text.encode(name);
      if(bytes.length>100) {
        let cut=bytes.lastIndexOf(47,155);
        while(cut>0 && bytes.length-cut-1>100)cut=bytes.lastIndexOf(47,cut-1);
        if(cut<=0)throw new Error("A name of the folder stands too long for the archive.");
        put(345,bytes.subarray(0,cut));put(0,bytes.subarray(cut+1));
      } else put(0,bytes);
      if(size>=8**11)throw new Error("A file of the folder stands too large for the archive.");
      put(100,kind==="5"?"0000755\0":"0000644\0");put(108,"0000000\0");put(116,"0000000\0");
      put(124,size.toString(8).padStart(11,"0")+"\0");put(136,Math.floor(Date.now()/1000).toString(8).padStart(11,"0")+"\0");
      put(148,"        ");put(156,kind);put(257,"ustar\0");put(263,"00");
      put(148,block.reduce((sum,byte)=>sum+byte,0).toString(8).padStart(6,"0")+"\0 ");
      return block;
    };
    const pack=async(source,name,directory)=>{
      if(!directory) {
        const data=await content(source);
        blocks.push(header(name,data.length,"0"),data,new Uint8Array((512-data.length%512)%512));
        return;
      }
      blocks.push(header(`${name}/`,0,"5"));
      for(const entry of await listing(source))await pack(below(source,entry.name),`${name}/${entry.name}`,entry.directory);
    };
    const base=path.split("/").filter(Boolean).at(-1) || "archive";
    await pack(full,base,await kind());
    blocks.push(new Uint8Array(1024));
    const bytes=await flow(blocks,new CompressionStream("gzip")),id=crypto.randomUUID();
    bridgeTransfers.set(id,bytes);
    return {transfer:id,name:`${base}.tar.gz`,size:bytes.length};
  }
  if(operation==="extract") {
    const name=path.split("/").at(-1),to=at(destination);
    if(/\.tar$/i.test(name))return change("extract",full,undefined,to);
    if(!/\.(zip|gz|tgz|bz2|tbz2?|xz|txz|zst|tzst|7z|rar)$/i.test(name))throw new Error("This archive format is unavailable.");
    // The archiver of the controller (release 491 on) unpacks the archive
    // where it stands; the folder stands new, so a failed unpack leaves none.
    const parts=to.split(separator),leaf=parts.pop();
    let parent=parts.join(separator) || separator;
    if(parent.endsWith(":"))parent+=separator;
    if((await listing(parent).catch(()=>[])).some(entry=>entry.name===leaf))throw new Error("An item of that name stands in this location.");
    if(await change("extract",full,undefined,to).then(()=>true,()=>false))return {};
    await change("delete",to).catch(()=>{});
    if(!/\.(zip|gz|tgz)$/i.test(name))throw new Error("Update the controller on the device to extract this archive.");
    const archive=await content(full);
    if(!/\.zip$/i.test(name)) {
      const bytes=await flow([archive],new DecompressionStream("gzip"));
      if(new TextDecoder().decode(bytes.subarray(257,262))==="ustar") {
        const staged=`${to}.data-pond-extract.tar`;
        await change("write",staged,bytes);
        try {return await change("extract",staged,undefined,to);} finally {await change("delete",staged).catch(()=>{});}
      }
      await change("mkdir",to);
      return change("write",below(to,name.replace(/\.gz$/i,"")),bytes);
    }
    const view=new DataView(archive.buffer,archive.byteOffset,archive.byteLength);
    let end=archive.length-22;
    while(end>=0 && view.getUint32(end,true)!==0x06054b50)end--;
    if(end<0)throw new Error("The archive is invalid.");
    const count=view.getUint16(end+10,true),made=new Set();
    let entry=view.getUint32(end+16,true);
    if(count===0xffff || entry===0xffffffff)throw new Error("This archive format is unavailable.");
    await change("mkdir",to);
    const folder=async parts=>{
      for(let index=1;index<=parts.length;index++) {
        const key=parts.slice(0,index).join("/");
        if(!made.has(key)){made.add(key);await change("mkdir",below(to,parts.slice(0,index).join(separator)));}
      }
    };
    for(let index=0;index<count;index++) {
      if(view.getUint32(entry,true)!==0x02014b50)throw new Error("The archive is invalid.");
      const flags=view.getUint16(entry+8,true),method=view.getUint16(entry+10,true),size=view.getUint32(entry+20,true);
      const length=view.getUint16(entry+28,true),local=view.getUint32(entry+42,true);
      const parts=new TextDecoder().decode(archive.subarray(entry+46,entry+46+length)).split("/");
      entry+=46+length+view.getUint16(entry+30,true)+view.getUint16(entry+32,true);
      if(parts[0]==="" || parts.some(part=>part===".." || /[\\:]/.test(part)))throw new Error("The archive names a path outside its folder.");
      const names=parts.filter(part=>part && part!==".");
      if(!names.length)continue;
      if(parts.at(-1)===""){await folder(names);continue;}
      if(flags&1 || size===0xffffffff || ![0,8].includes(method))throw new Error("This archive format is unavailable.");
      const start=local+30+view.getUint16(local+26,true)+view.getUint16(local+28,true),data=archive.subarray(start,start+size);
      await folder(names.slice(0,-1));
      await change("write",below(to,names.join(separator)),method===8?await flow([data],new DecompressionStream("deflate-raw")):data);
    }
    return {};
  }
  // 교시: "쓰레드의 수를 조정해 100GbE 이상의 고성능 환경에서의 벤치마킹과 대역폭 천장 도달이 가능해야 한다."
  // Each thread writes its bytes through the files API in blocks of `chunk`
  // to a file of its own and reads them back; the files leave afterwards.
  if(operation==="benchmark") {
    const {threads=1,bytes:count=1048576,chunk=1048576}=arguments[2];
    const block=new Uint8Array(Math.max(1,Math.min(chunk,count)));
    crypto.getRandomValues(block.subarray(0,Math.min(block.length,65536)));
    const files=Array.from({length:threads},(_,index)=>at([path,`.data-pond-benchmark-${index}`].filter(Boolean).join("/")));
    const measure=async kind=>{
      const latencies=[],started=performance.now();
      await Promise.all(files.map(async file=>{
        for(let offset=0;offset<count;offset+=block.length) {
          const t0=performance.now();
          if(kind==="write") {
            const response=await bridgeFetch(`${backendBase}${prefix}/v1/files/change?op=write&path=${encodeURIComponent(`${file}.${offset}`)}`,{method:"POST",body:block});
            if(!response.ok)throw new Error(`The request failed (${response.status}).`);
          } else {
            const response=await bridgeFetch(`${backendBase}${prefix}/v1/files/content?path=${encodeURIComponent(`${file}.${offset}`)}`);
            if(!response.ok)throw new Error(`The request failed (${response.status}).`);
            await response.arrayBuffer();
          }
          latencies.push((performance.now()-t0)*1e6);
        }
      }));
      const finished=performance.now();
      return {bytes:threads*count,startedNs:started*1e6,finishedNs:finished*1e6,operations:latencies.length,
        latencyNs:latencies.reduce((sum,value)=>sum+value,0)/Math.max(1,latencies.length),maximumNs:Math.max(0,...latencies)};
    };
    try {
      const write=await measure("write"),read=await measure("read");
      return {measured:{read,write},threads,bytesPerThread:count,chunk:block.length,mounted:false};
    } finally {
      for(const file of files)for(let offset=0;offset<count;offset+=block.length)await change("delete",`${file}.${offset}`).catch(()=>{});
    }
  }
  // The entry of the listing of its folder, with its size and the time of its
  // last change from release 488 on.
  const entryOf=async target=>{
    const parts=target.split(separator),name=parts.pop();
    let parent=parts.join(separator) || separator;
    if(parent.endsWith(":"))parent+=separator;
    return (await listing(parent).catch(()=>[])).find(entry=>entry.name===name);
  };
  if(operation==="stat") {
    const entry=await entryOf(full);
    return {directory:!!entry?.directory,size:entry?.directory?undefined:entry?.size,modifiedMs:entry?.modified};
  }
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  // A transfer moves in parts of 1 MiB, as the queue of the original moved
  // it: an upload writes each part at its offset (put, release 492 on) after
  // an empty write makes the file, a download reads each part (the route
  // part); an earlier controller takes the whole file held in the page.
  const parted=`${backendBase}${prefix}/v1/files`;
  if(operation==="upload") {
    const id=crypto.randomUUID();
    await change("write",full,new Uint8Array(0));
    const probe=await bridgeFetch(`${parted}/change?op=put&path=${encodeURIComponent(full)}&offset=0`,{method:"POST",body:new Uint8Array(0)});
    bridgeTransfers.set(id,probe.ok?{path:full}:{path:full,bytes:new Uint8Array(size || 0)});
    return {transfer:id,partSize:1048576};
  }
  if(operation==="write") {
    const upload=bridgeTransfers.get(transfer);
    if(!upload)throw new Error("The transfer ended.");
    if(upload.bytes){upload.bytes.set(new Uint8Array(data),offset);return {};}
    const response=await bridgeFetch(`${parted}/change?op=put&path=${encodeURIComponent(upload.path)}&offset=${offset}`,{method:"POST",body:data});
    if(!response.ok)throw new Error(`The request failed (${response.status}).`);
    return {};
  }
  if(operation==="finish") {
    const upload=bridgeTransfers.get(transfer);
    bridgeTransfers.delete(transfer);
    if(upload?.bytes)return change("write",upload.path,upload.bytes);
    return {};
  }
  if(operation==="list") {
    const entries=await bridgeRead(`${prefix}/v1/files?path=${encodeURIComponent(full)}`);
    entries.sort((a,b)=>(b.directory-a.directory) || a.name.localeCompare(b.name));
    // The address of each file of the folder a viewer drags out of the page
    // as a download (GET /v1/files/export/<name>), which every controller
    // the update owner keeps on the live release answers.
    const exported={url:`${backendBase}${prefix}/v1/files/export?path=${encodeURIComponent(full)}`,expires:Date.now()/1000+3600};
    return {location:location.id,path,entries:entries.slice(offset),order:"name",total:entries.length,next:null,export:exported};
  }
  if(operation==="download") {
    const id=crypto.randomUUID(),name=path.split("/").at(-1),entry=await entryOf(full);
    const probe=typeof entry?.size==="number"?await bridgeFetch(`${parted}/part?path=${encodeURIComponent(full)}&offset=0&length=0`):undefined;
    if(probe?.ok){bridgeTransfers.set(id,{path:full});return {transfer:id,name,size:entry.size};}
    const response=await bridgeFetch(`${backendBase}${prefix}/v1/files/content?path=${encodeURIComponent(full)}`);
    if(!response.ok)throw new Error(`The request failed (${response.status}).`);
    const bytes=new Uint8Array(await response.arrayBuffer());
    bridgeTransfers.set(id,bytes);
    return {transfer:id,name,size:bytes.length};
  }
  if(operation==="read") {
    const held=bridgeTransfers.get(transfer);
    if(!held)throw new Error("The transfer ended.");
    if(held instanceof Uint8Array)return {offset,data:held.subarray(offset,offset+1048576)};
    const response=await bridgeFetch(`${parted}/part?path=${encodeURIComponent(held.path)}&offset=${offset}&length=1048576`);
    if(!response.ok)throw new Error(`The request failed (${response.status}).`);
    return {offset,data:new Uint8Array(await response.arrayBuffer())};
  }
  // The fields of a file stand as one record of the local controller under
  // the key of its machine, filesystem and path, numbered by revision as the
  // original numbered them.
  if(operation==="metadata" || operation==="metadata-update") {
    const record=`${backendBase}/v1/records?key=${encodeURIComponent(`files:${location.controller}:${location.id}:${path}`)}`;
    const kept=await bridgeFetch(record).then(response=>response.ok?response.json():undefined,()=>undefined);
    const current={attributes:kept?.attributes ?? {},revision:kept?.revision ?? null};
    if(operation==="metadata")return current;
    const {key,value,revision}=arguments[2];
    if((revision ?? null)!==current.revision)throw new Error("file metadata changed; refresh before editing");
    const attributes={...current.attributes};
    if(value===null || value===undefined)delete attributes[key];else attributes[key]=String(value);
    const next={attributes,revision:String(Number(current.revision ?? 0)+1)};
    const response=await bridgeFetch(record,{method:"PUT",headers:{"Content-Type":"application/json"},body:JSON.stringify(next)});
    if(!response.ok)throw new Error(`The request failed (${response.status}).`);
    return next;
  }
  bridgeTransfers.delete(transfer);
  return {};
}

async function fetchRequest(url,method,body,timeout,signal,endpoint) {
  const bridged=await bridge(url,method,body);
  if(bridged!==undefined)return bridged;
  const route=endpoint || (backendBase && url.startsWith(backendBase+"/")?backendContext():null);
  // 교시: "또한, 시간 제한을 넘기거나 예기치 못한 대용량 전송이 오가는 경우에 강제로 연결을 끊으며, 이러한 설정과 임계치 등 일체를 helm values 로 설정한다."
  // The relay owns its configured deadline. The browser owns cancellation
  // when the selected controller or account changes.
  const signals=[signal,route?.signal].filter(Boolean);
  if(!route?.signal)signals.push(AbortSignal.timeout(timeout));
  const deadline=signals.length===1?signals[0]:AbortSignal.any(signals);
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  if(route?.handoff) {
    const prefix=new URL(route.base).pathname.replace(/\/$/,""),address=new URL(url);
    const path=address.pathname.slice(prefix.length)+address.search;
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    if(method==="GET" && body===undefined) {
      const initial=takeLocalRead(route.base,route.id,path,!!tokens);
      if(initial)return initial;
    }
    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이 정보는 로컬 컨트롤러에 있다."
    if(config.accounts && tokens)await linkLocal(route.base);
    const value=await residentRequest(route.base,route.handoff,path,method,body,access,deadline);
    receivedNative(route);
    return value;
  }
  const authorization=await access();
  const {response,body:text}=await requestText(url,{
    method,headers:{...controllerHeaders(authorization,route?.namespace),"Content-Type":"application/json"},
    ...(body===undefined?{}:{body:JSON.stringify(body)}),
    signal:deadline,
  }).catch(cause=>{throw new Error("The server connection failed. Check the connection and run the action again.",{cause});});
  let result;
  try {result=JSON.parse(text);}catch {result={};}
  if(!response.ok) {const error=new Error(result.error || `The request failed (${response.status}).`);error.status=response.status;error.authorization=authorization;throw error;}
  return result;
}

async function login() {
  if(editor.active)return editor.send("data-pond-sign-in");
  const returnTo=location.pathname+location.search;
  // 교시: "오직 로컬 컨트롤러 제어만 가능하다." "익명링크 기능을 사용한다."
  if(config.accounts)return accounts.invitation?accounts.login(returnTo):undefined;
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

// 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
function finishInvitation() {
  const destination=new URL(location.href);
  destination.searchParams.delete("invite");accounts.invitation=undefined;
  writeRoute(destination.pathname+destination.search,true);routeState();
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
  catch {throw rejected("The sign-in request is invalid. Sign in again.");}
  const age=Date.now()-saved?.at;
  if(!saved || typeof saved.state!=="string" || !saved.state || saved.state!==query.get("state") ||
     typeof saved.nonce!=="string" || !saved.nonce || typeof saved.verifier!=="string" || !/^[A-Za-z0-9._~-]{43,128}$/.test(saved.verifier) ||
     !Number.isFinite(saved.at) || age<0 || age>600000) {
    throw rejected("The sign-in request is invalid. Sign in again.");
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
  if(query.get("error"))throw rejected("The sign-in was cancelled.");
  if(!query.get("code"))throw rejected("The sign-in request is invalid. Sign in again.");
  if(config.accounts) {
    remember(await accounts.exchange(query,saved));
    return;
  }
  const response=await fetch("/api/auth/token",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({grant_type:"authorization_code",code:query.get("code"),code_verifier:saved.verifier})})
    .catch(cause=>{const error=new Error("The sign-in server connection failed. Sign in again.",{cause});error.reauthenticate=true;throw error;});
  if(!response.ok) {
    const error=new Error(response.status===401?"The sign-in is incomplete. Sign in again.":"The sign-in server connection failed. Sign in again.");
    error.status=response.status;error.reauthenticate=true;error.preserveSession=true;throw error;
  }
  let result,identity;
  try {result=await response.json();identity=claims(result.id_token);}
  catch {throw rejected("The sign-in response has no valid user information.");}
  if(!identity || identity.nonce!==saved.nonce || identity.iss!==config.issuer || identity.aud!==config.clientId || typeof result.access_token!=="string" || !result.access_token) {
    throw rejected("The sign-in response has no valid user information.");
  }
  remember(result);
}

async function logout() {releaseFilePreview();modec?.clearFiles();
  ++routeRequest;stopDesktop();desktopTarget="";
  projections.clear();workspaceInventory.clear();
  sessionStorage.removeItem(workspaceCacheKey);
  directoryCatalog?.clear();previewCatalog?.clear();fileLocations.clear();fileDetailQueries.clear();desktopCapabilities.clear();desktopCapabilityQueries.clear();desktopCapabilityRevisions.clear();
  for (const session of fileSessions.values()) session.close();
  fileSessions.clear();
  if (controller) await request("/v1/logout", "POST", {}, true).catch(() => {});
  const id = tokens?.id_token;
  const accountMode=config.accounts;
  tokens = undefined;
  clearTimeout(credentialTimer);
  sessionStorage.removeItem(accountMode?"cdl-accounts":"cdl-session");
  sessionStorage.removeItem("cdl-login");
  // 교시: "console.mobilex.kr 링크로 접속해서는 로그인할 수 없고, 로그인 기능 자체가 없어야 한다."
  if(accountMode)return location.assign("/");
  if(editor.active)return editor.send("data-pond-sign-out");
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
// 교시: "로컬 컨트롤러가 없으면 설치하라고 안내하거나, 릴레이 서버를 통해 자신의 다른 로컬 컨트롤러에 접속할 것이다."
function installationRoute() {
  installRedirected=true;view="installation";
  // 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
  if(!fileRoute && !desktopRoute)writeRoute(routeURL(view,""),true);
}
async function detect(credentials) {
  if(detecting)return detecting.ready;
  let ready,failed;
  const attempt={ready:new Promise((resolve,reject)=>{ready=resolve;failed=reject;}),remote:new AbortController(),local:false,found:false};
  detecting=attempt;
  const started=performance.now();let account=tokens?.user?.sub;
  const select=found=>{
    if(!found || attempt.local || detecting!==attempt || found.machine && account!==tokens?.user?.sub)return;
    const previous=localId,replaced=controller && !found.machine && (relayMachine || backendBase!==found.origin);
    localInfo=found.info;localId=localInfo.controllerId;
    backendBase=found.origin;relayMachine=found.machine || "";controller=true;
    backendContext();
    // 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
    // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
    // Rediscovery follows this PC's advertised native resume interval.
    if(!relayMachine)controllerRetry=localInfo.requestHandoff?.interval;
    attempt.found=true;attempt.local=!relayMachine;
    // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
    if(attempt.local)attempt.remote.abort();
    if(previous!==localId){local=undefined;localTelemetry=undefined;relayAccount="";}
    if(installRedirected){installRedirected=false;if(!fileRoute&&!desktopRoute)writeRoute(routeURL("overview",""),true);routeState();}
    const indicator=$("#controller-indicator");
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    if(attempt.local)indicator.className="connection connected";
    else if(previous!==localId)indicator.className="connection";
    indicator.lastElementChild.textContent=relayMachine?"Remote device":"This device";
    performance.measure(relayMachine?"relay-controller-selected":"local-controller-selected",{start:started,end:performance.now()});
    ready();
    if(attempt.local && config.accounts && (previous!==localId || replaced || document.body.hidden)) {
      user ??= bridgeSignedIn() ?? devicePrincipal(localId,localInfo);
      render(true);
    }
    // 교시: "릴레이 접근이 먼저 성공해 원격 컨트롤러에 접속했더라도 로컬 컨트롤러가 성공적으로 인식되면 즉시 사용 컨트롤러를 로컬의 것으로 한다."
    if(replaced && user) {
      const origin=backendBase;
      loadWorkspace()
        .then(()=>{if(origin===backendBase){if(view==="files"&&fileRoute)return restoreRoute();render();}}).catch(error=>notice(error.message,true));
    }
  };
  // 교시: "로그인한 사용자는 릴레이와 로컬 컨트롤러를 동시에 조회한다. 로컬 컨트롤러는 릴레이보다 우선권이 높으며"
  const selectedLocal=controller && !relayMachine;
  const localDiscovery=discoverLocal(config.controllerOrigins).then(select);
  const relayDiscovery=(async()=>{
    // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
    // Initial discovery submits both paths. An established native owner
    // answers rediscovery before its missing-owner relay lookup is needed.
    if(selectedLocal) {
      await localDiscovery.catch(()=>{});
      if(attempt.local)return;
    }
    // 교시: "WS 세션이 하나라도 살아있고, 사용자가 컨트롤러가 없는 환경에서 콘솔에 로그인한 경우, 설치 안내 화면이 아니라 대시보드로 안내하고, 로컬 컨트롤러가 아닌 https://relay.mobilex.kr/remote/<key> 로 백엔드 접근한다."
    await credentials;
    account=tokens?.user?.sub;
    // 교시: "GET 으로 현재 사용자의 살아있는 컨트롤러를 조회한 다음, 그 중 하나를 활용하고, 하나도 없으면 설치 안내 페이지로 리디렉션한다."
    if(tokens && !attempt.local) {
      const authorization=await access(),namespace=config.accounts?tokens?.user?.sub || "":"";
      // 교시: "Authorization Bearer token 헤더 값이 없으면 모든 종류의 요청을 거절한다."
      // The consumer ingress exposes the generic HTTP route on this origin.
      // Native controllers own authenticated WebSocket registrations.
      // 교시: "https://relay.mobilex.kr/remote GET 으로 현재 사용자의 token 과 일치하는 key 목록을 조회한 다음, 그 중 하나를 활용하고, 하나도 없으면 설치 안내 페이지로 리디렉션한다."
      // Catalog completion and its candidate probes share this selection's
      // lifetime. Local discovery retires the remaining relay requests.
      const signal=AbortSignal.any([attempt.remote.signal,AbortSignal.timeout(8000)]);
      const candidates=await relayControllers(controllerHeaders(authorization,namespace),signal,authorization);
      if(!candidates.length)return;
      try {
        // 교시: "해당 URL 은 릴레이에 등록된 컨트롤러 하나의 UUID 에 대응하며, 해당 UUID 는 당연히 머신별 고유값이어야 한다."
        const probes=await Promise.allSettled(candidates.map(key=>
          probeController(location.origin+"/remote/"+encodeURIComponent(key),key,authorization,namespace,signal)));
        const found=probes.flatMap(result=>result.status==="fulfilled"?[result.value]:[]);
        select(found.find(peer=>peer.machine===relayMachine) || found[0]);
      }finally {attempt.remote.abort();}
    }
  })();
  Promise.allSettled([localDiscovery,relayDiscovery]).then(async ([probe,remote])=>{
    if(attempt.found)return;
    if(remote.status==="rejected" && !credentialError){failed(remote.reason);return;}
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    if(localInfo && !relayMachine && probe.status==="rejected") {
      // 교시: "리소스, 토폴로지 등 UI 전체에서 연결이 끊겼거나 접근 불가능한 장치를 보이지 않게 한다"
      // This discovery attempt cannot disconnect an owner that completed a
      // real native operation during the same attempt. Retain its diagnostic.
      if(controller && nativeReply?.origin===backendBase && nativeReply.id===localId && nativeReply.at>=started) {
        console.warn("Controller discovery",probe.reason);ready();return;
      }
      // 교시: "리소스, 토폴로지 등 UI 전체에서 연결이 끊겼거나 접근 불가능한 장치를 보이지 않게 한다"
      controller=false;local=undefined;localTelemetry=undefined;
      $("#controller-indicator").className="connection failed";
      failed(probe.reason);return;
    }
    localInfo=undefined;localId="";relayAccount="";local=undefined;localTelemetry=undefined;
    backendBase=config.controllerUrl;relayMachine="";controller=false;
    const owner=presentation.workspacePrincipal(bridgeSignedIn() ?? user);
    if(user && !Object.keys(await waitForSignal(readWorkspaceCache(owner),accountDeadline()).catch(()=>savedWorkspace(owner))).length)installationRoute();
    const indicator=$("#controller-indicator");
    indicator.className="connection";indicator.lastElementChild.textContent="This device";
    ready();
  }).catch(failed).finally(()=>{if(detecting===attempt)detecting=undefined;});
  return attempt.ready;
}
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
// Initial entry and refresh share the controller's pending usage read.
function queryLocalTelemetry() {
  const origin=backendBase,id=localId,session=tokens,owner=accountOwner(tokens);
  if(telemetryQuery?.origin===origin && telemetryQuery.id===id && telemetryQuery.session===session)return telemetryQuery;
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const current=()=>origin===backendBase && id===localId && owner===accountOwner(tokens);
  const query=request("/v1/telemetry","GET",undefined,true,id)
    .then(sample=>{if(current())telemetryError=undefined;return sample;},error=>{
      if(current())telemetryError={origin,id,owner,message:error.message};
      throw error;
    })
    .finally(()=>{if(telemetryQuery===query)telemetryQuery=undefined;});
  Object.assign(query,{origin,id,session});telemetryQuery=query;
  return query;
}
async function readLocalTelemetry() {
  if(!controller || !user || !localInfo?.capabilities?.includes("telemetry"))return false;
  // 교시: "로컬 컨트롤러가 성공적으로 인식되면 즉시 사용 컨트롤러를 로컬의 것으로 한다."
  const origin=backendBase,id=localId,owner=user.sub,account=accountOwner(tokens);
  if(samplingLocal?.origin===origin && samplingLocal.id===id && samplingLocal.owner===owner && samplingLocal.account===account)return samplingLocal;
  const sampling=(async()=>{
    const sample=await queryLocalTelemetry();
    // 교시: "물론 Dev 도 누군가의 Ops 일 수 있다. 두 관계는 다대다 관계이자 독립이다."
    if(origin!==backendBase || id!==localId || owner!==user?.sub || account!==accountOwner(tokens))return false;
    localTelemetry={origin,controller:id,owner,account,sample};
    return true;
  })().finally(()=>{if(samplingLocal===sampling)samplingLocal=undefined;});
  Object.assign(sampling,{origin,id,owner,account});samplingLocal=sampling;
  return sampling;
}
// 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
function refreshLocalTelemetry() {
  return readLocalTelemetry().then(updated=>{
    if(updated && ["overview","dashboards","controllers","desktop"].includes(view))render();
  }).catch(error=>{notice(error.message,true);if(["overview","dashboards"].includes(view))render();});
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
  // 교시: "모든 기능이 바로 수행되고"
  if(!installationCatalog){installationCatalog="loading";readInstallationPackages().catch(()=>{installationCatalog="failed";if($(".installation"))render();});}
  const platform=installationPlatform || browserPlatform(),download=config.downloads?.[platform];
  const origin=new URL(config.releaseManifest).origin;
  const distributions={ubuntu:"Ubuntu",debian:"Debian",fedora:"Fedora",rhel:"Red Hat Enterprise Linux",rocky:"Rocky Linux",almalinux:"AlmaLinux",suse:"SUSE",opensuse:"openSUSE",arch:"Arch Linux",alpine:"Alpine Linux",windows:"Windows",macos:"macOS"};
  // 교시: "설치 안내 페이지에는 Windows 의 MSIX 를 사용자에게 노출하지 마라. 언급도 하지 마라."
  // 교시: "curl | sh 대신 winget 설치 명령어를 노출하며, winget 다운로드 링크도 제거한다."
  const packages=installationPackages.filter(item=>platform!=="windows" && item.platform===platform);
  const native=platform==="macos" && download && !packages.length?`<a class="button primary" href="${escape(download)}">${icon("download")}Download package</a>`:"";
  // 교시: "curl | bash 의 1줄짜리 설치 스크립트를 보여야 한다. 모든 주요 OS 를 지원해야 한다."
  // 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른 설치 과정이 일절 없어야 한다."
  // 교시: "내가 분명히 본쉘을 쓰라 하지 않았었나?"
  const command=platform==="windows"?`<span class="command-program">winget</span> source add <span class="command-option">--name</span> DataPond <span class="command-option">--arg</span> <span class="command-url">${escape(origin)}/winget</span> <span class="command-option">--type</span> Microsoft.Rest <span class="command-option">--trust-level</span> trusted <span class="command-option">--accept-source-agreements</span>\n<span class="command-program">winget</span> install <span class="command-option">--id</span> <span class="command-url">HoKim.DataPond</span> <span class="command-option">--exact --source</span> DataPond <span class="command-option">--silent --accept-package-agreements --accept-source-agreements</span>`:`<span class="command-program">curl</span> <span class="command-option">-fsSL</span> <span class="command-url">${escape(origin)}</span> <span class="command-pipe">|</span> <span class="command-program">sh</span>`;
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

// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
function renderInstallation() {
  const markup=introduction();
  if(markup!==installationMarkup || !main.querySelector(".installation")) {
    main.innerHTML=markup;installationMarkup=markup;
  }
  graph();
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
async function readInstallationPackages() {
  const catalog=new URL("installers.tsv",config.releaseManifest);
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const response=await discoverInstallers(config.releaseManifest);
  if(!response.ok)throw Error("The installer list failed to load.");
  const seen=new Set(),packages=[];
  for(const line of (await response.text()).split(/\r?\n/)) {
    if(!line)continue;
    const columns=line.split("\t");
    if(columns.length!==7)throw Error("The installer list is invalid.");
    const [platform,distribution,release,arch,format,,file]=columns;
    // 교시: "Windows 에서 무서명 MSIX 을 Winget 으로 설치하는 것이 원천 불가능하면, msix 대신 exe 설치 파일로 구성한다."
    // 교시: "맥OS 의 경우 brew cask 를 사용한다."
    const formats={linux:["deb","rpm","pacman","apk"],macos:["pkg","cask"],windows:["exe","msix","winget"]};
    if(!formats[platform]?.includes(format) || !file.match(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/))throw Error("The installer list is invalid.");
    const key=[platform,distribution,release,arch,format].join("/");
    if(seen.has(key))throw Error("The installer list is invalid.");
    seen.add(key);
    packages.push({platform,distribution,release,arch,format,url:new URL(file,catalog).href});
  }
  installationPackages=packages;
  installationCatalog="ready";
  if($(".installation"))render();
}

// 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다." "오직 로컬 컨트롤러 제어만 가능하다."
const identitySource=()=>tokens?.provider?.issuer || (config.accounts?controllerName(localId):config.issuer);
// 교시: "오직 로컬 컨트롤러 제어만 가능하다."
const accountName=()=>user?.name || user?.username || (nativeController()?controllerName(localId):"");

function overview() {
  if(!dashboards.loaded)return heading(views[view],"")+dashboards.failed();
  const page=dashboards.page(view==="dashboards"?dashboardId:dashboards.state.default);
  if(!page)return dashboardId?heading("Dashboard missing","Choose one of the saved dashboards.",dashboards.button("library","Open dashboards")):dashboards.library();
  const list=resources(), hosts=devices(), metric=aggregate(hosts), disks=metric.disks.sort((a,b)=>a.availableBytes/a.totalBytes-b.availableBytes/b.totalBytes);
  const inventory=presentation.inventoryCounts(hosts,list);
  const attention=[];
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  if(workspaceError?.origin===backendBase && workspaceError.id===localId && workspaceError.owner===accountOwner(tokens))attention.push({color:"red",title:"Workspace data",text:workspaceError.message,action:"device-details",id:localId});
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  if(telemetryError?.origin===backendBase && telemetryError.id===localId && telemetryError.owner===accountOwner(tokens))attention.push({color:"red",title:"Usage data",text:`${controllerName(localId)}: ${telemetryError.message}`,action:"notifications"});
  for(const item of hosts)if(!online(item.info.id))attention.push({color:"red",title:controllerName(item.info.id),text:"Check the device connection",action:"device-details",id:item.info.id});
  for(const resource of list)if(resource.details?.discoveryError)attention.push({color:"amber",title:resource.name,text:"Check the resource survey",action:"details",id:resource.id});
  for(const disk of disks)if(disk.availableBytes/disk.totalBytes<.1)attention.push({color:"amber",title:disk.host,text:`${presentation.volumeName(disk)}, ${bytes(disk.availableBytes)} available`,action:"device-details",id:disk.controller});
  const counts=[["server","Nodes",inventory.nodes,"resources"],["hard-drive","Filesystems",inventory.filesystems,"files"],["network","Network",inventory.networks,"topology"],["server","Cluster",inventory.clusters,"resources"],["user","Account",accountName(),"security-details"],["monitor","Remote desktop",`${metric.sessions} sessions`,"desktop"]];
  const widget=item=>{
    const title=fallback=>escape(item.title || fallback);
    if(item.kind==="cpu")return gauge(item.title || "Compute",metric.cores?`${metric.busyCores.toFixed(1)} / ${metric.cores} cores`:"—","All connected devices",metric.cpuPercent,"blue","cpu");
    if(item.kind==="memory")return gauge(item.title || "Memory",metric.memory?bytes(metric.memory-metric.freeMemory):"—",metric.memory?`${bytes(metric.memory)} total`:"",metric.memoryPercent,"violet","memory-stick");
    if(item.kind==="storage")return gauge(item.title || "Storage",metric.storage?bytes(metric.storage-metric.freeStorage):"—",metric.storage?`${bytes(metric.freeStorage)} available`:"",metric.storagePercent,"teal","hard-drive");
    if(item.kind==="traffic")return gauge(item.title || "Traffic",metric.interfaces?`${((metric.received+metric.transmitted)*8/1e6).toFixed(1)} Mbps`:"—",metric.interfaces?`In ${bytes(metric.received)}/s, Out ${bytes(metric.transmitted)}/s`:"",metric.trafficPercent,"orange","network");
    if(item.kind==="resources")return `<div class="widget-resource-summary">${item.title?`<h2>${title("")}</h2>`:""}<div class="overview-categories">${counts.map(([symbol,label,count,action])=>`<button class="overview-category" data-action="${action}">${icon(symbol)}<span>${label}<strong>${escape(count)}</strong></span></button>`).join("")}</div></div>`;
    // 교시: "VPN 활성화 시 네트워크 토폴로지에도 점선으로 표기해야 한다."
    if(item.kind==="topology")return `<section class="panel widget-network"><div class="panel-head"><h2>${title("Connection map")}</h2>${button("topology","View all","small")}</div><div class="network-preview"><svg data-dashboard-graph class="topology" role="group" tabindex="0" aria-label="Resource graph"></svg></div><div class="graph-legend"><span><i class="legend-line management"></i>Workspace management link</span>${vpnLegend(graphData())}</div></section>`;
    if(item.kind==="attention")return `<section class="panel"><div class="panel-head"><h2>${title("Attention")}</h2>${status(attention.some(item=>item.color==="red")?"red":attention.length?"amber":"green",`${attention.length}`)}</div><div class="attention-list">${attention.map(item=>`<button class="attention-item" data-action="${item.action}" data-id="${escape(item.id)}"><span class="status-dot ${item.color}"></span><span><strong>${escape(item.title)}</strong><small>${escape(item.text)}</small></span>${icon("chevron-right")}</button>`).join("") || `<div class="all-clear">${status("green")}<strong>Nothing needs attention</strong></div>`}</div></section>`;
    if(item.kind==="volumes")return `<section class="panel"><div class="panel-head"><h2>${title("Free storage")}</h2>${button("files","View all","small")}</div><div class="storage-summary">${disks.map(disk=>`<button class="storage-summary-row" data-action="device-details" data-id="${escape(disk.controller)}"><span>${escape(disk.host)} <small>${escape(presentation.volumeName(disk))}</small></span>${capacity(disk.totalBytes,disk.availableBytes)}</button>`).join("") || `<p class="widget-empty">No connected filesystems.</p>`}</div></section>`;
    if(item.kind==="desktops")return `<section class="panel"><div class="panel-head"><h2>${title("Remote desktop")}</h2>${button("desktop","View all","small")}</div><div class="widget-device-list">${hosts.map(device=>`<div class="widget-device-row"><button data-action="device-details" data-id="${escape(device.info.id)}">${status(online(device.info.id)?"green":"red")}<span><strong>${escape(controllerName(device.info.id))}</strong><small>${platformName(device.info.platform)}, ${Number(device.telemetry?.desktopSessions || 0)} sessions</small></span></button>${button("desktop-connect","Open screen","small",`data-id="${escape(device.info.id)}" ${controlAttributes(device.info.id)}`)}</div>`).join("") || `<p class="widget-empty">No connected devices.</p>`}</div></section>`;
    // 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다." "오직 로컬 컨트롤러 제어만 가능하다."
    if(item.kind==="security")return `<section class="panel"><div class="panel-head"><h2>${title("Account")}</h2>${button("security-details","View account","small")}</div><div class="widget-security-summary">${icon("user")}<div><strong>${escape(accountName())}</strong><span>${escape(identitySource())}</span></div></div><div class="widget-device-list">${hosts.map(device=>`<div class="widget-device-row"><button data-action="device-details" data-id="${escape(device.info.id)}">${status(online(device.info.id)?"green":"red")}<span><strong>${escape(controllerName(device.info.id))}</strong><small>${online(device.info.id)?"Connected":"Disconnected"}</small></span></button></div>`).join("")}</div></section>`;
    return "";
  };
  return heading(escape(page.name),"Resource usage and items that need attention.",dashboards.toolbar(page.id))+dashboards.layout(page,widget);
}

function storageCapacity(resource,mount=allMounts().find(item=>item.resource===resource.sourceId && item.controller===localId)) {
  const disks=deviceRecord(resource.controller)?.telemetry?.disks || [];
  const disk=disks.find(disk=>disk.mountPoint===(mount?.target || resource.details?.mountPoint)) || disks.find(disk=>disk.name===resource.name);
  return capacity(disk?.totalBytes ?? resource.details?.totalBytes,disk?.availableBytes ?? resource.details?.availableBytes);
}
let inventoryRows=[],inventoryColumns=4,inventoryMounts=[],inventoryAllMounts=[];
const createInventoryTable=ResourceTable=>new ResourceTable({
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  patch:patchMarkup,
  key:item=>item.groupTitle!==undefined?`group:${item.groupTitle}`:item.id,
  // 교시: "리소스 화면 정렬 상태 개판이네?"
  height:item=>item.groupTitle!==undefined?44:["cephfs","wasm-direct-fs","block-device","persistent-volume"].includes(item.kind)?160:104,
  enabled:item=>item.groupTitle===undefined,
  render:item=>item.groupTitle!==undefined?`<th colspan="${inventoryColumns}" class="inventory-group" scope="rowgroup">${escape(item.groupTitle)} <span>${item.count}</span></th>`:resourceTableRow(item),
});
function resourceTableRow(resource) {
    const target=mountController(),attached=target && inventoryMounts.find(mount=>mount.resource===resource.sourceId && !mount.path && mount.controller===target);
    // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
    const removable=target && !attached && resource.controller===target && resource.details?.filesystem==="wasm-direct-fs" && !!resource.details?.mountPoint;
    const unavailable=!!resource.controller && !online(resource.controller), storage=["cephfs","wasm-direct-fs","block-device","persistent-volume"].includes(resource.kind);
    return `<td><div class="resource-icon"><span>${icon(presentation.symbols[resource.kind] || "server")}</span><div><button class="text-button resource-name" title="${escape(resource.name)}" data-action="details" data-id="${escape(resource.id)}">${escape(resource.name)}</button><div class="resource-meta">${presentation.names[resource.kind] || escape(resource.kind)}</div></div></div>${storage?storageCapacity(resource,inventoryAllMounts.find(mount=>mount.resource===resource.sourceId && !mount.path && mount.controller===localId) || null):""}</td><td><div class="resource-host" title="${escape(controllerName(resource.controller))}">${escape(controllerName(resource.controller))}</div><div class="resource-meta">${escape(resource.group || "Shared")}, ${escape(resource.namespace || "default")}</div></td><td>${status(stateOf(resource,!unavailable),attached&&!unavailable?"Mounted":undefined)}</td><td><div class="actions">${storage?button(attached?"umount":removable?"unmount-volume":"mount",attached||removable?"Detach":"Mount","small",`data-id="${escape(attached?.id || resource.id)}" ${controlAttributes(mountController())}`):""}${button("details","Details","small",`data-id="${escape(resource.id)}"`)}</div></td>`;
}
function table(list,groups) {
  if(!list.length)return empty("No resources","");
  inventoryAllMounts=allMounts();inventoryMounts=inventoryAllMounts.filter(mount=>mount.state==="mounted");
  inventoryRows=groups?[...groups].flatMap(([name,rows])=>[{groupTitle:name,count:rows.length},...rows]):list;
  return `<div class="table-wrap"><table id="inventory-table" class="inventory-table" aria-rowcount="${inventoryRows.length+1}"><colgroup>${[34,28,15,23].map(width=>`<col data-inventory-width="${width}">`).join("")}</colgroup><thead><tr aria-rowindex="1"><th>Name</th><th>Device, Group</th><th>Status</th><th>Manage</th></tr></thead><tbody id="inventory-rows"></tbody></table></div>`;
}

// 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다니까?"
function resourceView() {
  const list = resources().filter(resource => [resource.name,resource.kind,resource.group,resource.namespace,resource.machine].join(" ").toLowerCase().includes(search.toLowerCase()));
  // 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
  const groups = Map.groupBy(list, resource => groupBy === "category" ? names[resource.kind] || resource.kind : groupBy === "machine" ? controllerName(resource.controller) : resource[groupBy] || "Local");
  // 교시: "리소스 화면 정렬 상태 개판이네?"
  return heading("Resources", "") +
    `<section class="panel"><div class="toolbar resource-toolbar"><input id="search" aria-label="Search resources" placeholder="Search resources…" value="${escape(search)}"><div><select id="group-by" aria-label="Group resources"><option value="category" ${groupBy === "category" ? "selected" : ""}>By category</option><option value="group" ${groupBy === "group" ? "selected" : ""}>By group</option><option value="machine" ${groupBy === "machine" ? "selected" : ""}>By device</option></select></div></div>${table(list,groups)}</section>`;
}

function vpnLegend(data) {
  if(!data.edges.some(edge=>edge.kind==="vpn"))return "";
  return Object.entries(presentation.vpnLinkLabels).map(([state,label])=>
    '<span><i class="legend-line vpn '+state+'"></i>'+label+'</span>').join("");
}
function topologyView() {
  if(!doc.controllers)return heading("Topology","")+(workspaceError || startupFailed
    ? empty("Workspace data unavailable","The console will retry automatically.")
    : empty("Opening your workspace","Loading the topology."));
  const data=graphData(),counts={green:0,amber:0,red:0};
  const {machines,resources,links,vpnNetworks,vpnLinks,nodeFunctions}=topologyCounts(data);
  for(const node of data.vertices)if(node.kind!=="workspace" && !node.excluded)counts[node.color || "amber"]++;
  return heading("Topology","")+
    `<section class="panel topology-panel"><div class="topology-toolbar"><div class="graph-summary" data-machines="${machines}" data-resources="${resources}" data-links="${links}" data-vpn-networks="${vpnNetworks}" data-vpn-links="${vpnLinks}" data-node-functions="${nodeFunctions}"><strong>All links</strong><span>${resources} resources, ${links} links</span></div><div class="graph-states">${Object.entries(counts).map(([color,count])=>status(color,String(count))).join("")}</div><label class="graph-search">${icon("search")}<input data-graph-search aria-label="Search topology" placeholder="Find links by name"><span data-graph-results aria-live="polite"></span></label></div><div class="topology-stage"><svg id="topology" class="topology" role="group" tabindex="0" aria-label="Network and resource graph. Use the arrow keys to move and plus or minus to zoom."></svg><div class="graph-controls"><button class="button icon-button" data-graph="out" aria-label="Zoom out">−</button><output data-graph-scale aria-label="Zoom level">100%</output><button class="button icon-button" data-graph="in" aria-label="Zoom in">+</button><span></span><button class="button" data-graph="collapse" aria-label="Collapse all resource groups">${icon("network")}Collapse all</button><button class="button" data-graph="fit">${icon("maximize")}Fit screen</button></div></div><div class="graph-legend"><span><i class="legend-line"></i>Surveyed link</span><span><i class="legend-line management"></i>Management and containment</span>${vpnLegend(data)}<span class="graph-help">Select nodes, Wheel to zoom, Drag to move</span></div></section>`;
}
function graph() {
  if(!Topology){if(main.querySelector("#topology,[data-dashboard-graph]"))import("/assets/topology.js").then(module=>{Topology=module.Topology;graph();}).catch(error=>notice(error.message,true));return;}
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  const previous=topologyGraphs;topologyGraphs=[];topologyGraph=undefined;
  const scope=selected;
  if(view==="topology"&&!topologyViews.has(scope))topologyViews.set(scope,{});
  for(const svg of main.querySelectorAll("#topology,[data-dashboard-graph]")) {
    const data=graphData(view!=="topology");
    let instance=previous.find(graph=>graph.svg===svg && graph.scope===scope);
    if(!instance) {
      previous.find(graph=>graph.svg===svg)?.dispose();
      svg.replaceChildren();
      instance=new Topology(svg,data,{
        compact:view!=="topology",state:view==="topology"?topologyViews.get(scope):{},
        open:vertex=>{topologyGraph=instance;openTopologyNode(vertex);},
      });
      instance.scope=scope;
    }else instance.update(data);
    topologyGraphs.push(instance);topologyGraph ??= instance;
  }
  for(const graph of previous)if(!topologyGraphs.includes(graph))graph.dispose();
}

function openTopologyNode(vertex) {
  if(vertex.members) {
    openDrawer(vertex.name,`<div class="detail-summary"><span class="detail-symbol">${icon(vertex.symbol)}</span><div><h3>${escape(vertex.name)}</h3>${status(vertex.color,`${vertex.members.length}`)}</div></div><p class="detail-description">${escape(controllerName(vertex.controller))}</p><div class="topology-members">${vertex.members.map(node=>`<button class="attention-item" data-action="topology-node" data-id="${escape(node.id)}"><span class="status-dot ${node.color || "amber"}"></span><span>${escape(node.name || node.hostname || presentation.names[node.kind] || vertex.name)}</span>${icon("chevron-right")}</button>`).join("")}</div><div class="drawer-actions">${button("topology-expand","Expand in graph","primary",`data-id="${escape(vertex.id)}"`)}</div>`);return;
  }
  if(vertex.id.startsWith("view:host:")) {
    deviceDetails(vertex.controller);
    if(vertex.children?.length)$("#detail-body").insertAdjacentHTML("beforeend",`<div class="drawer-actions">${button("topology-expand",`Expand ${vertex.children.length} linked resources`,"primary",`data-id="${escape(vertex.id)}"`)}</div>`);
    return;
  }
  if(vertex.resource)return showDetails(vertex.resource);
  showDetails(vertex);
}

// 교시: "헤더 이름을 눌러 정렬할 수 있어야 한다."
// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
const fileColumn=(order,key,label)=>`<th scope="col" aria-sort="${order.key===key?(order.direction===1?"ascending":"descending"):"none"}">${button("file-sort",`${label}<span class="sort-symbol${order.key===key&&order.direction===-1?" descending":""}" aria-hidden="true">${icon("arrow-right")}${order.key!==key?icon("arrow-right"):""}</span>`,"sort-button",`data-id="${key}"`)}</th>`;
function filesView() {
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  fileCollator ??= new Intl.Collator(undefined,{numeric:true,sensitivity:"base"});
  // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
  // 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
  // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
  if((fileLocation || fileRoute) && !nativeController())return heading("Filesystems","")+localControllerNotice()+`<section class="panel"><div class="file-toolbar"><nav class="file-breadcrumb" aria-label="Filesystem path">${button("file-home","/","small",'aria-label="All filesystems"')}</nav></div></section>`;
  if(fileLocation) {
    const parts=fileDirectory.path.split("/").filter(Boolean), writable=fileWritable();
    const crumb=(label,path,current=false)=>button("file-folder",escape(label),"small",`data-id="${escape(path)}" data-folder="${escape(path)}" ${controlAttributes(fileLocation.controller)}${current?' aria-current="location"':""}`);
    const entries=fileDirectory.order?.key===fileSort.key && fileDirectory.order.direction===fileSort.direction?fileDirectory.entries:[...fileDirectory.entries].sort((a,b)=>Number(b.directory)-Number(a.directory) || fileSort.direction*(fileSort.key==="name"?fileCollator.compare(a.name,b.name):fileSort.key==="type"?fileCollator.compare(fileKind(a).label,fileKind(b).label):(a[fileSort.key] || 0)-(b[fileSort.key] || 0)) || fileCollator.compare(a.name,b.name));
    fileRows=entries;
    const column=(key,label)=>fileColumn(fileSort,key,label);
    return heading(escape(fileLocation.name),"",button("file-benchmark","Benchmark","small"))+
      `<section class="panel file-browser" aria-busy="${fileLoading}" data-folder="${escape(fileDirectory.path)}"><div class="file-toolbar"><nav class="file-breadcrumb" aria-label="Filesystem path">${button("file-home","/","small",'aria-label="All filesystems"')}${icon("chevron-right")}${crumb(fileLocation.name,"",!parts.length)}${parts.map((part,index)=>`${icon("chevron-right")}${crumb(part,parts.slice(0,index+1).join("/"),index===parts.length-1)}`).join("")}</nav><div class="actions">${button("file-mkdir",`${icon("folder-plus")}New folder`,"small",`${controlAttributes(fileLocation.controller)}${writable?"":" disabled"}`)}<label class="button small upload-button">${icon("file-up")}Upload files<input type="file" id="file-upload" multiple hidden ${writable?"":"disabled"}></label><label class="button small upload-button">${icon("upload")}Upload folder<input type="file" id="directory-upload" multiple webkitdirectory hidden ${writable?"":"disabled"}></label></div><div class="file-drop-hint" aria-live="polite" hidden></div></div><div class="table-wrap"><table class="file-table" aria-rowcount="${(fileDirectory.total ?? entries.length)+1}"><thead><tr>${column("name","Name")}${column("modified","Date modified")}${column("size","Size")}${column("type","Type")}</tr></thead><tbody id="file-rows"></tbody></table></div>${!fileLoading&&!fileError&&!entries.length?empty("Empty folder","Drop files or folders here."):""}${fileError?`<div class="file-retry">${status("red","")}<span>${escape(fileRouteError)}</span></div>`:""}${fileDirectory.next!==null && fileDirectory.next!==undefined?`<div class="panel-foot">${button("file-more","More","",`${controlAttributes(fileLocation.controller)}${fileLoading?" disabled":""}`)}</div>`:""}</section>`;
  }
  if(fileRoute || fileRouteError) return heading("Filesystems","Manage files and folders.")+
    `<section class="panel file-browser" aria-busy="${fileLoading}"><nav class="file-toolbar file-breadcrumb" aria-label="Filesystem path">${button("file-home","/","small",'aria-label="All filesystems"')}${fileRoute?.path.split("/").filter(Boolean).map((part,index,parts)=>`${icon("chevron-right")}${button("file-route-path",escape(part),"small",`data-id="${escape(parts.slice(0,index+1).join("/"))}"`)}`).join("") || ""}</nav>${fileRouteError?`<div class="file-retry">${status("red","")}<span>${escape(fileRouteError)}</span></div>`:""}</section>`;
  const ids=new Set([...fileLocations.keys(),...records().map(item=>item.info.id),...(controller?[localId]:[])]);
  const hosts=new Map([...ids].map(id=>[id,controllerName(id)])),needle=search.trim().toLocaleLowerCase();
  const root=location=>/^([a-z]:[\\/]?|\/|\/host\/?|\/System\/Volumes\/Data)$/i.test(location.mountPoint || "");
  // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
  const compare=(a,b)=>fileRootSort.direction*(fileRootSort.key==="size"?(a.totalBytes || 0)-(b.totalBytes || 0):fileCollator.compare(fileRootSort.key==="type"?a.filesystem || "":a.name,fileRootSort.key==="type"?b.filesystem || "":b.name));
  // 교시: "애초에 모든 리소스는 로컬/원격을 구분할 필요조차 없다."
  const locations=presentation.filesystemRoots([...ids].flatMap(catalogLocations),records(),localId).filter(location=>!needle || `${location.name} ${hosts.get(location.controller)} ${location.filesystem || ""}`.toLocaleLowerCase().includes(needle)).sort((a,b)=>compare(a,b) || Number(root(b))-Number(root(a)) || fileCollator.compare(hosts.get(a.controller),hosts.get(b.controller)));
  // 교시: "리소스, 토폴로지 등 UI 전체에서 연결이 끊겼거나 접근 불가능한 장치를 보이지 않게 한다"
  const failures=[...fileErrors.keys()].filter(online);
  fileCatalogItems=locations;
  return heading("Filesystems","")+localControllerNotice()+
    `<section class="panel file-browser"><div class="file-toolbar"><nav class="file-breadcrumb" aria-label="Filesystem path">${button("file-home","/","small",'aria-label="All filesystems" aria-current="location"')}</nav><input type="search" id="search" aria-label="Search filesystems" placeholder="Search filesystems" value="${escape(search)}"></div><div class="table-wrap"><table class="file-table file-roots" aria-label="Filesystems" aria-rowcount="${locations.length+1}"><thead><tr>${fileColumn(fileRootSort,"name","Name")}<th>Date modified</th>${fileColumn(fileRootSort,"size","Size")}${fileColumn(fileRootSort,"type","Type")}</tr></thead><tbody id="file-catalog"></tbody></table></div>`+
    (fileRequests.size || records().some(item=>online(item.info.id)&&!fileLocations.has(item.info.id)&&!fileErrors.has(item.info.id))?"":!locations.length&&!failures.length?empty("No filesystems",""):"")+
    failures.map(id=>`<div class="file-retry">${status("red")}<span>${escape(controllerName(id))}</span></div>`).join("")+`</section>`;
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
  openDrawer(file.name,`<div class="file-preview" id="file-preview"><span class="file-hero-emoji" aria-hidden="true">${kind.emoji}</span></div><div class="detail-summary file-summary"><div><h3>${escape(file.name)}</h3><p>${escape(kind.label)}</p></div></div>${presentation.properties([["Size",bytes(file.bytes)],["Date received",formatDateTime(row.receivedAt)],["Channels",provider.name],["Sender",modec.senderName(row)]])}<div class="drawer-actions file-actions">${button("modec-save-file",icon("folder")+"Save to filesystem","primary",`data-id="${id}"`)}${button("modec-message",icon("messages-square")+"View conversation","",`data-id="${row.id}"`)}</div>`);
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
  const roots=()=>presentation.filesystemRoots([...fileLocations.keys()].flatMap(catalogLocations),records(),localId).sort((a,b)=>Number(b.controller===localId)-Number(a.controller===localId)||controllerName(a.controller).localeCompare(controllerName(b.controller),"en",{numeric:true})||a.name.localeCompare(b.name,"en",{numeric:true}));
  const draw=(confirmed=false)=>{
    const parts=directory.split("/").filter(Boolean);
    submit.disabled=!available();
    container.innerHTML=`<nav class="file-breadcrumb" aria-label="Destination folder path"><button type="button" class="button small" data-attachment-home>/</button>${destination?`<span aria-hidden="true">›</span><button type="button" class="button small" data-attachment-folder="">${escape(destination.name)}</button>${parts.map((part,i)=>`<span aria-hidden="true">›</span><button type="button" class="button small" data-attachment-folder="${escape(parts.slice(0,i+1).join("/"))}"${i===parts.length-1?' aria-current="location"':""}>${escape(part)}</button>`).join("")}`:""}</nav><div class="folder-picker">${destination?entries.filter(entry=>entry.directory).map(entry=>`<button type="button" class="folder-choice" data-attachment-folder="${escape([directory,entry.name].filter(Boolean).join("/"))}"><span aria-hidden="true">📁</span><span>${escape(entry.name)}</span>${icon("chevron-right")}</button>`).join("")+(confirmed&&!entries.some(entry=>entry.directory)?'<p class="folder-empty">No subfolders.</p>':"")+(offset!==undefined&&offset!==null?'<button type="button" class="button small folder-more" data-attachment-more>More</button>':""):roots().map((location,i)=>`<button type="button" class="folder-choice" data-attachment-root="${i}"${!online(location.controller)||location.readOnly?' disabled':""}><span aria-hidden="true">📁</span><span><strong>${escape(location.name)}</strong><small>${escape(controllerName(location.controller))}</small></span>${status(online(location.controller)?"green":"red","")}</button>`).join("")+(confirmed&&!roots().length?'<p class="folder-empty">No connected filesystems.</p>':"")}</div>`;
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
  dialog("Save to filesystem",escape(file.name),'<div id="attachment-folders"></div>',async()=>{
    if(!available())throw Error("Choose a destination folder.");
    const location=destination,path=directory,name=file.name;
    if(fileTransfer)throw Error("Finish or cancel the current file transfer.");
    fileTransfer={cancelled:false};busy=true;activity(`${name}, Save`);let transfer;
    try {
      transfer=await fileCommand("upload",{path:[path,name].filter(Boolean).join("/"),size:file.bytes,overwrite:false},undefined,location);
      const partSize=Math.min(transfer.partSize,1024*1024);
      if(!Number.isInteger(partSize)||partSize<1)throw Error("The file transfer size is invalid.");
      for(let offset=0;offset<file.bytes;offset+=partSize){
        if(fileTransfer.cancelled)throw Error("File transfer cancelled.");
        const data=await modec.fileRange(row,index,offset,Math.min(partSize,file.bytes-offset));
        if(fileTransfer.cancelled)throw Error("File transfer cancelled.");
        await fileCommand("write",{transfer:transfer.transfer,offset},data,location);
        activity(`${name}, ${bytes(offset+data.length)} / ${bytes(file.bytes)}`,false);
      }
      if(fileTransfer.cancelled)throw Error("File transfer cancelled.");
      await fileCommand("finish",{transfer:transfer.transfer},undefined,location);transfer=undefined;
      notice(`Saved ${name} to ${location.name}.`);
      writeRoute(routeURL("files","",{controller:location.controller,id:location.id,path}));await restoreRoute();
      await inspectFile([path,name].filter(Boolean).join("/"));
    } finally {if(transfer)await fileCommand("cancel",{transfer:transfer.transfer},undefined,location).catch(()=>{});fileTransfer=undefined;busy=false;activity("");releaseFileSessions();}
  });
  container=$("#attachment-folders");submit=$('#dialog-form [type="submit"]');draw();
  await loadFileLocations();if(!destination&&container.isConnected&&$("#dialog").open)draw(true);
}
// 교시: "파일시스템에서 마운트가능한 디렉토리 및 장치는 우측 탭에 '열기' 뿐만 아니라 '마운트' 버튼도 추가한다."
function fileMountAction(location,path="",menu=false) {
  const resource=resourceById(`${location.controller}:${location.id}`);
  if(!resource || !["cephfs","wasm-direct-fs","block-device","persistent-volume"].includes(resource.kind))return "";
  const target=mountController(),attached=target && allMounts().find(mount=>mount.resource===resource.sourceId && (mount.path || "")===path && mount.controller===target && mount.state==="mounted");
  const removable=target && !path && resource.controller===target && resource.details?.filesystem==="wasm-direct-fs" && !!resource.details?.mountPoint;
  return button(attached?"umount":removable?"unmount-volume":"file-mount",attached||removable?"Detach":"Mount",menu?"menu-item":"",`data-id="${escape(attached?.id || (removable?resource.id:JSON.stringify({controller:location.controller,id:location.id,path})))}" ${controlAttributes(target)}${menu?' role="menuitem"':""}`);
}
// 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
function fileRootActions(location,id,menu=false) {
  return button("file-open","Open",menu?"menu-item":"primary",`data-id="${escape(id)}" ${controlAttributes(location.controller)}${menu?' role="menuitem"':""}`)+fileMountAction(location,"",menu)+shareAction(routeURL("files","",{...location,path:""}).split("?")[0],location.name,menu);
}
function fileActions(entry,path,menu=false) {
  const location=fileLocation;
  const attr=`data-id="${escape(path)}" ${fileControlAttributes(location)}`,write=attr+(location.readOnly?' disabled':"");
  const items=[...(entry.directory?[["file-folder","folder","Open folder",attr]]:[["file-download","download","Download",attr]]),["file-rename","pencil","Rename",write],["file-move","folder","Move",write],...(location.operations?.includes("copy")?[["file-copy","copy","Copy",write]]:[]),["file-compress","archive","Download as archive",attr],...(location.operations?.includes("extract")&&fileKind(entry).label==="Archive"?[["file-extract","archive","Extract",write]]:[]),["file-delete","trash-2","Delete",write]];
  // 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
  const destination=new URL(routeURL("files","",{...location,path:entry.directory?path:fileDirectory.path}).split("?")[0],window.location.origin);
  if(!entry.directory)destination.searchParams.set("file",entry.name);
  return items.map(([action,symbol,label,data])=>button(action,`${icon(symbol)}${label}`,menu?"menu-item":action==="file-delete"?"danger":"",`${data}${menu?' role="menuitem"':""}`)).join("")+(entry.directory&&!menu?fileMountAction(location,path):"")+shareAction(destination.pathname+destination.search,entry.name,menu);
}
// 교시: "타인과의 공유를 위해서는 반드시 익명링크를 공유하도록 구현한다."
function shareAction(destination,name,menu=false) {
  if(!config.accounts)return "";
  return button("resource-share","Share",menu?"menu-item":"",`data-id="${escape(JSON.stringify({destination,name}))}" ${controlAttributes(localId)}${menu?' role="menuitem"':""}`);
}
async function shareResource({destination,name}) {
  requireLocalController();
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  const sequence=++fileInspector;
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  await readAccounts();
  if(sequence!==fileInspector)return;
  // 교시: "Ops 는 콘솔에서 사용자설정 탭에서 써드파티 계정 관리 시스템을 등록한다."
  if(!accounts.providers.length)return navigate("profile","");
  // 교시: "사용자 설정, 응답체계, 원격 데스크톱 등 나열형은 Flex 정렬 혹은 좌측 정렬한다."
  openDrawer(`Share ${name}`,`<div class="account-sections"><div class="account-grid" data-share-destination="${escape(destination)}">${accounts.shareView(destination)}</div></div>`);
}
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
function fileProperties(entry,location,path) {
  return presentation.properties([["Size",entry.directory?undefined:bytes(entry.size)],["Date modified",formatDateTime(entry.modified)],["Filesystems",location.name],["Location",[location.name,path.split("/").slice(0,-1).join("/")].filter(Boolean).join(" / ")],["Devices",controllerName(location.controller)]]);
}
async function inspectFile(path) {
  const entry=fileEntry(path),location=fileLocation;if(!entry)return;
  const kind=fileKind(entry);
  openDrawer(entry.name,`<div class="file-preview" id="file-preview"><span class="file-hero-emoji" aria-hidden="true">${kind.emoji}</span></div><div class="detail-summary file-summary"><div><h3>${escape(entry.name)}</h3><p>${escape(kind.label)}</p></div>${status(fileOnline(location)?"green":"red","")}</div><div id="file-properties">${fileProperties(entry,location,path)}</div><section class="detail-section" id="file-metadata" hidden></section><div class="drawer-actions file-actions">${fileActions(entry,path)}</div>`);
  const selection=fileSelection={path,location,entry};
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  drawerUpdate=()=>{
    const current=fileEntry(path);if(fileSelection!==selection)return;
    if(!current){
      // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
      if(fileDirectory.next==null && !fileLoading && !fileError && !selection.dirty && !selection.saving){
        writeRoute(routeURL("files","",fileRoute),true);closeDrawer();
      }
      return;
    }
    if(current!==selection.entry){
      selection.entry=current;patchMarkup($("#file-properties"),fileProperties(current,location,path));
    }
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    patchMarkup($("#detail-body .file-actions"),fileActions(current,path));
    loadFilePreview(selection);
  };
  main.querySelectorAll('[data-file]').forEach(row=>{const active=row.dataset.file===path;row.classList.toggle('selected',active);row.setAttribute('aria-selected',active);});
  if(!fileOnline(location))return;
  loadFileMetadata(selection);
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  if(entry.directory)directoryCatalog.read(location,path,false,fileSort).catch(error=>notice(error.message,true));
  return loadFilePreview(selection);
}
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
async function loadFilePreview(selection) {
  const {location,path,entry}=selection,kind=fileKind(entry);
  if(selection.dirty || selection.saving || selection.previewEntry===entry || selection.previewRead===entry || !fileOnline(location))return;
  // 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지 검증해야 하며"
  const text=/\.(txt|md|csv|log)$/i.test(entry.name);
  // Preview and outward drag share the bytes read from the native file.
  if(!entry.directory && (kind.mime || text || !config.fileExport) && Number(entry.size)<=64*1024*1024) {
    selection.previewRead=entry;
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    const current=()=>fileSelection===selection && selection.entry===entry && !selection.dirty && !selection.saving;
    try {
      const blob=previewCatalog.peek(location,path,entry) || await previewCatalog.read(location,path,entry);
      if(!blob || !current())return;
      const value=text?await blob.text():undefined;if(!current())return;
      releaseFilePreview();const url=URL.createObjectURL(blob);filePreview={url,blob,path,location};selection.previewEntry=entry;
      if(text){if(selection.replaceText)selection.replaceText(value);else editFilePreview(value,selection);return;}
      paintFilePreview(blob.type,url,entry.name);
    } catch(error){if(current())notice(error.message,true);}
    finally {if(selection.previewRead===entry)selection.previewRead=undefined;}
  }
}
// 교시: 예를 들어, "C:" 를 "D:" 로 마운트한다면, "D:" 가 편집기에서 보여야 하는 식이다.
function editFilePreview(value,selection) {
  const form=document.createElement("form"),content=document.createElement("textarea"),submit=document.createElement("button");
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  // Preserve file lines with horizontal scrolling inside the editor.
  content.wrap="off";
  form.className="file-text-editor";content.className="file-text-preview";content.setAttribute("aria-label","File contents");content.spellcheck=false;content.value=value;content.readOnly=!!selection.location.readOnly;
  submit.type="submit";submit.className="button small primary";submit.textContent="Save";submit.disabled=true;submit.hidden=content.readOnly;
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  // A submitted revision owns its write while the editor keeps the current
  // input, selection and scroll position for the next revision.
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  const changed=()=>{selection.dirty=content.value!==value;submit.disabled=selection.saving || !selection.dirty;};
  content.oninput=()=>{changed();if(!selection.dirty)loadFilePreview(selection);};
  selection.replaceText=next=>{
    const start=content.selectionStart,end=content.selectionEnd,direction=content.selectionDirection,top=content.scrollTop,left=content.scrollLeft;
    value=next;content.value=next;content.setSelectionRange(start,end,direction);content.scrollTop=top;content.scrollLeft=left;changed();
  };
  form.onsubmit=async event=>{
    event.preventDefault();if(selection.saving)return;
    const submitted=content.value;selection.saving=true;changed();
    try {await saveFileText(selection,submitted);value=submitted;}
    catch(error){notice(error.message,true);}
    finally {selection.saving=false;changed();}
  };
  form.append(content,submit);$("#file-preview").replaceChildren(form);
}
// 교시: "즉, 로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
async function saveFileText(selection,value) {
  const {location,path}=selection,data=new TextEncoder().encode(value);
  const command=(operation,values={},data)=>fileCommand(operation,values,data,location);
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  const saved=await command("save",{path},data);
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  if(fileSelection===selection && fileLocation===location && !$("#detail-panel").hidden) {
    // Native metadata and reread bytes belong to this completed write.
    // Earlier directory reads retain their previous request sequence.
    const previous=fileEntry(path);
    if(previous){
      ++directoryRequest;
      const entry={...previous,size:saved.metadata.size,modified:saved.metadata.modifiedMs};
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      fileDirectory={...fileDirectory,order:undefined,entries:fileDirectory.entries.map(current=>current===previous?entry:current)};
      previewCatalog.remember(location,path,entry,saved.blob);
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      // Completed native bytes update the saved preview and metadata while
      // the current editor retains any further input.
      selection.entry=entry;selection.previewEntry=entry;releaseFilePreview();
      filePreview={url:URL.createObjectURL(saved.blob),blob:saved.blob,path,location};
      patchMarkup($("#file-properties"),fileProperties(entry,location,path));
      loadFileMetadata(selection);render();
    }
  }
  notice("File saved.");
}
async function readFilePreview(location,path,entry,current) {
  if(!current())return;
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  const transfer=await fileCommand("download",{path,prefetch:Math.min(entry.size || 0,1048576)},undefined,location),chunks=[];
  try {
    if(transfer.size>64*1024*1024)return;
    let offset=0;
    const reads=Array.from({length:Math.min(4,Math.ceil(transfer.size/1048576))},async()=>{
      while(current()&&offset<transfer.size){
        const position=offset;offset+=1048576;
        const part=await fileCommand("read",{transfer:transfer.transfer,offset:position},undefined,location);
        if(part.offset!==position || part.data.length!==Math.min(1048576,transfer.size-position))throw Error("The preview transfer is invalid.");
        chunks[position/1048576]=part.data;
      }
    });
    await Promise.allSettled(reads);await Promise.all(reads);
    if(current())return new Blob(chunks,{type:fileKind(entry).mime || "application/octet-stream"});
  } finally {
    // Release the browser's read cursor after the preview bytes arrive.
    fileCommand("cancel",{transfer:transfer.transfer},undefined,location).catch(()=>{});
  }
}
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
function loadFileMetadata(selection,refresh=false) {
  if(!selection?.location.extendedMetadata || selection.metadata && !refresh || selection.metadataQuery)return;
  const sequence=fileInspector,previous=selection.metadata;
  return selection.metadataQuery=fileCommand("metadata",{path:selection.path},undefined,selection.location).then(result=>{
    if(sequence!==fileInspector || fileSelection!==selection || selection.metadata!==previous || previous?.revision===result.revision)return;
    selection.metadata=result;renderFileMetadata();
  }).catch(error=>{if(sequence===fileInspector && fileSelection===selection)notice(error.message,true);}).finally(()=>{selection.metadataQuery=undefined;});
}
function renderFileMetadata() {
  const selection=fileSelection,section=$("#file-metadata");if(!selection?.metadata||!section)return;
  const entries=Object.entries(selection.metadata.attributes || {}),writable=fileWritable();section.hidden=false;
  section.innerHTML=`<div class="metadata-heading"><h3>Details</h3>${button("file-metadata-add",`${icon("plus")}Add`,"small",writable?"":"disabled")}</div><dl class="metadata-fields">${entries.map(([key,value])=>`<div class="metadata-field"><dt>${escape(key)}</dt><dd><span>${escape(value)}</span><span class="actions">${button("file-metadata-edit",icon("pencil"),"small icon-button",`data-id="${escape(key)}" aria-label="Edit ${escape(key)}"${writable?"":" disabled"}`)}${button("file-metadata-delete",icon("x"),"small icon-button",`data-id="${escape(key)}" aria-label="Remove ${escape(key)}"${writable?"":" disabled"}`)}</span></dd></div>`).join("")}</dl>`;
}
function editFileMetadata(key) {
  const selection=fileSelection;if(!selection?.metadata)return;
  dialog(key===null?"Details":"Edit details","Enter details used to find and sort files.",`<label>Field name<input name="key" required maxlength="128" value="${escape(key || "")}" ${key===null?"":"readonly"}></label><label>Value<input name="value" required maxlength="4096" value="${escape(selection.metadata.attributes?.[key] || "")}"></label>`,data=>saveFileMetadata(data.get("key"),data.get("value"),selection));
}
async function saveFileMetadata(key,value,selection=fileSelection) {
  if(!selection)return;
  const result=await fileCommand("metadata-update",{path:selection.path,key,value,revision:selection.metadata.revision},undefined,selection.location);
  if(fileSelection===selection){selection.metadata=result;renderFileMetadata();}
  notice(value===null?"Details removed.":"Details saved.");
}
// 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
function changeFileListing(path,name,retainDrawer,created) {
  ++directoryRequest;fileLoading=false;
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const rename=name!==undefined,entries=created?[...fileDirectory.entries.filter(entry=>!created.some(item=>item.name===entry.name)),...created]:rename?fileDirectory.entries.map(entry=>filePath(entry)===path?{...entry,name}:entry):fileDirectory.entries.filter(entry=>filePath(entry)!==path),removed=fileDirectory.entries.length-entries.length;
  fileDirectory={...fileDirectory,entries,order:rename||created?undefined:fileDirectory.order,total:(fileDirectory.total ?? fileDirectory.entries.length)-removed,next:fileDirectory.next==null?fileDirectory.next:fileDirectory.next-removed};
  if(!retainDrawer)closeDrawer();
  render();
}
function fileDialog(title,text,fields,submit,change) {
  const location=fileLocation,directory=fileDirectory.path,selection=fileSelection;
  const command=(operation,values)=>fileCommand(operation,values,undefined,location);
  // History navigation can change the visible directory while a dialog is
  // open. Submit to the location selected when the action was opened.
  return dialog(title,text,fields,async data=>{
    const completed=await submit(data,command,directory),message=change?.create?undefined:completed;
    if(view==="files" && fileLocation?.controller===location.controller && fileLocation?.id===location.id && fileDirectory.path===directory){
      const retainDrawer=fileSelection!==selection;
      // 교시: "새로고침을 해도 이 path 에 의해 현재 디렉토리 위치가 정상적으로 보여야 한다."
      if(!retainDrawer)writeRoute(routeURL("files","",fileRoute),true);
      const name=change?.rename||change?.create?data.get("name"):undefined;
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      if(change?.create && fileDirectory.next==null && !/[\\/]/.test(name)) {
        // A completed native stat supplies the created row's real metadata.
        changeFileListing(undefined,undefined,retainDrawer,[{name,directory:completed.directory,size:completed.size,modified:completed.modifiedMs}]);
      } else if(change && !change.create && (!change.rename || fileDirectory.next==null && !/[\\/]/.test(name))){
        // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
        // Apply completed native changes to known rows. A complete listing
        // can sort the renamed entry; paged renames read their native page.
        changeFileListing(change.path,name,retainDrawer);
      }else await openDirectory(directory,false,false,false,retainDrawer);
    }
    if(message)notice(message);
  });
}
// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
async function moveFile(path,directory,location=fileLocation,copy=false) {
  const destination=[directory,path.split("/").at(-1)].filter(Boolean).join("/"),source=path.split("/").slice(0,-1).join("/"),selection=fileSelection;
  if(destination===path)return;
  if(directory===path || directory.startsWith(path+"/"))throw Error("A folder stays outside itself.");
  await fileCommand(copy?"copy":"rename",{path,destination},undefined,location);
  if(view==="files" && fileLocation?.controller===location.controller && fileLocation?.id===location.id && fileDirectory.path===source){
    const retainDrawer=fileSelection!==selection;
    if(!retainDrawer)writeRoute(routeURL("files","",fileRoute),true);
    // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
    // Copy completion retains the unchanged source listing. The destination
    // catalog was invalidated by the completed native copy.
    if(copy){if(!retainDrawer)closeDrawer();render();}
    else changeFileListing(path,undefined,retainDrawer);
  }
  notice(copy?"File copied.":"File moved.");
}

async function movePicker(path,copy=false) {
  const location=fileLocation;let directory=fileDirectory.path,sequence=0,ready=false,entries=[],offset,container,submit;
  const draw=(next,confirmed,more=false,scroll=0)=>{
    const parts=next.split("/").filter(Boolean),folders=entries.filter(entry=>entry.directory);
    container.innerHTML=`<nav class="file-breadcrumb" aria-label="Destination folder path"><button type="button" class="button small" data-move-folder="">/</button>${parts.map((part,i)=>`<span aria-hidden="true">›</span><button type="button" class="button small" data-move-folder="${escape(parts.slice(0,i+1).join("/"))}"${i===parts.length-1?' aria-current="location"':""}>${escape(part)}</button>`).join("")}</nav><div class="folder-picker">${folders.map(entry=>{const target=[next,entry.name].filter(Boolean).join("/");return `<button type="button" class="folder-choice" data-move-folder="${escape(target)}"${target===path||target.startsWith(path+"/")?" disabled":""}><span aria-hidden="true">📁</span><span>${escape(entry.name)}</span>${icon("chevron-right")}</button>`;}).join("")}${confirmed&&!folders.length?'<p class="folder-empty">No subfolders.</p>':""}${offset!==null&&offset!==undefined?'<button type="button" class="button small folder-more" data-move-more>More</button>':""}</div>`;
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
  dialog(copy?"Copy to":"Move to",escape(path.split("/").at(-1)),`<div id="move-folders"></div>`,()=>{if(ready)return moveFile(path,directory,location,copy);});
  container=$("#move-folders");submit=$('#dialog-form [type="submit"]');await paint(directory);
}

// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
function extractFile(path) {
  return fileDialog("Extract","Creates a new folder in the same location.",`<label>Folder name<input name="name" required value="${escape(path.split("/").at(-1).replace(/\.(tar\.gz|tar\.bz2|tar\.xz|tgz|zip|tar|7z|gz|bz2|xz)$/i,""))}"></label>`,async(data,command)=>{
    const destination=[...path.split("/").slice(0,-1),data.get("name")].join("/");
    await command("extract",{path,destination});
    return "Extracted.";
  });
}
// 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
function closeFileMenu() {
  const menu=$('.file-context-menu');if(!menu)return;
  const focused=menu.contains(document.activeElement),origin=menu.fileOrigin();
  menu.remove();if(focused&&origin?.isConnected)origin.focus({preventScroll:true});
}
// 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
function showFileMenu(row,x,y) {
  const id=row.dataset.fileRoot,path=row.dataset.file,item=id?JSON.parse(id):undefined;
  const entry=item?catalogLocations(item.controller).find(location=>location.id===item.id):fileEntry(path);if(!entry)return;closeFileMenu();
  const menu=document.createElement('div');menu.className='file-context-menu';menu.role='menu';menu.setAttribute('aria-label',`${entry.name} actions`);menu.innerHTML=item?fileRootActions(entry,id,true):fileActions(entry,path,true);document.body.append(menu);
  menu.fileOrigin=()=>[...(id?fileCatalog:fileTable).nodes.values()].find(row=>id?row.dataset.fileRoot===id:row.dataset.file===path);
  menu.style.left=Math.max(8,Math.min(x,document.documentElement.clientWidth-menu.offsetWidth-8))+"px";menu.style.top=Math.max(8,Math.min(y,document.documentElement.clientHeight-menu.offsetHeight-8))+"px";
  menu.querySelector('button:not(:disabled)')?.focus();
}
// 교시: "각 파일은 좌클릭 시 우측 탭이 열러 메타데이터 등을 자세히 보기를 할 수 있어야 하며"
function inspectFileRoot(id) {
  const item=JSON.parse(id),location=catalogLocations(item.controller).find(location=>location.id===item.id);
  openDrawer(location.name,fileRootDetails(location,id));
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  // Open consumes this same directory read and its existing local file queue.
  if(nativeController() && online(location.controller))directoryCatalog.read(location,"",false,fileSort).catch(error=>notice(error.message,true));
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  drawerUpdate=()=>{
    const current=catalogLocations(item.controller).find(location=>location.id===item.id);
    if(!current){closeDrawer();return;}
    text($("#detail-title"),current.name);patchMarkup($("#detail-body"),fileRootDetails(current,id));
  };
  fileRootSelection=id;fileCatalog.paint(true);
}
function fileRootDetails(location,id) {
  return `<div class="file-preview"><span class="file-hero-emoji" aria-hidden="true">📁</span></div><div class="detail-summary file-summary"><div><h3>${escape(location.name)}</h3><p>${escape(controllerName(location.controller))}</p></div>${status(online(location.controller)?"green":"red","")}</div><dl class="metadata-fields"><div class="metadata-field"><dt>Type</dt><dd>${escape(location.filesystem || "Filesystems")}</dd></div></dl>${capacity(location.totalBytes,location.availableBytes)}<div class="drawer-actions">${fileRootActions(location,id)}</div>`;
}
main.addEventListener('click',event=>{const root=event.target.closest('[data-file-root]');if(root)return inspectFileRoot(root.dataset.fileRoot);const row=event.target.closest('[data-file]');if(row&&!event.target.closest('[data-action]'))inspectFile(row.dataset.file).catch(error=>notice(error.message,true));});
main.addEventListener('dblclick',event=>{const root=event.target.closest('[data-file-root]');if(root)action("file-open",root.dataset.fileRoot).catch(error=>notice(error.message,true));});
main.addEventListener('dblclick',event=>{const row=event.target.closest('[data-file][data-folder]');if(row&&fileOnline(fileLocation))openDirectory(row.dataset.folder).catch(error=>notice(error.message,true));});
// 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
main.addEventListener('contextmenu',event=>{const row=event.target.closest('[data-file],[data-file-root]');if(!row)return;event.preventDefault();showFileMenu(row,event.clientX,event.clientY);});
main.addEventListener('keydown',event=>{const row=event.target.closest('[data-file],[data-file-root]');if(!row)return;
  if(event.key==='ContextMenu'||event.shiftKey&&event.key==='F10'){event.preventDefault();const rect=row.getBoundingClientRect();showFileMenu(row,rect.left+40,rect.top+25);return;}
  if(row.dataset.fileRoot){if(event.key==='Enter'){event.preventDefault();action("file-open",row.dataset.fileRoot).catch(error=>notice(error.message,true));}if(event.key===' '){event.preventDefault();inspectFileRoot(row.dataset.fileRoot);}return;}
  if(event.key==='Enter'){event.preventDefault();(row.hasAttribute('data-folder')?openDirectory(row.dataset.folder):inspectFile(row.dataset.file)).catch(error=>notice(error.message,true));}
  if(event.key===' '){event.preventDefault();inspectFile(row.dataset.file).catch(error=>notice(error.message,true));}
});
document.addEventListener('pointerdown',event=>{fileDrag=undefined;clearFileDrop();if(!event.target.closest('.file-context-menu'))closeFileMenu();});
// 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
window.addEventListener('resize',closeFileMenu);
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
    return [fileRoot(id,{id:resource.id,name:presentation.resourceName(resource),mountPoint:data.mountPoint,filesystem:data.filesystem || (resource.kind==="wasm-direct-fs"?"wasm-direct-fs":""),totalBytes:data.totalBytes,availableBytes:data.availableBytes,operations:data.operations,readOnly:!!mount?.readOnly,extendedMetadata:resource.kind==="wasm-direct-fs"&&!mount})];
  });
}
function fileRoot(id,location) {
  // 교시: "Windows 에서는 D: 와 같이 드라이브로"
  const document=snapshot(id),resource=document?.resources?.[location.id],mount=Object.values(document?.mounts || {}).find(item=>item.resource===location.id&&!item.path&&item.state==="mounted");
  const mountPoint=mount?.target || resource?.details?.mountPoint || location.mountPoint;
  // 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
  const name=mount && /^[a-z]:[\\/]?$/i.test(mountPoint)?presentation.volumeName({mountPoint}):resource?presentation.resourceName(resource):location.name;
  return {...location,name,mountPoint,mounted:!!mount,controller:id};
}
async function fileRoots(id,refresh=false) {
  if(!nativeController())return catalogLocations(id);
  if(!refresh && fileLocations.has(id))return fileLocations.get(id);
  if(fileRequests.has(id))return fileRequests.get(id);
  // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
  const query=request("/v1/files","POST",{operation:"roots"},true,id).then(result=>{
    const locations=result.locations.map(location=>fileRoot(id,location));
    fileLocations.set(id,locations);fileErrors.delete(id);
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    if(fileLocation?.controller===id){
      const current=locations.find(location=>location.id===fileLocation.id);
      if(current)Object.assign(fileLocation,current);
    }
    // 교시: "내가 명시하지 않은 모든 기능, 분기와 예외 처리는 항상 제거해야 한다."
    return locations;
  }).catch(error=>{fileErrors.set(id,error);throw error;}).finally(()=>fileRequests.delete(id));
  fileRequests.set(id,query);return query;
}
async function loadFileLocations(refresh=false) {
  if(!nativeController())return;
  if(fileCatalogJob)return fileCatalogJob;
  const ids=records().filter(item=>online(item.info.id)).map(item=>item.info.id);
  if(controller&&!ids.includes(localId))ids.push(localId);
  ids.sort((a,b)=>Number(b===localId)-Number(a===localId));
  // 교시: "내가 명시하지 않은 모든 기능, 분기와 예외 처리는 항상 제거해야 한다."
  const pending=ids.filter(id=>refresh || !fileLocations.has(id)&&!fileErrors.has(id));
  if(!pending.length)return;
  fileCatalogJob=Promise.all(Array.from({length:Math.min(4,pending.length)},async()=>{
    while(pending.length) {
      const id=pending.shift(),previous=fileErrors.get(id)?.message;
      // 교시: "모든 UI/UX 는 KISS 철학에 맞춰 최소화되어야 한다."
      // A continuing background failure keeps its diagnostic until a
      // successful catalog read or a different error changes that state.
      try {await fileRoots(id,refresh);}catch(error){if(error.message!==previous)notice(`${controllerName(id)}, ${error.message}`,true);}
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
// 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
// The root page opens each local root's file queue and reads its first page,
// so Open paints that directory from the catalog at once.
function warmFileRoots() {
  if(!filesystem || view!=="files" || fileLocation || !nativeController())return;
  for(const location of fileCatalogItems)if(location.controller===localId && fileOnline(location) && !directoryCatalog.peek(location,"",fileSort))directoryCatalog.read(location,"",false,{...fileSort}).catch(error=>console.warn("Directory read",error));
}
// 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
async function releaseFileLocation(location) {
  if(!filesystem)return;
  const pending=[...directoryCatalog.queries].filter(([key])=>{
    const [controller,id]=JSON.parse(key);
    return controller===location.controller && id===location.id;
  }).map(([,query])=>query);
  // The selected root owns its pending directory read before Detach removes
  // that native path. Its completed idle queue has the same lifetime.
  await Promise.allSettled(pending);
  const key=`${location.controller}/${location.id}`,session=fileSessions.get(key);
  if(session?.idle){session.close();fileSessions.delete(key);}
  directoryCatalog.invalidate(location);previewCatalog.invalidate(location);
}
async function fileCommand(operation,values={},data,location=fileLocation) {
  if(!filesystem)await loadFilesystem();
  if(!location)throw Error("Open a filesystem.");
  if(["list","download","read","metadata","cancel","mkdir","rename","copy","compress","delete","stat","save","upload","write","finish","benchmark","extract","metadata-update"].includes(operation)) {
    const result=await bridgeFile(operation,location,values,data);
    if(["mkdir","rename","copy","delete","extract","finish","save","metadata-update"].includes(operation)){directoryCatalog.invalidate(location);previewCatalog.invalidate(location);}
    return result;
  }
  const key=`${location.controller}/${location.id}`,root=fileRoot(location.controller,location).mountPoint;
  let session=fileSessions.get(key);
  // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
  // An admitted file keeps its selected native endpoint while discovery
  // reconnects. A replacement queue submits through that same owner.
  if(!session)requireLocalController();
  // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
  if(!session && !fileOnline(location))throw Error("Connect the device to use the filesystem.");
  // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
  // The preloaded queue already owns this UUID. Its first root metadata
  // completes that same connection's catalog identity.
  if(session && session.root===undefined)session.root=root;
  // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
  // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
  // Only a reported replacement path changes this UUID's connection owner.
  // An incomplete catalog keeps the existing native queue and its root.
  if(session?.idle && root!==undefined && session.root!==root){session.close();fileSessions.delete(key);session=undefined;}
  if(!session || session.closed){
    // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
    const endpoint=session?.endpoint || backendContext();
    session=new filesystem.FilesystemSession({request:session?.request || controllerSessionRequest(),token:()=>tokens?.access_token || "",controller:location.controller,location:location.id});session.root=root;session.endpoint=endpoint;fileSessions.set(key,session);
  }
  try {
    const result=await session.call(operation,values,data);
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
    receivedNative(session.endpoint);
    if(["mkdir","rename","copy","delete","extract","finish","save","metadata-update"].includes(operation)){directoryCatalog.invalidate(location);previewCatalog.invalidate(location);}
    return result;
  } finally {releaseFileSessions();}
}

// 교시: "여기서 성능이란 대역폭과 지연시간을 의미한다."
// 교시: "쓰레드의 수를 조정해 100GbE 이상의 고성능 환경에서의 벤치마킹과 대역폭 천장 도달이 가능해야 한다."
function openFileBenchmark() {
  const location=fileRoot(fileLocation.controller,fileLocation),path=fileDirectory.path;
  openDrawer("Benchmark",`<p class="detail-description">${escape(location.name)}${path?`, ${escape(path)}`:""}</p><form id="file-benchmark-form"><div class="benchmark-fields"><label>Threads<input name="threads" type="number" min="1" step="1" value="1" required></label><label>MiB per thread<input name="mib" type="number" min="1" step="1" value="64" required></label><label>Block size<select name="chunk"><option value="4096">4 KiB</option><option value="65536">64 KiB</option><option value="1048576" selected>1 MiB</option></select></label></div><div class="drawer-actions"><button class="button primary" type="submit">Run</button></div></form><div id="file-benchmark-result" aria-live="polite"></div>`);
  const revision=fileInspector,form=$("#file-benchmark-form");
  form.onsubmit=async event=>{
    event.preventDefault();const values=new FormData(form),submit=form.querySelector('[type="submit"]');submit.disabled=true;busy=true;
    const threads=Number(values.get("threads")),count=Number(values.get("mib"))*1024*1024,chunk=Number(values.get("chunk"));
    $("#file-benchmark-result").innerHTML=`<progress class="benchmark-progress" aria-label="Benchmark"></progress>`;
    try {
      const value=await fileCommand("benchmark",{path,threads,bytes:count,chunk},undefined,location);
      if(revision!==fileInspector || $("#detail-panel").hidden)return;
      const number=value=>Number(value).toLocaleString(undefined,{maximumFractionDigits:2});
      const section=(label,result)=>`<section class="benchmark-results"><h3>${label}</h3><table><thead><tr><th>Action</th><th>MiB/s</th><th>Mean µs</th><th>Max µs</th></tr></thead><tbody>${["read","write"].map(kind=>{const sample=result[kind],seconds=(sample.finishedNs-sample.startedNs)/1e9;return `<tr><th>${kind==="read"?"Read":"Write"}</th><td>${number(sample.bytes/1048576/seconds)}</td><td>${number(sample.latencyNs/sample.operations/1000)}</td><td>${number(sample.maximumNs/1000)}</td></tr>`;}).join("")}</tbody></table></section>`;
      $("#file-benchmark-result").innerHTML=`${value.baseline?section("Source",value.baseline):""}${section(value.mounted?"FS-over-WebSocket":"Source",value.measured)}<p class="support-note">${number(value.threads)} threads, ${bytes(value.bytesPerThread)} per thread, ${bytes(value.chunk)} blocks<br>Source OS cache in use${value.mounted?", Mount client cache bypassed":""}<br>Write bandwidth includes the final sync</p>`;
    } catch(error) {if(revision===fileInspector)$("#file-benchmark-result").replaceChildren();notice(error.message,true);}
    finally {submit.disabled=false;busy=pendingActions.size>0;}
  };
}

async function openDirectory(path="",more=false,update=true,refresh=false,retainDrawer=false) {
  requireLocalController();
  const sequence=++directoryRequest,location=fileLocation,order={...fileSort};
  if(!location)throw Error("Open a filesystem.");
  closeFileMenu();
  if(update && !more) {
    ++routeRequest;fileRoute={controller:location.controller,id:location.id,path};fileRouteError="";
    writeRoute(routeURL("files","",fileRoute));
  }
  if(!more&&!retainDrawer)closeDrawer();
  fileLoading=true;fileError=false;fileRouteError="";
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
  catch(error){if(sequence===directoryRequest){fileError=true;fileRouteError=error.message;}throw error;}
  finally {if(sequence===directoryRequest){fileLoading=false;render();}}
}
// 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다니까?"
// Keep the visible directory current without replacing unchanged rows or its drawer.
async function refreshFiles() {
  if(!filesystem || !user || view!=="files" || document.hidden || fileLoading&&fileLocation || fileSyncJob || fileDrag || $("#dialog").open || main.querySelector('.drop-target'))return;
  const location=fileLocation,sequence=directoryRequest;
  fileSyncJob=(async()=>{
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
    // The visible directory owns its live read; the filesystem root page
    // owns its catalog reads. Workspace updates retain every device's metadata.
    const previous=fileDirectory,order={...fileSort};
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    if(!location){loadFileLocations(true).catch(error=>notice(error.message,true));if(fileRoute&&online(fileRoute.controller))await restoreRoute();return;}
    // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
    if(!nativeController() || !fileOnline(location))return;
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
    fileDirectory={...previous,...result,entries:rows};fileError=false;fileRouteError="";
    render();
    await restoreRequestedFile();
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    if(fileSelection?.location===location && !$("#detail-panel").hidden)await loadFileMetadata(fileSelection,true);
  })().catch(error=>{if(sequence!==directoryRequest || location!==fileLocation)return;if(!fileError || fileRouteError!==error.message)notice(error.message,true);fileError=true;fileRouteError=error.message;render();}).finally(()=>fileSyncJob=undefined);
  return fileSyncJob;
}
async function downloadFile(path,compress=false,location=fileLocation) {
  if(!filesystem)await loadFilesystem();
  if(fileTransfer)throw Error("Finish or cancel the current file transfer.");
  const command=(operation,values={},data)=>fileCommand(operation,values,data,location);
  // 교시: "물론 감히 내 화면에 창 띄우지 마라고 했다."
  // Browser downloads consume the queue with bounded stream backpressure.
  fileTransfer={cancelled:false};busy=true;activity(`${path.split('/').at(-1)}, ${compress?"Archive":"Download"}`);
  let writer,transfer,name;
  try {
    // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
    // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
    // The native read and browser save connection prepare independently.
    // Both settle before cleanup can release the native transfer cursor.
    const partSize=1024*1024;
    const input=compress?{path}:{path,prefetch:Math.min(fileEntry(path)?.size || 0,partSize)};
    const pending=command(compress?"compress":"download",input),registration=filesystem.DownloadStream.prepare();
    await Promise.allSettled([pending,registration]);
    transfer=await pending;
    name=transfer.name;
    const download=await filesystem.DownloadStream.open(name,transfer.size,await registration);
    writer=download.writer;
    // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
    // Refill each consumed range while preserving file order and bounded
    // browser backpressure. Submitted reads settle before cursor cleanup.
    const reads=new Map();let submitted=0;
    const fill=()=>{
      while(reads.size<4 && submitted<transfer.size){
        const offset=submitted;submitted+=partSize;
        reads.set(offset,command("read",{transfer:transfer.transfer,offset}).then(value=>({value}),error=>({error})));
      }
    };
    fill();
    try {
      for(let offset=0;offset<transfer.size;) {
        if(fileTransfer.cancelled)throw Error("File transfer cancelled.");
        const result=await reads.get(offset);if(result.error)throw result.error;
        const part=result.value,data=part.data;
        if(fileTransfer.cancelled)throw Error("File transfer cancelled.");
        if(part.offset!==offset || data.length!==Math.min(partSize,transfer.size-offset))throw Error("The file transfer content is invalid.");
        await writer.write(data);
        reads.delete(offset);offset+=data.length;fill();
        activity(`${transfer.name}, ${bytes(offset)} / ${bytes(transfer.size)}`,false);
      }
    } finally {await Promise.allSettled(reads.values());}
    await writer.close();
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    const completed=await download.complete;
    if(completed.error)throw Error(completed.error);
    notice(`Downloaded ${name}.`);
  } catch(error){await writer?.abort(error).catch(()=>{});throw error;}
  finally {if(transfer)await command("cancel",{transfer:transfer.transfer}).catch(()=>{});fileTransfer=undefined;busy=false;activity("");releaseFileSessions();}
}
async function uploadFiles(files,location=fileLocation,directory=fileDirectory.path,folders=[],announce=true) {
  if(fileTransfer)throw Error("Finish or cancel the current file transfer.");
  if(!files.length&&!folders.length)return;
  if(location?.readOnly)throw Error("This filesystem is read-only. Choose another location.");
  const command=(operation,values={},data)=>fileCommand(operation,values,data,location);
  busy=true;fileTransfer={cancelled:false};activity(`Uploading ${files.length} files`);
  try {
    // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
    // The native recursive mkdir owns each shared upload directory before
    // independent files create their temporary paths within it.
    const directories=new Set(folders);
    for(const file of files){
      const name=file.webkitRelativePath || file.relativePath || file.name,end=name.lastIndexOf("/");
      if(end>=0)directories.add(name.slice(0,end));
    }
    for(const folder of directories)await command("mkdir",{path:directory?`${directory}/${folder}`:folder});
    // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
    // Independent files keep the existing native queues occupied. Every
    // submitted file and range settles before the transfer releases ownership.
    let next=0,received=0;
    const size=files.reduce((total,file)=>total+file.size,0);
    const uploads=Array.from({length:Math.min(4,files.length)},async()=>{
      while(next<files.length){
        if(fileTransfer.cancelled)throw Error("File transfer cancelled.");
        const file=files[next++],name=file.webkitRelativePath || file.relativePath || file.name;
        const path=directory?`${directory}/${name}`:name;
        const transfer=await command("upload",{path,size:file.size,overwrite:false});
        try {
          let offset=0;
          const writes=Array.from({length:Math.min(4,Math.ceil(file.size/transfer.partSize))},async()=>{
            while(offset<file.size){
              const position=offset;offset+=transfer.partSize;
              if(fileTransfer.cancelled)throw Error("File transfer cancelled.");
              const part=new Uint8Array(await file.slice(position,position+transfer.partSize).arrayBuffer());
              await command("write",{transfer:transfer.transfer,offset:position},part);
              received+=part.length;
              activity(`Uploading ${files.length} files, ${bytes(received)} / ${bytes(size)}`,false);
            }
          });
          await Promise.allSettled(writes);
          await Promise.all(writes);
          if(fileTransfer.cancelled)throw Error("File transfer cancelled.");
          await command("finish",{transfer:transfer.transfer});
          if(fileTransfer.cancelled)throw Error("File transfer cancelled.");
        } catch(error){await command("cancel",{transfer:transfer.transfer}).catch(()=>{});throw error;}
      }
    });
    await Promise.allSettled(uploads);
    await Promise.all(uploads);
    // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
    // Completed uploads update their own visible directory while preserving
    // the selected file and a navigation made during the native transfer.
    if(view==="files"&&fileLocation===location&&fileDirectory.path===directory) {
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      if(fileDirectory.next==null) {
        const names=new Set([...folders,...files.map(file=>file.webkitRelativePath || file.relativePath || file.name)].map(path=>path.split("/")[0]).filter(Boolean));
        const entries=await Promise.all([...names].map(async name=>{
          const metadata=await command("stat",{path:[directory,name].filter(Boolean).join("/")});
          return {name,directory:metadata.directory,size:metadata.size,modified:metadata.modifiedMs};
        }));
        if(view==="files"&&fileLocation===location&&fileDirectory.path===directory)
          changeFileListing(undefined,undefined,true,entries);
      } else await openDirectory(directory,false,false,false,true);
    }
    if(announce)notice(`Uploaded ${files.length?`${files.length} files`:"the folder"} to ${location.name}.`);

  } finally {busy=false;fileTransfer=undefined;activity("");releaseFileSessions();}
}
function controllersView() {
  // 교시: "환영 페이지, 컨트롤러 설치 안내 페이지에도 정렬을 준수하라. 이미지로 확인하라."
  return heading("Devices","",button("controller-install",`${icon("download")}Installation`))+
    `<div class="controller-grid">${devices().map(item=>`<section class="panel device-card"><div class="panel-head"><span class="device-symbol">${icon("monitor")}</span>${status(online(item.info.id)?"green":"red")}</div><div class="panel-body"><h2>${escape(controllerName(item.info.id))}</h2><p>${platformName(item.info.platform)}, ${escape(item.info.arch)}</p><div class="device-facts"><span><strong>${Object.keys(item.snapshot?.resources || {}).length}</strong> resources</span><span><strong>${item.telemetry?.cpuCount || "—"}</strong> cores</span><span><strong>${bytes(item.telemetry?.totalMemoryBytes)}</strong> memory</span></div><div class="actions">${desktopEnabled(item.info.id)?button("desktop-connect","Open screen","primary",`data-id="${item.info.id}" ${controlAttributes(item.info.id)}`):""}${button("device-details","Details","",`data-id="${item.info.id}"`)}</div>${item.lastSeen?`<p class="device-updated">Last seen ${time(item.lastSeen)}</p>`:""}</div></section>`).join("")}</div>`+(devices().length?"":empty("No connected devices","Connect this device to share its files and resources."));
}
// 교시: "권한 제어나 접근 제한 기능이 존재하면 안 된다니까?"
// 교시: "즉, 내가 명시하지 않은 모든 기능, 분기와 예외 처리는 항상 제거해야 한다."
function deviceDetails(id) {
  const item=deviceRecord(id);if(!item)return;
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  openDrawer(controllerName(id),deviceDetailsBody(id));
  drawerUpdate=()=>{text($("#detail-title"),controllerName(id));patchMarkup($("#detail-body"),deviceDetailsBody(id));};
}
function deviceDetailsBody(id) {
  // 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
  const item=deviceRecord(id);
  const sample=item.telemetry;
  return `<div class="detail-summary"><span class="detail-symbol">${icon("monitor")}</span><div><h3>${escape(controllerName(id))}</h3>${status(online(id)?"green":"red")}</div></div>${presentation.properties([["System name",item.info.name],["Operating system",platformName(item.info.platform)],["Architecture",item.info.arch],["Processor",sample?`${sample.cpuCount} cores`:undefined],["Memory",sample?bytes(sample.totalMemoryBytes):undefined],["Registered resources",Object.keys(item.snapshot?.resources || {}).length],["Last seen",item.lastSeen?time(item.lastSeen):undefined]])}<section class="detail-section"><h3>Storage</h3>${presentation.volumes(sample?.disks,item.snapshot?.mounts).map(disk=>`<div class="detail-volume"><strong>${escape(presentation.volumeName(disk))}</strong>${capacity(disk.totalBytes,disk.availableBytes)}</div>`).join("") || status("amber")}</section><div class="drawer-actions">${desktopEnabled(id)?button("desktop-connect","Open remote screen","primary",`data-id="${id}" ${controlAttributes(id)}`):""}${subsystem("modec")?button("modec-device","Channels","",`data-id="${id}"`):""}${button("view-controller","View resources","",`data-id="${id}"`)}${button("controller-topology","Connections","",`data-id="${id}"`)}${record(id)?button("rename-controller","Rename","",`data-id="${id}"`):""}${button("stop-controller","Disconnect device","",`data-id="${id}" ${controlAttributes(id)}`)}</div>`;
}
function desktopView() {
  if(!desktopTarget) {
    // 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
    const items=devices().filter(item=>desktopEnabled(item.info.id)&&(!desktopRoute||item.info.id===desktopRoute)),ready=items.filter(item=>online(item.info.id)),sessions=items.reduce((sum,item)=>sum+(item.telemetry?.desktopSessions || 0),0);
    return heading("Remote desktop","")+localControllerNotice()+
      `<div class="desktop-summary"><span>${status("green",`${ready.length} connected`)}</span><span>${icon("monitor")}${sessions} active sessions</span><span>${icon("shield-check")}Devices linked to my account</span></div><div class="desktop-grid">${items.map(item=>`<article class="panel remote-card"><div class="remote-card-head"><div><h2>${escape(controllerName(item.info.id))}</h2><p>${platformName(item.info.platform)}, ${escape(item.info.arch)}</p></div>${status(online(item.info.id)?"green":"red","")}</div><div class="remote-card-screen"><span class="remote-display">${icon("monitor")}<span>${platformName(item.info.platform)}</span></span><div class="remote-capabilities"><span>${icon("keyboard")}Keyboard</span><span>${icon("mouse")}Mouse</span><span>${icon("headphones")}Audio</span></div></div><div class="remote-card-foot"><p>${item.telemetry?.desktopSessions?`${item.telemetry.desktopSessions} sessions in use`:"Connects right after screen settings"}</p><div class="actions">${button("desktop-connect",`${icon("play")}Open screen`,"primary",`data-id="${item.info.id}" ${controlAttributes(item.info.id)}`)}${button("device-details","Details","",`data-id="${item.info.id}"`)}${shareAction(routeURL("desktop",item.info.id,null,""),controllerName(item.info.id))}</div></div></article>`).join("")}</div>`+
      (items.length?"":empty("No connected devices","Connect a device to open its screen here."));
  }
  return heading(escape(controllerName(desktopTarget)),"Click the screen to control it. Drop files or folders to upload them to the desktop.",button("desktop-settings",`${icon("settings-2")}Screen settings`)+button("desktop-disconnect",`${icon("square")}Disconnect`))+
    `<section class="desktop-workspace"><div class="desktop-toolbar"><div id="desktop-state">${status("amber","")}</div><div class="actions">${button("desktop-audio",icon("volume-2"),"small",'aria-label="Mute audio" aria-pressed="true"')}${button("desktop-input",icon("mouse"),"small",'aria-label="Turn off keyboard and mouse control" aria-pressed="true"')}${button("desktop-pointer-lock",`${icon("mouse")}Lock mouse`,"small",'aria-pressed="false" disabled title="Controls without limiting the cursor range, as in games. Press Esc to release."')}${button("desktop-fullscreen",icon("maximize"),"small",'aria-label="Full screen"')}</div></div><div class="desktop-screen"><canvas id="desktop-canvas" aria-label="Remote device screen"></canvas><div id="desktop-connecting" class="desktop-overlay">${icon("monitor")}<span>${escape(controllerName(desktopTarget))}</span></div></div><div class="desktop-status"><span id="desktop-quality"></span><span id="desktop-performance"></span><span>Esc, Release mouse lock and full screen</span></div></section>`;
}
// 교시: "영어 사용을 원칙으로 한다."
const monitorName = monitor => monitor.name.replace(/^디스플레이 (\d+)$/, "Display $1");
function desktopMonitorOptions(monitors,selected) {
  return [...monitors].sort((a,b)=>a.y-b.y || a.x-b.x).map(monitor=>`<label class="monitor-option"><input type="radio" name="monitor" value="${escape(monitor.id)}" ${selected===monitor.id?"checked":""}>${icon("monitor")}<span><strong>${escape(monitorName(monitor))}${monitor.primary?' <em>Primary</em>':""}</strong><small>${monitor.captureWidth ?? monitor.width} × ${monitor.captureHeight ?? monitor.height}</small></span></label>`).join("");
}
const encoderName = encoder => {
  const name=typeof encoder==="string"?encoder:encoder?.name || "";
  return /^(nv|nvd3d11)/.test(name)?"NVIDIA GPU":/qsv/.test(name)?"Intel GPU":/amf/.test(name)?"AMD GPU":/vtenc_/.test(name)?"Apple GPU":/^va/.test(name)?"GPU acceleration":name==="auto"?"Auto, GPU first":"CPU encoding";
};
// 교시: "명시적으로 특정 서브시스템만 활성화하는 방식"
const desktopEnabled = id => subsystem("desktop") && desktopCapabilities.get(id)?.enabled!==false;
function desktopCapability(id,refresh=false) {
  if(!nativeController())return Promise.resolve();
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  const revision=snapshot(id)?.revision;
  if(!refresh && desktopCapabilities.has(id) && desktopCapabilityRevisions.get(id)===revision)return Promise.resolve(desktopCapabilities.get(id));
  if(desktopCapabilityQueries.has(id))return desktopCapabilityQueries.get(id);
  const prefix=id===localId?"":`/v1/peers/${encodeURIComponent(id)}`;
  const info=id===localId?localInfo:bridgeRead(`${prefix}/v1/info`).catch(error=>{
    if(error.status===404 || error.status===500)return undefined;
    throw error;
  });
  const query=Promise.all([info,bridgeRead(`${prefix}/v1/desktop/monitors`).catch(error=>{
    if(error.status===404 || id!==localId && error.status===500)return {};
    throw error;
  })]).then(([info,{monitors,bitrateSelection,fpsSelection}])=>{
    const monitorRoutes=Array.isArray(monitors);
    const codec=info?.capabilities?.includes("desktop-h264") || monitorRoutes?"h264":"jpeg";
    const value={enabled:true,encoders:[{codec,name:"auto"}],monitorRoutes,bitrateSelection,fpsSelection,monitors:(monitors || []).map(monitor=>({...monitor,id:String(monitor.id)}))};
    if(desktopCapabilityQueries.get(id)===query){
      const visible=subsystem("desktop");
      desktopCapabilities.set(id,value);desktopCapabilityRevisions.set(id,revision);
      if(id===localId && visible!==subsystem("desktop"))render();
    }
    return value;
  }).finally(()=>{if(desktopCapabilityQueries.get(id)===query)desktopCapabilityQueries.delete(id);});
  desktopCapabilityQueries.set(id,query);return query;
}
function desktopSettings(id) {
  requireLocalController();
  if(!desktopEnabled(id))return;
  let capabilities=desktopCapabilities.get(id);
  const previous=id===desktopTarget && desktopOptions || {width:1920,height:1080,fps:60,bitrateKbps:12000,codec:"h264",encoder:"auto",audio:true,audioSource:"",input:true};
  const codecs=[...new Set((capabilities?.encoders || []).map(encoder=>encoder.codec))],monitors=capabilities?.monitors || [];
  const selectMonitor=(items,current)=>current==="all"||items.some(item=>item.id===current)?current:(items.find(item=>item.primary) || items[0])?.id ?? "all";
  const selected=selectMonitor(monitors,previous.monitor);
  const combined=deviceRecord(id)?.info.platform==="linux";
  // 교시: "권한 제어나 접근 제한 기능이 존재하면 안 된다."
  const available=!!capabilities && codecs.length>0;
  openDrawer("Screen connection",`<div class="detail-summary"><span class="detail-symbol">${icon("monitor")}</span><div><h3>${escape(controllerName(id))}</h3>${status(online(id)?"green":"red","")}</div></div><form id="desktop-settings-form"><section class="desktop-settings-section"><h3>Monitor to show</h3><div class="monitor-picker"><label class="monitor-option"><input type="radio" name="monitor" value="all" ${selected==="all"?"checked":""}>${icon("monitor")}<span><strong>${combined?"All monitors":"Default capture"}</strong></span></label>${desktopMonitorOptions(monitors,selected)}</div></section><section class="desktop-settings-section"><h3>Video quality</h3><div class="form-grid"><label>Resolution<select name="resolution">${[[1280,720],[1920,1080],[2560,1440],[3840,2160]].map(([w,h])=>`<option value="${w}x${h}" ${previous.width===w?"selected":""}>${w} × ${h}</option>`).join("")}</select></label><label>Frame rate<select name="fps">${[30,60,120].map(fps=>`<option value="${fps}" ${previous.fps===fps?"selected":""}>${fps} FPS</option>`).join("")}</select></label><label>Codec<select name="codec" id="desktop-codec">${codecs.map(codec=>`<option value="${codec}" ${previous.codec===codec?"selected":""}>${codec.toUpperCase()}</option>`).join("")}</select></label><label>Transfer quality<select name="bitrateKbps">${[[4000,"Saver, 4 Mbps"],[12000,"Balanced, 12 Mbps"],[25000,"Sharp, 25 Mbps"],[50000,"Best, 50 Mbps"]].map(([value,label])=>`<option value="${value}" ${previous.bitrateKbps===value?"selected":""}>${label}</option>`).join("")}</select></label><label class="span-two">Encoding<select name="encoder" id="desktop-encoder"></select></label></div></section><section class="desktop-settings-section"><h3>Sound and control</h3><label>Audio source<select name="audioSource"><option value="">System default</option>${(capabilities?.audioSources || []).map(source=>`<option value="${escape(source)}" ${previous.audioSource===source?"selected":""}>${escape(({"system-audio":"System sound, Independent of speaker volume","system-loopback":"Speaker output","system-default":"System default"})[source] || source)}</option>`).join("")}</select></label><label class="setting-switch"><span>${icon("volume-2")}Play audio</span><input type="checkbox" name="audio" ${previous.audio?"checked":""}></label><label class="setting-switch"><span>${icon("mouse")}Keyboard and mouse control</span><input type="checkbox" name="input" ${previous.input?"checked":""}></label></section><div class="drawer-form-actions"><button type="submit" class="button primary wide" ${available?"":"disabled"}>${icon("play")}${id===desktopTarget?"Apply settings":"Screen connection"}</button></div></form>`);
  const sequence=fileInspector,form=$("#desktop-settings-form");
  let submitting=false,reading=false,failure="";
  const endpointId=backendContext().id;
  const syncMonitor=()=>{
    const monitor=form.querySelector('[name="monitor"]:checked')?.value;
    form.elements.resolution.disabled=monitor==="all";
    const monitors=capabilities?.monitors || [];
    const rates=monitors.map(item=>item.maxFps);
    const limit=monitor==="all" && rates.length && rates.every(Number.isFinite)
      ?Math.min(...rates):monitors.find(item=>item.id===monitor)?.maxFps;
    const select=form.elements.fps;
    select.disabled=!(capabilities?.fpsSelection===true&&desktopCapabilities.get(endpointId)?.fpsSelection===true);
    if(select.disabled){
      select.value="60";
      for(const option of select.options){
        option.disabled=false;
        option.textContent=`${option.value} FPS`;
      }
      form.querySelector('[type="submit"]').disabled=submitting || !capabilities;
      return;
    }
    const requested=Number(select.value || previous.fps);
    for(const option of select.options){
      option.disabled=Number.isFinite(limit) && Number(option.value)>limit;
      option.textContent=option.disabled?`${option.value} FPS (${limit} Hz display)`:`${option.value} FPS`;
    }
    if(!select.value || select.selectedOptions[0]?.disabled){
      select.value=[...select.options].reverse().find(option=>!option.disabled && Number(option.value)<=requested)?.value ?? "";
    }
    form.querySelector('[type="submit"]').disabled=submitting || !capabilities || !select.value;
  };
  form.querySelector(".monitor-picker").onchange=syncMonitor;
  syncMonitor();
  const encoders=()=>{
    $("#desktop-encoder").innerHTML='<option value="auto">Auto, GPU first</option>'+(capabilities?.encoders || []).filter(encoder=>encoder.codec===$("#desktop-codec").value).map(encoder=>`<option value="${escape(encoder.name)}" ${previous.encoder===encoder.name?"selected":""}>${encoderName(encoder)}</option>`).join("");
  };
  $("#desktop-codec").onchange=encoders;encoders();
  $("#desktop-settings-form").onsubmit=async event=>{
    event.preventDefault();if(submitting)return;submitting=true;const submit=event.currentTarget.querySelector('[type="submit"]'),data=new FormData(event.currentTarget);submit.disabled=true;
    const [width,height]=form.elements.resolution.value.split("x").map(Number);
    desktopOptions={monitor:data.get("monitor"),width,height,fps:Number(data.get("fps") ?? "60"),bitrateKbps:Number(data.get("bitrateKbps")),codec:data.get("codec"),encoder:data.get("encoder"),audio:data.has("audio"),audioSource:data.get("audioSource"),input:data.has("input")};
    try {await startDesktop(id,desktopOptions);}catch(error){submitting=false;notice(error.message,true);submit.disabled=false;}
  };
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  // The open panel consumes its controller's actual options and owns their
  // automatic renewal. A failed read retains its diagnostic until recovery.
  const read=(refresh=false)=>{
    if(reading)return;reading=true;
    const endpoint=endpointId&&endpointId!==id?desktopCapability(endpointId,refresh).catch(()=>undefined):undefined;
    return Promise.all([desktopCapability(id,refresh),endpoint]).then(([value])=>{
      if(sequence!==fileInspector || $("#detail-panel").hidden)return;
      if(value.enabled===false){closeDrawer();return;}
      failure="";form.querySelector('[data-desktop-error]')?.remove();
      if(value===capabilities){syncMonitor();return;}
      capabilities=value;
      const monitor=selectMonitor(value.monitors,form.querySelector('[name="monitor"]:checked')?.value ?? previous.monitor),codec=form.elements.codec.value,encoder=form.elements.encoder.value,audio=form.elements.audioSource.value;
      const picker=form.querySelector('.monitor-picker');
      for(const child of [...picker.children].slice(1))child.remove();
      picker.insertAdjacentHTML('beforeend',desktopMonitorOptions(value.monitors,monitor));
      form.querySelector('[name="monitor"][value="all"]').checked=monitor==="all";
      syncMonitor();
      const supported=[...new Set((value.encoders || []).map(item=>item.codec))];
      form.elements.codec.innerHTML=supported.map(item=>`<option value="${item}" ${item===codec?'selected':''}>${item.toUpperCase()}</option>`).join('');
      encoders();if([...form.elements.encoder.options].some(item=>item.value===encoder))form.elements.encoder.value=encoder;
      form.elements.audioSource.innerHTML='<option value="">System default</option>'+(value.audioSources || []).map(source=>`<option value="${escape(source)}" ${source===audio?'selected':''}>${escape(({"system-audio":"System sound, Independent of speaker volume","system-loopback":"Speaker output","system-default":"System default"})[source] || source)}</option>`).join('');

      form.querySelector('[type="submit"]').disabled=submitting || !supported.length || !form.elements.fps.value;
    }).catch(error=>{
      if(sequence!==fileInspector || $("#detail-panel").hidden)return;
      if(failure!==error.message)notice(error.message,true);
      failure=error.message;
      let message=form.querySelector('[data-desktop-error]');
      if(!message){message=document.createElement('p');message.dataset.desktopError="";message.className="support-note";form.prepend(message);}
      message.innerHTML=status("red","")+escape(error.message);
    }).finally(()=>reading=false);
  };
  drawerUpdate=read;read(true);
}

async function startDesktop(id,options) {
  requireLocalController();
  // 교시: "원격 데스크톱은 끊기는 일이 없어야 한다."
  // Keep the current canvas until the new capture supplies its first picture.
  if(desktopTarget===id&&desktopSession&&!desktopSession.closed&&view==="desktop"){
    closeDrawer();await desktopSession.configure(options);return;
  }
  const closing=stopDesktop();desktopTarget=id;closeDrawer();
  const navigation=navigate("desktop",""),sequence=routeRequest;
  // Paint the selected screen immediately; a replacement session starts
  // only after the previous browser media resources have been released.
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const [,,{DesktopSession}]=await Promise.all([closing,navigation,import("/assets/desktop.js"),desktopCapability(localId).catch(()=>undefined)]);
  if(sequence!==routeRequest || view!=="desktop" || desktopTarget!==id)return;
  // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
  // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
  // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
  const endpoint=backendContext();
  const bridge=(key,{monitor,width,height,fps,bitrateKbps})=>{
    const root=`${endpoint.base.replace(/^http/,"ws")}/v1/desktop`;
    const local=desktopCapabilities.get(endpoint.id), remote=desktopCapabilities.get(key);
    const query=new URLSearchParams();
    if(local?.fpsSelection===true&&remote?.fpsSelection===true){
      query.set("fps",fps);
    }
    if(local?.bitrateSelection&&remote?.bitrateSelection){
      query.set("bitrateKbps",bitrateKbps);
    }
    if(monitor==="all")return `${root}/${encodeURIComponent(key)}${query.size?`?${query}`:""}`;
    const target=key===endpoint.id?root:`${root}/${encodeURIComponent(key)}`;
    query.set("resolution",`${width}x${height}`);
    return `${target}/monitors/${encodeURIComponent(monitor)}?${query}`;
  };
  const session=new DesktopSession({bridge,request:controllerSessionRequest(),token:()=>tokens?.access_token || "",notify:notice,platform:deviceRecord(id)?.info.platform,sharedClipboard:!!controller&&!relayMachine&&localId===id,onState:state=>{
    if(session!==desktopSession)return;
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
    if(state.state==="statistics")receivedNative(endpoint);
    // The controller of today carries the clipboard of each machine inside
    // its own desktop session and answers no file session of the original
    // (POST /v1/files/sessions), so the clipboard of this machine stays with
    // this machine instead of failing with 404.
    if(state.state==="clipboard-local" || state.state==="clipboard-write")return null;
    if(state.state==="clipboard-local")return controller&&localId&&localId!==id?fileCommand("clipboard-poll",{version:state.version},undefined,{id:"clipboard",controller:localId}):null;
    if(state.state==="clipboard-send")return sendDesktopFiles(id,state.offer);
    if(state.state==="clipboard-write")return controller&&localId&&localId!==id?fileCommand("clipboard-text",{text:state.text,version:state.version},undefined,{id:"clipboard",controller:localId}):null;
    if(state.state==="clipboard-files")return receiveDesktopFiles(id,state.offer);
    if(state.state==="clipboard-reference"){remoteClipboard={controller:id,...state.offer};return;}
    if(state.state==="clipboard-expiry"){if(remoteClipboard?.controller===id&&remoteClipboard.id===state.offer.id)remoteClipboard.expires=state.offer.expires;return;}
    if(state.state==="clipboard-text"){if(remoteClipboard?.controller===id)remoteClipboard=undefined;return;}
    desktopStats={...desktopStats,...state};
    if(state.state==="pointer-lock"){const control=$('[data-action="desktop-pointer-lock"]');if(control){control.setAttribute("aria-pressed",String(state.locked));control.innerHTML=`${icon("mouse")}${state.locked?"Release mouse lock":"Lock mouse"}`;}return;}
    if(state.state==="statistics") {
      const performance=$("#desktop-performance");
      if(performance){
        performance.dataset.sample=JSON.stringify(state);
        performance.textContent=`${state.fps} FPS, ${state.mbps} Mbps${state.latency===undefined?"":`, Round trip ${state.latency} ms`}`;
        performance.title=`Received ${state.receivedFps.toFixed(1)} FPS, decoded ${state.decodedFps.toFixed(1)} FPS${state.processingMs===undefined?"":`, decode p95 ${state.processingMs.toFixed(1)} ms`}${state.drawMs===undefined?"":`, draw p95 ${state.drawMs.toFixed(1)} ms`}`;
      }
      return;
    }
    if(state.state==="upload")return droppedFiles(state.entries || [],state.files).then(({files,folders})=>uploadDesktop(files,folders,id,state.clipboard));
    if($("#desktop-state"))$("#desktop-state").innerHTML=status(state.state==="connected"?"green":["ended","unavailable"].includes(state.state)?"red":"amber","");
    if($("#desktop-connecting")) {
      const overlay=$("#desktop-connecting");overlay.hidden=state.state==="connected"||!!state.displayed;
    }
    const lock=$('[data-action="desktop-pointer-lock"]');if(lock)lock.disabled=state.state!=="connected"||!session.options.input||!state.capabilities?.relativePointer;
    // 교시: "원격 데스크톱 기능을 추가하라, KVM, 오디오 지원"
    for(const [name,option,label] of [["desktop-audio","audio","Audio"],["desktop-input","input","Keyboard and mouse control"]]) {
      const control=document.querySelector(`[data-action="${name}"]`);if(control){const enabled=session.options[option];control.disabled=state.state!=="connected";control.setAttribute("aria-pressed",String(enabled));control.setAttribute("aria-label",`${label} ${enabled?"off":"on"}`);}
    }
    if(state.state==="connected" && $("#desktop-quality"))$("#desktop-quality").textContent=`${state.options.width} × ${state.options.height}, ${state.options.codec.toUpperCase()}, ${encoderName(state.encoder)}`;
  }});
  desktopSession=session;
  for(const [name,enabled] of [["desktop-audio",options.audio],["desktop-input",options.input]]) {
    const control=document.querySelector(`[data-action="${name}"]`);control.setAttribute("aria-pressed",String(enabled));control.setAttribute("aria-label",`${name==="desktop-audio"?"Audio":"Keyboard and mouse control"} ${enabled?"off":"on"}`);control.disabled=true;
  }
  await session.connect(id,options,$("#desktop-canvas"));
}
async function uploadDesktop(files,folders=[],target=desktopTarget,clipboard=false) {
  if(target!==desktopTarget||!desktopSession||desktopSession.closed||!desktopSession.ready)throw Error("The screen connection changed. Drop the files on the destination screen again.");
  if(!clipboard)desktopSession.releasePointer();
  if(clipboard){
    const session=desktopSession;
    if(!session.ready.capabilities?.clipboardFiles)throw Error("Update the controller on the device to paste files.");
    const names=[...new Set([...folders,...files.map(file=>file.webkitRelativePath || file.relativePath || file.name)].map(path=>path.split('/')[0]))];
    if(!names.length||names.length>256)throw Error("Paste up to 256 items at a time.");
    const prepared=await request("/v1/files","POST",{operation:"clipboard-stage"},true,target),location={...prepared.location,controller:target};let committing=false;
    try{
      await uploadFiles(files,location,prepared.directory,folders,false);
      if(session!==desktopSession||session.closed||!session.options.input||target!==desktopTarget)throw Error("The screen connection changed. Paste the files again.");
      committing=true;const copied=await fileCommand("clipboard",{paths:names.map(name=>`${prepared.directory}/${name}`)},undefined,location);
      if(copied.version===null)throw Error("The newly copied content stays on the clipboard. Copy the files again to send them.");
      notice("File transfer complete.");
      return copied;
    }finally{if(!committing)await fileCommand("delete",{path:prepared.directory},undefined,location).catch(()=>{});}
    return;
  }
  // 교시: "파일 또한 드래그 앤 드롭으로 업로드할 수 있어야 하며"
  // The controller names the folder of the desktop of the user of its screen
  // in the text message folder of the screen connection.
  if(!desktopSession.folder)throw Error("Update the controller on the device to drop files on its screen.");
  await uploadFiles(files,{id:"desktop",name:"Desktop",controller:target,mountPoint:desktopSession.folder},"",folders);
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
  if(!controller||!localId||localId===target)throw Error("Check this device's connection.");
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
  if(fileTransfer)throw Error("Finish or cancel the current file transfer.");
  if(offer.expires<=Date.now()/1000)throw Error("Select the files to copy on the remote device again.");
  const job={cancelled:false},source={controller:offer.controller,id:"clipboard-out"};
  fileTransfer=job;busy=true;activity("Clipboard file transfer");let prepared;
  const check=()=>{if(job.cancelled||!valid())throw Error("File transfer cancelled.");};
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
            if(!part.data?.length||part.offset!==offset||offset+part.data.length>input.size)throw Error("The transferred file size is invalid.");
            check();await fileCommand("write",{transfer:output.transfer,offset},part.data,destination);offset+=part.data.length;totalBytes+=part.data.length;
            activity(`${completed}/${files.length} files, ${bytes(totalBytes)} sent`);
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
  if(config.accounts)return heading("User settings","")+accounts.view(controller&&!relayMachine,tokens);
  return heading("User settings", "Change your account details and display preferences.") + `<section class="panel"><div class="panel-head"><h2>My account</h2><span class="badge blue">Signed in</span></div><div class="panel-body"><div class="profile-form"><div class="info-row"><span>Username</span><span>${escape(user.username)}</span></div><div class="info-row"><span>Email</span><span>${escape(user.email || "—")}</span></div><div class="info-row"><span>Name</span><span>${escape(user.name || "—")}</span></div><p class="support-note">Change your name, email and password.</p><a class="button" href="${escape(config.issuer + "/account")}" target="_blank" rel="noopener noreferrer">Open account settings ↗</a>
    <form id="profile-form"><label>Display name<input name="displayName" maxlength="128" value="${escape(profile.displayName)}" placeholder="${escape(user.name || user.username)}"></label><label>Default resource grouping<select name="groupBy"><option value="category" ${!profile.groupBy || profile.groupBy === "category" ? "selected" : ""}>Category</option><option value="group" ${profile.groupBy === "group" ? "selected" : ""}>Group</option><option value="machine" ${profile.groupBy === "machine" ? "selected" : ""}>Device</option></select></label><div class="actions"><button class="button primary" type="submit">Save settings</button></div></form></div></div></section>`;
}

function render(initialLocal=false) {
  const previous=rendering;rendering={};
  // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
  try {renderPage(initialLocal===true);if(drawerUpdate&&!$("#detail-panel").hidden)drawerUpdate();}finally{rendering=previous;}
}
function patchMarkup(target,html) {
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
        // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
        if(current.hasAttribute("data-dashboard-graph") && next.hasAttribute("data-dashboard-graph") || current.id==="topology" && next.id==="topology"){current=following;continue;}
        // 교시: "내가 마우스로 움직일 때마다 모든 것이 즉각 보여야 한다."
        const layout=current.hasAttribute("data-dashboard-layout") || current.hasAttribute("data-widget");
        for(const attribute of [...current.attributes])if(!next.hasAttribute(attribute.name) && !(layout && ["style","data-width","data-height"].includes(attribute.name)))current.removeAttribute(attribute.name);
        for(const attribute of next.attributes)if(current.getAttribute(attribute.name)!==attribute.value)current.setAttribute(attribute.name,attribute.value);
        // Virtual tables own visible rows. Capability and heading updates
        // retain those nodes, including pointer and keyboard targets.
        if(!["file-rows","file-catalog","inventory-rows"].includes(current.id))patch(current,next);
      }
      current=following;
    }
    while(current){const following=current.nextSibling;current.remove();current=following;}
  };
  patch(target,template.content);
}
function renderPage(initialLocal) {
  // 교시: "리소스, 토폴로지 등 UI 전체에서 연결이 끊겼거나 접근 불가능한 장치를 보이지 않게 한다"
  if(!initialLocal && selected && !online(selected)){selected="";writeRoute(routeURL(view,""),true);}
  // 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며, 사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  // Discovery retains the requested directory until the connected controller
  // supplies the current resource state.
  // 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
  if(fileLocation && controller && !fileOnline(fileLocation)){fileLocation=undefined;fileDirectory={path:fileRoute?.path || "",entries:[]};fileLoading=!!fileRoute;closeDrawer();}
  // 교시: "홀펀칭 강제라는 말은 로컬에 컨트롤러 없으면 사용불가인 것이다."
  // A local installation prerequisite keeps the resource details visible.
  if(!fileSelection && !$("#detail-panel").hidden && [...$("#detail-body").querySelectorAll('[data-control-target],[data-action="stop-controller"]')].some(element=>{const target=element.dataset.controlTarget ?? element.dataset.id;return !!target&&!online(target);}))closeDrawer();
  if(!enabledView(view)){view="controllers";selected="";writeRoute(routeURL(view,""),true);}
  if(dashboards.dragging || fileDrag || main.querySelector('.drop-target') || topologyGraphs.some(graph=>graph.drag))return;
  if(!initialLocal && user && loadingDashboards && !dashboards.loaded && ["overview","dashboards"].includes(view))return;
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  if(user && needsFilesystem() && !filesystem)return;
  document.body.hidden=false;
  const directoryHTML=user && view==="files" && fileLocation?filesView():undefined;
  const catalogHTML=user && view==="files" && !fileLocation && !fileRoute && !fileRouteError?filesView():undefined;
  const directoryLocation=fileLocation?JSON.stringify([fileLocation.controller,fileLocation.id,fileDirectory.path]):"";
  // Background account and capability replies need not replace unchanged
  // directory rows underneath a pointer or an active keyboard selection.
  const keepDirectory=directoryHTML!==undefined && directoryLocation===fileMarkupLocation && fileTable.element?.isConnected && fileTable.items.length===fileRows.length && fileRows.every((entry,index)=>entry===fileTable.items[index]);
  // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
  // 교시: "내가 마우스로 움직일 때마다 모든 것이 즉각 보여야 한다."
  const keepCatalog=catalogHTML!==undefined && fileCatalog.element?.isConnected && fileCatalog.items.length===fileCatalogItems.length && fileCatalogItems.every((location,index)=>fileCatalog.key(location)===fileCatalog.key(fileCatalog.items[index]));
  const catalogFocus=fileCatalog?.capture();if(!keepCatalog)fileCatalog?.detach();
  const fileFocus=fileTable?.capture();if(!keepDirectory)fileTable?.detach();
  // 교시: "내가 마우스로 움직일 때마다 모든 것이 즉각 보여야 한다."
  const keepInventory=user && view==="resources" && inventoryTable?.element?.isConnected;
  const inventoryFocus=inventoryTable?.capture();if(!keepInventory)inventoryTable?.detach();
  const focus=document.activeElement,graphFocus=view==="topology"&&focus.closest?.('#topology')?focus.dataset.node || true:null;
  const graphSearch=view==="topology"&&focus.matches?.('[data-graph-search]')?{start:focus.selectionStart,end:focus.selectionEnd}:null;
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  const fields=(config.accounts&&view==="profile"||main.contains(focus)&&focus.matches('input,select,textarea'))?[...main.querySelectorAll('input,select,textarea')].filter(field=>field.type!=="file"&&(field.id||field.name&&field.form?.id)).map(field=>({
    selector:field.id?`#${CSS.escape(field.id)}`:`#${CSS.escape(field.form.id)} [name="${CSS.escape(field.name)}"]`,
    value:field.value,checked:field.checked,focused:field===focus,start:field.selectionStart,end:field.selectionEnd,direction:field.selectionDirection,
  })):[];
  const dashboardPage=view==="overview"?dashboards.state.default:view==="dashboards"?dashboardId:"";
  text($("#resource-count"),resourceCount());
  text($("#breadcrumb"),views[view]+(selected?` / ${controllerName(selected)}`:dashboardId?` / ${dashboards.page(dashboardId)?.name || ""}`:""));
  // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
  document.querySelectorAll("[data-view]").forEach(button => {button.hidden=!enabledView(button.dataset.view) || !!viewSubsystems[button.dataset.view]&&!controller;button.classList.toggle("active", button.dataset.view === view && !(view==="dashboards" && dashboardId));});
  dashboards.sidebar(view==="dashboards"?dashboardId:"");
  const invitationLogin=config?.accounts && accounts.invitation && !accounts.signedIn(tokens);
  $("#login").classList.toggle("hidden",config?.accounts?!invitationLogin:!!user);
  $("#login").disabled=!config;
  $("#logout").classList.toggle("hidden",config?.accounts?!tokens:!user);
  const name=user ? profile.displayName || accountName() : "";
  const sessionStatus=config?.accounts && name && (credentialError
    ? accessExpiresAt(tokens,claims)>Date.now()?"Session renewal pending":"Session expired"
    : tokens?"":user.issuer && user.issuer!=="local"?"Controller account":"Signed out");
  text($("#user-name"),sessionStatus?`${name} · ${sessionStatus}`:name);
  if(invitationLogin) {
    if(main.className)main.className="";
    main.innerHTML=accounts.invitationView();graph();return;
  }
  // 교시: "컨트롤러 설치 안내 페이지는 소개 페이지이자, 홍보 페이지이기도 하다. 소개 정보를 포함하라."
  if(view==="installation") {
    if(main.className)main.className="";
    renderInstallation();return;
  }
  if(startupFailed && (!user || !controller)) {
    if(main.className)main.className="";
    // 교시: "모든 리소스 상태는 신호등 트리아지로 표현한다."
    main.innerHTML=`<section class="panel login-panel">${icon("data-pond")}${status("amber")}${startupLogin&&!config?.accounts?button("login","Sign in","primary"):""}</section>`;
    graph();return;
  }
  if (!user) {
    if(main.className)main.className="";
    if(config?.accounts){renderInstallation();return;}
    main.innerHTML = `<section class="panel login-panel"><p class="eyebrow">CONNECTED DATA LAKE</p><h1>Connected Data Lake</h1><p>Manage compute, storage and network in one place.</p>${button("login","Sign in","primary")}</section>`;
    graph();
    return;
  }
  if (!controller && !records().length && !resources().length && desktop() && view === "overview") {if(main.className)main.className="";renderInstallation();return;}
  if(view==="desktop" && desktopSession && $("#desktop-canvas"))return;
  if(keepDirectory){
    if(directoryHTML!==fileMarkup){patchMarkup(main,directoryHTML);fileMarkup=directoryHTML;}
    fileTable.paint(true);return;
  }
  // 교시: "Dev 가 사용자설정 탭에 들어가면 계정 연동 정보를 확인할 수 있다." "두 관계는 다대다 관계이자 독립이다."
  const accountHTML=config.accounts&&view==="profile"?profileView():undefined;
  if(accountHTML!==undefined&&accountHTML===accountMarkup&&main.querySelector('.account-sections'))return;
  const className=dashboardPage&&dashboards.page(dashboardPage)?"overview-main":view==="topology"?"topology-main":view==="desktop"?"desktop-main":"";
  if(main.className!==className)main.className=className;
  modec?.capture(main);
  const markup=accountHTML ?? directoryHTML ?? catalogHTML ?? ({overview,dashboards:()=>dashboardId?overview():dashboards.library(),resources:resourceView,topology:topologyView,routing:()=>heading("Routing","",button("routing-add",`${icon("plus")}Add route`,"primary"))+routing.view(),files:filesView,profile:profileView,controllers:controllersView,installation:introduction,desktop:desktopView,channels:modecView,responses:modecView})[view]();
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const dashboardLayout=dashboardPage?main.querySelector(".dashboard-layout"):undefined,page=dashboardPage?dashboards.page(dashboardPage):undefined;
  const dashboardWidgets=dashboardLayout?[...dashboardLayout.querySelectorAll(":scope > [data-widget]")]:[];
  const keepDashboard=page && dashboardLayout?.dataset.dashboardLayout===dashboardPage && dashboardLayout.classList.contains("editing")===(dashboards.draft?.id===dashboardPage) && dashboardWidgets.length===page.widgets.length && dashboardWidgets.every((element,index)=>element.dataset.widget===page.widgets[index].id);
  // 교시: "라우팅 화면 정렬 상태 개판이네?"
  // Keep the scrolled action column in place as native routes refresh.
  const keepRouting=view==="routing" && main.querySelector(".routing-table");
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  if(keepCatalog || keepInventory || keepDashboard || keepRouting || view==="topology" && main.querySelector("#topology"))patchMarkup(main,markup);
  else main.innerHTML=markup;
  accountMarkup=accountHTML || "";
  fileMarkup=directoryHTML || "";fileMarkupLocation=directoryLocation;
  fileCatalog?.attach($("#file-catalog"),fileCatalogItems,4,catalogFocus);
  warmFileRoots();
  fileTable?.attach($("#file-rows"),fileRows,4,fileFocus);
  inventoryTable?.attach($("#inventory-rows"),inventoryRows,inventoryColumns,inventoryFocus);
  dashboards.attach(main,dashboardPage);
  modec?.attach(main);
  for(const saved of fields) {
    const field=main.querySelector(saved.selector);if(!field)continue;
    field.value=saved.value;if(saved.checked!==undefined)field.checked=saved.checked;
    if(saved.focused){field.focus({preventScroll:true});if(saved.start!=null)field.setSelectionRange(saved.start,saved.end,saved.direction);}
  }
  document.querySelectorAll("[data-percent]").forEach(element => element.style.width = `${Math.max(0,Math.min(100,Number(element.dataset.percent)))}%`);
  graph();
  if(graphFocus===true)$("#topology")?.focus({preventScroll:true});
  else if(graphFocus)topologyGraph?.nodes.get(graphFocus)?.focus({preventScroll:true});
  if(graphSearch){const input=$('[data-graph-search]');input?.focus({preventScroll:true});input?.setSelectionRange(graphSearch.start,graphSearch.end);}
  if(view==="files"&&!fileLocation&&!fileRoute&&!fileRouteError)loadFileLocations();
}

function dialog(title, text, fields, submit) {
  $("#dialog-body").innerHTML = `<h2>${title}</h2><p>${text}</p>${fields}`;
  const form=$("#dialog-form"),handler=async event => {
    event.preventDefault();
    const data = new FormData(event.target), button = event.target.querySelector('[type="submit"]');
    button.disabled = true;
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    try {const operation=submit(data);$("#dialog").close();await operation;if(!(view==="desktop" && desktopSession && !desktopSession.closed))render();} catch(error) {notice(error.message,true);} finally {if(form.onsubmit===handler){button.disabled=false;if(!fileTransfer&&!pendingActions.size)activity("");}}
  };
  form.onsubmit=handler;form.querySelector('[type="submit"]').disabled=false;
  $("#dialog").showModal();
}

// 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다니까?"
function resourceDetails(resource) {
  const target=mountController(),attached=target && mounted().find(mount=>mount.resource===resource.sourceId && !mount.path && mount.controller===target);
  const color=stateOf(resource,!resource.controller || online(resource.controller));
  const storage=["cephfs","wasm-direct-fs","block-device","persistent-volume"].includes(resource.kind);
  const updated=snapshot(resource.controller)?.capturedAt;
  const settings=vpnSettings(resource);
  const content=presentation.details(resource,{host:controllerName(resource.controller),color,updated:updated?time(updated):undefined,mount:attached,capacity:storage?storageCapacity(resource):"",vpnOptions:!!settings});
  // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
  // 교시: "즉, 로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
  const desktopHost=resource.kind==="node" && devices().find(item=>resource.machine===item.info.machine && resource.details?.platform===item.info.platform);
  // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
  const removable=target && !attached && resource.controller===target && resource.details?.filesystem==="wasm-direct-fs" && !!resource.details?.mountPoint;
  return content+settings+`<div class="drawer-actions">${storage?button(attached?"umount":removable?"unmount-volume":"mount",attached||removable?"Detach":"Mount","primary",`data-id="${escape(attached?.id || resource.id)}" ${controlAttributes(mountController())}`):""}${desktopHost && desktopEnabled(desktopHost.info.id)?button("desktop-connect","Open remote screen","primary",`data-id="${escape(desktopHost.info.id)}" ${controlAttributes(desktopHost.info.id)}`):""}</div>`;
}
// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
function showDetails(resource) {
  if(!resource)return;
  openDrawer(resource.name || "Resource details",resourceDetails(resource));
  const bindSettings=()=>{
    const form=$("#vpn-settings-form");
    if(form)form.oninput=()=>{form.dataset.edited="true";};
    if(form)for(const toggle of form.querySelectorAll("[data-vpn-via]"))toggle.onchange=()=>{
      toggle.closest("fieldset").querySelector("select").disabled=!toggle.checked;
    };
    if(form)form.onsubmit=async event=>{
      event.preventDefault();
      const data=new FormData(form),submit=form.querySelector('[type="submit"]');
      const routes=new Map([...form.querySelectorAll("[data-vpn-via]")].map(field=>[field.dataset.vpnVia,field]));
      const peers=[...form.querySelectorAll('[data-vpn-peer]')].filter(field=>field.dataset.vpnPeer).map(field=>{
        const controller=field.dataset.vpnPeer,peer=resource.details.vpn.peers.find(value=>value.controller===controller);
        const networks=[...form.querySelectorAll('[data-vpn-network-peer]')].filter(value=>value.dataset.vpnNetworkPeer===controller && value.checked).map(value=>value.value);
        const toggle=routes.get(controller),route=toggle?.closest("fieldset")?.querySelector("select");
        return {controller,address:peer.address,presharedKey:field.checked,viaAddress:toggle?toggle.checked?route.value:undefined:peer.viaAddress,...(Array.isArray(peer.networks)?{networks}:{})};
      });
      peers.push(...resource.details.vpn.peers.filter(peer=>!peer.controller && peer.viaAddress));
      const options={mtu:Number(data.get("mtu")),keepalive:Number(data.get("keepalive")),peers};
      submit.disabled=true;
      try {
        const applied=await request("/v1/vpn","POST",{operation:"configure",options},true,resource.controller);
        resource.details.vpn={...resource.details.vpn,...applied};
        if(form.isConnected)showDetails(resource);
        notice("VPN settings applied.");
      } catch(error) {notice(error.message,true);} finally {submit.disabled=false;}
    };
  };
  bindSettings();
  if(resourceById(resource.id))drawerUpdate=()=>{
    if($('#vpn-settings-form [type="submit"]')?.disabled || $("#vpn-settings-form")?.dataset.edited)return;
    const current=resourceById(resource.id);
    if(!current){closeDrawer();return;}
    resource=current;text($("#detail-title"),resource.name || "Resource details");
    patchMarkup($("#detail-body"),resourceDetails(resource));bindSettings();
  };
}

// 교시: "Wireguard 를 응용하되, 전 구간 암호화가 보장되어야 하며,
// 암호화 등 각종 옵션은 모두 사용자가 선택할 수 있어야 하고"
function vpnSettings(resource) {
  const vpn=resource.details?.vpn;
  if(!vpn || !resource.controller || !subsystem("vpn"))return "";
  const pairs=(vpn.peers || []).filter(peer=>peer.controller).map(peer=>{
    const candidates=vpn.peers.filter(hop=>hop.controller && hop.controller!==resource.controller && hop.controller!==peer.controller);
    const selected=peer.viaAddress || "";
    const options=candidates.map(hop=>`<option value="${escape(hop.address)}" ${hop.address===selected?"selected":""}>${escape(controllerName(hop.controller))}</option>`).join("");
    const saved=selected && !candidates.some(hop=>hop.address===selected)?`<option value="${escape(selected)}" selected>${escape(selected)}</option>`:"";
    return `<fieldset class="desktop-settings-section"><legend>${escape(controllerName(peer.controller))}</legend><label class="setting-switch"><span>경유 켜기</span><input type="checkbox" role="switch" data-vpn-via="${escape(peer.controller)}" ${selected?"checked":""} ${candidates.length || selected?"":"disabled"}></label><label>경유 기기<select required ${selected?"":"disabled"}><option value="">기기 선택</option>${options}${saved}</select></label></fieldset>`;
  }).join("");
  const networks=(vpn.peers || []).filter(peer=>Array.isArray(peer.networks)).map(peer=>{
    const prefixes=vpnNetworks(peer);
    return prefixes.length?`<section class="desktop-settings-section"><h3>${escape(controllerName(peer.controller))}, Network</h3>${prefixes.map(prefix=>`<label class="setting-switch"><span>${icon("network")}${escape(prefix)}</span><input type="checkbox" data-vpn-network-peer="${escape(peer.controller)}" value="${escape(prefix)}" ${peer.networks.includes(prefix)?"checked":""}></label>`).join("")}</section>`:"";
  }).join("");
  return `<form id="vpn-settings-form"><section class="desktop-settings-section"><div class="form-grid"><label>MTU, Bytes<input name="mtu" type="number" min="576" max="9000" step="1" required value="${escape(vpn.mtu)}"></label><label>Keepalive, Seconds<input name="keepalive" type="number" min="0" max="65535" step="1" required value="${escape(vpn.keepalive)}"><small>0 turns it off</small></label></div></section>${vpn.peers?.length?`<section class="desktop-settings-section"><h3>Extra preshared keys</h3>${vpn.peers.map(peer=>`<label class="setting-switch"><span>${icon("shield-check")}${escape(controllerName(peer.controller))}</span><input type="checkbox" data-vpn-peer="${escape(peer.controller)}" ${peer.presharedKey?"checked":""}></label>`).join("")}</section>`:""}${pairs}${networks}<div class="drawer-form-actions"><button class="button primary wide" type="submit">${icon("check")}Apply</button></div></form>`;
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
function connect({detection,status,opened,telemetry,workspace}={}) {
  if(connecting)return connecting;
  // 교시: "물론 Dev 도 누군가의 Ops 일 수 있다. 두 관계는 다대다 관계이자 독립이다."
  const account=user?.sub,identity=accountOwner(tokens);
  let origin,source;
  const current=()=>origin===backendBase && source===localId && account===user?.sub && identity===accountOwner(tokens);
  const registrationResult=result=>{
    if(!current())return;
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."
    if(result?.controllerId && result.controllerId!==source)throw new Error("The local controller identity changed. Reconnecting.");
    return result;
  };
  const enrollment=enrolling=(async()=>{
    await (detection || detect());
    origin=backendBase;source=localId;
    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
    // Discovery resumes independently of an unfinished workspace read.
    if(!controller){clearTimeout(startupTimer);startupTimer=setTimeout(initialize,controllerRetry ?? 5000);return;}
    if(user) {
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      const currentState=Promise.resolve(status).then(current=>current || fetchRequest(backendBase+"/v1/status","GET",undefined,3500));
      const state=await currentState;
      if(!current())return;
      let registration;
      if(!relayMachine && localInfo?.subsystems?.includes("relay") && relayAccount!==`${source}/${account}`) {
        registration=request("/v1/login","POST",{background:true},true,source).then(result=>{
          result=registrationResult(result);
          if(result)relayAccount=`${source}/${account}`;
          return result;
        });
      }
      if(state.cloudLinked || state.localActive) {
        // Authentication opens local queues independently of the full
        // resource report and any console registration retry.
        // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
        // 교시: "로컬 컨트롤러가 성공적으로 인식되면 즉시 사용 컨트롤러를 로컬의 것으로 한다."
        // Select the report after discovery, using the selected owner's ID.
        const read=()=>request("/v1/resources","GET",undefined,true,source);
        const report=workspace?workspace.then(current=>current.document.controllers[source]?.snapshot || read()):read();
        const [inventory]=await Promise.all([report,registration]);
        return {existing:true,cloudLinked:state.cloudLinked,inventory};
      }
      const result=registrationResult(await (registration || request("/v1/login","POST",{background:true},true,source)));
      if(result?.document)receiveLocal(result.document);
      return result;
    }
  })();
  connecting=(async()=>{
    let result=await enrollment;
    if(!current())return;
    if(result?.inventory) {
      const document=await result.inventory;
      if(!current())return;
      receiveLocal(document);
      if((!config.accounts || tokens) && !result.cloudLinked || subsystem("inventory") && !Object.keys(document.resources || {}).length) {
        // The active account can open its local queues before retrying a
        // console registration alongside that first directory request.
        if(opened && Object.keys(document.resources || {}).length)await opened;
        if(!current())return;
        result={registration:request("/v1/login","POST",{background:true},true,source)};
      }
    }
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
    if(telemetry)await telemetry;
    else refreshLocalTelemetry();
    if(!current())return;
    if(result?.registration) {
      render();activity("");
      result=registrationResult(await result.registration);
      if(!result)return;
      if(result.document)receiveLocal(result.document);
    }
    if(result?.completion==="/v1/login") {
      render();activity("");
      result=registrationResult(await request("/v1/login","GET",undefined,true,source));
      if(!result)return;
      if(result.document)receiveLocal(result.document);
    }
    if(result && !result.existing)await loadWorkspace();
    // 교시: "내가 마우스로 움직일 때마다 모든 것이 즉각 보여야 한다."
    // Read the saved controller settings while the workspace is already open.
    if(controller && subsystem("modec") && view==="responses" && !modec?.configs.has(localId)) {
      const source=localId;
      loadModec().then(workspace=>{
        if(current() && localId===source && !workspace.configs.has(source))return workspace.load(source);
      }).then(()=>{
        if(!current() || localId!==source || user?.sub!==account)return;
        if(view==="responses" && !location.pathname.split("/")[2])modec.scope=source;
        if(view==="responses" && modec.scope===source)render();
      }).catch(error=>notice(error.message,true));
    }
    render();activity("");
    if(view==="files" && fileRoute?.controller===localId && fileRouteError)await restoreRoute();
    if(subsystem("modec") && view==="channels" && !modec?.catalogs.has(localId)) {
      loadModec().then(async workspace=>{
        if(view!=="channels")return;
        const channel=workspace.channel,turn=workspace.turn;
        await workspace.jobs.get(workspace.key(channel,null));
        if(view==="channels" && turn===modec.turn && !modec.expanded)return modec.enter("channels");
      }).catch(error=>notice(error.message,true));
    }
  })().finally(()=>{connecting=undefined;if(enrolling===enrollment)enrolling=undefined;});
  return connecting;
}
// 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
function receiveLocal(value) {
  if(local && compareSnapshots(value,local)<0)return;
  for(const [key,entry] of pendingMounts) {
    if(entry.controller!==localId)continue;
    const reported=value.mounts?.[entry.mount.id];
    // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
    // A newer census includes ejection performed outside this page.
    if(compareSnapshots(value,entry)>0 || reported?.state===entry.mount.state && reported?.resource===entry.mount.resource)pendingMounts.delete(key);
    else {value.mounts ??={};value.mounts[entry.mount.id]=entry.mount;}
  }
  local=value;
}
function rememberMount(id,mount) {
  const current=snapshot(id);
  pendingMounts.set(`${id}:${mount.id}`,{controller:id,mount,capturedAt:current?.capturedAt || 0,revision:current?.revision || 0});
  if(record(id)) {record(id).snapshot.mounts ??={};record(id).snapshot.mounts[mount.id]=mount;}
  if(id===localId && local) {local.mounts ??={};local.mounts[mount.id]=mount;}
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  const location={controller:id,id:mount.resource};
  directoryCatalog?.invalidate(location);previewCatalog?.invalidate(location);
  fileLocations.delete(id);fileErrors.delete(id);
}

async function updateAfterOperation(id,value) {
  if(value?.resources && id===localId) receiveLocal(value);
  if(value?.resources && record(id)) record(id).snapshot=value;
  await loadWorkspace();render();
}
async function action(name,id) {
  // 교시: "아예 계정에 직접 초대받는 구현도 추가하라." The local controller mints the
  // direct invitation of its account; its go link leaves on the clipboard.
  if(name==="account-invite") {
    const link=await bridgeRead("/v1/account/invite");
    const go=link?.go ?? link?.url ?? "";
    await navigator.clipboard?.writeText(go).catch(()=>{});
    return notice(`Invitation link copied: ${go}`);
  }
  // 교시: "컨트롤러 없는 콘솔에 들어가봐라. 설치 명령어 복사하기 버튼이나 다른 운영체제 설치법 버튼 눌러봐라."
  if(name==="installation-platform" && ["windows","macos","linux"].includes(id)){installationPlatform=id;render();return;}
  if(name==="installation-copy"){
    // 교시: "curl | sh 대신 winget 설치 명령어를 노출하며, winget 다운로드 링크도 제거한다."
    await navigator.clipboard.writeText($(".installation-command code").textContent);
    notice("Installation command copied.");return;
  }
  // 교시: "Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를 얻는다."
  if(name==="account-copy") {
    await navigator.clipboard.writeText(accounts.shares.get(id).url);
    notice("Invitation copied.");return;
  }
  if(name==="resource-share")return shareResource(JSON.parse(id));
  if(name==="login") return login();
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  if(name==="notifications")return notificationPanel();
  if(!user) throw new Error("Sign in to use this.");
  if(name.startsWith("routing-"))return routing.action(name,id);
  if(name.startsWith("dashboard-"))return dashboards.action(name,id);
  if(name.startsWith("modec-"))return modec?.action(name,id);
  if(name==="resources") return navigate("resources","");
  if(name==="controller-install")return navigate("installation","");
  if(["files","topology","desktop"].includes(name))return navigate(name,"");
  if(name==="older-notifications")return notificationPanel(true);
  if(name==="device-details")return deviceDetails(id);
  if(name==="file-benchmark")return openFileBenchmark();
  if(name==="topology-expand"){topologyGraph?.expand(id);closeDrawer();return;}
  if(name==="topology-node"){const node=topologyGraph?.source.vertices.find(item=>item.id===id);if(node)openTopologyNode(node);return;}
  if(name==="graph-reset"){topologyGraph?.fit();return;}
  // 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다." "오직 로컬 컨트롤러 제어만 가능하다."
  if(name==="security-details")return openDrawer("Account",presentation.properties([["Account",accountName()],["Identity source",identitySource()],["Connected devices",devices().filter(item=>online(item.info.id)).length]]));
  if(name==="attention-details")return openDrawer("Attention",records().filter(item=>!online(item.info.id)).map(item=>`<button class="attention-item" data-action="device-details" data-id="${item.info.id}">${status("red")}<span>${escape(controllerName(item.info.id))}</span></button>`).join(""));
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
    control.setAttribute("aria-pressed",String(enabled));control.setAttribute("aria-label",`${name==="desktop-audio"?"Audio":"Keyboard and mouse control"} ${enabled?"off":"on"}`);return;
  }
  if(name==="toggle-topology") {topologyExpanded=!topologyExpanded;render();return;}
  if(name==="controllers") return navigate("controllers","");
  if(name==="view-controller") return navigate("resources",id);
  if(name==="controller-topology") return navigate("topology",id);
  if(name==="details") return showDetails(resourceById(id));
  if(name==="rename-controller") return dialog("Device name","Sets the name shown in this workspace.",`<label>Name<input name="label" maxlength="256" required value="${escape(controllerName(id))}"></label>`,async data=>{await request(`/api/controllers/${id}`,"PUT",Object.fromEntries(data));await loadWorkspace();});
  if(name==="stop-controller") return dialog("Disconnect device",`This ends the remote connection of ${escape(controllerName(id))}. Run the controller on that device to connect again.`,"",async()=>{await request("/v1/shutdown","POST",{},true,id);if(id===localId)controller=false;else if(record(id))record(id).stopped=true;closeDrawer();render();});
  if(name==="file-home")return navigate("files","");
  // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
  if(name==="file-open"){const item=JSON.parse(id);if(!online(item.controller))return;requireLocalController();fileLocation=catalogLocations(item.controller).find(location=>location.id===item.id);return openDirectory();}
  if(name==="file-folder")return openDirectory(id);
  if(name==="file-route-path"){writeRoute(routeURL("files","",{...fileRoute,path:id}));return restoreRoute();}
  if(name==="file-more")return openDirectory(fileDirectory.path,true);
  if(name==="file-download")return downloadFile(id);
  if(name==="file-compress")return downloadFile(id,true);
  // 교시: "내가 명시하지 않은 모든 기능, 분기와 예외 처리는 항상 제거해야 한다."
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  if(name==="file-mkdir")return fileDialog("New folder","Enter a folder name.",'<label>Name<input name="name" required maxlength="255"></label>',async(data,command,directory)=>{const path=[directory,data.get("name")].filter(Boolean).join("/");await command("mkdir",{path});return command("stat",{path});},{create:true});
  if(name==="file-rename")return fileDialog("Rename","Renames the file or folder.",`<label>Name<input name="name" required value="${escape(id.split("/").at(-1))}"></label>`,async(data,command)=>{await command("rename",{path:id,destination:[...id.split("/").slice(0,-1),data.get("name")].join("/")});return "Renamed.";},{path:id,rename:true});
  // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에 없어야 한다."
  if(name==="file-delete")return fileDialog("Delete file",`This deletes ${escape(id.split("/").at(-1))}.`,"",async(data,command)=>{await command("delete",{path:id});return "File deleted.";},{path:id});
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
    const resource=resourceById(item?`${item.controller}:${item.id}`:id),target=mountController();
    if(!target || !online(target))throw Error("Connect the device to mount.");
    // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
    // 교시: "모든 기능이 바로 수행되고"
    // The local mount owner selects the available drive or UUID-based path.
    const input={resource:resource.sourceId,path,target:""};
    // 교시: "애초에 모든 리소스는 로컬/원격을 구분할 필요조차 없다."
    if(resource.controller!==target) {
      input.source=rawResource(resource);
      input.source.details={...input.source.details,sourceController:resource.controller};
    }
    rememberMount(target,await request("/v1/mount","POST",input,true,target));
    render();if(item)fileRootSelection?inspectFileRoot(fileRootSelection):fileSelection&&inspectFile(fileSelection.path);notice("Filesystem mounted.");
    return;
  }
  // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
  if(name==="unmount-volume") {
    const resource=resources().find(resource=>resource.id===id);
    const target=mountController();if(!target)return;
    await releaseFileLocation({controller:target,id:resource.sourceId});
    await request("/v1/umount","POST",{id:resource.sourceId},true,target);
    fileLocations.delete(target);fileErrors.delete(target);
    await loadWorkspace();await readLocalTelemetry();render();
    return notice("Unmounted.");
  }
  if(name==="umount") {
    const mount=allMounts().find(mount=>mount.id===id),target=mountController();if(!target)return;
    await releaseFileLocation({controller:target,id:mount.sourceId});
    rememberMount(target,await request("/v1/umount","POST",{id:mount.sourceId},true,target));
    render();fileRootSelection?inspectFileRoot(fileRootSelection):fileSelection&&inspectFile(fileSelection.path);return notice("Unmounted.");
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
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  try {await action(trigger.dataset.action,trigger.dataset.id);}catch(error){notice(error.message,true);}finally{pendingActions.delete(key);busy=pendingActions.size>0||!!fileTransfer;trigger.disabled=trigger.hasAttribute("data-file-controller")?(!nativeController()||!fileOnline(fileLocation)):trigger.hasAttribute("data-control-target")&&(!nativeController()||!online(trigger.dataset.controlTarget));if(!busy)activity("");}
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
  else if(remoteClipboard){event.preventDefault();copyClipboardFiles(remoteClipboard,destination,directory).then(async()=>{if(view==="files"&&fileLocation===destination)await openDirectory(directory);notice("Files pasted.");}).catch(error=>notice(error.message,true));}
});
document.addEventListener("change",event=>{if(["file-upload","directory-upload"].includes(event.target.id))uploadFiles([...event.target.files]).catch(error=>notice(error.message,true));});
$("#cancel").onclick=() => $("#dialog").close();
document.addEventListener("input",event => {
  if(event.target.id === "search") {
    const position=event.target.selectionStart;search=event.target.value;
    writeRoute(routeURL(),true);render();$("#search").focus();$("#search").setSelectionRange(position,position);
  }
});
document.addEventListener("change",event => {if(event.target.id === "group-by"){groupBy=event.target.value;writeRoute(routeURL(),true);render();}});
document.addEventListener("submit",async event => {
  // 교시: "TTL 은 발급자가 옵션값으로 매번 지정하는 소프트리밋과 배포 시의 환경변수로 강제하는 하드리밋으로 구분한다."
  if(event.target.classList.contains("account-share-form")) {
    event.preventDefault();const submit=event.target.querySelector('[type="submit"]');submit.disabled=true;
    const destination=event.target.dataset.destination || "/",container=event.target.closest("[data-share-destination]");
    try {
      await accounts.share(backendBase,event.target.dataset.provider,new FormData(event.target),destination);
      if(container){if(container.isConnected)container.innerHTML=accounts.shareView(destination);}else render();
    }
    catch(error){notice(error.message,true);}finally{submit.disabled=false;}
    return;
  }
  // 교시: "Ops 는 콘솔에서 사용자설정 탭에서 써드파티 계정 관리 시스템을 등록한다."
  if(event.target.id==="account-provider-form") {
    event.preventDefault();const submit=event.target.querySelector('[type="submit"]');submit.disabled=true;
    try {await accounts.register(backendBase,new FormData(event.target));event.target.reset();render();notice("Account provider added.");}
    catch(error){notice(error.message,true);}finally{submit.disabled=false;}
    return;
  }
  if(event.target.id!=="profile-form")return;
  event.preventDefault();const submit=event.target.querySelector('[type="submit"]');submit.disabled=true;
  try {
    const saved=await request("/api/profile","PUT",Object.fromEntries(new FormData(event.target)));
    // Profile writes return the persisted index. Retain the hydrated
    // controller reports that are already displayed.
    profile=saved.profile;doc.profile=profile;groupBy=profile.groupBy;render();notice("Settings saved.");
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
  if(!fileOnline(fileLocation)){event.preventDefault();return;}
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
    .catch(()=>notice("The file transfer failed. Open the destination folder in the file manager and drop the file again.",true));
});
main.addEventListener('dragover',event=>{
  const target=fileDropTarget(event),desktop=filePayload(event)&&desktopDrop(event);clearFileDrop();
  if(target){event.preventDefault();const internal=event.dataTransfer.types?.includes('application/x-wasm-direct-file');event.dataTransfer.dropEffect=internal?'move':'copy';target.classList.add('drop-target');const hint=$('.file-drop-hint');if(hint){hint.hidden=false;hint.textContent=`${internal?'Move':'Upload'} to ${target.dataset.folder.split('/').at(-1) || fileLocation.name}`;}}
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
  await editor.ready;
  routeState();
  const seed=$("#workspace-data") ? JSON.parse($("#workspace-data").textContent) : null;
  config=seed?.config;
  if(editor.active) {if(editor.token)remember({access_token:editor.token});}
  else if(seed?.tokens) {user=seed.user;remember(seed.tokens);}
  if(!config) {
    const response=await fetch("/api/config",{signal:accountDeadline()});
    if(!response.ok) throw new Error("The workspace settings failed to load.");
    config=await response.json();
  }
  if (config.accounts && !watchingLoopback && navigator.permissions) {
    watchingLoopback=true;
    // A permission grant can arrive after discovery has selected the relay
    // or shown the installation page.
    for (const name of ["loopback-network", "local-network-access"]) {
      navigator.permissions.query({name}).then(permission => {
        permission.addEventListener("change", async () => {
          if (permission.state !== "granted") return;
          await starting;
          if (permission.state === "granted" && !startupLogin && (!controller || relayMachine)) initialize();
        });
      }).catch(() => { /* Older browsers may not expose this permission. */ });
    }
  }
  config.releaseManifest ??= new URL("manifest.json",config.downloads?.["windows-submission"] || config.downloads?.windows || "https://get.mobilex.kr/downloads/").href;
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  if(installationCatalog==="failed")installationCatalog=undefined;
  // 교시: "컨트롤러 설치 안내 페이지는 소개 페이지이자, 홍보 페이지이기도 하다. 소개 정보를 포함하라."
  if(view==="installation")render();
  await callback();
  let restored;
  if(!editor.active && !tokens) {
    const saved=JSON.parse(sessionStorage.getItem(config.accounts?"cdl-accounts":"cdl-session") || "null");
    if(saved)remember(saved,false);
    // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
    restored=restoreAccountSession();
  }
  if(config.accounts && tokens)user=tokens.user;
  // 교시: "오직 로컬 컨트롤러 제어만 가능하다." "익명링크로 접속한다."
  if(config.accounts) {
    const invitation=new URLSearchParams(location.search).get("invite");
    if(invitation)await restored;
    // 교시: "이미 같은 계정 공급자의 로그인이 되어있으면 로그인 창을 띄우지 않고 홈 화면으로 이동한다."
    if(invitation && tokens?.invite===invitation) {
      try {await access();finishInvitation();}
      catch (error) {
        if(error.code!=="invalid_grant")throw error;
        await accounts.open(invitation);
        await login();
        return;
      }
    } else if(invitation)await accounts.open(invitation);
    // 교시: "사용자 Dev 는 자신의 로컬 브라우저에서 이 익명링크로 접속한다." "그러면 드디어 콘솔창에서 로그인창이 뜬다. 로컬 컨트롤러 여부와 상관없이."
    if(accounts.invitation && !accounts.signedIn(tokens)){await login();return;}
    // 교시: "계정연동 초대링크로 접속했을 때, 이미 같은 계정 공급자의 로그인이 되어있으면 로그인 창을 띄우지 않고 홈 화면으로 이동한다."
    if(invitation && accounts.signedIn(tokens)) {
      await access();
      // 교시: "물론 Dev 도 누군가의 Ops 일 수 있다. 두 관계는 다대다 관계이자 독립이다."
      const {key,provider}=accounts.invitation;
      remember({...tokens,invite:key,provider});
      finishInvitation();
    }
  }
  if (!editor.active && !tokens && config.authProxyLogin) {
    const session=await fetch("/api/auth/session",{signal:accountDeadline()});
    if(session.ok)remember(await session.json());
    else if(session.status!==401)throw new Error("The sign-in server connection failed. Connect again.");
  }
  const active=config.accounts || tokens;
  const detection=active?detect(restored):Promise.resolve();
  const destination=fileRoute;
  // Both reads address this PC. The requested directory uses the matching
  // controller identity and the queue's own authenticated request.
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const statusProbe=active?detection.then(()=>controller?fetchRequest(backendBase+"/v1/status","GET",undefined,3500):undefined).catch(error=>{console.warn("Controller status",error);}):undefined;
  const localStatus=active?detection.then(()=>{
    if(controller && (!destination || destination.controller===localId))return statusProbe;
  }):undefined;
  // The requested local directory authenticates with its own controller.
  // Prepare that read alongside the workspace, using the same queue and
  // directory query that route restoration consumes.
  if(destination)Promise.all([detection,loadFilesystem()]).then(()=>{
    if(!controller || destination.controller!==localId || !localInfo?.capabilities?.includes("filesystem-queues"))return;
    if(destination.controller!==fileRoute?.controller || destination.id!==fileRoute?.id || destination.path!==fileRoute?.path)return;
    return directoryCatalog.read({controller:destination.controller,id:destination.id},destination.path,false,fileSort);
  }).catch(()=>{ /* Route restoration handles enrollment and read errors. */ });
  let open,connection,startupTelemetry,startupNotifications;
  const opened=new Promise(resolve=>{open=resolve;});
  if(active) {
    await detection;
    if(!controller) {
      if(config.accounts)user=tokens?.user;
      else {
        const identity=claims(tokens.access_token);
        user={sub:identity.sub,username:identity.preferred_username,name:identity.name,email:identity.email};
      }
      const owner=presentation.workspacePrincipal(bridgeSignedIn() ?? user);
      const saved=await waitForSignal(readWorkspaceCache(owner),accountDeadline()).catch(()=>savedWorkspace(owner));
      if(Object.keys(saved).length) {
        doc={controllers:presentation.mergeWorkspaceControllers([],saved)};
      } else installationRoute();
      render();
      startupTimer=setTimeout(initialize,controllerRetry ?? 5000);return;
    }
    // 교시: "로컬 컨트롤러가 있으면 상식대로 동작할 것이다."
    // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
    // The local owner returns its current principal and resource ledger before
    // its independent collection of registered peer controllers completes.
    if(config.accounts && nativeController()) {
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      const source=localId,origin=backendBase,identity=accountOwner(tokens),workspace=loadWorkspace();
      // 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야 한다."
      // The requested filesystem catalog uses its own authenticated read
      // alongside the workspace; route restoration consumes the same request.
      if(view==="files" && subsystem("filesystem"))fileRoots(source).catch(error=>notice(error.message,true));
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      if(subsystem("inventory"))loadingDashboards ??= dashboards.load().catch(error=>notice(error.message,true)).finally(()=>{
        loadingDashboards=undefined;
        if(user && ["overview","dashboards"].includes(view))render(!!loadingWorkspace);
        else if(user)dashboards.sidebar("");
      });
      const telemetry=localInfo.capabilities?.includes("telemetry")?queryLocalTelemetry().catch(error=>notice(error.message,true)):Promise.resolve();
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      const account=workspace.then(current=>{render();return current;});
      const sample=samplingLocal=Promise.all([account,telemetry]).then(([current,sample])=>{
        // 교시: "로컬 컨트롤러가 성공적으로 인식되면 즉시 사용 컨트롤러를 로컬의 것으로 한다."
        // 교시: "물론 Dev 도 누군가의 Ops 일 수 있다. 두 관계는 다대다 관계이자 독립이다."
        if(!sample || origin!==backendBase || source!==localId || current.user.sub!==user?.sub || identity!==accountOwner(tokens))return false;
        localTelemetry={origin,controller:source,owner:current.user.sub,account:identity,sample};
        if(["overview","dashboards","controllers","desktop"].includes(view))render();
        return true;
      }).catch(()=>false).finally(()=>{if(samplingLocal===sample)samplingLocal=undefined;});
      Object.assign(sample,{origin,id:source,owner:user?.sub,account:identity});
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      startupTelemetry=sample;
      startupNotifications=Promise.all([opened,sample]).then(()=>{
        if(source===localId && origin===backendBase && identity===accountOwner(tokens))return refreshNotifications();
      }).catch(()=>{});
      connection=Promise.all([account,statusProbe]).then(([current,status])=>{
        // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이 정보는 로컬 컨트롤러에 있다."
        if(!tokens && status?.cloudLinked)relayAccount=`${localId}/${user.sub}`;
        return connect({detection,status:localStatus,opened,telemetry:sample,workspace:Promise.resolve(current)});
      }).catch(error=>{notice(error.message,true);activity("");});
      if(!["overview","dashboards","controllers","desktop"].includes(view))await account;
    }else await loadWorkspace();
  }
  if(user && subsystem("inventory") && !dashboards.loaded) {
    loadingDashboards ??= dashboards.load().catch(error=>notice(error.message,true)).finally(()=>{
      loadingDashboards=undefined;
      if(["overview","dashboards"].includes(view))render();
      else dashboards.sidebar("");
    });
  }
  if(user && !connection)connect({detection,status:localStatus,opened}).catch(error=>{notice(error.message,true);activity("");});
  try {await restoreRoute({telemetry:startupTelemetry,initialLocal:!!startupTelemetry && !!loadingWorkspace});}finally {open();}
  if(user&&!startupNotifications)refreshNotifications().catch(()=>{});
  clearInterval(fileSyncTimer);fileSyncTimer=setInterval(refreshFiles,2000);
  // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
  clearInterval(routingTimer);routingTimer=setInterval(refreshRouting=async()=>{
    if(!user || view!=="routing" || !nativeController() || document.hidden || $("#dialog").open)return;
    try {if(await routing.load())render();}catch(error){notice(error.message,true);}
  },2000);
  clearInterval(workspaceTimer);workspaceTimer=setInterval(refreshWorkspace=()=>{
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    // Workspace reads retain their own owners while submitted actions continue.
    if(workspaceUpdate || !user || dashboards.saving || document.hidden)return;
    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
    workspaceUpdate=(async()=>{
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      const updates=[];
      // 교시: "Dev 가 사용자설정 탭에 들어가면 계정 연동 정보를 확인할 수 있다." "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
      if(config.accounts&&view==="profile"&&controller) {
        updates.push(readAccounts().then(()=>{if(view==="profile")render();})
          .catch(error=>notice(error.message,true)));
      }
      if(subsystem("inventory")) {
        updates.push(loadingDashboards ??= dashboards.load().then(()=>{
          dashboards.sidebar(view==="dashboards"?dashboardId:"");
          if(["overview","dashboards"].includes(view))render();
        }).catch(error=>{console.warn("Dashboard refresh",error);}).finally(()=>loadingDashboards=undefined));
      }
      updates.push(refreshNotifications().catch(()=>{
        /* The local owner retains unread state for the next census. */
      }));
      if($("#dialog").open) {
        await Promise.all(updates);
        return;
      }
      if(view==="desktop" && desktopSession && !desktopSession.closed) {
        const id=desktopTarget;
        try {
          const [state]=await Promise.all([request(`/api/controllers/${encodeURIComponent(id)}/status`),...updates]);
          if(record(id))Object.assign(record(id),{lastSeen:state.lastSeen,stopped:state.stopped,revoked:state.revoked});
          flushNotices();
        }catch{ /* A failed status read must not extend the last heartbeat. */ }
        return;
      }
      // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
      try {
        const position=window.scrollY,route=location.href;
        const workspace=loadWorkspace();
        const telemetry=refreshLocalTelemetry();
        connect({workspace,telemetry}).catch(error=>{console.warn("Controller connection",error);});
        await workspace;
        if(modec&&subsystem("modec")&&view==="channels"&&!modec.expanded)await modec.activity(modec.channel,null,true);
        if(modec&&subsystem("modec")&&view==="responses"&&!modec.saving)await modec.load();
        flushNotices();render();if(location.href===route)window.scrollTo(0,position);
      }catch(error){console.warn("Workspace refresh",error);render();}
    })().finally(()=>workspaceUpdate=undefined);
  },15000);
}

function initialize() {
  clearTimeout(startupTimer);
  let reconnectLocal=false;
  starting ??= start().catch(error=>{
    // 교시: "만료 요청이 유효한 로그인 상태를 덮는 경로를 정리한다."
    const expired=error.status===401 && tokens && (error.session===tokens || error.authorization && error.authorization===tokens.access_token);
    startupFailed=!expired || !!error.preserveSession;
    startupLogin=!!error.reauthenticate;
    if(expired && !error.preserveSession) {
      expiredCredentials=tokens.access_token;tokens=undefined;clearTimeout(credentialTimer);
      sessionStorage.removeItem(config?.accounts?"cdl-accounts":"cdl-session");
      // 교시: "로컬 컨트롤러가 있으면 상식대로 동작할 것이다."
      reconnectLocal=config.accounts && controller && !relayMachine;
    }
    if(startupLogin || !startupFailed)notice(error.message,true);
    else console.warn("Workspace connection",error);
    render();
  }).finally(()=>{
    starting=undefined;
    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
    if(reconnectLocal)queueMicrotask(initialize);
    else if(startupFailed && !startupLogin)startupTimer=setTimeout(initialize,5000);
  });
  return starting;
}
// 교시: "vscode command, 하단 바, 좌측 패널, 상단 아이콘 버튼 등 각종 편의시설을 구축한다."
editor.session=access_token=>{if(access_token)remember({access_token});};
editor.navigate=page=>{
  const next={dashboard:page.id?"dashboards":"overview",files:"files",directory:"files",desktops:"desktop",resources:"resources",topology:"topology",devices:"controllers",account:"profile"}[page.view];
  if(!next)return;
  const directory=page.view==="directory"?{controller:page.controller,id:page.location,path:page.path || ""}:null;
  writeRoute(routeURL(next,page.id || "",directory,""),true);
  if(user)restoreRoute().catch(error=>notice(error.message,true));
};
initialize();

// 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
function resumeWorkspace() {
  scheduleCredentials(0);
  if((!user || startupFailed) && !startupLogin)return initialize();
  refreshLocalTelemetry();refreshWorkspace?.();refreshRouting?.();refreshFiles();
}
document.addEventListener("visibilitychange",()=>{if(!document.hidden)resumeWorkspace();});
window.addEventListener("pageshow",event=>{if(event.persisted)resumeWorkspace();});

window.addEventListener("pagehide",()=>{for(const session of fileSessions.values())session.close();});
