export const escape = value => String(value ?? "").replace(/[&<>"']/g, character => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[character]);
export const icon = name => `<svg class="icon" aria-hidden="true"><use href="#cdl-icon-${escape(name)}"></use></svg>`;
export function formatDateTime(value) {
  if (value === null || value === undefined || value === "") return "";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return "";
  const year = String(date.getFullYear()).padStart(4, "0");
  const [month, day, hour, minute] = [
    date.getMonth() + 1, date.getDate(), date.getHours(), date.getMinutes(),
  ].map(part => String(part).padStart(2, "0"));
  return `${year}-${month}-${day} ${hour}:${minute}`;
}
// 교시: "영어 사용을 원칙으로 한다."
export const names = {node:"Node",network:"Network",feature:"Node function",kubernetes:"Cluster","storage-class":"Storage class","persistent-volume":"Storage volume","persistent-volume-claim":"Storage claim","block-device":"Disk",cephfs:"CephFS","wasm-direct-fs":"wasm-direct-fs"};
// 교시: "웹사이트 로고, 아이콘, 패널 아이콘 등 대표 심볼은 이 PPT 에 있는 \"Data Pond\" (파란색에 물결표 3개 있는 것) 로 한다."
export const symbols = {node:"server",network:"network",kubernetes:"network",cephfs:"hard-drive","wasm-direct-fs":"data-pond","block-device":"hard-drive","persistent-volume":"hard-drive","persistent-volume-claim":"folder"};
export const bytes = value => {
  if (!Number.isFinite(Number(value))) return "—";
  const number = Math.max(0, Number(value));
  const exponent = number < 1024 ? 0 : Math.min(5, Math.floor(Math.log2(number) / 10));
  return `${(number / 1024 ** exponent).toLocaleString(undefined, {maximumFractionDigits: exponent > 1 ? 1 : 0})} ${["B","KiB","MiB","GiB","TiB","PiB"][exponent]}`;
};
export const percent = (used, total) => total > 0 ? Math.max(0, Math.min(100, used / total * 100)) : null;
export const platformName = value => ({windows:"Windows",linux:"Linux",macos:"macOS"})[value] || value || "Device";
export const deviceName = record => record.label || (/^[\da-f]{8}(-[\da-f]{4}){3}-[\da-f]{12}$/i.test(record.info.name) ? `${platformName(record.info.platform)}, ${record.info.name.slice(-8)}` : record.info.name);
const deviceNode=record=>Object.values(record?.snapshot?.resources || {}).find(resource=>resource.kind==="node" && resource.machine===record.info.machine && resource.details?.platform===record.info.platform);
// 교시: "토폴로지에 PC 와 DESKTOP-G1FCDN8 가 따로 있는게 정상으로 보이냐?"
export function deviceHost(record, records) {
  const node=deviceNode(record),machine=record.snapshot?.graph?.vertices?.find(vertex=>vertex.kind==="machine" && (vertex.machine_id || vertex.machineId)===record.info.machine);
  const guests=record.info.platform==="linux" && /(?:^|-)microsoft.*(?:^|-)wsl\d*$/i.test(machine?.kernel || "");
  const routes=node?.details?.topology;
  const gateways=guests?new Set((Array.isArray(routes)?routes:routes?.routes || []).map(route=>route.gateway || route.NextHop).filter(Boolean)):new Set();
  // 교시: "추가 교시하기 전까지 WSL 는 컨트롤러 관여 금지다."
  // Join stored observations through the native host's observed gateway;
  // inspecting a snapshot never starts or contacts its former controller.
  const parents=records.filter(parent=>parent.info.id!==record.info.id && (
    Object.values(parent.snapshot?.resources || {}).some(resource=>resource.kind==="node" && resource.details?.guestMachines?.includes(record.info.machine)) ||
    guests && parent.info.platform==="windows" && (deviceNode(parent)?.name || parent.info.name).toLowerCase()===(node?.name || record.info.name).toLowerCase() &&
    Object.values(parent.snapshot?.resources || {}).some(resource=>resource.kind==="network" && resource.machine===parent.info.machine && Object.values(deviceNode(parent)?.details?.topology?.interfaces || {}).includes(resource.uuid) && resource.details?.addresses?.some(address=>gateways.has(address.split("/")[0])))
  ));
  const candidates=parents.length?parents:records.filter(candidate=>node?.uuid && deviceNode(candidate)?.uuid===node.uuid);
  const identities=new Set(candidates.map(candidate=>deviceNode(candidate)?.uuid || candidate.info.id));
  if(identities.size!==1)return record;
  const active=candidate=>!candidate.stopped && !candidate.revoked && Date.now()/1000-candidate.lastSeen<=90;
  return candidates.sort((a,b)=>Number(active(b))-Number(active(a)) || (b.lastSeen || 0)-(a.lastSeen || 0) || a.info.id.localeCompare(b.info.id))[0];
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
// 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
export function resourceUUID(resource, records) {
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  const uuid=resource.uuid || resource.sourceId || resource.id;
  if(resource.kind!=="node" && resource.details?.filesystem!=="9p")return uuid;
  const record=records.find(record=>record.info.id===resource.controller),host=record && deviceHost(record,records);
  if(host && resource.kind==="node" && resource.machine===record.info.machine && resource.details?.platform===record.info.platform)return deviceNode(host)?.uuid || uuid;
  if(host && host!==record && resource.details?.filesystem==="9p") {
    const drive=resource.name?.match(/^([a-z]:)[\\/]/i)?.[1].toUpperCase();
    const volume=drive && Object.values(host.snapshot?.resources || {}).find(item=>item.details?.mountPoint?.replace(/[\\/]+$/,'').toUpperCase()===drive && item.details?.nativeId);
    if(volume)return volume.uuid || volume.id;
  }
  return uuid;
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
// 교시: "이 UUID 는 마운트 시의 디렉토리명 등 충돌이 발생하지 않아야 하는 모든 곳에 사용하되, 별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
export function filesystemRoots(locations, records, local) {
  const controllers=new Map(records.map(record=>[record.info.id,record])),roots=new Map();
  for(const location of locations) {
    const record=controllers.get(location.controller),resource=record?.snapshot?.resources?.[location.id];
    const host=record && deviceHost(record,records);
    let uuid=resource?.uuid || location.id,alias=false;
    // 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
    // A mounted namespace and the volume census name the same drive. Use the
    // volume UUID for this presentation while retaining the mount's route.
    const drive=record?.info.platform==="windows" && location.mountPoint?.match(/^([a-z]:)[\\/]?$/i)?.[1].toUpperCase();
    const volume=drive && Object.values(record.snapshot?.resources || {}).find(item=>item.details?.mountPoint?.replace(/[\\/]+$/,'').toUpperCase()===drive);
    if(volume)uuid=volume.uuid || volume.id;
    if(host && host!==record && location.filesystem==="9p") {
      const drive=resource?.name?.match(/^([a-z]:)[\\/]/i)?.[1].toUpperCase();
      const volume=drive && Object.values(host.snapshot?.resources || {}).find(item=>item.details?.mountPoint?.replace(/[\\/]+$/,'').toUpperCase()===drive);
      if(volume){uuid=volume.uuid || volume.id;alias=true;}
    }
    // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
    const rank=Number(alias)*4-Number(location.controller===local)*16-Number(location.mounted)*8;
    const previous=roots.get(uuid);
    if(!previous || rank<previous.rank)roots.set(uuid,{location:volume?{...location,filesystem:location.filesystem || volume.details.filesystem,totalBytes:location.totalBytes ?? volume.details.totalBytes,availableBytes:location.availableBytes ?? volume.details.availableBytes}:location,rank});
  }
  return [...roots.values()].map(root=>root.location);
}

export const stateName = color => ({green:"green",amber:"yellow",red:"red",gray:"excluded"})[color];
// 교시: "숫자에서도 맥북은 제외하고 진행" (master 2026-12-10T08:45:05Z)
// An excluded device stays on the map, gray, and leaves every count.
export const excludedDevice = name => /macbook/i.test(String(name || ""));
export const status = (color, label = "") => `<span class="status ${color}" role="status" aria-label="${escape(label || stateName(color))}"><span class="status-dot ${color}" aria-hidden="true"></span>${escape(label)}</span>`;

export function stateOf(resource, connected = true) {
  const details = resource.details || {};
  if (!connected || resource.retained || details.discoveryError) return "red";
  // 교시: "모든 리소스 상태는 신호등 트리아지로 표현한다."
  if (details.linkUp === false) return "red";
  const conditions = details.status?.conditions || [];
  if (conditions.some(condition => condition.type === "Ready" && condition.status === "False")) return "red";
  if (conditions.some(condition => /Pressure|Unavailable/.test(condition.type) && condition.status === "True")) return "amber";
  if (details.totalBytes > 0 && details.availableBytes / details.totalBytes < .1) return "amber";
  if (details.observationStale || conditions.some(condition => condition.type === "Ready" && condition.status === "Unknown")) return "amber";
  return "green";
}

// 교시: "리소스, 토폴로지 등 UI 전체에서 연결이 끊겼거나 접근 불가능한 장치를 보이지 않게 한다"
export function resourceAvailable(resource) {
  return stateOf(resource)!=="red" && !(resource.details?.status?.conditions || []).some(condition=>condition.type==="Ready" && condition.status==="Unknown");
}

export function availableGraph(graph, resources = {}) {
  if(!graph)return graph;
  const unavailable=new Set(Object.values(resources).filter(resource=>!resourceAvailable(resource)).flatMap(resource=>[resource.id,resource.uuid].filter(Boolean)));
  const vertices=graph.vertices.filter(vertex=>!unavailable.has(vertex.id) && vertex.present!==false && vertex.linkUp!==false && !["down","lowerlayerdown","notpresent","disconnected"].includes(String(vertex.oper_state || "").toLowerCase()));
  const visible=new Set(vertices.map(vertex=>vertex.id));
  return {...graph,vertices,edges:graph.edges.filter(edge=>visible.has(edge.from) && visible.has(edge.to))};
}

export function capacity(total, available, label = "Available") {
  const known = Number.isFinite(total) && total > 0 && Number.isFinite(available);
  const free = known ? Math.max(0, Math.min(total, available)) : null;
  if (!known) return `<div class="capacity-status">${status("amber")}</div>`;
  const used = known ? percent(total - free, total) : null;
  return `<div class="capacity ${known ? "" : "unknown"}"><div class="capacity-label"><span>${escape(label)}</span><strong>${known ? bytes(free) : ""}</strong></div><meter min="0" max="100" value="${used ?? 0}" low="75" high="90" optimum="0" aria-label="${known ? `${bytes(total)} total, ${bytes(free)} available` : ""}"></meter><div class="capacity-total">${known ? `${bytes(total)} total, ${Math.round(used)}% used` : ""}</div></div>`;
}

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
// 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
export function volumes(disks = [], mounts = {}) {
  const found = new Map();
  const path=value=>/^[a-z]:[\\/]?$/i.test(value || "")?value.slice(0,2).toUpperCase():value;
  const mounted=new Map(Object.values(mounts).filter(mount=>mount.state==="mounted").map(mount=>[path(mount.target),mount]));
  const rank = disk => /\/(?:kubelet|containerd|docker)\//.test(disk.mountPoint || "") ? 100000 + disk.mountPoint.length : (disk.mountPoint || "").length;
  for (const disk of disks) {
    if (!disk.totalBytes || !Number.isFinite(disk.availableBytes) || /^(overlay|squashfs|iso9660|tmpfs|devtmpfs|nsfs|proc|sysfs|cgroup2?|efivarfs|autofs|securityfs|debugfs|tracefs|configfs|hugetlbfs|mqueue|fusectl|rpc_pipefs|binfmt_misc|bpf|pstore)$/.test(disk.filesystem)) continue;
    const mount=mounted.get(path(disk.mountPoint)),uuid=mount?.resource || disk.nativeId;
    const source=mount && disks.find(disk=>disk.nativeId===uuid);
    const volume={...disk,uuid,mounted:!!mount,...(source?{name:source.name,filesystem:source.filesystem}:{})};
    const key = uuid || `${disk.filesystem}:${disk.name || disk.mountPoint}`;
    const previous = found.get(key);
    if (!previous || volume.mounted&&!previous.mounted || volume.mounted===previous.mounted&&rank(volume)<rank(previous)) found.set(key, volume);
  }
  return [...found.values()];
}

export function volumeName(disk) {
  const mount = (disk.mountPoint || "").replace(/^\/host(?=\/|$)/, "") || "/";
  if (mount === "/") return "System volume (/)";
  if (/^[a-z]:[\\/]?$/i.test(mount)) {
    const drive=mount.slice(0,2),suffix=`(${drive})`;
    let label=(disk.name || "").trim();
    if(label.endsWith(suffix))label=label.slice(0,-suffix.length).trim();
    // 교시: "영어 사용을 원칙으로 한다."
    return `${label && !/^(?:PhysicalDrive\d+|로컬 디스크)$/i.test(label)?label:"Local disk"} (${drive})`;
  }
  if (/\/(?:kubelet|containerd|docker)\//.test(mount)) {
    const kind = ({ceph:"CephFS",nfs:"NFS",nfs4:"NFS",cifs:"SMB"})[disk.filesystem];
    return kind ? `${kind} volume` : `Storage volume, ${(disk.name || "").split("/").at(-1)}`;
  }
  return mount.split(/[\\/]/).filter(Boolean).at(-1) || disk.name || "Filesystem";
}

export function resourceName(resource) {
  const data=resource.details || {};
  if(resource.kind==="block-device") {
    if(data.mountPoint)return volumeName({...data,name:resource.name});
    // 교시: "SOLIDIGM SSDPFKNU020TZ 같은 소리하네? 디스크 0 같은 소리하네?"
    // 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
    if(Number.isInteger(data.Number) || /^PhysicalDrive\d+$/i.test(resource.name || "") || /^\/dev\//.test(resource.name || "")) {
      const size=data.Size ?? data.size ?? data.totalBytes;
      return `Storage device${size>0?`, ${bytes(size)}`:""}`;
    }
  }
  return resource.name || names[resource.kind] || "Resource";
}

export function workspaceDevices(controllers) {
  return Object.values(controllers || {}).filter(item=>!item.revoked)
    .sort((a,b)=>(a.label || a.info.name).localeCompare(b.label || b.info.name) || a.info.id.localeCompare(b.info.id));
}

export function workspacePrincipal(user) {
  return user?.issuer && user?.sub ? JSON.stringify([user.issuer,user.sub]) : "";
}

export function workspacePeerIds(directory, controllers = {}, saved = {}) {
  return [...new Set([...directory,...Object.keys(controllers),...Object.keys(saved)])]
    .filter(id=>!Object.hasOwn(controllers,id) || !controllers[id]?.revoked)
    .filter(id=>!Object.hasOwn(saved,id) || !saved[id]?.revoked).sort();
}

export function topologyResource(resource, controller) {
  if(resource.details?.sourceController)return;
  return {...resource,id:`${controller}:${resource.id}`,sourceId:resource.id,controller};
}

export function topologyCounts(data) {
  const excluded=new Set(data.vertices.filter(node=>node.excluded).map(node=>node.id));
  data={vertices:data.vertices.filter(node=>!node.excluded),edges:data.edges.filter(edge=>!excluded.has(edge.from) && !excluded.has(edge.to))};
  return {
    machines:data.vertices.filter(node=>node.kind==="machine").length,
    resources:data.vertices.filter(node=>node.kind!=="workspace").length,
    links:data.edges.length,
    vpnNetworks:data.vertices.filter(node=>node.resource?.details?.vpn).length,
    vpnLinks:data.edges.filter(edge=>edge.kind==="vpn").length,
    nodeFunctions:data.vertices.filter(node=>node.kind==="feature").length,
  };
}

export function mergeVpnPeers(current, previous = []) {
  const peers=new Map(previous.map(peer=>[peer.address,{...peer,stale:true}]));
  for(const peer of current)peers.set(peer.address,peer);
  return [...peers.values()].sort((a,b)=>a.address.localeCompare(b.address));
}

export function mergeTopologySnapshots(current, previous) {
  if(!current && !previous)return;
  const resources=new Map(Object.entries(previous?.resources || {}).map(([id,resource])=>[
    id,{...resource,retained:true,...(resource.details?.vpn?{details:{...resource.details,observationStale:true}}:{})},
  ]));
  for(const [id,resource] of Object.entries(current?.resources || {}))resources.set(id,resource);
  const oldGraph=previous?.graph,newGraph=current?.graph;
  const ordered=(items,key)=>[...new Map(items.map(item=>[key(item),item])).entries()]
    .sort(([a],[b])=>a.localeCompare(b)).map(([,item])=>item);
  const graph=(oldGraph || newGraph) && {
    ...oldGraph,...newGraph,
    vertices:ordered([...(oldGraph?.vertices || []).map(vertex=>({...vertex,present:false})),
      ...(newGraph?.vertices || [])],item=>item.id),
    edges:ordered([...(oldGraph?.edges || []),...(newGraph?.edges || [])],
      item=>JSON.stringify([item.from,item.to,item.kind || "network"])),
  };
  return {...(current || previous),graph,resources:Object.fromEntries([...resources].sort(([a],[b])=>a.localeCompare(b)))};
}

// Keep controller IDs for actions and VPN endpoints. The graph joins their
// physical hosts by hardware UUID.
export function mergeWorkspaceControllers(replies, previous = {}) {
  const rows=new Map();
  const onlineSources=new Set();
  for(const reply of replies) {
    if(reply.status!=="fulfilled")continue;
    const {source,document}=reply.value;
    onlineSources.add(source);
    for(const [id,row] of Object.entries(document.controllers)) {
      if(row?.info?.id!==id)continue;
      if(!rows.has(id))rows.set(id,[]);
      rows.get(id).push({source,row});
    }
  }
  return Object.fromEntries([...new Set([...rows.keys(),...Object.keys(previous)])].sort().flatMap(id=>{
    const candidates=rows.get(id) || [];
    const saved=Object.hasOwn(previous,id)?previous[id]:undefined;
    if(saved?.revoked || candidates.some(({row})=>row.revoked)) {
      return [[id,{info:(candidates[0]?.row || saved).info,revoked:true}]];
    }
    if(!candidates.length)return [[id,{...saved,stopped:true}]];
    candidates.sort((a,b)=>Number(a.source===id)-Number(b.source===id) ||
      (a.row.lastSeen || 0)-(b.row.lastSeen || 0) || b.source.localeCompare(a.source));
    const latest=candidates.at(-1).row;
    const info=Object.assign({},saved?.info,...candidates.map(({row})=>row.info));
    const subsystems=candidates.flatMap(({row})=>row.info.subsystems || []);
    if(subsystems.length || saved?.info.subsystems)info.subsystems=[...new Set([...(saved?.info.subsystems || []),...subsystems])].sort();
    const snapshots=candidates.filter(({row})=>row.snapshot).sort((a,b)=>
      (a.row.snapshot.capturedAt || 0)-(b.row.snapshot.capturedAt || 0) ||
      (a.row.snapshot.revision || 0)-(b.row.snapshot.revision || 0)).map(({row})=>row.snapshot);
    const newest=snapshots.at(-1);
    const graphs=snapshots.flatMap(snapshot=>snapshot.graph?[snapshot.graph]:[]);
    const snapshot=newest && {...newest,resources:Object.assign({},...snapshots.map(value=>value.resources)),
      graph:graphs.length?{...graphs.at(-1),vertices:graphs.flatMap(graph=>graph.vertices || []),edges:graphs.flatMap(graph=>graph.edges || [])}:undefined};
    return [[id,{...Object.assign({},saved,...candidates.map(({row})=>row)),info,telemetry:latest.telemetry ?? candidates.findLast(({row})=>row.telemetry)?.row.telemetry ?? saved?.telemetry,
      snapshot:mergeTopologySnapshots(snapshot,saved?.snapshot),stopped:!!latest.stopped || !onlineSources.has(id)}]];
  }));
}

// Published controller history is immutable for each owner, device and
// revision. Reuse its graph and resource rows while keeping live fields.
export class WorkspaceInventory {
  constructor(){this.owner=undefined;this.snapshots=new Map();}
  clear(){this.owner=undefined;this.snapshots.clear();}
  update(document, {liveResources = false} = {}) {
    if(document.owner!==this.owner){this.clear();this.owner=document.owner;}
    const current=new Map();
    for(const [id,controller] of Object.entries(document.controllers || {})) {
      const snapshot=controller.snapshot;
      if(typeof document.owner!=="string" || !document.owner || !Number.isSafeInteger(snapshot?.revision) || snapshot.revision<0 ||
        !Number.isSafeInteger(snapshot.capturedAt) || !controller.history?.some(row=>row.revision===snapshot.revision))continue;
      const previous=this.snapshots.get(id);
      if(previous?.revision===snapshot.revision && previous.capturedAt===snapshot.capturedAt) {
        snapshot.graph=previous.graph;
        if(!liveResources)snapshot.resources=previous.resources;
      }
      current.set(id,{revision:snapshot.revision,capturedAt:snapshot.capturedAt,graph:snapshot.graph,resources:snapshot.resources});
    }
    this.snapshots=current;return document;
  }
}

export function inventoryCounts(records, resources) {
  const nodes = new Set(), clusters = [], networks = new Set(), filesystems = new Set();
  const nodeNames = new Map();
  for (const resource of resources) if (resource.kind === "node" && resource.details?.metadata?.uid) {
    const uid = resource.details.metadata.uid;
    nodes.add(uid);
    nodeNames.set(resource.name.toLowerCase(), uid);
  }
  for (const record of records) {
    nodes.add(nodeNames.get(record.info.name.toLowerCase()) || `device:${record.info.platform}:${record.info.machine}:${record.info.name}`);
    for (const disk of volumes(record.telemetry?.disks,record.snapshot?.mounts)) {
      const shared = /^(ceph|nfs4?|cifs|smbfs)$/.test(disk.filesystem);
      filesystems.add(disk.uuid || `${shared ? "shared" : record.info.id}:${disk.filesystem}:${disk.name || disk.mountPoint}`);
    }
    const registrations = new Map();
    for (const resource of Object.values(record.snapshot?.resources || {})) {
      if (resource.kind === "node" && resource.details?.metadata?.uid) {
        const context = resource.group;
        if (!registrations.has(context)) registrations.set(context, new Set());
        registrations.get(context).add(resource.details.metadata.uid);
      }
    }
    for (const members of registrations.values()) {
      const previous = clusters.find(cluster => [...members].some(uid => cluster.has(uid)));
      if (previous) for (const uid of members) previous.add(uid); else clusters.push(members);
    }
  }
  for (const resource of resources) if (resource.kind === "network") networks.add(`${resource.controller}:${resource.sourceId || resource.id}`);
  return {nodes:nodes.size, filesystems:filesystems.size, networks:networks.size, clusters:clusters.length};
}

export function aggregate(records, now = Date.now() / 1000) {
  const machines = new Map();
  for (const record of records) {
    const key = `${record.info.platform}:${record.info.machine}:${record.info.name}`;
    const previous = machines.get(key);
    if (!previous || (record.telemetry?.sampledAt || 0) > (previous.telemetry?.sampledAt || 0)) machines.set(key, record);
  }
  const result = {hosts:machines.size, reporting:0, cores:0, busyCores:0, memory:0, freeMemory:0, storage:0, freeStorage:0, received:0, transmitted:0, networkCapacity:0, measuredTraffic:0, interfaces:0, sessions:0, sampledAt:0, disks:[]};
  const storageVolumes=new Map();
  for (const record of machines.values()) {
    const sample = record.telemetry;
    if (!sample || record.stopped || record.revoked || now - record.lastSeen > 90 || now - sample.sampledAt > 90) continue;
    result.reporting++;
    result.sampledAt = Math.max(result.sampledAt, sample.sampledAt);
    if(Number.isFinite(sample.cpuPercent) && sample.cpuCount>0) {
      result.cores += sample.cpuCount;
      result.busyCores += sample.cpuCount * Math.max(0, Math.min(100, sample.cpuPercent)) / 100;
    }
    if(sample.totalMemoryBytes>0 && Number.isFinite(sample.availableMemoryBytes)) {
      result.memory += sample.totalMemoryBytes;
      result.freeMemory += Math.max(0,Math.min(sample.totalMemoryBytes, sample.availableMemoryBytes));
    }
    result.sessions += sample.desktopSessions || 0;
    // 교시: "애초에 모든 리소스는 로컬/원격을 구분할 필요조차 없다."
    for (const disk of volumes(sample.disks,record.snapshot?.mounts)) {
      const shared=/^(ceph|nfs4?|cifs|smbfs)$/.test(disk.filesystem);
      const key=disk.uuid || `${shared?"shared":record.info.id}:${disk.filesystem}:${disk.name || disk.mountPoint}`;
      const previous=storageVolumes.get(key);
      if(!previous || disk.mounted&&!previous.mounted)storageVolumes.set(key,{...disk,controller:record.info.id,host:deviceName(record)});
    }
    for (const network of sample.networks || []) {
      if(!Number.isFinite(network.receivedBytesPerSecond) || !Number.isFinite(network.transmittedBytesPerSecond))continue;
      result.interfaces++;
      result.received += network.receivedBytesPerSecond;
      result.transmitted += network.transmittedBytesPerSecond;
      const directional=network.receiveCapacityBitsPerSecond>0 || network.transmitCapacityBitsPerSecond>0;
      const receiveCapacity=directional?network.receiveCapacityBitsPerSecond:network.capacityBitsPerSecond;
      const transmitCapacity=directional?network.transmitCapacityBitsPerSecond:network.capacityBitsPerSecond;
      const capacity=Math.max(receiveCapacity || 0,transmitCapacity || 0);
      if (capacity > 0) {
        result.networkCapacity += capacity;
        const receive=receiveCapacity>0?network.receivedBytesPerSecond*8/receiveCapacity:0;
        const transmit=transmitCapacity>0?network.transmittedBytesPerSecond*8/transmitCapacity:0;
        result.measuredTraffic += Math.max(receive,transmit)*capacity;
      }
    }
  }
  result.disks=[...storageVolumes.values()];
  for(const disk of result.disks){result.storage+=disk.totalBytes;result.freeStorage+=Math.min(disk.totalBytes,disk.availableBytes);}
  result.cpuPercent = percent(result.busyCores, result.cores);
  result.memoryPercent = percent(result.memory - result.freeMemory, result.memory);
  result.storagePercent = percent(result.storage - result.freeStorage, result.storage);
  result.trafficPercent = percent(result.measuredTraffic, result.networkCapacity);
  return result;
}

export function gauge(title, value, subtitle, ratio, color, symbol) {
  const number = ratio === null ? "!" : ratio > 0 && ratio < .1 ? "<0.1" : String(Number(ratio.toFixed(1)));
  const display = ratio === null ? stateName("amber") : `${number}%`;
  return `<article class="gauge-card"><div class="gauge-heading">${icon(symbol)}<h2>${escape(title)}</h2></div><div class="gauge-content"><svg viewBox="0 0 120 120" class="gauge ${escape(color)} ${ratio === null ? "unknown" : ""}" role="img" aria-label="${escape(title)} ${escape(display)}"><circle class="gauge-track" cx="60" cy="60" r="49"></circle><circle class="gauge-value" cx="60" cy="60" r="49" pathLength="100" stroke-dasharray="${ratio ?? 0} 100" transform="rotate(-90 60 60)"></circle><text x="60" y="63" text-anchor="middle" class="gauge-number">${escape(number)}<tspan class="gauge-unit">${ratio === null ? "" : "%"}</tspan></text></svg><div class="gauge-caption"><strong>${value==="—"?status("amber"):escape(value)}</strong><span>${escape(subtitle)}</span></div></div></article>`;
}

export function properties(rows) {
  return `<dl class="properties">${rows.filter(([,value]) => value !== undefined && value !== null && value !== "").map(([label,value]) => `<div><dt>${escape(label)}</dt><dd>${escape(value)}</dd></div>`).join("")}</dl>`;
}

export function details(resource, context) {
  const data = resource.details || {}, node = data.status?.nodeInfo || {};
  const kind = names[resource.kind] || ({machine:"Node","net-interface":"Network interface",gateway:"Gateway",workspace:"Workspace"})[resource.kind] || "Linked resource";
  const rows = [
    ["Type",kind], ["Device",context.host], ["Group",resource.group], ["Namespace",resource.namespace],
    ["Operating system",data.platform ? platformName(data.platform) : node.osImage], ["Architecture",data.arch || node.architecture],
    ["Processor",data.cpuCount ? `${data.cpuCount} cores` : undefined], ["Memory",data.memoryBytes ? bytes(data.memoryBytes) : undefined],
    ["Available memory",data.availableMemoryBytes !== undefined ? bytes(data.availableMemoryBytes) : undefined],
    ["Filesystem",data.filesystem], ["Mount point",data.mountPoint || context.mount?.target], ["Storage path",data.root],
    // 교시: "최소한의 깔끔하고 우아하고 정렬된 디자인으로 구현한다."
    ["Endpoint",data.source], ["Hardware address",data.mac === "00:00:00:00:00:00" ? undefined : data.mac],
    ["Address",Array.isArray(data.addresses) ? data.addresses.join(", ") : undefined],
    // 교시: "이렇게 생성한 인터페이스는 Windows/Linux/맥에서 네트워크 인터페이스로 인식될 수 있어야 하며"
    // 교시: "모든 UI/UX 는 KISS 철학에 맞춰 최소화되어야 한다."
    ["VPN",data.vpn?.protocol], ["MTU",context.vpnOptions ? undefined : data.vpn?.mtu],
    ["Keepalive",data.vpn && !context.vpnOptions ? `${data.vpn.keepalive} s` : undefined],
    ["VPN devices",data.vpn ? `${data.vpn.peers.length}` : undefined],
    ["Storage provisioner",data.provisioner || data.spec?.csi?.driver], ["Storage class",data.spec?.storageClassName],
    ["Capacity",data.spec?.capacity?.storage], ["Volume",data.spec?.volumeName],
    ["Access mode",data.spec?.accessModes?.map(mode => ({ReadWriteOnce:"Read and write from one node",ReadWriteMany:"Read and write from many nodes",ReadOnlyMany:"Read from many nodes",ReadWriteOncePod:"Read and write from one workload"})[mode] || mode).join(", ")],
    ["Cluster",data.context], ["Last seen",context.updated],
  ];
  const description = ({node:"Compute resources and connection state of this device.",network:"A network that links the device with other resources.",kubernetes:"A cluster that manages nodes, workloads and storage together.","block-device":"A disk that stores files and application data.","wasm-direct-fs":"A filesystem that keeps workspace files and connects from many devices.",cephfs:"A distributed filesystem shared by many devices.","storage-class":"The provisioner and policy applied to new storage.","persistent-volume":"Persistent storage provided by the cluster.","persistent-volume-claim":"A persistent storage claim for workloads."})[resource.kind] || "A resource linked inside the workspace. The topology shows its links.";
  return `<div class="detail-summary"><span class="detail-symbol">${icon(symbols[resource.kind] || "network")}</span><div><h3>${escape(resource.name || resource.hostname || kind)}</h3>${status(context.color)}</div></div><p class="detail-description">${description}</p>${context.capacity || ""}${properties(rows)}${data.status?.conditions?.length ? `<section class="detail-section"><h3>Health checks</h3>${data.status.conditions.map(condition => `<div class="condition">${status(condition.type === "Ready" ? condition.status === "True" ? "green" : condition.status === "Unknown" ? "amber" : "red" : condition.status === "False" ? "green" : "amber")}<span>${escape(({Ready:"Node ready",MemoryPressure:"Memory headroom",DiskPressure:"Disk headroom",PIDPressure:"Process headroom",NetworkUnavailable:"Network reachable"})[condition.type] || "Service check")}</span></div>`).join("")}</section>` : ""}`;
}

// The management plane joins independent discovered networks without claiming
// an observed physical link. Inventory and graph identities remain unchanged.
export const vpnLinkLabels = {
  l3_direct:"L3 직통",
  vpn_direct:"VPN 직통",
  via:"경유",
  down:"끊김",
  unknown:"미확인",
};

const legacyVpnTransport = {udpDirect:"unknown",disconnected:"down"};

export function topology(records, resources, base, workspaceName = "Workspace", compact = false) {
  records=records.map(record=>{
    const node=Object.values(record.snapshot?.resources || {}).find(resource=>resource.kind==="node"&&resource.details?.platform===record.info.platform);
    return node?{...record,info:{...record.info,name:node.name,machine:node.machine}}:record;
  }).sort((a,b)=>a.info.id.localeCompare(b.info.id));
  resources=[...resources].sort((a,b)=>(a.controller || "").localeCompare(b.controller || "") || a.id.localeCompare(b.id));
  const vertices = new Map(), edges = [], edgeLookup = new Map();
  const controllers = new Map(records.map(record=>[record.info.id,record]));
  const add = vertex => {
    if (!vertices.has(vertex.id))vertices.set(vertex.id, vertex);
  };
  const connect = (from, to, kind, label, line = "solid") => {
    if(compact && (!vertices.has(from) || !vertices.has(to)))return;
    if(from===to)return;
    let targets=edgeLookup.get(from);
    if(!targets){targets=new Map();edgeLookup.set(from,targets);}
    let kinds=targets.get(to);
    if(!kinds){kinds=new Map();targets.set(to,kinds);}
    let index=kinds.get(kind);
    if(index===undefined){index=edges.length;kinds.set(kind,index);}
    edges[index]={from,to,kind,label,line};
  };
  const root = "view:workspace";
  add({id:root,kind:"workspace",name:workspaceName,color:"green"});
  const graphs = [{graph:base,owner:root}];
  const hosts=new Map(records.map(record=>[record.info.id,deviceHost(record,records)]));
  // 교시: "토폴로지에 PC 와 DESKTOP-G1FCDN8 가 따로 있는게 정상으로 보이냐?"
  const hostOf=id=>hosts.get(id)?.info.id || id;
  const ownerOf=id=>{
    if(!id)return root;
    const host=hosts.get(id),uuid=host && deviceNode(host)?.uuid;
    return uuid?`view:host:uuid:${uuid.toLowerCase()}`:`view:host:${hostOf(id)}`;
  };
  const aliases = new Map(), machines=new Map(), hostnames=new Map(), identities=new Map();
  const alias=(owner,id)=>aliases.get(owner)?.get(id);
  const link=(owner,id,target)=>{
    let table=aliases.get(owner);
    if(!table){table=new Map();aliases.set(owner,table);}
    table.set(id,target);
  };
  const scoped = (owner,id) => `view:resource:${owner}/${id}`;
  for(const record of records) {
    const host=hosts.get(record.info.id),owner=ownerOf(record.info.id),machine=record.info.machine;
    const name=record.info.name.toLowerCase(),uuid=deviceNode(record)?.uuid;
    hostnames.set(name,hostnames.has(name)&&hostnames.get(name)!==owner?null:owner);
    // 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고"
    if(uuid)identities.set(uuid.toLowerCase(),owner);
    machines.set(machine,machines.has(machine)&&machines.get(machine)!==owner?null:owner);
    add({id:owner,kind:"machine",name:deviceName(host),controller:host.info.id,color:host.color,platform:host.info.platform});
    connect(root,owner,"management","Workspace management link","dashed");
    for(const feature of record.info.subsystems || []) {
      const id=scoped(owner,`feature:${record.info.id}:${feature}`);
      if(compact) {
        const vertex=vertices.get(owner);
        vertex.inventoryCount=(vertex.inventoryCount || 0)+1;
      } else {
        add({id,kind:"feature",name:feature,controller:record.info.id,host:owner,color:record.color});
        connect(owner,id,"inventory","Function reported by the controller","dashed");
      }
    }
    graphs.push({graph:record.snapshot?.graph,owner,controller:record.info.id});
  }
  // 교시: "VPN 활성화 시 네트워크 토폴로지에도 점선으로 표기해야 한다."
  const vpnPairs = new Map();
  for(const resource of resources)for(const peer of resource.details?.vpn?.peers || []) {
    if(!controllers.has(resource.controller) || !controllers.has(peer.controller))continue;
    const [first,second]=[resource.controller,peer.controller].sort();
    const [from,to]=[ownerOf(first),ownerOf(second)].sort();
    if(from===to)continue;
    const key=JSON.stringify([first,second]);
    if(!vpnPairs.has(key))vpnPairs.set(key,{from,to,reports:new Map()});
    const offline=controllers.get(resource.controller).color==="red" || controllers.get(peer.controller).color==="red";
    const uncertain=peer.stale || resource.details.observationStale || controllers.get(resource.controller).color==="amber" || controllers.get(peer.controller).color==="amber";
    const transport=peer.path ?? peer.transport;
    vpnPairs.get(key).reports.set(resource.controller,offline?"down":
      uncertain?"unknown":
      Object.hasOwn(legacyVpnTransport,transport)?legacyVpnTransport[transport]:
      transport ?? (peer.connected===false?"down":"unknown"));
  }
  // Direct links require observations from both peers. Via already reports
  // an authenticated round trip through the selected hop.
  const hostLinks = new Map();
  for(const {from,to,reports} of vpnPairs.values()) {
    const transports=[...reports.values()];
    const [first,second]=transports;
    const state=transports.includes("via")?"via":first===second && Object.hasOwn(vpnLinkLabels,first)?first:
      transports.includes("down")?"down":transports.length<2 || transports.includes("unknown")?"unknown":"down";
    const key=JSON.stringify([from,to]);
    const previous=hostLinks.get(key);
    if(!previous || previous.state==="down")hostLinks.set(key,{from,to,state});
  }
  for(const {from,to,state} of hostLinks.values())connect(from,to,"vpn",vpnLinkLabels[state],state);
  // Cloned OS images may share machine-id. Scope their inventory to the
  // reporting host; only a unique hardware/host identity joins observations.
  for(const {graph,owner,controller} of graphs) {
    const record=controllers.get(controller);
    for(const vertex of graph?.vertices || []) {
      if(vertex.kind!=="machine")continue;
      const machine=vertex.machine_id || vertex.machineId;
      const target=record&&vertex.realm!=="foreign"&&machine===record.info.machine?owner:
        identities.get((vertex.product_uuid || "").toLowerCase()) || hostnames.get((vertex.hostname || "").toLowerCase()) || machines.get(machine);
      if(target)link(owner,vertex.id,target);
    }
  }
  for(const resource of resources)if(resource.kind==="node") {
    const owner=ownerOf(resource.controller),info=resource.details?.status?.nodeInfo;
    const target=info?identities.get((info.systemUUID || "").toLowerCase()) || hostnames.get(resource.name.toLowerCase()) || machines.get(info.machineID):
      controllers.has(resource.controller)&&controllers.get(resource.controller).info.machine===resource.machine?owner:machines.get(resource.machine);
    if(target)link(owner,resource.sourceId || resource.id,target);
  }
  const observed = new Map();
  for (const resource of resources) {
    const uid = resource.details?.metadata?.uid;
    if (!uid) continue;
    const owner = ownerOf(resource.controller);
    const existing = alias(owner, resource.sourceId || resource.id);
    if (existing) observed.set(uid, existing);
  }
  for (const resource of resources) {
    const uid = resource.details?.metadata?.uid;
    if (!uid) continue;
    const owner = ownerOf(resource.controller);
    const key = scoped(owner, resource.sourceId || resource.id);
    if (!observed.has(uid)) observed.set(uid, key);
    link(owner, resource.sourceId || resource.id, observed.get(uid));
  }
  // The overview keeps host connections and inventory counts. Count the
  // same scoped observations without allocating their hidden graph nodes.
  if(compact) {
    const counted=new Map(),shared=new Set();
    const count=(owner,id,controller,size=1)=>{
      const target=alias(owner,id),vertex=target&&vertices.get(target);
      if(vertex)return vertex;
      let seen=shared;
      if(!target) {
        seen=counted.get(owner);
        if(!seen){seen=new Set();counted.set(owner,seen);}
      }
      const key=target || id;
      if(!seen.has(key)) {
        seen.add(key);
        const host=vertices.get(ownerOf(controller));
        if(host)host.inventoryCount=(host.inventoryCount || 0)+size;
      }
    };
    for(const {graph,owner,controller} of graphs)for(const vertex of graph?.vertices || [])count(owner,vertex.id,controller,vertex.members?.length || 1);
    for(const {graph,owner} of graphs)for(const edge of graph?.edges || []) {
      const from=alias(owner,edge.from),to=alias(owner,edge.to);
      if(vertices.has(from)&&vertices.has(to))connect(from,to,edge.kind || "network",edge.kind==="contains"?"Containment":"Surveyed link",edge.line || "solid");
    }
    for(const resource of resources) {
      const owner=ownerOf(resource.controller);
      const vertex=count(owner,resource.sourceId || resource.id,resource.controller);
      if(vertex && (!vertex.resource || vertex.controller===resource.controller))vertex.resource=resource;
    }
    return {vertices:[...vertices.values()],edges};
  }
  const resolve=(owner,id)=>{
    let target=alias(owner,id);
    if(!target){target=scoped(owner,id);link(owner,id,target);}
    return target;
  };
  for(const {graph,owner,controller} of graphs)for(const vertex of graph?.vertices || []) {
    const id=resolve(owner,vertex.id);
    add({...vertex,id,controller,host:ownerOf(controller),color:topologyVertexColor(vertex,controllers.get(controller)?.color)});
  }
  for(const {graph,owner} of graphs)for(const edge of graph?.edges || []) {
    const from=resolve(owner,edge.from),to=resolve(owner,edge.to);
    if(vertices.has(from)&&vertices.has(to))connect(from,to,edge.kind || "network",edge.kind==="contains"?"Containment":"Surveyed link",edge.line || "solid");
  }
  for(const resource of resources) {
    const owner=ownerOf(resource.controller);
    const id=resolve(owner,resource.sourceId || resource.id),vertex=vertices.get(id);
    const color=stateOf(resource,controllers.get(resource.controller)?.color!=="red");
    if(vertex) {
      if(!vertex.resource || vertex.controller===resource.controller)vertex.resource=resource;
      if(!vertex.id.startsWith("view:host:")){vertex.color=color;vertex.name=resourceName(resource);}
      continue;
    }
    add({id,kind:resource.kind,name:resourceName(resource),resource,controller:resource.controller,host:ownerOf(resource.controller),color});
    connect(vertices.has(owner)?owner:root,id,"inventory","Resource surveyed by the device","dashed");
  }
  // A disconnected component still belongs to the controller that discovered
  // it. Connect one representative, retaining every observed edge within it.
  const rows=[...vertices.values()],indices=new Map();
  const parents=new Uint32Array(rows.length),ranks=new Uint8Array(rows.length);
  for(let index=0;index<rows.length;index++){indices.set(rows[index].id,index);parents[index]=index;}
  const component=index=>{while(parents[index]!==index){parents[index]=parents[parents[index]];index=parents[index];}return index;};
  const join=(from,to)=>{
    let left=component(from),right=component(to);if(left===right)return;
    if(ranks[left]<ranks[right])[left,right]=[right,left];
    parents[right]=left;if(ranks[left]===ranks[right])ranks[left]++;
  };
  for(const edge of edges)join(indices.get(edge.from),indices.get(edge.to));
  const origin=indices.get(root);
  for(let index=0;index<rows.length;index++)if(component(index)!==component(origin)) {
    const vertex=rows[index],owner=ownerOf(vertex.controller);
    const from=vertices.has(owner)?owner:root;
    connect(from,vertex.id,"inventory","Survey scope","dashed");join(indices.get(from),index);
  }
  return {vertices:rows,edges};
}

// Keep the discovered edges and resource observations when only a
// controller's connection signal or display name changes.
function topologyVertexColor(vertex, connection = "amber") {
  if(connection==="red" || vertex.present===false || vertex.linkUp===false ||
    ["down","lowerlayerdown","notpresent","disconnected"].includes(String(vertex.oper_state || "").toLowerCase()))return "red";
  return connection;
}

export function topologyState(graph, records) {
  const controllers=new Map(records.map(record=>[record.info.id,record]));
  const hostName=vertex=>{const record=controllers.get(vertex.controller);return record?record.label || vertex.resource?.name || deviceName(record):vertex.name;};
  const excludedHosts=new Set(graph.vertices.filter(vertex=>vertex.id.startsWith("view:host:") &&
    (excludedDevice(hostName(vertex)) || excludedDevice(vertex.name))).map(vertex=>vertex.id));
  let vertices;
  for(let index=0;index<graph.vertices.length;index++) {
    const vertex=graph.vertices[index];
    const host=vertex.id.startsWith("view:host:"),record=controllers.get(vertex.controller);
    const name=host?hostName(vertex):vertex.name;
    if(excludedHosts.has(vertex.id) || excludedHosts.has(vertex.host)) {
      if(vertex.excluded && vertex.color==="gray" && name===vertex.name)continue;
      vertices ??= graph.vertices.slice();
      vertices[index]={...vertex,color:"gray",excluded:true,...(host?{name}:{})};
      continue;
    }
    const connection=controllers.get(vertex.resource?.controller || vertex.controller)?.color;
    const resourceColor=vertex.resource && stateOf(vertex.resource,connection!=="red");
    const color=vertex.id==="view:workspace"?vertex.color:host?
      (record?.color==="green" && resourceColor ? resourceColor : record?.color || "amber"):
      resourceColor==="red"?resourceColor:topologyVertexColor(vertex,resourceColor==="amber" || connection==="amber"?"amber":connection);
    if(color===vertex.color && name===vertex.name)continue;
    vertices ??= graph.vertices.slice();
    vertices[index]=host?{...vertex,color,name}:{...vertex,color};
  }
  return vertices?{...graph,vertices}:graph;
}

export function layout(graph, width = 1100, height = 650) {
  const positions = new Map(), adjacent = new Map(graph.vertices.map(vertex => [vertex.id,[]]));
  for (const edge of graph.edges) { adjacent.get(edge.from)?.push(edge.to); adjacent.get(edge.to)?.push(edge.from); }
  const root = graph.vertices.find(vertex => vertex.kind === "workspace")?.id || graph.vertices[0]?.id;
  if (!root) return positions;
  const children = new Map(graph.vertices.map(vertex => [vertex.id,[]])), depth = new Map([[root,0]]), queue = [root];
  for (let i=0;i<queue.length;i++) for (const id of adjacent.get(queue[i]) || []) if (!depth.has(id)) { depth.set(id,depth.get(queue[i])+1); children.get(queue[i]).push(id);queue.push(id); }
  const weight = new Map();
  for (const id of [...queue].reverse()) weight.set(id,Math.max(1,children.get(id).reduce((sum,child) => sum+weight.get(child),0)));
  const maxDepth = Math.max(1,...depth.values()), radius = Math.min(width,height)/2-60;
  const place = (id, start, end) => {
    const angle = (start+end)/2, distance = radius * depth.get(id)/maxDepth;
    positions.set(id,{x:width/2+Math.cos(angle)*distance,y:height/2+Math.sin(angle)*distance});
    let next=start;
    for (const child of children.get(id)) { const span=(end-start)*weight.get(child)/weight.get(id);place(child,next,next+span);next+=span; }
  };
  place(root,-Math.PI/2,Math.PI*1.5);
  return positions;
}
