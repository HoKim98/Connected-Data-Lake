// 교시: "여기서 대시보드는 콘솔의 것과 그대로 연동"
const vscode = acquireVsCodeApi();
const content = document.querySelector("#content"), title = document.querySelector("#title"), actions = document.querySelector("#actions");
let state, draft, pressing = false, actionsMarkup = "";
// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
function setActions(markup) {
  if (actionsMarkup === markup) return;
  actionsMarkup = markup; actions.innerHTML = markup;
}
const send = message => vscode.postMessage(message);
const escape = value => String(value ?? "").replace(/[&<>"']/g, value => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[value]));
const bytes = value => { const scale = Math.max(0, Math.min(4, Math.floor(Math.log2(Math.max(1, value)) / 10))); return `${(value / 1024 ** scale).toLocaleString("en", {maximumFractionDigits: 1})} ${["B","KiB","MiB","GiB","TiB"][scale]}`; };
const button = (label, action, id = "", secondary = true) => `<button class="${secondary ? "secondary" : ""}" data-action="${action}" data-id="${escape(id)}">${label}</button>`;
const row = (name, detail, value = "") => `<div class="row"><div><strong>${escape(name)}</strong><span class="muted">${escape(detail)}</span></div><span>${value}</span></div>`;
const metric = (name, value, detail, percent) => `<div class="metric"><h2>${escape(name)}</h2><div class="value">${escape(value)}</div><div class="muted">${escape(detail)}</div>${percent === undefined ? "" : `<meter min="0" max="100" value="${percent}"></meter>`}</div>`;
const deviceName = value => value.label || value.info.name;

function render() {
  if (!state) return;
  const {snapshot, page, signedIn} = state;
  if (page.view !== "dashboard" || !signedIn || !snapshot) setActions("");
  if (!signedIn) {
    title.textContent = "Your workspace in VS Code";
    content.innerHTML = `<section class="empty"><p>Connect your account to access Data Pond.</p>${button("Sign In", "signIn", "", false)}</section>`;
    return;
  }
  if (!snapshot) { title.textContent = "Data Pond"; content.innerHTML = ""; return; }
  const devices = snapshot.controllers, resources = snapshot.resources;
  const samples = devices.map(value => value.telemetry).filter(Boolean);
  const disks = samples.flatMap(value => value.disks || []);
  const sum = name => samples.reduce((total, value) => total + (value[name] || 0), 0);
  const cpu = sum("cpuCount"), busy = samples.reduce((total, value) => total + value.cpuCount * value.cpuPercent / 100, 0);
  const memory = sum("totalMemoryBytes"), available = sum("availableMemoryBytes");
  const storage = disks.reduce((total, value) => total + value.totalBytes, 0), free = disks.reduce((total, value) => total + value.availableBytes, 0);
  const networks = samples.flatMap(value => value.networks || []);
  const traffic = networks.reduce((total, value) => total + value.receivedBytesPerSecond + value.transmittedBytesPerSecond, 0);
  const defaults = {cpu:"CPU",memory:"Memory",storage:"Storage",traffic:"Traffic",resources:"Resources",topology:"Connections",attention:"Activity",volumes:"Filesystems",desktops:"Remote Desktops",security:"Account"};
  function widget(item) {
    const name = item.title || defaults[item.kind];
    if (item.kind === "cpu") return metric(name, `${busy.toFixed(1)} / ${cpu}`, "CPU cores", cpu ? busy / cpu * 100 : 0);
    if (item.kind === "memory") return metric(name, bytes(memory - available), `${bytes(memory)} total`, memory ? (memory - available) / memory * 100 : 0);
    if (item.kind === "storage") return metric(name, bytes(storage - free), `${bytes(free)} available`, storage ? (storage - free) / storage * 100 : 0);
    if (item.kind === "traffic") return metric(name, `${(traffic * 8 / 1e6).toFixed(1)} Mbps`, `${networks.length} network interfaces`);
    if (item.kind === "resources") return `<h2>${escape(name)}</h2><div class="summary">${[[devices.length,"Devices"],[resources.length,"Resources"],[snapshot.counts.mounts,"Mounts"],[snapshot.counts.vpn,"VPN"],[snapshot.counts.desktops,"Desktop sessions"]].map(([value,label]) => `<div><strong>${value}</strong><span class="muted">${label}</span></div>`).join("")}</div>`;
    if (item.kind === "volumes") return `<h2>${escape(name)}</h2>${disks.map(value => row(value.mountPoint || value.name, `${bytes(value.availableBytes)} available`, bytes(value.totalBytes))).join("")}`;
    if (item.kind === "desktops" || item.kind === "topology") return `<h2>${escape(name)}</h2>${devices.map(value => row(deviceName(value), value.info.platform, `${value.telemetry?.desktopSessions || 0} sessions`)).join("")}`;
    if (item.kind === "security") return `<h2>${escape(name)}</h2>${row(snapshot.user.name || snapshot.user.username, snapshot.user.email || "", "Keycloak")}`;
    if (item.kind === "attention") return `<h2>${escape(name)}</h2>${devices.map(value => row(deviceName(value), value.stopped ? "Stopped" : "Connected")).join("")}`;
    return "";
  }
  if (page.view === "dashboard") {
    const selected = snapshot.dashboards.pages.find(value => value.id === (page.id || snapshot.dashboards.default));
    if (!selected) {
      setActions("");
      title.textContent = "Dashboards";
      content.innerHTML = `<div class="gallery">${snapshot.dashboards.pages.map(value => button(escape(value.name), "dashboard", value.id)).join("")}</div>`;
      return;
    }
    const dashboard = draft?.id === selected.id ? draft : selected;
    title.textContent = selected.name;
    setActions(draft ? button("Save layout", "save", selected.id, false) + button("Cancel", "cancel") :
      button("Edit layout", "edit", selected.id) + button(snapshot.dashboards.default === selected.id ? "Default dashboard" : "Set as default", "dashboard-default", selected.id) + button(snapshot.dashboards.menu.includes(selected.id) ? "Unpin" : "Pin", "dashboard-pin", selected.id));
    content.innerHTML = `<div class="grid">${dashboard.widgets.map(value => `<section class="card" data-kind="${escape(value.kind)}" data-widget="${escape(value.id)}">${draft ? `<div class="layout-tools">${["x","y","w","h"].map(key => `<label>${key.toUpperCase()} <input type="number" data-field="${key}" min="${key === "w" || key === "h" ? 1 : 0}" max="${({x: state.grid.columns - value.w, y: state.grid.rows - value.h, w: state.grid.columns - value.x, h: state.grid.rows - value.y})[key]}" value="${value[key]}"></label>`).join("")}</div>` : ""}${widget(value)}</section>`).join("")}</div>`;
    for (const element of content.querySelectorAll("[data-widget]")) {
      const item = dashboard.widgets.find(value => value.id === element.dataset.widget);
      element.style.gridColumn = `${item.x + 1} / span ${item.w}`;
      element.style.gridRow = `${item.y + 1} / span ${item.h}`;
    }
    return;
  }
  if (page.view === "account") {
    title.textContent = "Account";
    content.innerHTML = `<section class="card">${row(snapshot.user.name || snapshot.user.username, snapshot.user.email || "")}${row("Account", snapshot.user.username)}${row("Controllers", devices.length)}</section>`;
  } else if (page.view === "devices" || page.view === "desktops") {
    title.textContent = page.view === "devices" ? "Devices" : "Remote Desktops";
    content.innerHTML = `<div class="list">${devices.map(value => `<section class="card">${row(deviceName(value), `${value.info.platform} ${value.info.arch}`, `${value.telemetry?.desktopSessions || 0} sessions`)}${page.view === "desktops" ? button("Connect", "desktop-open", value.info.id, false) : ""}</section>`).join("")}</div>`;
  } else if (page.view === "files") {
    title.textContent = "Filesystems";
    actions.innerHTML = button("Browse files", "files", "", false);
    content.innerHTML = `<section class="card">${disks.map(value => row(value.mountPoint || value.name, `${value.filesystem} ${bytes(value.availableBytes)} available`, bytes(value.totalBytes))).join("")}</section>${snapshot.mounts.length ? `<section class="card">${snapshot.mounts.map(value => row(value.target, value.path || value.resource, button("Unmount", "unmount", value.id))).join("")}</section>` : ""}`;
  } else if (page.view === "topology") {
    // 교시: "좌측 패널 (콘솔의 메뉴/탭 기능을 대체, 즉 vscode 에 맞춘 콘솔 재구현)"
    title.textContent = "Topology";
    content.innerHTML = `<div class="list">${devices.map(device => {
      const graph = device.snapshot?.graph || {vertices: [], edges: []};
      const names = new Map(graph.vertices.map(vertex => [vertex.id, vertex.name || vertex.hostname || vertex.kind]));
      const connections = graph.edges.map(edge => row(`${names.get(edge.from) || edge.from} → ${names.get(edge.to) || edge.to}`, edge.kind || "Connection"));
      const vpn = resources.filter(resource => resource.controller === device.info.id).flatMap(resource => resource.details?.vpn?.peers || []).filter(peer => peer.connected);
      for (const peer of vpn) connections.push(row(`${deviceName(device)} → ${deviceName(devices.find(value => value.info.id === peer.controller) || {info: {name: peer.controller}})}`, "VPN"));
      return `<section class="card"><h2>${escape(deviceName(device))}</h2>${connections.join("")}</section>`;
    }).join("")}</div>`;
  } else {
    title.textContent = "Resources";
    content.innerHTML = `<table><thead><tr><th>Name</th><th>Kind</th><th>Group</th></tr></thead><tbody>${resources.map(value => `<tr><td>${escape(value.name)}</td><td>${escape(value.kind)}</td><td>${escape(value.group)}</td></tr>`).join("")}</tbody></table>`;
  }
}
window.addEventListener("message", event => {
  const message = event.data;
  // 교시: "여기서 대시보드는 콘솔의 것과 그대로 연동"
  if (message.type === "state") {
    const changed = state && (state.page.view !== message.page.view || state.page.id !== message.page.id);
    state = message;
    // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
    vscode.setState({page: message.page});
    if (changed) draft = undefined;
    if (!draft && !pressing) render();
  }
  if (message.type === "dashboard-saved" && draft?.id === message.id && JSON.stringify(draft.widgets) === JSON.stringify(message.widgets)) { draft = undefined; render(); }
});
// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// Complete the click before applying the latest controller snapshot.
document.addEventListener("pointerdown", () => { pressing = true; });
document.addEventListener("pointerup", () => {
  pressing = false;
  setTimeout(() => { if (!draft) render(); }, 0);
});
document.addEventListener("pointercancel", () => { pressing = false; if (!draft) render(); });
document.addEventListener("click", event => {
  const target = event.target.closest("[data-action]");
  if (!target) return;
  const action = target.dataset.action, id = target.dataset.id;
  if (action === "edit") { draft = structuredClone(state.snapshot.dashboards.pages.find(value => value.id === id)); render(); }
  else if (action === "cancel") { draft = undefined; render(); }
  else if (action === "save") send({type: "dashboard-layout", id, widgets: draft.widgets});
  else if (action === "dashboard") send({type: "navigate", page: {view: "dashboard", id}});
  else send({type: action, id});
});
document.addEventListener("change", event => {
  if (!event.target.dataset.field || !draft) return;
  const item = draft.widgets.find(value => value.id === event.target.closest("[data-widget]").dataset.widget);
  // 교시: "여기서 대시보드는 콘솔의 것과 그대로 연동"
  const field = event.target.dataset.field, previous = item[field];
  item[field] = Math.max(Number(event.target.min), Math.min(Number(event.target.max), Math.round(Number(event.target.value))));
  if (draft.widgets.some(other => other !== item && item.x < other.x + other.w && other.x < item.x + item.w && item.y < other.y + other.h && other.y < item.y + item.h)) item[field] = previous;
  render();
});
send({type: "ready"});
