// 교시: "클릭한 경우 vscode extension 전용 대시보드로 안내, 여기서 대시보드는 콘솔의 것과 그대로 연동"
// The extension's own dashboard renders the controller's shared layout in the VS Code theme.
const vscode = acquireVsCodeApi();
const root = document.getElementById("dashboard");
const escape = value => String(value ?? "").replace(/[&<>"']/g, character => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"})[character]);
const bytes = value => {
  const number = Math.max(0, Number(value) || 0);
  const exponent = number < 1024 ? 0 : Math.min(5, Math.floor(Math.log2(number) / 10));
  return `${(number / 1024 ** exponent).toLocaleString("en-US", {maximumFractionDigits: exponent > 1 ? 1 : 0})} ${["B", "KiB", "MiB", "GiB", "TiB", "PiB"][exponent]}`;
};
const percent = (part, total) => total > 0 ? Math.min(100, Math.max(0, part / total * 100)) : 0;
const action = value => escape(JSON.stringify(value));
const section = id => action({type: "navigate", page: {view: "section", section: id}});
const name = record => record.label || record.info.name;
let state;

function aggregate(hosts) {
  const metric = {cores: 0, busy: 0, memory: 0, free: 0, storage: 0, available: 0, received: 0, transmitted: 0, capacity: 0, sessions: 0, disks: []};
  for (const host of hosts) {
    const sample = host.telemetry || {};
    metric.cores += sample.cpuCount || 0;
    metric.busy += (sample.cpuCount || 0) * (sample.cpuPercent || 0) / 100;
    metric.memory += sample.totalMemoryBytes || 0;
    metric.free += sample.availableMemoryBytes || 0;
    metric.sessions += sample.desktopSessions || 0;
    for (const disk of sample.disks || []) {
      metric.storage += disk.totalBytes || 0; metric.available += disk.availableBytes || 0;
      metric.disks.push({...disk, host: name(host), controller: host.info.id});
    }
    for (const network of sample.networks || []) {
      metric.received += network.receivedBytesPerSecond || 0; metric.transmitted += network.transmittedBytesPerSecond || 0;
      metric.capacity += (network.capacityBitsPerSecond || 0) / 8;
    }
  }
  metric.disks.sort((a, b) => a.availableBytes / a.totalBytes - b.availableBytes / b.totalBytes);
  return metric;
}

function gauge(title, value, detail, level) {
  return `<div class="metric"><h2>${escape(title)}</h2><div class="value">${escape(value)}</div><div class="bar" data-level="${level}"><span></span></div><span class="muted">${escape(detail)}</span></div>`;
}

function panel(title, target, body) {
  return `<div class="panel-head"><h2>${escape(title)}</h2>${target ? `<button class="secondary" data-action="${section(target)}">View all</button>` : ""}</div>${body}`;
}

// 교시: "VPN 활성화 시 네트워크 토폴로지에도 점선으로 표기해야 한다."
function topology(hosts, resources) {
  const size = 240, center = size / 2, radius = 84;
  const points = hosts.map((host, index) => {
    const angle = 2 * Math.PI * index / Math.max(1, hosts.length) - Math.PI / 2;
    return {id: host.info.id, label: name(host), x: center + radius * Math.cos(angle), y: center + radius * Math.sin(angle)};
  });
  const links = points.map(point => `<line class="link" x1="${center}" y1="${center}" x2="${point.x}" y2="${point.y}"></line>`);
  for (const resource of resources) for (const peer of resource.details?.vpn?.peers || []) {
    const from = points.find(point => point.id === resource.controller), to = points.find(point => point.id === peer.controller);
    if (peer.connected && from && to) links.push(`<line class="link vpn" x1="${from.x}" y1="${from.y}" x2="${to.x}" y2="${to.y}"></line>`);
  }
  const nodes = points.map(point => `<circle class="node" cx="${point.x}" cy="${point.y}" r="7"></circle><text x="${point.x}" y="${point.y + 22}">${escape(point.label)}</text>`);
  return `<svg class="topology" viewBox="0 0 ${size} ${size}" role="img" aria-label="Connection map">${links.join("")}<circle class="node hub" cx="${center}" cy="${center}" r="10"></circle>${nodes.join("")}</svg>`;
}

function widget(item, snapshot, metric) {
  const hosts = snapshot.controllers, resources = snapshot.resources;
  const title = fallback => item.title || fallback;
  if (item.kind === "cpu") return gauge(title("Compute"), metric.cores ? `${metric.busy.toFixed(1)} / ${metric.cores} cores` : "0 cores", "All connected devices", percent(metric.busy, metric.cores));
  if (item.kind === "memory") return gauge(title("Memory"), bytes(metric.memory - metric.free), `${bytes(metric.memory)} total`, percent(metric.memory - metric.free, metric.memory));
  if (item.kind === "storage") return gauge(title("Storage"), bytes(metric.storage - metric.available), `${bytes(metric.available)} available`, percent(metric.storage - metric.available, metric.storage));
  if (item.kind === "traffic") return gauge(title("Traffic"), `${((metric.received + metric.transmitted) * 8 / 1e6).toFixed(1)} Mbps`, `In ${bytes(metric.received)}/s, Out ${bytes(metric.transmitted)}/s`, percent(metric.received + metric.transmitted, metric.capacity));
  if (item.kind === "resources") {
    const count = kind => resources.filter(resource => resource.kind === kind).length;
    const rows = [["Nodes", hosts.length, "devices"], ["Filesystems", metric.disks.length, "files"], ["Network", count("network"), "topology"], ["Cluster", count("kubernetes"), "resources"],
      ["Account", snapshot.user?.name || "", "account"], ["Remote desktop", `${metric.sessions} sessions`, "desktops"]];
    return `${item.title ? `<h2>${escape(item.title)}</h2>` : ""}<div class="summary">${rows.map(([label, value, target]) => `<button class="secondary" data-action="${section(target)}">${escape(label)} <strong>${escape(value)}</strong></button>`).join("")}</div>`;
  }
  if (item.kind === "topology") return panel(title("Connection map"), "topology", topology(hosts, resources));
  if (item.kind === "attention") {
    const rows = metric.disks.filter(disk => disk.totalBytes && disk.availableBytes / disk.totalBytes < 0.1)
      .map(disk => `<div class="row"><span><strong>${escape(disk.host)}</strong><span class="muted">${escape(disk.name)}, ${bytes(disk.availableBytes)} available</span></span></div>`);
    return panel(title("Attention"), "", `<div class="list">${rows.join("") || `<div class="row"><span><strong>All clear</strong><span class="muted">Every device and filesystem is healthy.</span></span></div>`}</div>`);
  }
  if (item.kind === "volumes") return panel(title("Free storage"), "files", `<div class="list">${metric.disks.map(disk => `<div class="row"><span><strong>${escape(disk.host)}</strong><span class="muted">${escape(disk.name)} (${escape(disk.mountPoint)})</span></span><span class="capacity"><div class="bar" data-level="${percent(disk.totalBytes - disk.availableBytes, disk.totalBytes)}"><span></span></div><span class="muted">${bytes(disk.availableBytes)} available</span></span></div>`).join("")}</div>`);
  if (item.kind === "desktops") return panel(title("Remote desktop"), "desktops", `<div class="list">${hosts.map(host => `<div class="row"><span><strong>${escape(name(host))}</strong><span class="muted">${host.telemetry?.desktopSessions || 0} sessions</span></span><button data-action="${action({type: "desktop-open", id: host.info.id})}">Open screen</button></div>`).join("")}</div>`);
  // 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다."
  if (item.kind === "security") {
    const issuer = snapshot.accounts?.links?.[0]?.provider?.issuer || "";
    return panel(title("Account"), "account", `<div class="list"><div class="row"><span><strong>${escape(snapshot.user?.name)}</strong><span class="muted">${escape(issuer)}</span></span></div>${hosts.map(host => `<div class="row"><span><strong>${escape(name(host))}</strong><span class="muted">Connected</span></span></div>`).join("")}</div>`);
  }
  return "";
}

function render() {
  const {snapshot, page} = state;
  if (!snapshot) { root.innerHTML = `<header><div><div class="eyebrow">DATA POND</div><h1>Workspace</h1></div></header>`; return; }
  const dashboards = snapshot.dashboards || {pages: []};
  const current = dashboards.pages.find(value => value.id === page.id) || dashboards.pages.find(value => value.id === dashboards.default) || dashboards.pages[0];
  const tabs = dashboards.pages.map(value => `<button class="${value.id === current?.id ? "" : "secondary"}" data-action="${action({type: "navigate", page: {view: "dashboard", id: value.id}})}">${escape(value.name)}</button>`).join("");
  const metric = aggregate(snapshot.controllers);
  const widgets = current?.widgets || [];
  root.innerHTML = `<header><div><div class="eyebrow">DATA POND</div><h1>${escape(current?.name || "Workspace")}</h1></div><nav class="actions">${tabs}</nav></header>` +
    `<section class="grid">${widgets.map(item => `<article class="card" data-kind="${escape(item.kind)}">${widget(item, snapshot, metric)}</article>`).join("")}</section>`;
  // 교시: "여기서 대시보드는 콘솔의 것과 그대로 연동"
  // The console's twelve-column placement positions each widget.
  root.querySelectorAll(".card").forEach((card, index) => {
    const item = widgets[index];
    card.style.gridColumn = `${item.x + 1} / span ${item.w}`;
    card.style.gridRow = `${item.y + 1} / span ${item.h}`;
  });
  root.querySelectorAll(".bar").forEach(bar => { bar.firstElementChild.style.width = `${bar.dataset.level}%`; });
}

window.addEventListener("message", event => {
  if (event.data.type !== "state") return;
  state = event.data;
  vscode.setState({page: state.page});
  render();
});
document.addEventListener("click", event => {
  const target = event.target.closest("[data-action]");
  if (target) vscode.postMessage(JSON.parse(target.dataset.action));
});
vscode.postMessage({type: "ready"});
