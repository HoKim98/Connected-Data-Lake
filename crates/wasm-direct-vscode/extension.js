// 교시: "extension 형태의 콘솔 제어는 console.mobilex.kr 화면을 webview 형태로 띄우는 것을 기본으로 하고"
// Rust owns the account and submits controller I/O through eDMA.
const vscode = require("vscode");
const native = require("./data-pond.node");

function activate(context) {
  const app = native.console();
  const ui = JSON.parse(native.consoleOptions());
  const asset = name => vscode.Uri.joinPath(context.extensionUri, "assets", name);
  const icon = asset("data-pond.png");
  const changes = new vscode.EventEmitter();
  const filesChanged = new vscode.EventEmitter();
  const output = vscode.window.createOutputChannel(app.title);
  let session, connection, registration, snapshot, panel, page = {view: "dashboard"};
  let introduction, installation, signingIn, refreshing, renewal, filesystem, disposed = false, polling, failure = "", installGeneration = 0;
  const desktops = new Map();
  // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다."
  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  // Restore the account through a fresh token before controller registration.
  const credentials = context.secrets.get(ui.sessionKey).then(value => { if (value) session = {...JSON.parse(value), expiresAt: 0}; });
  const report = error => { output.appendLine(error.message); void vscode.window.showErrorMessage(error.message); };
  const publish = () => {
    changes.fire();
    const counts = snapshot?.counts;
    status.text = counts ? `$(globe) ${counts.vpn}  $(remote) ${counts.desktops}  $(database) ${counts.mounts}` : app.title;
    status.tooltip = counts ? `Data Pond\nVPN connections: ${counts.vpn}\nRemote desktop sessions: ${counts.desktops}\nFilesystem mounts: ${counts.mounts}` : app.tooltip;
    void panel?.webview.postMessage({type: "state", page, accessToken: session?.expiresAt > Date.now() ? session.access_token : ""});
  };

  // 교시: "설치와 재설치는 별개가 아닌 하나의 명령이다"
  const install = () => {
    if (installation) return installation;
    installGeneration += 1;
    return installation = vscode.window.withProgress(
      {location: vscode.ProgressLocation.Notification, title: app.installProgress},
      () => native.installController(),
    ).then(() => { connection = undefined; registration = undefined; return refresh(); }).catch(report)
      .finally(() => { installation = undefined; });
  };

  // 교시: "만약 사용자가 설치에 동의하지 않는다고 응답한 경우, 다시는 질문 창을 띄우지 않는다."
  const connect = () => introduction ??= (async () => {
    if (installation || context.globalState.get(app.installDeclined, false)) return;
    const generation = installGeneration;
    // 교시: "컨트롤러 부재를 확인한 경우 사용자에게 설치 의사를 묻는 질문창을 vscode 의 기본 질문 기능을 활용해 정중히 묻고"
    if (await native.controllerPresent() || installation || generation !== installGeneration || disposed) return;
    const answer = await vscode.window.showInformationMessage(app.installQuestion, {modal: true}, app.installAccept, app.installReject);
    if (answer === app.installReject) {
      await context.globalState.update(app.installDeclined, true);
      // 교시: "vscode command 로 언제든 설치할 수 있음을 정중히 1회 안내한다."
      void vscode.window.showInformationMessage(app.installNotice);
      return;
    }
    if (answer === app.installAccept && generation === installGeneration && !disposed) await install();
  })().catch(report).finally(() => { introduction = undefined; });

  const remember = async value => {
    // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
    const lifetime = Math.min(value.expires_in, value.refresh_expires_in || value.expires_in);
    session = {...session, ...value, expiresAt: Date.now() + lifetime * ui.second};
    await context.secrets.store(ui.sessionKey, JSON.stringify(session));
  };
  const access = async () => {
    await credentials;
    if (!session) return "";
    if (session.expiresAt < Date.now() + ui.renewBefore) {
      renewal ??= native.renewSession(session.refresh_token).then(value => remember(JSON.parse(value))).finally(() => { renewal = undefined; });
      await renewal;
    }
    return session.access_token;
  };
  const signIn = () => signingIn ??= native.signIn(url => {
    void vscode.env.openExternal(vscode.Uri.parse(url)).catch(report);
  }).then(value => remember(JSON.parse(value))).then(() => refresh()).catch(report)
    .finally(() => { signingIn = undefined; });

  async function request(path, method = "GET", body) {
    const token = await access();
    const current = connection ??= JSON.parse(await native.discoverController());
    try {
      return JSON.parse(await native.controllerRequest(current.base, token || "", path, method, body === undefined ? "" : JSON.stringify(body)));
    } catch (error) {
      // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
      if (connection === current) { connection = undefined; registration = undefined; }
      throw error;
    }
  }
  async function remote(controller, path, method, body) {
    connection ??= JSON.parse(await native.discoverController());
    if (controller === connection.info.controllerId) return request(path, method, body);
    return request("/v1/remote", "POST", {controller, operation: ui.operations[path], body: body ?? null});
  }

  // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
  async function refresh() {
    await credentials;
    if (!session || disposed) return Promise.resolve();
    return refreshing ??= (async () => {
      connection ??= JSON.parse(await native.discoverController());
      // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이 정보는 로컬 컨트롤러에 있다."
      // Retry registration with the saved credentials after connection errors
      // and whenever either the controller address or access token changes.
      const token = await access();
      if (registration?.base !== connection.base || registration?.token !== token) {
        const base = connection.base;
        await request(ui.loginPath, "POST", {background: true});
        registration = {base, token};
      }
      const [workspace, dashboards, telemetry] = await Promise.all([
        request("/v1/workspace"), request("/v1/dashboards"), request("/v1/telemetry"),
      ]);
      const controllers = Object.values(workspace.document.controllers || {}).filter(item =>
        item.info.id === connection.info.controllerId || !item.stopped && !item.revoked && Date.now() / ui.second - item.lastSeen <= ui.onlineSeconds);
      const local = controllers.find(item => item.info.id === connection.info.controllerId);
      if (local) local.telemetry = telemetry;
      const resources = [], mounts = [], peers = new Map(), catalog = new Set();
      for (const record of controllers) {
        const hidden = new Set();
        for (const resource of Object.values(record.snapshot?.resources || {})) {
          // 교시: "여기서 대시보드는 콘솔의 것과 그대로 연동"
          const details = resource.details || {};
          if (details.discoveryError || details.linkUp === false || (details.status?.conditions || []).some(value =>
            value.type === "Ready" && (value.status === "False" || value.status === "Unknown"))) {
            hidden.add(resource.id); if (resource.uuid) hidden.add(resource.uuid); continue;
          }
          const key = `${record.info.id}/${resource.id}`;
          if (catalog.has(key)) continue;
          catalog.add(key); resources.push({...resource, controller: record.info.id});
          for (const peer of resource.details?.vpn?.peers || []) {
            if (peer.connected) peers.set([record.info.id, peer.controller || peer.id || peer.publicKey].sort().join("/"), peer);
          }
        }
        const graph = record.snapshot?.graph;
        if (graph) {
          const vertices = graph.vertices.filter(value => !hidden.has(value.id) && value.present !== false && value.linkUp !== false &&
            !["down", "lowerlayerdown", "notpresent", "disconnected"].includes(String(value.oper_state || "").toLowerCase()));
          const visible = new Set(vertices.map(value => value.id));
          record.snapshot.graph = {...graph, vertices, edges: graph.edges.filter(value => visible.has(value.from) && visible.has(value.to))};
        }
        // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
        // The unmount command and status count refer to this PC's mounts.
        if (record.info.id === connection.info.controllerId) {
          for (const mount of Object.values(record.snapshot?.mounts || {})) {
            if (mount.state === "mounted") mounts.push({...mount, controller: record.info.id});
          }
        }
      }
      snapshot = {user: workspace.user, profile: workspace.profile, controllers, resources, mounts, dashboards: dashboards.state,
        counts: {vpn: peers.size, desktops: controllers.reduce((sum, item) => sum + (item.telemetry?.desktopSessions || 0), 0), mounts: mounts.length}};
      publish();
    })().finally(() => { refreshing = undefined; });
  }

  // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다."
  async function fileCall(entry, operation, values = {}, contents = new Uint8Array()) {
    connection ??= JSON.parse(await native.discoverController());
    filesystem ??= new Promise((resolve, reject) => { void native.filesystem(resolve).catch(reject); });
    try {
      const result = await (await filesystem).execute(connection.base, await access(), entry.controller, entry.location,
        JSON.stringify({operation, path: entry.path || "", ...values}), Buffer.from(contents));
      return {metadata: JSON.parse(result.metadata), contents: result.contents};
    } catch (error) {
      const value = JSON.parse(error.message);
      const kind = {NotFound: "FileNotFound", AlreadyExists: "FileExists", IsADirectory: "FileIsADirectory", NotADirectory: "FileNotADirectory"}[value.kind];
      throw kind ? vscode.FileSystemError[kind](uriOf(entry)) : vscode.FileSystemError.Unavailable(value.message);
    }
  }
  const uriOf = entry => vscode.Uri.from({scheme: ui.fileScheme, authority: entry.controller, path: `/${encodeURIComponent(entry.location)}/${entry.path || ""}`});
  const entryOf = uri => {
    const [location, ...path] = uri.path.slice(1).split("/");
    return {controller: uri.authority, location: decodeURIComponent(location), path: path.join("/")};
  };
  const directories = new Map(), watches = new Map();
  async function directory(entry) {
    const key = uriOf(entry).toString();
    if (directories.has(key)) return directories.get(key);
    const value = fileCall(entry, "list").then(reply => reply.metadata.map(([name, metadata]) => ({name, ...metadata})));
    directories.set(key, value);
    try { return await value; } catch (error) { directories.delete(key); throw error; }
  }
  function changed(entry, type) {
    directories.clear(); filesChanged.fire([{type, uri: uriOf(entry)}]); changes.fire();
    void refresh().catch(error => output.appendLine(error.message));
  }
  const provider = {
    onDidChangeFile: filesChanged.event,
    watch(uri) {
      const key = uri.toString(), previous = watches.get(key);
      if (previous) previous.count++;
      else watches.set(key, {uri, count: 1, contents: undefined});
      return new vscode.Disposable(() => {
        const watch = watches.get(key);
        if (watch && --watch.count === 0) watches.delete(key);
      });
    },
    async stat(uri) {
      const entry = entryOf(uri);
      const {metadata: file} = await fileCall(entry, "stat");
      return {type: file.directory ? vscode.FileType.Directory : vscode.FileType.File, ctime: file.createdMs, mtime: file.modifiedMs, size: file.size};
    },
    async readDirectory(uri) { return (await directory(entryOf(uri))).map(item => [item.name, item.directory ? vscode.FileType.Directory : vscode.FileType.File]); },
    async readFile(uri) {
      return (await fileCall(entryOf(uri), "read")).contents;
    },
    async writeFile(uri, content, options) {
      const entry = entryOf(uri);
      await fileCall(entry, "write", options, content); changed(entry, vscode.FileChangeType.Changed);
    },
    async createDirectory(uri) { const entry = entryOf(uri); await fileCall(entry, "mkdir"); changed(entry, vscode.FileChangeType.Created); },
    async delete(uri, options) { const entry = entryOf(uri); await fileCall(entry, "remove", {recursive: options.recursive}); changed(entry, vscode.FileChangeType.Deleted); },
    async copy(from, to, options) {
      const source = await provider.stat(from);
      if (from.toString().toLowerCase() === to.toString().toLowerCase()) return;
      let destination;
      try { destination = await provider.stat(to); }
      catch (error) { if (error.code !== "FileNotFound") throw error; }
      if (destination && !options.overwrite) throw vscode.FileSystemError.FileExists(to);
      // 교시: "vscode extension 형태로도 컨트롤러를 설치하고, 콘솔 제어가 가능하게 한다."
      // Preserve the complete source before changing an overlapping target.
      async function readTree(uri, type) {
        if (type !== vscode.FileType.Directory) return {contents: await provider.readFile(uri)};
        const entries = await provider.readDirectory(uri), children = [];
        for (const [name, childType] of entries) {
          children.push({name, tree: await readTree(vscode.Uri.joinPath(uri, name), childType)});
        }
        return {children};
      }
      async function writeTree(uri, tree) {
        if (tree.children) {
          await provider.createDirectory(uri);
          for (const child of tree.children) await writeTree(vscode.Uri.joinPath(uri, child.name), child.tree);
        } else await provider.writeFile(uri, tree.contents, {create: true, overwrite: options.overwrite});
      }
      const tree = await readTree(from, source.type);
      if (destination) await provider.delete(to, {recursive: true});
      await writeTree(to, tree);
    },
    async rename(from, to, options) {
      const entry = entryOf(from), destination = entryOf(to);
      if (entry.controller !== destination.controller || entry.location !== destination.location) {
        await provider.copy(from, to, options); await provider.delete(from, {recursive: true}); return;
      }
      await fileCall(entry, "rename", {destination: destination.path, overwrite: options.overwrite});
      changed(entry, vscode.FileChangeType.Deleted); changed(destination, vscode.FileChangeType.Created);
    },
  };
  function item(label, symbol, data, children = false) {
    const node = new vscode.TreeItem(label, children ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None);
    node.iconPath = new vscode.ThemeIcon(symbol); node.data = data; node.id = JSON.stringify(data);
    if (!children) node.command = {command: ui.navigate, title: label, arguments: [data]};
    return node;
  }
  // 교시: "좌측 패널 (콘솔의 메뉴/탭 기능을 대체, 즉 vscode 에 맞춘 콘솔 재구현)"
  const tree = vscode.window.createTreeView(app.view, {
    treeDataProvider: {
      onDidChangeTreeData: changes.event, getTreeItem: value => value,
      async getChildren(node) {
        if (!node) {
          if (!session) return [item("Sign In", "account", {view: "signIn"})];
          return ui.sections.map(section => item(section.label, section.icon, {view: section.view}, section.children));
        }
        const {view} = node.data;
        if (view === "dashboard") return (snapshot?.dashboards?.pages || []).map(value => item(value.name, "dashboard", {view, id: value.id}));
        if (view === "files") return (snapshot?.controllers || []).map(value => item(value.label || value.info.name, "device-desktop", {view: "volumes", controller: value.info.id}, true));
        if (view === "volumes") {
          const roots = await remote(node.data.controller, "/v1/files", "POST", {operation: "roots"});
          return roots.locations.map(value => {
            const entry = item(value.name, "database", {view: "directory", controller: node.data.controller, location: value.id, path: ""}, true);
            entry.contextValue = "dataPond.directory"; entry.resourceUri = uriOf(entry.data); return entry;
          });
        }
        if (view === "directory") return (await directory(node.data)).map(file => {
          const data = {...node.data, view: file.directory ? "directory" : "file", path: [node.data.path, file.name].filter(Boolean).join("/")};
          const entry = item(file.name, file.directory ? "folder" : "file", data, file.directory);
          entry.resourceUri = uriOf(data); entry.contextValue = file.directory ? "dataPond.directory" : "dataPond.file"; return entry;
        });
        return [];
      },
    },
  });
  const expanded = new Map();
  tree.onDidExpandElement(({element}) => {
    if (element.data.view === "directory") expanded.set(element.id, {element, contents: undefined});
  }, undefined, context.subscriptions);
  tree.onDidCollapseElement(({element}) => expanded.delete(element.id), undefined, context.subscriptions);
  async function open(target = {view: "dashboard"}) {
    if (target.view === "signIn") return signIn();
    if (target.view === "file") return vscode.commands.executeCommand("vscode.open", uriOf(target));
    page = target;
    if (panel) { publish(); panel.reveal(); return; }
    // 교시: "모든 UI/UX 는 KISS 철학에 맞춰 최소화되어야 한다."
    const restored = vscode.window.tabGroups.all.flatMap(group => group.tabs).filter(tab =>
      tab.input instanceof vscode.TabInputWebview && tab.input.viewType.endsWith(ui.panelType));
    await vscode.window.tabGroups.close(restored, true);
    await present(vscode.window.createWebviewPanel(ui.panelType, app.title, vscode.ViewColumn.Active, {
      enableScripts: true, retainContextWhenHidden: true, localResourceRoots: [asset("")],
    }));
  }
  // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
  async function present(current) {
    panel = current;
    current.iconPath = icon;
    current.webview.options = {enableScripts: true, localResourceRoots: [asset("")]};
    current.onDidDispose(() => {
      if (panel === current) panel = undefined;
    }, undefined, context.subscriptions);
    current.webview.onDidReceiveMessage(message => { void action(message).catch(report); }, undefined, context.subscriptions);
    const template = await native.consoleAsset(asset("console.html").fsPath);
    if (panel !== current) return;
    current.webview.html = template.replaceAll("{{source}}", current.webview.cspSource)
      .replaceAll("{{console}}", ui.consoleOrigin)
      .replaceAll("{{style}}", current.webview.asWebviewUri(asset("webview.css")).toString())
      .replaceAll("{{script}}", current.webview.asWebviewUri(asset("console.js")).toString());
  }
  async function action(message) {
    if (message.type === "ready" || message.type === "access") { await access(); publish(); return; }
    if (message.type === "navigate") return open(message.page);
    if (message.type === "signIn") return signIn();
    if (message.type === "signOut") {
      session = undefined; snapshot = undefined; registration = undefined;
      await context.secrets.delete(ui.sessionKey); publish(); return;
    }
    if (message.type === "desktop-open") return desktop(message.id);
    if (message.type === "dashboard-default" || message.type === "dashboard-pin" || message.type === "dashboard-layout") {
      const operation = message.type.slice("dashboard-".length);
      const body = {operation, id: message.id};
      if (operation === "pin") body.pinned = !snapshot.dashboards.menu.includes(message.id);
      if (operation === "layout") body.widgets = message.widgets;
      snapshot.dashboards = (await request("/v1/dashboards", "PATCH", body)).state;
      publish();
      // 교시: "여기서 대시보드는 콘솔의 것과 그대로 연동"
      if (operation === "layout") await panel?.webview.postMessage({type: "dashboard-saved", id: message.id, widgets: message.widgets});
      return;
    }
    if (message.type === "files") return vscode.commands.executeCommand(`${app.view}.focus`);
    if (message.type === "unmount") { await request("/v1/umount", "POST", {id: message.id}); await refresh(); }
  }
  async function mount(node) {
    connection ??= JSON.parse(await native.discoverController());
    const entry = node.data;
    const body = {resource: entry.location, path: entry.path || "", readOnly: false};
    if (entry.controller !== connection.info.controllerId) {
      const resource = snapshot.resources.find(value => value.controller === entry.controller && value.id === entry.location);
      const {controller, ...source} = resource;
      body.source = {...source, details: {...source.details, sourceController: controller}};
    }
    await request("/v1/mount", "POST", body);
    await refresh();
  }

  // 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가 없다면 원격 데스크톱도 없다."
  async function desktop(controller) {
    if (desktops.has(controller)) { desktops.get(controller).panel.reveal(); return; }
    // 교시: "vscode 에 최적화된 콘솔 재구현을 사용하는 것을 원칙으로 하고"
    const name = snapshot.controllers.find(value => value.info.id === controller).info.name;
    const current = vscode.window.createWebviewPanel(ui.desktopType, name, vscode.ViewColumn.Active, {
      enableScripts: true, retainContextWhenHidden: true, localResourceRoots: [asset("")],
    });
    current.iconPath = icon;
    const active = {controller, panel: current, commands: [], closed: false, ping: 0};
    desktops.set(controller, active);
    let ready;
    const loaded = new Promise(resolve => { ready = resolve; });
    current.onDidDispose(() => { active.closed = true; ready(); }, undefined, context.subscriptions);
    current.webview.onDidReceiveMessage(message => {
      if (message.type === "ready") ready();
      if (message.type === "desktop-input") active.commands.push(message.value);
      if (message.type === "desktop-close") current.dispose();
    }, undefined, context.subscriptions);
    try {
      const template = await native.consoleAsset(asset("desktop.html").fsPath);
      if (active.closed) return;
      current.webview.html = template.replaceAll("{{source}}", current.webview.cspSource)
        .replaceAll("{{style}}", current.webview.asWebviewUri(asset("console.css")).toString())
        .replaceAll("{{script}}", current.webview.asWebviewUri(asset("desktop-view.js")).toString());
      await loaded;
      if (active.closed) return;
      await current.webview.postMessage({type: "desktop-open", name});
      let opened;
      try {
        const capabilities = await remote(controller, "/v1/desktop", "GET");
        const encoder = capabilities.encoders.find(value => value.gpu) || capabilities.encoders[0];
        // 교시: "vscode 에 최적화된 콘솔 재구현을 사용하는 것을 원칙으로 하고"
        const monitor = capabilities.monitors.find(value => value.primary) || capabilities.monitors[0];
        const options = {monitor: monitor.id, codec: encoder.codec, encoder: encoder.name};
        opened = await request("/v1/desktop/sessions", "POST", {controller, options});
        if (active.closed) return;
        await native.desktopStream(opened.url, JSON.stringify({role: "viewer", session: opened.session, token: await access()}), ([bytes, text, reply]) => {
          if (active.closed) { void reply.send("null").catch(report); return; }
          if (bytes.length) void current.webview.postMessage({type: "desktop-frame", text, data: text ? bytes.toString("utf8") : new Uint8Array(bytes)});
          if (Date.now() - active.ping >= ui.heartbeat) {
            active.ping = Date.now(); active.commands.push({type: "ping", time: active.ping});
          }
          // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
          void reply.send(JSON.stringify(active.commands.splice(0))).catch(report);
        });
      } finally {
        // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
        if (!active.closed) void current.webview.postMessage({type: "desktop-ended"});
        if (opened) await request(`/v1/desktop/sessions/${opened.session}`, "DELETE", {controller});
        await refresh();
      }
    } finally {
      desktops.delete(controller); current.dispose();
    }
  }
  const status = vscode.window.createStatusBarItem(app.command, vscode.StatusBarAlignment.Left);
  status.name = app.title; status.command = app.command; status.show(); publish();
  context.subscriptions.push(
    tree, status, changes, filesChanged, output,
    vscode.window.registerWebviewPanelSerializer(ui.panelType, {
      async deserializeWebviewPanel(current, state) {
        page = state?.page || {view: "dashboard"};
        await present(current);
      },
    }),
    vscode.workspace.registerFileSystemProvider(ui.fileScheme, provider, {isCaseSensitive: false}),
    vscode.commands.registerCommand(app.command, () => open()),
    vscode.commands.registerCommand(ui.navigate, open),
    vscode.commands.registerCommand(ui.signIn, signIn),
    vscode.commands.registerCommand(ui.files, () => open({view: "files"})),
    vscode.commands.registerCommand(ui.desktops, () => open({view: "desktops"})),
    vscode.commands.registerCommand(ui.mount, node => mount(node).catch(report)),
    vscode.commands.registerCommand(ui.openFolder, node => {
      const folders = vscode.workspace.workspaceFolders || [];
      vscode.workspace.updateWorkspaceFolders(folders.length, 0, {uri: uriOf(node.data), name: node.label});
    }),
    vscode.commands.registerCommand(app.installCommand, install),
    vscode.commands.registerCommand(app.focus, () => vscode.commands.executeCommand(`${app.view}.focus`)),
    new vscode.Disposable(() => {
      disposed = true; clearTimeout(polling); panel?.dispose();
      for (const desktop of desktops.values()) desktop.panel.dispose();
      void filesystem?.then(owner => owner.close());
    }),
  );
  async function poll() {
    try {
      await refresh();
      for (const watch of watches.values()) {
        const entry = entryOf(watch.uri);
        let contents;
        try {
          const metadata = await provider.stat(watch.uri);
          if (metadata.type === vscode.FileType.Directory) {
            directories.delete(watch.uri.toString());
            contents = JSON.stringify(await directory(entry));
          } else contents = JSON.stringify(metadata);
        } catch (error) { if (error.code !== "FileNotFound") throw error; }
        if (watch.observed && watch.contents !== contents) filesChanged.fire([{
          type: contents === undefined ? vscode.FileChangeType.Deleted : watch.contents === undefined ? vscode.FileChangeType.Created : vscode.FileChangeType.Changed,
          uri: watch.uri,
        }]);
        watch.contents = contents; watch.observed = true;
      }
      for (const watch of expanded.values()) {
        directories.delete(uriOf(watch.element.data).toString());
        let contents;
        try { contents = JSON.stringify(await directory(watch.element.data)); }
        catch (error) {
          if (error.code !== "FileNotFound") throw error;
          expanded.delete(watch.element.id); changes.fire(); continue;
        }
        if (watch.contents !== undefined && watch.contents !== contents) changes.fire(watch.element);
        watch.contents = contents;
      }
      failure = "";
    } catch (error) {
      if (failure !== error.message) output.appendLine(error.message);
      failure = error.message;
    }
    if (!disposed) polling = setTimeout(poll, ui.pollInterval);
  }
  void credentials.then(() => { publish(); return poll(); }).catch(report);
  void connect();
}

exports.activate = activate;
