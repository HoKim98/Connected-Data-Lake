// 교시: "extension 형태의 콘솔 제어는 vscode 에 최적화된 콘솔 재구현을 사용하는 것을 원칙으로 하고, 컨트롤러는 기존처럼 동작하며"
// Rust submits controller I/O through eDMA and forms every console row; this file binds the VS Code APIs.
const crypto = require("crypto");
const path = require("path");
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
  let connection, snapshot, current = "null", panel, page = {view: "dashboard"};
  let introduction, installation, refreshing, filesystem, disposed = false, polling, failure = "", installGeneration = 0;
  const desktops = new Map(), sections = new Map();
  const report = error => { output.appendLine(error.message); void vscode.window.showErrorMessage(error.message); };
  const publish = () => {
    changes.fire();
    // 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수 등 수량을 아주 간단히 보여주고"
    status.text = snapshot ? snapshot.status.text : app.title;
    status.tooltip = snapshot ? snapshot.status.tooltip : app.tooltip;
    void panel?.webview.postMessage({type: "state", page, snapshot});
  };

  // 교시: "설치와 재설치는 별개가 아닌 하나의 명령이다"
  // The installing mark tells every other VS Code window that this window owns the installation.
  const install = () => {
    if (installation) return installation;
    installGeneration += 1;
    return installation = context.globalState.update(ui.installing, Date.now()).then(() => vscode.window.withProgress(
      {location: vscode.ProgressLocation.Notification, title: app.installProgress},
      () => native.installController(),
    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
    // The polling owner reaches the new controller as soon as it answers.
    )).then(() => { connection = undefined; }).catch(report)
      .finally(() => { installation = undefined; void context.globalState.update(ui.installing, undefined); });
  };
  const installing = () => Date.now() - context.globalState.get(ui.installing, 0) < ui.installSeconds * ui.second;

  // 교시: "만약 사용자가 설치에 동의하지 않는다고 응답한 경우, 다시는 질문 창을 띄우지 않는다."
  // The focused window asks once for every open VS Code window.
  const connect = () => introduction ??= (async () => {
    if (!vscode.window.state.focused) await new Promise(resolve => {
      const watch = vscode.window.onDidChangeWindowState(state => { if (state.focused) { watch.dispose(); resolve(); } });
      context.subscriptions.push(watch);
    });
    if (installation || installing() || context.globalState.get(app.installDeclined, false)) return;
    const generation = installGeneration;
    // 교시: "컨트롤러 부재를 확인한 경우 사용자에게 설치 의사를 묻는 질문창을 vscode 의 기본 질문 기능을 활용해 정중히 묻고"
    if (await native.controllerPresent() || installation || installing() || generation !== installGeneration || disposed) return;
    const answer = await vscode.window.showInformationMessage(app.installQuestion, {modal: true}, app.installAccept, app.installReject);
    if (answer === app.installReject) {
      await context.globalState.update(app.installDeclined, true);
      // 교시: "vscode command 로 언제든 설치할 수 있음을 정중히 1회 안내한다."
      void vscode.window.showInformationMessage(app.installNotice);
      return;
    }
    if (answer === app.installAccept && generation === installGeneration && !disposed) await install();
  })().catch(report).finally(() => { introduction = undefined; });

  // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
  async function request(path, method = "GET", body) {
    const target = connection ??= JSON.parse(await native.discoverController());
    try {
      return JSON.parse(await native.controllerRequest(target.base, "", path, method, body === undefined ? "" : JSON.stringify(body)));
    } catch (error) {
      // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
      if (connection === target) connection = undefined;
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
    if (disposed) return;
    return refreshing ??= (async () => {
      connection ??= JSON.parse(await native.discoverController());
      const values = await Promise.all(["/v1/workspace", "/v1/dashboards", "/v1/telemetry", "/v1/accounts"].map(path => request(path)));
      current = native.consoleSnapshot(...values.map(value => JSON.stringify(value)), connection.info.controllerId, Date.now() / ui.second);
      snapshot = JSON.parse(current);
      publish();
    })().finally(() => { refreshing = undefined; });
  }

  // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다."
  async function fileCall(entry, operation, values = {}, contents = new Uint8Array()) {
    connection ??= JSON.parse(await native.discoverController());
    filesystem ??= new Promise((resolve, reject) => { void native.filesystem(resolve).catch(reject); });
    try {
      const result = await (await filesystem).execute(connection.base, "", entry.controller, entry.location,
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
  const listing = entry => fileCall(entry, "list").then(reply => reply.metadata.map(([name, metadata]) => ({name, ...metadata})));
  async function directory(entry) {
    const key = uriOf(entry).toString();
    if (directories.has(key)) return directories.get(key);
    const value = listing(entry);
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
  // 교시: "좌측 패널 (콘솔의 메뉴/탭 기능을 대체, 즉 vscode 에 맞춘 콘솔 재구현)"
  // Each row comes from the native console; the tree item carries its VS Code form.
  function item(row, parent) {
    const node = new vscode.TreeItem(row.label, row.children ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None);
    node.iconPath = new vscode.ThemeIcon(row.icon); node.data = row.data; node.parent = parent;
    node.id = `${parent ? parent.id : ""}/${JSON.stringify(row.data)}`;
    if (row.description) node.description = row.description;
    if (row.tooltip) node.tooltip = row.tooltip;
    if (row.context) node.contextValue = row.context;
    if (!row.children && ["dashboard", "desktop", "file"].includes(row.data.view)) node.command = {command: ui.navigate, title: row.label, arguments: [row.data]};
    return node;
  }
  const rows = (data, parent) => JSON.parse(native.consoleChildren(current, JSON.stringify(data ?? null))).map(row => item(row, parent));
  const tree = vscode.window.createTreeView(app.view, {
    treeDataProvider: {
      onDidChangeTreeData: changes.event, getTreeItem: value => value, getParent: value => value.parent,
      async getChildren(node) {
        if (!node) {
          const values = rows(null);
          for (const value of values) if (value.data.section) sections.set(value.data.section, value);
          return values;
        }
        const {view} = node.data;
        if (view === "volumes") {
          // 교시: "파일시스템에서 마운트가능한 디렉토리 및 장치는 우측 탭에 '열기' 뿐만 아니라 '마운트' 버튼도 추가한다."
          const roots = await remote(node.data.controller, "/v1/files", "POST", {operation: "roots"});
          return roots.locations.map(value => {
            const entry = item({label: value.name, icon: "database", children: true, context: "dataPond.directory",
              data: {view: "directory", controller: node.data.controller, location: value.id, path: ""}}, node);
            entry.resourceUri = uriOf(entry.data); return entry;
          });
        }
        if (view === "directory") return (await directory(node.data)).map(file => {
          const data = {...node.data, view: file.directory ? "directory" : "file", path: [node.data.path, file.name].filter(Boolean).join("/")};
          const entry = item({label: file.name, icon: file.directory ? "folder" : "file", children: file.directory, context: file.directory ? "dataPond.directory" : "dataPond.file", data}, node);
          entry.resourceUri = uriOf(data); return entry;
        });
        return rows(node.data, node);
      },
    },
  });
  // 교시: "모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
  async function reveal(section) {
    await vscode.commands.executeCommand(`${app.view}.focus`);
    if (!sections.has(section)) for (const value of rows(null)) if (value.data.section) sections.set(value.data.section, value);
    const node = sections.get(section);
    if (node) await tree.reveal(node, {expand: true, focus: true, select: true});
  }
  async function open(target = {view: "dashboard"}) {
    if (target.view === "file") return vscode.commands.executeCommand("vscode.open", uriOf(target));
    if (target.view === "desktop") return desktop(target.controller);
    if (target.view === "section") return reveal(target.section);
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
  // 교시: "클릭한 경우 vscode extension 전용 대시보드로 안내, 여기서 대시보드는 콘솔의 것과 그대로 연동"
  async function present(view) {
    panel = view;
    view.iconPath = icon;
    view.webview.options = {enableScripts: true, localResourceRoots: [asset("")]};
    view.onDidDispose(() => {
      if (panel === view) panel = undefined;
    }, undefined, context.subscriptions);
    view.webview.onDidReceiveMessage(message => { void action(message).catch(report); }, undefined, context.subscriptions);
    const template = await native.consoleAsset(asset("console.html").fsPath);
    if (panel !== view) return;
    view.webview.html = template.replaceAll("{{source}}", view.webview.cspSource)
      .replaceAll("{{style}}", view.webview.asWebviewUri(asset("console.css")).toString())
      .replaceAll("{{script}}", view.webview.asWebviewUri(asset("console.js")).toString());
  }
  async function action(message) {
    if (message.type === "ready") { publish(); return; }
    if (message.type === "navigate") return open(message.page);
    if (message.type === "desktop-open") return desktop(message.id);
  }
  async function mount(node) {
    connection ??= JSON.parse(await native.discoverController());
    const entry = node.data;
    const body = {resource: entry.location, path: entry.path || "", target: ""};
    if (entry.controller !== connection.info.controllerId) {
      const resource = snapshot.resources.find(value => value.controller === entry.controller && value.id === entry.location);
      const {controller, ...source} = resource;
      body.source = {...source, details: {...source.details, sourceController: controller}};
    }
    await request("/v1/mount", "POST", body);
    await refresh();
  }
  // 교시: "모든 wasm-direct-fs 는 콘솔에서든 탐색기에서든 명령어로든 언마운트가능한 상태로 하라."
  async function unmount(node) {
    await request("/v1/umount", "POST", {id: node.data.id});
    await refresh();
  }
  // 교시: "마운트 시 드라이브 심볼 \"D:\" 등은 내 입장에서 편리하게 사용할 수 있는 형태를 의미한다."
  function openFolder(node) {
    const folders = vscode.workspace.workspaceFolders || [];
    const uri = node.data.view === "mount" ? vscode.Uri.file(`${node.data.target}${path.sep}`) : uriOf(node.data);
    vscode.workspace.updateWorkspaceFolders(folders.length, 0, {uri, name: node.label});
  }

  // 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가 없다면 원격 데스크톱도 없다."
  async function desktop(controller) {
    if (desktops.has(controller)) { desktops.get(controller).panel.reveal(); return; }
    // 교시: "vscode 에 최적화된 콘솔 재구현을 사용하는 것을 원칙으로 하고"
    const name = snapshot.controllers.find(value => value.info.id === controller).info.name;
    const view = vscode.window.createWebviewPanel(ui.desktopType, name, vscode.ViewColumn.Active, {
      enableScripts: true, retainContextWhenHidden: true, localResourceRoots: [asset("")],
    });
    view.iconPath = icon;
    const active = {controller, panel: view, commands: [], closed: false, ping: 0};
    desktops.set(controller, active);
    let ready;
    const loaded = new Promise(resolve => { ready = resolve; });
    view.onDidDispose(() => { active.closed = true; ready(); }, undefined, context.subscriptions);
    view.webview.onDidReceiveMessage(message => {
      if (message.type === "ready") ready();
      if (message.type === "desktop-input") active.commands.push(message.value);
      if (message.type === "desktop-close") view.dispose();
    }, undefined, context.subscriptions);
    try {
      const template = await native.consoleAsset(asset("desktop.html").fsPath);
      if (active.closed) return;
      view.webview.html = template.replaceAll("{{source}}", view.webview.cspSource)
        .replaceAll("{{style}}", view.webview.asWebviewUri(asset("console.css")).toString())
        .replaceAll("{{script}}", view.webview.asWebviewUri(asset("desktop-view.js")).toString());
      await loaded;
      if (active.closed) return;
      await view.webview.postMessage({type: "desktop-open", name});
      let opened;
      try {
        // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
        // The console's screen options and a durable request identifier open the session.
        const requestId = crypto.randomBytes(ui.requestBytes).toString("hex");
        opened = await request("/v1/desktop/sessions", "POST", {controller, options: ui.desktop, requestId});
        if (active.closed) return;
        await native.desktopStream(opened.url, JSON.stringify({role: "viewer", session: opened.session, token: ""}), ([bytes, text, reply]) => {
          if (active.closed) { void reply.send("null").catch(report); return; }
          if (bytes.length) void view.webview.postMessage({type: "desktop-frame", text, data: text ? bytes.toString("utf8") : new Uint8Array(bytes)});
          if (Date.now() - active.ping >= ui.heartbeat) {
            active.ping = Date.now(); active.commands.push({type: "ping", time: active.ping});
          }
          // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
          void reply.send(JSON.stringify(active.commands.splice(0))).catch(report);
        });
      } finally {
        // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
        if (!active.closed) void view.webview.postMessage({type: "desktop-ended"});
        // A viewer that leaves ends its capture; the console's stop request settles the same session.
        if (opened) await request(`/v1/desktop/sessions/${opened.session}`, "DELETE", {controller}).catch(() => {});
        await refresh();
      }
    } finally {
      desktops.delete(controller); view.dispose();
    }
  }
  const status = vscode.window.createStatusBarItem(app.command, vscode.StatusBarAlignment.Left);
  status.name = app.title; status.command = app.command; status.show(); publish();
  context.subscriptions.push(
    tree, status, changes, filesChanged, output,
    vscode.window.registerWebviewPanelSerializer(ui.panelType, {
      async deserializeWebviewPanel(view, state) {
        page = state?.page || {view: "dashboard"};
        await present(view);
      },
    }),
    vscode.workspace.registerFileSystemProvider(ui.fileScheme, provider, {isCaseSensitive: false}),
    vscode.commands.registerCommand(app.command, () => open()),
    vscode.commands.registerCommand(ui.navigate, target => open(target).catch(report)),
    vscode.commands.registerCommand(ui.files, () => reveal("files").catch(report)),
    vscode.commands.registerCommand(ui.desktops, () => reveal("desktops").catch(report)),
    vscode.commands.registerCommand(ui.mount, node => mount(node).catch(report)),
    vscode.commands.registerCommand(ui.unmount, node => unmount(node).catch(report)),
    vscode.commands.registerCommand(ui.openFolder, openFolder),
    vscode.commands.registerCommand(app.installCommand, install),
    vscode.commands.registerCommand(app.focus, () => vscode.commands.executeCommand(`${app.view}.focus`)),
    new vscode.Disposable(() => {
      disposed = true; clearTimeout(polling); panel?.dispose();
      for (const view of desktops.values()) view.panel.dispose();
      void filesystem?.then(owner => owner.close());
    }),
  );
  async function poll() {
    try {
      // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
      // Every expanded directory lists again with the published workspace.
      // The tree reads finished listings, so its rows stay settled while the next listings run.
      await Promise.all([...directories.keys()].map(async key => {
        const value = listing(entryOf(vscode.Uri.parse(key)));
        try { await value; directories.set(key, value); } catch { directories.delete(key); }
      }));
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
      failure = "";
    } catch (error) {
      if (failure !== error.message) output.appendLine(error.message);
      failure = error.message;
    }
    if (!disposed) polling = setTimeout(poll, ui.pollInterval);
  }
  void poll();
  void connect();
}

exports.activate = activate;
