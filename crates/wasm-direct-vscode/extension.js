// 교시: "VS Code 에 당장 에이전트를 붙여라."
// VS Code owns this web UI adapter; Rust owns the application and native I/O.
const vscode = require("vscode");
const native = require("./data-pond.node");

function activate(context) {
  const app = native.console();
  const icon = vscode.Uri.joinPath(context.extensionUri, "assets", "data-pond.png");
  let tab;
  let opening;
  let introduction;
  let installation;

  const install = () => installation ??= vscode.window.withProgress(
    {location: vscode.ProgressLocation.Notification, title: app.installProgress},
    () => native.installController(
      context.globalStorageUri.fsPath,
      vscode.Uri.joinPath(context.extensionUri, app.installer).fsPath,
    ),
  ).catch(error => vscode.window.showErrorMessage(error.message))
    .finally(() => { installation = undefined; });

  // 교시: "만약 사용자가 설치에 동의하지 않는다고 응답한 경우,
  // 다시는 질문 창을 띄우지 않는다."
  const connect = () => introduction ??= (async () => {
    if (installation || context.globalState.get(app.installDeclined, false)) return;
    if (await native.controllerPresent() || installation) return;
    const answer = await vscode.window.showInformationMessage(
      app.installQuestion, {modal: true}, app.installAccept,
    );
    if (answer !== app.installAccept) {
      await context.globalState.update(app.installDeclined, true);
      // 교시: "vscode command 로 언제든 설치할 수 있음을 정중히 1회 안내한다."
      void vscode.window.showInformationMessage(app.installNotice);
      return;
    }
    await install();
  })().catch(error => vscode.window.showErrorMessage(error.message))
    .finally(() => { introduction = undefined; });

  // 교시: "VS Code 에 당장 에이전트를 붙여라."
  // VS Code's browser owns the live HTTPS page, login and retained connections.
  const open = () => {
    void connect();
    return opening ??= vscode.commands.executeCommand(app.browser, {
      url: tab ? undefined : app.url,
      reuseUrlFilter: app.urls,
    }).then(() => { tab = vscode.window.tabGroups.activeTabGroup.activeTab; })
      .catch(error => vscode.window.showErrorMessage(error.message))
      .finally(() => { opening = undefined; });
  };

  const item = new vscode.TreeItem(app.label);
  item.iconPath = icon;
  item.tooltip = app.tooltip;
  item.command = {command: app.command, title: app.label};
  const tree = vscode.window.createTreeView(app.view, {
    treeDataProvider: {getTreeItem: element => element, getChildren: element => element ? [] : [item]},
  });
  tree.onDidChangeVisibility(event => { if (event.visible) void connect(); }, undefined, context.subscriptions);
  const status = vscode.window.createStatusBarItem(app.command, vscode.StatusBarAlignment.Left);
  status.name = app.title;
  status.text = app.title;
  status.tooltip = app.tooltip;
  status.command = app.command;
  status.show();
  context.subscriptions.push(
    tree, status,
    vscode.commands.registerCommand(app.command, open),
    // 교시: "설치와 재설치는 별개가 아닌 하나의 명령이다"
    vscode.commands.registerCommand(app.installCommand, install),
    vscode.commands.registerCommand(app.focus, () => vscode.commands.executeCommand(`${app.view}.focus`)),
    vscode.window.tabGroups.onDidChangeTabs(event => {
      if (event.closed.includes(tab)) tab = undefined;
    }),
    vscode.window.registerUriHandler({handleUri: open}),
  );
  void connect();
}

exports.activate = activate;
