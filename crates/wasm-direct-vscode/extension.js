// The extension entry of Data Pond: the bindings of the VS Code API alone.
// The program `wasm-direct-vscode` beside it holds every rule in Rust.
'use strict';

const { execFile } = require('node:child_process');
const { join } = require('node:path');
const vscode = require('vscode');

// The command that opens the dashboard of the extension.
const DASHBOARD = 'dataPond.dashboard';

// The answer of the question of the install that declines it.
const DECLINE = 'Decline';

// The key of the global state that keeps the answer that declined the install.
const DECLINED = 'dataPond.declined';

// The command that installs the controller, and installs it again over an
// installed one.
const INSTALL = 'dataPond.install';

// The answer of the question of the install that agrees to it.
const INSTALL_ANSWER = 'Install';

// The notice of the progress of the install.
const INSTALLING = 'Installing the Data Pond controller';

// The notice after the answer that declined the install.
const NOTICE =
  'The command "Data Pond: Install Controller" installs the controller whenever you choose.';

// The question of the install.
const QUESTION =
  'Data Pond would like to install its controller on this machine. May it install the controller now?';

// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// The wait before the dashboard asks again after a reading that failed, as
// the dashboard of the console waits.
const RETRY = 1000;

// The readings after RETRY that the status bar item takes once a held
// reading fails, the controller standing restarted within them at the
// handover of an update, before it asks for the install.
const RETRIES = 30;

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고, 클릭한 경우 vscode extension 전용
// 대시보드로 안내, 여기서 대시보드는 콘솔의 것과 그대로 연동)"
exports.activate = (context) => {
  const program = join(context.extensionPath, 'bin', 'wasm-direct-vscode');
  const item = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Left,
  );
  let asked = false;
  // 교시: "컨트롤러 자동 설치 기능은 컨트롤러 부재를 확인한 경우 사용자에게
  // 설치 의사를 묻는 질문창을 vscode 의 기본 질문 기능을 활용해 정중히 묻고,
  // 의사를 확인한 경우에 강제 설치하며 ... 만약 사용자가 설치에 동의하지
  // 않는다고 응답한 경우, 다시는 질문 창을 띄우지 않는다. 설치 및 재설치
  // 기능은 vscode command 로도 존재하며, 설치와 재설치는 별개가 아닌 하나의
  // 명령이다, 사용자가 동의하지 않는다고 응답한 경우 vscode command 로 언제든
  // 설치할 수 있음을 정중히 1회 안내한다."
  const install = () =>
    vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: INSTALLING },
      () =>
        new Promise((done) =>
          execFile(program, ['--install'], () => {
            done();
            show();
          }),
        ),
    );
  const ask = async () => {
    asked = true;
    if (context.globalState.get(DECLINED)) return;
    const answer = await vscode.window.showInformationMessage(
      QUESTION,
      INSTALL_ANSWER,
      DECLINE,
    );
    if (answer === INSTALL_ANSWER) install();
    if (answer === DECLINE) {
      await context.globalState.update(DECLINED, true);
      vscode.window.showInformationMessage(NOTICE);
    }
  };
  // 교시: "모두 즉각 반응하고" and "아무 요청이 없는 상태에서는 프로세서
  // 사용량이 0에 가까워야 한다."
  // Each reading after the first names the generation its counts stand on,
  // and the controller answers it once its workspace changes, so a count
  // that moves shows at once; a reading that fails takes the item off the
  // status bar: a held reading that fails, as at the handover of an update,
  // reads at once after RETRY up to RETRIES times, as the dashboard reads
  // again, so the controller that stands restarted brings the item back, and
  // the install question comes only once they all fail; a first reading
  // that fails asks at once and holds none, and the next focus of the window
  // reads again.
  let status = null;
  let again = null;
  let tries = 0;
  const end = () => {
    clearTimeout(again);
    const reading = status;
    status = null;
    reading?.kill();
  };
  const show = (generation) => {
    end();
    const after = generation === undefined ? [] : ['--after', generation];
    const reading = execFile(program, after, (error, text) => {
      if (reading !== status) return;
      status = null;
      if (error) {
        item.hide();
        if (generation !== undefined || (tries > 0 && tries < RETRIES)) {
          tries += 1;
          again = setTimeout(show, RETRY);
          return;
        }
        tries = 0;
        return asked || ask();
      }
      tries = 0;
      const line = text.indexOf('\n');
      item.text = text.slice(line + 1);
      item.show();
      show(text.slice(0, line));
    });
    status = reading;
  };
  // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야 한다."
  // and "아무 요청이 없는 상태에서는 프로세서 사용량이 0에 가까워야 한다."
  // Each reading after the first names the generation its page shows, and
  // the controller answers it once its workspace changes; a hidden panel
  // holds none and reads at once when it shows again; a held reading that
  // fails reads at once one time after RETRY, and a reading at once that
  // fails holds none until the panel shows again.
  const dashboard = () => {
    const panel = vscode.window.createWebviewPanel(
      DASHBOARD,
      'Data Pond',
      vscode.ViewColumn.Active,
    );
    let held = null;
    let retry = null;
    const draw = (generation) => {
      clearTimeout(retry);
      held?.kill();
      held = null;
      if (!panel.visible) return;
      const after = generation === undefined ? [] : ['--after', generation];
      const reading = execFile(
        program,
        ['--dashboard', ...after],
        (error, text) => {
          if (reading !== held) return;
          if (error) {
            if (generation !== undefined) retry = setTimeout(draw, RETRY);
            return;
          }
          const line = text.indexOf('\n');
          panel.webview.html = text.slice(line + 1);
          draw(text.slice(0, line));
        },
      );
      held = reading;
    };
    panel.onDidChangeViewState(() => draw());
    panel.onDidDispose(() => {
      clearTimeout(retry);
      held?.kill();
      held = null;
    });
    draw();
  };
  item.command = DASHBOARD;
  context.subscriptions.push(
    item,
    vscode.commands.registerCommand(DASHBOARD, dashboard),
    vscode.commands.registerCommand(INSTALL, install),
    vscode.window.onDidChangeWindowState(
      (state) => state.focused && !status && show(),
    ),
    { dispose: end },
  );
  show();
};
