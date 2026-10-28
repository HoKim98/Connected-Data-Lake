// 교시: "extension 형태의 콘솔 제어는 console.mobilex.kr 화면을 webview 형태로 띄우는 것을 기본으로 하고"
const vscode = acquireVsCodeApi();
const frame = document.getElementById("console");
const origin = new URL(frame.src).origin;
let state, ready = false, route;

function publish() {
  if (!ready || !state) return;
  const page = JSON.stringify(state.page);
  const message = {type: "data-pond-state", accessToken: state.accessToken};
  if (route !== page) { message.page = state.page; route = page; }
  frame.contentWindow.postMessage(message, origin);
}

window.addEventListener("message", event => {
  if (event.source === frame.contentWindow && event.origin === origin) {
    if (event.data.type === "data-pond-ready") { ready = true; route = undefined; publish(); }
    if (event.data.type === "data-pond-sign-in") vscode.postMessage({type: "signIn"});
    if (event.data.type === "data-pond-sign-out") vscode.postMessage({type: "signOut"});
    if (event.data.type === "data-pond-access") vscode.postMessage({type: "access"});
    return;
  }
  if (event.source !== parent || event.origin !== location.origin || event.data.type !== "state") return;
  state = event.data;
  vscode.setState({page: state.page});
  publish();
});
vscode.postMessage({type: "ready"});
