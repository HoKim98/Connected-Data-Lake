// 교시: "extension 형태의 콘솔 제어는 console.mobilex.kr 화면을 webview 형태로 띄우는 것을 기본으로 하고"
const active = parent !== window && new URLSearchParams(location.search).get("vscode") === "1";
let origin, complete, pendingAccess, first = true;
export const editor = {
  active,
  token: "",
  ready: active ? new Promise(resolve => { complete = resolve; }) : Promise.resolve(),
  send(type) { if (origin) parent.postMessage({type}, origin); },
  access() {
    const result = new Promise(resolve => { pendingAccess = resolve; });
    this.send("data-pond-access");
    return result;
  },
};

if (active) {
  window.addEventListener("message", event => {
    if (event.source !== parent || !event.origin.startsWith("vscode-webview://") || event.data.type !== "data-pond-state") return;
    origin = event.origin;
    const token = event.data.accessToken || "", previous = editor.token;
    editor.token = token;
    if (first) { first = false; complete(); }
    else if (!!token !== !!previous) { location.reload(); return; }
    editor.session?.(token);
    pendingAccess?.(token); pendingAccess = undefined;
    if (event.data.page) editor.navigate?.(event.data.page);
  });
  parent.postMessage({type: "data-pond-ready"}, "*");
}
