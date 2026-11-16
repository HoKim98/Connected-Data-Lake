// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
import {DataPondDesktop} from "./desktop.js";
const vscode = acquireVsCodeApi();
const desktop = new DataPondDesktop(document.querySelector("#desktop"), value => vscode.postMessage({type: "desktop-input", value}));
document.querySelector("#disconnect").addEventListener("click", () => {
  desktop.release(); vscode.postMessage({type: "desktop-close"});
});
window.addEventListener("message", event => {
  const message = event.data;
  if (message.type === "desktop-open") document.querySelector("#title").textContent = message.name;
  if (message.type === "desktop-frame") desktop.receive(message.text, message.data);
  if (message.type === "desktop-ended") desktop.close();
});
vscode.postMessage({type: "ready"});
