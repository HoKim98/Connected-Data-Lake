import { execFile } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";

const [debugOrigin, consoleOrigin, candidate] = process.argv.slice(2);
const origin = new URL(consoleOrigin).origin;
const location = new URL("/topology", origin);
const run = promisify(execFile);
const targets = await fetch(new URL("/json/list", debugOrigin)).then(response => response.json());
const tabs = targets.filter(target => target.type === "page" && target.url === location.href);
if (tabs.length !== 1) throw new Error("Open exactly one authenticated topology tab in the measurement browser");

const socket = new WebSocket(tabs[0].webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  socket.addEventListener("open", resolve, { once: true });
  socket.addEventListener("error", () => reject(new Error("Browser debugger connection failed")), { once: true });
});

let lastId = 0;
let assetError;
const pending = new Map();
const assets = new Map();
function command(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++lastId;
    pending.set(id, { resolve, reject });
    socket.send(JSON.stringify({ id, method, params }));
  });
}

const contentTypes = {
  js: "text/javascript", css: "text/css", json: "application/json",
  svg: "image/svg+xml", woff2: "font/woff2", png: "image/png",
};
async function serveCandidate({ request, requestId }) {
  try {
    const url = new URL(request.url);
    if (url.origin !== origin || !/^\/assets\/[A-Za-z0-9_.-]+$/.test(url.pathname)) {
      throw new Error("Unexpected console asset request");
    }
    const extension = url.pathname.split(".").at(-1);
    if (!assets.has(url.pathname)) {
      const address = `/api/v1/namespaces/vine/pods/${candidate}:9000/proxy${url.pathname}`;
      assets.set(url.pathname, run("kubectl", ["get", "--raw", address], { encoding: "buffer", timeout: 15000 }));
    }
    const { stdout } = await assets.get(url.pathname);
    await command("Fetch.fulfillRequest", {
      requestId, responseCode: 200, body: stdout.toString("base64"),
      responseHeaders: [{ name: "Content-Type", value: contentTypes[extension] ?? "application/octet-stream" }],
    });
  } catch {
    assetError = new Error("A requested console asset could not be loaded from the candidate Pod");
    await command("Fetch.failRequest", { requestId, errorReason: "Failed" });
  }
}

socket.addEventListener("message", event => {
  const message = JSON.parse(event.data);
  const request = pending.get(message.id);
  if (request) {
    pending.delete(message.id);
    if (message.error) request.reject(new Error(message.error.message));
    else request.resolve(message.result);
  } else if (message.method === "Fetch.requestPaused") {
    serveCandidate(message.params).catch(error => { assetError ??= error; });
  }
});
socket.addEventListener("close", () => {
  for (const request of pending.values()) request.reject(new Error("Browser debugger disconnected"));
  pending.clear();
});

async function evaluate(expression) {
  const result = await command("Runtime.evaluate", { expression, returnByValue: true });
  if (result.exceptionDetails) throw new Error("Reading the console topology failed");
  return result.result.value;
}

const readCounts = `(() => {
  const summary = document.querySelector(".graph-summary[data-machines]");
  if (location.pathname !== "/topology" || !summary || !document.querySelector("#topology .graph-node")) return null;
  const text = summary.textContent.match(/(\\d+) resources, (\\d+) links/);
  const data = summary.dataset;
  return ["machines", "resources", "links", "vpnNetworks", "vpnLinks", "nodeFunctions"].map(key =>
    Number(data[key] ?? (key === "resources" ? text?.[1] : key === "links" ? text?.[2] : undefined)));
})()`;

const timeout = setTimeout(() => socket.close(), 60000);
try {
  await command("Network.enable");
  await command("Network.setCacheDisabled", { cacheDisabled: true });
  await command("Network.setBypassServiceWorker", { bypass: true });
  if (candidate) await command("Fetch.enable", { patterns: [{ urlPattern: `${origin}/assets/*` }] });
  const previousDocument = await evaluate("performance.timeOrigin");
  await command("Page.reload", { ignoreCache: true });
  let previous;
  let stable = 0;
  while (stable < 3) {
    await delay(400);
    if (assetError) throw assetError;
    if (await evaluate("performance.timeOrigin") === previousDocument) continue;
    const observed = await evaluate(readCounts);
    if (!observed?.[0] || !observed.every(value => Number.isSafeInteger(value) && value >= 0)) {
      stable = 0;
      continue;
    }
    const serialized = JSON.stringify(observed);
    stable = serialized === previous ? stable + 1 : 1;
    previous = serialized;
  }
  if (candidate && (!assets.has("/assets/app.js") || !assets.has("/assets/presentation.js"))) {
    throw new Error("The browser did not load the candidate console modules");
  }
  const [machines, resources, links, vpnNetworks, vpnLinks, nodeFunctions] = JSON.parse(previous);
  console.log(JSON.stringify({ machines, resources, links, vpnNetworks, vpnLinks, nodeFunctions }));
} finally {
  clearTimeout(timeout);
  socket.close();
}
