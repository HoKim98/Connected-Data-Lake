// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
const nativeRequests = import("/assets/requests.js");

// 교시: "token 관리는 Ops 의 영역으로, 릴레이 서버는 token 값을 마치 Map<token, Map<key, V>> 에서의 token 취급할 뿐이다."
// The account UUID selects the relay namespace. The destination controller
// receives the independently issued account bearer in its own header.
export function controllerHeaders(authorization, namespace = "") {
  if (!authorization) return {};
  return namespace
    ? {Authorization: `Bearer ${namespace}`, "X-Controller-Authorization": `Bearer ${authorization}`}
    : {Authorization: `Bearer ${authorization}`};
}

// 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
export async function probeController(origin, machine = "", authorization = "", namespace = "", signal) {
  const {requestText} = await nativeRequests;
  const {response, body} = await requestText(origin + "/v1/info", {
    headers: controllerHeaders(authorization, namespace),
    signal: signal || AbortSignal.timeout(3500),
  });
  if (!response.ok) throw new Error("Connecting to the controller.");
  const info = JSON.parse(body);
  if (info.controller !== true) throw new Error("Connecting to the controller.");
  return {origin, info, machine};
}

// 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
async function probeLocal(origins) {
  const probes=origins.map(origin=>probeController(origin,"","","",AbortSignal.timeout(1000))
    .then(found=>({found}),error=>({error})));
  const failures=[];
  for(const probe of probes) {
    const {found,error}=await probe;
    if(found)return found;
    failures.push(error);
  }
  throw new AggregateError(failures,"Connecting to the controller.");
}

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
const configuration = document.querySelector("#workspace-data");
const seed = configuration ? JSON.parse(configuration.textContent) : null;
let initialReads;
let initial = seed?.config?.accounts
  ? probeLocal(seed.config.controllerOrigins)
      .then(async found => { await prepareLocalReads(found); return {found}; }, error => ({error}))
  : undefined;
// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
async function prepareLocalReads({origin, info}) {
  // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
  const parameters = new URLSearchParams(location.search);
  if (!info.capabilities?.includes("request-handoff")
      || [...parameters.keys()].some(key => !["search", "group", "device", "file"].includes(key))
      || location.pathname === "/auth/callback" || seed.tokens
      || sessionStorage.getItem("cdl-accounts")) return;
  const {residentRequest} = await nativeRequests;
  const reads = new Map();
  const submit = (path, timeout) => {
    const read = residentRequest(origin, info.requestHandoff, path, "GET", undefined,
      () => "", AbortSignal.timeout(timeout));
    // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
    const pending = read.then(value => ({value}), error => {
      if (reads.get(path) === pending) reads.delete(path);
      return {error};
    });
    reads.set(path, pending);
  };
  // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
  for (const [path, timeout] of [["/v1/status", 3500], ["/v1/workspace", 120000]]) submit(path, timeout);
  // 교시: "Dev 가 사용자설정 탭에 들어가면 계정 연동 정보를 확인할 수 있다."
  if (location.pathname === "/settings") submit("/v1/accounts", 120000);
  // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
  if (location.pathname === "/topology/routing" && info.subsystems?.includes("routing")) submit("/v1/routing", 600000);
  if (info.capabilities?.includes("telemetry")) submit("/v1/telemetry", 600000);
  if (info.subsystems?.includes("inventory")) submit("/v1/dashboards", 120000);
  if (info.subsystems?.includes("desktop")) submit("/v1/desktop", 600000);
  submit("/v1/notifications", 120000);
  // 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라."
  initialReads = {origin, controller: info.controllerId, reads};
}

// 교시: "다시 말해, 모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
export function takeLocalRead(origin, controller, path, credentials) {
  if (credentials || origin !== initialReads?.origin || controller !== initialReads.controller) return;
  // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
  const reads = initialReads.reads, read = reads.get(path);
  return read?.then(result => {
    reads.delete(path);
    if (result.error) throw result.error;
    return result.value;
  });
}
// 교시: "컨트롤러 설치 안내 페이지는 소개 페이지이자, 홍보 페이지이기도 하다. 소개 정보를 포함하라."
const installation = location.pathname === "/devices/setup";
let catalog = installation && seed?.config?.releaseManifest
  ? fetchCatalog(seed.config.releaseManifest)
      .then(response => ({response}), error => ({error}))
  : undefined;
// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
if (installation) document.fonts.load('400 14px "Fira Code"')
  .catch(error => console.warn("Font loading failed", "Fira Code", error));

function fetchCatalog(manifest) {
  return fetch(new URL("installers.tsv", manifest), {cache: "no-cache", credentials: "omit"});
}

// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
export async function discoverInstallers(manifest) {
  const started = catalog;
  catalog = undefined;
  if (!started) return fetchCatalog(manifest);
  const result = await started;
  if (result.error) throw result.error;
  return result.response;
}

export async function discoverLocal(origins) {
  const started = initial;
  initial = undefined;
  if (!started) return probeLocal(origins);
  const result = await started;
  if (result.error) throw result.error;
  return result.found;
}

