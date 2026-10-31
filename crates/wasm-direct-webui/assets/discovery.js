// 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
export async function probeController(origin, machine = "", authorization = "") {
  const response = await fetch(origin + "/v1/info", {
    headers: authorization ? {Authorization: `Bearer ${authorization}`} : {},
    signal: AbortSignal.timeout(3500),
  });
  if (!response.ok) throw new Error("Connecting to the controller.");
  const info = await response.json();
  if (info.controller !== true) throw new Error("Connecting to the controller.");
  return {origin, info, machine};
}

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각 가능하게 한다."
const configuration = document.querySelector("#workspace-data");
const seed = configuration ? JSON.parse(configuration.textContent) : null;
let initial = seed?.config?.accounts
  ? Promise.any(seed.config.controllerOrigins.map(origin => probeController(origin)))
      .then(found => ({found}), error => ({error}))
  : undefined;
// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고, 모든 권한을 가져야 한다고 했을텐데?"
for (const font of document.fonts) {
  if (font.family === "Pretendard" && font.unicodeRange !== "U+0-10FFFF") font.load();
}

export async function discoverLocal(origins) {
  const started = initial;
  initial = undefined;
  if (!started) return Promise.any(origins.map(origin => probeController(origin)));
  const result = await started;
  if (result.error) throw result.error;
  return result.found;
}
