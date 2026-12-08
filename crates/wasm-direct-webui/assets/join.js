import {accountInvitation, productionIssuer} from "./presentation.js";

// The page of the Data Pond console: the dashboard of every controller of the
// account through the local controller, else the installation page of the
// controller.

// 교시: "Windows 설치의 경우, Winget 으로 패키징하라."
const PACKAGE = "HoKim.DataPond";
const SOURCE = "DataPond";

// 교시: "또한, 다운로드 버튼은 리눅스의 경우 배포판 별로 제공되어야 한다."
const DISTRIBUTIONS = {
  alpine: "Alpine",
  arch: "Arch Linux",
  debian: "Debian",
  fedora: "Fedora",
  opensuse: "openSUSE",
  rhel: "Red Hat Enterprise Linux",
  suse: "SUSE",
  ubuntu: "Ubuntu",
};
const LINUX = "wasm-direct-installer-linux-";

const PLATFORMS = {
  linux: "Linux",
  macos: "macOS",
  windows: "Windows",
};

// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고"
// The wait before the page asks again after a request that failed.
const RETRY = 1000;

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다."
const DESKTOP = "/v1/desktop";
const JPEG = "image/jpeg";
const INFO = "/v1/info";

// 교시: "아예 계정에 직접 초대받는 구현도 추가하라. 즉, 초대 링크를 받으면
// 그 즉시 로컬 컨트롤러가 해당 계정에 등록되도록 한다."
const INVITED = "/v1/account/invite/";
const MINTED = "/v1/account/mint/";
// The random bytes of the nonce of an ask of the account of a mint.
const NONCE = 32;

// 교시: "또한, 파일시스템에서 마운트가능한 디렉토리 및 장치는 우측 탭에 '열기'
// 뿐만 아니라 '마운트' 버튼도 추가한다." and "파일시스템 탭의 루트 디렉토리
// 화면도 일반 디렉토리처럼 구성해야 한다."
const FILES = "/v1/files";
const CONTENT = "/v1/files/content";
const MOUNTS = "/v1/mounts";
// The separator of the paths of each platform.
const SEPARATORS = {
  linux: "/",
  macos: "/",
  windows: "\\",
};

// 교시: "즉, 하나의 계정이 그 자체로 하나의 클러스터가 되는 것이다."
const PAIRS = "/v1/vpn/pairs";
// 교시: "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야
// 한다." and "애초에 모든 리소스는 로컬/원격을 구분할 필요조차 없다."
// The reach of the local controller to the controller of another machine,
// the key of that machine after it.
const PEERS = "/v1/peers";

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각
// 가능하게 한다."
// The messages of a viewer: the pointer on the picture, a button and a key.
const POINTER = 0;
const BUTTON = 1;
const KEY = 2;
// The buttons of the X protocol for the buttons of a pointer event, and for
// the two directions of a wheel.
const BUTTONS = [1, 2, 3];
const WHEEL_UP = 4;
const WHEEL_DOWN = 5;
// The key codes of the Linux input subsystem (input-event-codes.h) for the
// code of a keyboard event, from 1 on.
const KEYS = [
  "Escape", "Digit1", "Digit2", "Digit3", "Digit4", "Digit5", "Digit6",
  "Digit7", "Digit8", "Digit9", "Digit0", "Minus", "Equal", "Backspace", "Tab",
  "KeyQ", "KeyW", "KeyE", "KeyR", "KeyT", "KeyY", "KeyU", "KeyI", "KeyO",
  "KeyP", "BracketLeft", "BracketRight", "Enter", "ControlLeft", "KeyA",
  "KeyS", "KeyD", "KeyF", "KeyG", "KeyH", "KeyJ", "KeyK", "KeyL", "Semicolon",
  "Quote", "Backquote", "ShiftLeft", "Backslash", "KeyZ", "KeyX", "KeyC",
  "KeyV", "KeyB", "KeyN", "KeyM", "Comma", "Period", "Slash", "ShiftRight",
  "NumpadMultiply", "AltLeft", "Space", "CapsLock", "F1", "F2", "F3", "F4",
  "F5", "F6", "F7", "F8", "F9", "F10",
];
const CODES = {
  ...Object.fromEntries(KEYS.map((code, index) => [code, index + 1])),
  F11: 87,
  F12: 88,
  ControlRight: 97,
  AltRight: 100,
  Home: 102,
  ArrowUp: 103,
  PageUp: 104,
  ArrowLeft: 105,
  ArrowRight: 106,
  End: 107,
  ArrowDown: 108,
  PageDown: 109,
  Insert: 110,
  Delete: 111,
  MetaLeft: 125,
  MetaRight: 126,
  ContextMenu: 127,
};

const KIBI = 1024;
const UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];

// 교시: "여기서 써드파티는 OpenID Connect, Keycloak, Google, GitHub, Kakaotalk 등
// 다양하게 있겠지만, 지금은 OpenID Connect (혹은 Keycloak) 만을 구현한다."
const CALLBACK = "/auth/callback";
const DISCOVERY = "/.well-known/openid-configuration";
const SCOPE = "openid";
const SECRET = 32;
const SIGN_IN = "signIn";

// 교시: "로컬 컨트롤러가 아닌 https://relay.mobilex.kr/remote/<key> 로 백엔드
// 접근한다." and "token 이 일치하면 동일한 사용자 접근으로 간주한다."
const BEARER = "Bearer ";
const REMOTE = "/remote";
const SUBJECT = "#";
// The mark after the subject of the account in the token of its gate at the
// relay, which passes the mint and the key of the account alone.
const GATE = "#gate";

// 교시: "OS 인식에 실패한 경우, Linux 를 기본값으로 한다."
function platform() {
  const name = (navigator.userAgentData?.platform ?? navigator.platform)
    .toLowerCase();
  if (name.startsWith("win")) {
    return "windows";
  }
  if (name.startsWith("mac")) {
    return "macos";
  }
  return "linux";
}

// 교시: "설치 안내 페이지에는 Windows 의 MSIX 를 사용자에게 노출하지 마라.
// 언급도 하지 마라. 사용자는 winget 패키지 관리자를 통해 설치한다. curl | sh
// 대신 winget 설치 명령어를 노출하며, winget 다운로드 링크도 제거한다."
// "curl | bash 의 1줄짜리 설치 스크립트를 보여야 한다. 모든 주요 OS 를
// 지원해야 한다."
function commands(platform, origin) {
  if (platform === "windows") {
    return [
      `winget source add --name ${SOURCE} --arg ${origin}/winget --type Microsoft.Rest --trust-level trusted`,
      `winget install --id ${PACKAGE} --exact --source ${SOURCE}`,
    ];
  }
  return [`curl -fsSL ${origin} | sh`];
}

// 교시: "물론 스크립트는 Monokai 스타일에 Fira Code 등 오픈소스 폰트를 사용한다."
function line(command) {
  const words = command.split(" ").map((word, index) => {
    const span = document.createElement("span");
    span.className = index === 0 || word === "sh" ? "program"
      : word === "|" ? "pipe"
      : word.startsWith("-") ? "flag"
      : "text";
    span.textContent = word;
    return span;
  });
  return words.flatMap((span) => [" ", span]).slice(1);
}

// 교시: "다운로드 버튼은 리눅스의 경우 배포판 별로 제공되어야 한다."
function packages(names, origin) {
  return names.filter((name) => name.startsWith(LINUX)).map((name) => {
    const [distribution, release, ...rest] = name.slice(LINUX.length).split("-");
    const link = document.createElement("a");
    const icon = document.createElement("img");
    const arch = document.createElement("small");
    link.href = `${origin}/downloads/${name}`;
    icon.src = `assets/${distribution}.svg`;
    icon.alt = "";
    arch.textContent = rest.join("-");
    const label = `${DISTRIBUTIONS[distribution] ?? distribution} ${release}`;
    link.append(icon, label, arch);
    return link;
  });
}

// 교시: "이때 버전값은 당연하겠지만 콘솔에 하드코딩해선 안 된다."
async function installation(config) {
  const origin = new URL(config.releaseManifest).origin;
  const current = platform();
  const install = document.querySelector(".install");
  install.querySelector(".platform").src = `assets/${current}.svg`;
  install.querySelector("h2").textContent = `Install on ${PLATFORMS[current]}`;
  const lines = commands(current, origin).map(line);
  install.querySelector(".command").append(
    ...lines.flatMap((spans) => ["\n", ...spans]).slice(1),
  );
  document.querySelector(".installation").hidden = false;
  if (current === "linux") {
    const names = await (await fetch(`${origin}/downloads/`)).json();
    install.querySelector(".packages").append(...packages(names, origin));
  }
}

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다."
// The workspace of the controller: at once without `generation`, else once
// its generation moves past `generation`; `signal` ends the request. An
// answer without the controllers of the account, the document of a resident
// of the trash-era releases among them, counts as none, so the page shows the
// installation commands whose one install command replaces that resident.
async function workspace({ headers, url }, generation, signal) {
  const after = generation === undefined ? "" : `?after=${generation}`;
  try {
    const answer = await fetch(`${url}/v1/workspace${after}`, {
      headers,
      signal,
    });
    const body = answer.ok ? await answer.json() : null;
    return body?.controllers ? body : null;
  } catch {
    return null;
  }
}

function size(bytes) {
  const unit = Math.min(
    UNITS.length - 1,
    Math.floor(Math.log(Math.max(bytes, 1)) / Math.log(KIBI)),
  );
  const value = bytes / KIBI ** unit;
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${UNITS[unit]}`;
}

function text(tag, content) {
  const element = document.createElement(tag);
  element.textContent = content;
  return element;
}

// 교시: "애초에 모든 리소스는 로컬/원격을 구분할 필요조차 없다." and
// "데몬셋 배포 환경에서는 비어있는 디스크에 대한 NVMe-over-WebSocket 검증을
// 수행해야 한다"
// The volume of a card, with its Open button on each card the local
// controller reaches, whose `browse` lists a directory, and its Mount button
// on the card of the local controller, whose `attach` mounts a volume; an
// empty disk stands at an empty mount point, so it shows its name and its
// Mount button alone.
function volume(disk, browse, attach) {
  const { availableBytes, id, mountPoint, name, totalBytes } = disk;
  const item = document.createElement("li");
  const meter = document.createElement("meter");
  meter.max = totalBytes;
  meter.value = totalBytes - availableBytes;
  const free = `${size(availableBytes)} free of ${size(totalBytes)}`;
  item.append(text("strong", mountPoint || name), meter, text("small", free));
  if (browse && mountPoint) {
    const open = text("button", "Open");
    open.onclick = () => browse(mountPoint);
    item.append(open);
  }
  if (attach) {
    const mount = text("button", "Mount");
    mount.onclick = async () => {
      mount.textContent = await attach(id, mountPoint);
    };
    item.append(mount);
  }
  return item;
}

// 교시: "파일시스템 탭의 루트 디렉토리 화면도 일반 디렉토리처럼 구성해야
// 한다." and "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를
// 통해야 한다."
// Lists `directory` of the machine of `controller` in the files section: each
// directory opens its own listing, and each file saves its bytes.
async function files(controller, separator, directory) {
  const section = document.querySelector(".files");
  const path = (name) => directory.endsWith(separator)
    ? `${directory}${name}`
    : `${directory}${separator}${name}`;
  const query = `?path=${encodeURIComponent(directory)}`;
  const entries = await request(controller, `${FILES}${query}`);
  const items = entries.map(({ directory: folder, name }) => {
    const entry = text("button", folder ? `${name}${separator}` : name);
    entry.onclick = folder
      ? () => files(controller, separator, path(name))
      : () => save(controller, path(name), name);
    return entry;
  });
  section.replaceChildren(text("h2", directory), ...items);
  section.hidden = false;
}

// Saves the bytes of the file `path` of the machine of `controller` as `name`.
async function save({ headers, url }, path, name) {
  const query = `?path=${encodeURIComponent(path)}`;
  const answer = await fetch(`${url}${CONTENT}${query}`, { headers });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(await answer.blob());
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href));
}

// 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다." and
// "\"Unsupported\" 예외 처리는 macOS 지원에 한해서 허용한다."
// Mounts the volume `id` of the machine of the local controller as a drive
// and answers the state its button shows: Mounted, Unsupported for the 501 of
// a platform without its drive, else the status of the answer.
async function mount({ headers, url }, id, peer, root) {
  const query = peer
    ? `?resource=${encodeURIComponent(id)}&peer=${encodeURIComponent(peer)}&root=${encodeURIComponent(root)}`
    : `?resource=${encodeURIComponent(id)}`;
  const init = { headers, method: "POST" };
  const answer = await fetch(`${url}${MOUNTS}${query}`, init);
  if (answer.status === 501) {
    return "Unsupported";
  }
  return answer.ok ? "Mounted" : `Mount ${answer.status}`;
}

// One drive of the local controller: its target and its state.
function drive({ state, target }) {
  return text("li", `${target} ${state}`);
}

// 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가 없다면 원격 데스크톱도
// 없다." and "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를
// 통해야 한다."
// The remote desktop on the screen, one at once: the Desktop button of its
// card ends it, and the button of another card takes its place.
let viewing = null;

function desktop({ url }, key) {
  const screen = document.querySelector(".screen");
  const shown = viewing;
  viewing = null;
  screen.hidden = true;
  shown?.socket.close();
  if (shown?.key === key) {
    return;
  }
  const socket = new WebSocket(`${url.replace(/^http/, "ws")}${DESKTOP}/${key}`);
  const send = (...bytes) => {
    if (socket.readyState === WebSocket.OPEN) {
      socket.send(Uint8Array.from(bytes));
    }
  };
  const point = ({ offsetX, offsetY }) => {
    const x = Math.round(offsetX * screen.naturalWidth / screen.clientWidth);
    const y = Math.round(offsetY * screen.naturalHeight / screen.clientHeight);
    send(POINTER, x >> 8, x & 0xff, y >> 8, y & 0xff);
  };
  const press = (down) => (event) => {
    event.preventDefault();
    screen.focus();
    point(event);
    if (BUTTONS[event.button]) {
      send(BUTTON, BUTTONS[event.button], down);
    }
  };
  const type = (down) => (event) => {
    if (CODES[event.code]) {
      event.preventDefault();
      send(KEY, CODES[event.code], down);
    }
  };
  socket.binaryType = "arraybuffer";
  socket.onmessage = ({ data }) => {
    URL.revokeObjectURL(screen.src);
    screen.src = URL.createObjectURL(new Blob([data], { type: JPEG }));
  };
  socket.onclose = () => {
    if (viewing?.socket === socket) {
      viewing = null;
      screen.hidden = true;
    }
  };
  screen.onpointermove = point;
  screen.onpointerdown = press(1);
  screen.onpointerup = press(0);
  screen.onwheel = (event) => {
    event.preventDefault();
    const button = event.deltaY < 0 ? WHEEL_UP : WHEEL_DOWN;
    send(BUTTON, button, 1);
    send(BUTTON, button, 0);
  };
  screen.oncontextmenu = (event) => event.preventDefault();
  screen.onkeydown = type(1);
  screen.onkeyup = type(0);
  screen.hidden = false;
  viewing = { key, socket };
}

// 교시: "즉, 하나의 계정이 그 자체로 하나의 클러스터가 되는 것이다."
function card(controller, [key, { info, stopped, telemetry }]) {
  const own = !stopped && info.id === identity;
  const reached = !stopped && controller.url === config.controllerUrl;
  const separator = SEPARATORS[info.platform];
  const owner = own
    ? controller
    : { ...controller, url: `${controller.url}${PEERS}/${key}` };
  const browse = reached && ((path) => files(owner, separator, path));
  // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
  const attach = reached && ((id, root) => mount(controller, id, own ? null : key, root));
  const card = document.createElement("article");
  card.className = stopped ? "controller stopped" : "controller";
  const title = document.createElement("div");
  const icon = document.createElement("img");
  title.className = "title";
  icon.src = `assets/${info.platform}.svg`;
  icon.alt = "";
  title.append(icon, text("h2", info.name));
  const facts = document.createElement("p");
  const disks = document.createElement("ul");
  facts.className = "facts";
  facts.append(text("span", `${PLATFORMS[info.platform]} ${info.arch}`));
  if (telemetry) {
    facts.append(
      text("span", `${telemetry.cpuCount} cores`),
      text("span", `${size(telemetry.totalMemoryBytes)} memory`),
    );
    disks.append(
      ...telemetry.disks.map((disk) => volume(disk, browse, (own || disk.mountPoint) && attach)),
    );
  }
  card.append(title, facts, disks);
  if (reached) {
    const drives = document.createElement("ul");
    card.append(drives);
    // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
    request(owner, MOUNTS).then((list) => {
      drives.append(...(list ?? []).map(drive));
    });
    request(owner, PAIRS).then((count) => {
      if (count !== null) {
        facts.append(text("span", `${count} VPN pairs`));
      }
    });
  }
  if (reached) {
    const view = text("button", "Desktop");
    view.onclick = () => desktop(controller, key);
    card.append(view);
  }
  return card;
}

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다."
async function request({ headers, url }, path, body) {
  const init = body ? {
    body: JSON.stringify(body),
    headers: { ...headers, "content-type": "application/json" },
    method: "POST",
  } : { headers };
  const answer = await fetch(`${url}${path}`, init);
  return answer.ok ? answer.json() : null;
}

// 교시: "(3) Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
// 얻는다. (4) Ops 는 이 익명링크를 사용자들에게 뿌린다."
// The share owner takes the provider in the form the invitation read takes:
// the local controller owns it, and its issuer names it among the providers
// of that controller.
function provider(controller, entry) {
  const item = document.createElement("li");
  const share = text("button", "Share");
  const link = document.createElement("output");
  share.addEventListener("click", async () => {
    link.textContent = (
      await request(controller, "/v1/account/providers/share", {
        audience: null,
        clientId: entry.client,
        issuer: entry.issuer,
        ownerController: identity,
        providerId: entry.issuer,
      })
    ).url;
  });
  item.append(text("strong", entry.issuer), text("small", entry.client), share, link);
  return item;
}

function providers(controller, list) {
  document.querySelector(".providers").replaceChildren(
    ...list.map((entry) => provider(controller, entry)),
  );
}

// 교시: "(1) 로컬 컨트롤러를 보유한 Ops 는 콘솔에서 사용자설정 탭에서 써드파티
// 계정 관리 시스템을 등록한다." and "(8) Dev 가 사용자설정 탭에 들어가면 계정
// 연동 정보를 확인할 수 있다."
async function settings(controller) {
  const user = await request(controller, "/v1/account");
  document.querySelector(".account").textContent = user
    ? `${user.name ?? user.username ?? user.sub} through ${user.issuer}`
    : "No account signed in";
  // 교시: "아예 계정에 직접 초대받는 구현도 추가하라. 즉, 초대 링크를 받으면
  // 그 즉시 로컬 컨트롤러가 해당 계정에 등록되도록 한다."
  const invite = document.querySelector(".invite");
  invite.hidden = user?.issuer !== productionIssuer;
  invite.querySelector("button").onclick = async () => {
    const output = invite.querySelector("output");
    output.textContent = "";
    try {
      if (user?.issuer !== productionIssuer) throw new Error("Sign in to the mobilex account to invite a device.");
      const link = await request(controller, "/v1/account/invite", {issuer: user.issuer, sub: user.sub});
      output.textContent = accountInvitation(link, user);
    } catch (error) {
      output.textContent = error.message;
    }
  };
  providers(controller, await request(controller, "/v1/account/providers"));
}

function tab(controller) {
  const open = location.hash === "#settings";
  document.querySelector(".controllers").hidden = open;
  document.querySelector(".settings").hidden = !open;
  if (open) {
    settings(controller);
  }
}

function tabs(controller) {
  const form = document.querySelector("form.provider");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const entry = { client: fields.get("client"), issuer: fields.get("issuer") };
    providers(controller, await request(controller, "/v1/account/providers", entry));
    form.reset();
  });
  addEventListener("hashchange", () => tab(controller));
  tab(controller);
}

function base64url(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

// 교시: "(5) 사용자 Dev 는 자신의 로컬 브라우저에서 이 익명링크로 접속한다.
// (6) 그러면 드디어 콘솔창에서 로그인창이 뜬다. 로컬 컨트롤러 여부와 상관없이."
async function invite(config, key) {
  const link = await (
    await fetch(`${config.anonymousLinkOrigin}/v1/links/${key}`)
  ).json();
  const provider = link.payload;
  const discovery = await (await fetch(`${provider.issuer}${DISCOVERY}`)).json();
  const secret = base64url(crypto.getRandomValues(new Uint8Array(SECRET)));
  const challenge = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(secret),
  );
  sessionStorage.setItem(SIGN_IN, JSON.stringify({
    client: provider.clientId,
    token: discovery.token_endpoint,
    secret,
  }));
  const url = new URL(discovery.authorization_endpoint);
  url.search = new URLSearchParams({
    client_id: provider.clientId,
    code_challenge: base64url(new Uint8Array(challenge)),
    code_challenge_method: "S256",
    redirect_uri: `${config.consoleOrigin}${CALLBACK}`,
    response_type: "code",
    scope: SCOPE,
  });
  location.assign(url);
}

// 교시: "로컬 컨트롤러가 없으면 설치하라는 안내를 하게 하라. 브라우저에선
// 레이아웃으로, CLI 에선 status code 와 메세지로."
// The page of the direct invitation `token`: the consent page of the local
// controller at once when it answers, else the account of the token, which
// its minting controller answers through the relay for a random nonce and
// its HMAC-SHA256 under the mint, so the mint never leaves the page, above
// the installation of the platform and the link of this page to open again
// after the install.
async function join(config, token) {
  const local = { headers: {}, url: config.controllerUrl };
  if (await request(local, INFO).catch(() => null)) {
    location.replace(`${config.controllerUrl}${INVITED}${token}`);
    return;
  }
  const { controller, issuer, mint, sub } = JSON.parse(
    atob(token.replaceAll("-", "+").replaceAll("_", "/")),
  );
  const hex = (bytes) =>
    Array.from(new Uint8Array(bytes), (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join("");
  const text = new TextEncoder();
  const nonce = hex(crypto.getRandomValues(new Uint8Array(NONCE)));
  const hmac = { name: "HMAC", hash: "SHA-256" };
  const key = await crypto.subtle.importKey(
    "raw",
    text.encode(mint),
    hmac,
    false,
    ["sign"],
  );
  const proof = hex(await crypto.subtle.sign("HMAC", key, text.encode(nonce)));
  // The gate of the account first, then the bare subject of a minting
  // controller that lacks the key of the account.
  const bare = `${BEARER}${issuer}${SUBJECT}${sub}`;
  let account = null;
  for (const authorization of [`${bare}${GATE}`, bare]) {
    const minting = {
      headers: { authorization },
      url: `${REMOTE}/${controller}`,
    };
    account ??= await request(minting, `${MINTED}${nonce}${proof}`).catch(
      () => null,
    );
  }
  const issued = new URL(issuer);
  const section = document.querySelector(".join");
  section.querySelector(".group").textContent =
    `${issued.pathname.split("/").pop()} realm of ${issued.host}`;
  section.querySelector(".user").textContent = account?.username ?? sub;
  section.querySelector(".name").textContent = account?.name ?? "";
  section.querySelector(".email").textContent = account?.email ?? "";
  const go = section.querySelector(".go");
  go.href = go.textContent = location.href;
  section.querySelector(".copy-join").onclick = async () => {
    const status = section.querySelector(".copy-status");
    try {
      await navigator.clipboard.writeText(go.href);
      status.textContent = "Invitation copied.";
    } catch {
      status.textContent = "Copy failed. Select the invitation link to copy it.";
    }
    status.hidden = false;
  };
  section.hidden = false;
  await installation(config);
}

// 교시: "(7) 사용자가 로그인에 성공하면, 기존과 같이 동작한다." and "16. 사용자가
// 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이 정보는 로컬 컨트롤러에
// 있다."
async function signIn(config, code) {
  const { client, secret, token } = JSON.parse(sessionStorage.getItem(SIGN_IN));
  sessionStorage.removeItem(SIGN_IN);
  history.replaceState(null, "", "/");
  const answer = await (await fetch(token, {
    body: new URLSearchParams({
      client_id: client,
      code,
      code_verifier: secret,
      grant_type: "authorization_code",
      redirect_uri: `${config.consoleOrigin}${CALLBACK}`,
    }),
    method: "POST",
  })).json();
  const payload = answer.id_token.split(".")[1]
    .replaceAll("-", "+").replaceAll("_", "/");
  const bytes = Uint8Array.from(atob(payload), (char) => char.charCodeAt(0));
  // The access token rides beside the claims, so the local controller
  // registers the subject that the userinfo endpoint of the issuer answers.
  return {
    ...JSON.parse(new TextDecoder().decode(bytes)),
    access_token: answer.access_token,
  };
}

// 교시: "WS 세션이 하나라도 살아있고, 사용자가 컨트롤러가 없는 환경에서
// 콘솔에 로그인한 경우, 설치 안내 화면이 아니라 대시보드로 안내하고" and
// "로컬 컨트롤러가 아닌 https://relay.mobilex.kr/remote/<key> 로 백엔드
// 접근한다."
async function remote(config, account) {
  const headers = {
    authorization: `${BEARER}${account.iss}${SUBJECT}${account.sub}`,
  };
  for (const one of await (await fetch(REMOTE, { headers })).json()) {
    const controller = { headers, url: `${REMOTE}/${one}` };
    const answer = await workspace(controller);
    if (answer) {
      dashboard(controller, answer);
      tabs(controller);
      return;
    }
  }
  await installation(config);
}

// 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나
// 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가
// 없어야 한다. 사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야
// 한다."
function show(controller, answer) {
  const controllers = Object.entries(answer.controllers)
    .sort(([, a], [, b]) => a.info.name.localeCompare(b.info.name));
  document.querySelector(".controllers").replaceChildren(
    ...controllers.map((entry) => card(controller, entry)),
  );
  document.querySelector(".dashboard").hidden = false;
}

// 교시: "아무 요청이 없는 상태에서는 프로세서 사용량이 0에 가까워야 한다.
// 이는 상식이다. 이는 원칙이다."
// The dashboard of `answer`, then one held request at a time while the page
// shows, which the controller answers once its workspace changes; a hidden
// page holds none and asks at once when it shows again, and a held request
// that fails asks at once one time after RETRY; a request at once that fails
// holds none until the page shows again, so a controller that answers a
// fault takes zero requests while nothing changes.
function dashboard(controller, answer) {
  let held = null;
  let retry = null;
  const follow = async (generation) => {
    clearTimeout(retry);
    held?.abort();
    if (document.hidden) {
      return;
    }
    const asked = new AbortController();
    held = asked;
    const next = await workspace(controller, generation, asked.signal);
    if (asked.signal.aborted) {
      return;
    }
    if (next) {
      show(controller, next);
      follow(next.generation);
    } else if (generation !== undefined) {
      retry = setTimeout(follow, RETRY);
    }
  };
  document.addEventListener("visibilitychange", () => follow());
  show(controller, answer);
  follow(answer.generation);
}

const config = await (await fetch("config.json")).json();
const query = new URLSearchParams(location.search);
const controller = { headers: {}, url: config.controllerUrl };
// 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
const local = !query.has("invite") && !query.has("join") &&
  await workspace(controller);
// The identity of the machine of the local controller, whose card opens its
// files, drives and network.
const identity = local && (await request(controller, INFO)).id;
if (query.has("join")) {
  await join(config, query.get("join"));
} else if (query.has("invite")) {
  await invite(config, query.get("invite"));
} else if (local) {
  if (query.has("code")) {
    const account = await signIn(config, query.get("code"));
    await request(controller, "/v1/account", account);
  }
  dashboard(controller, local);
  tabs(controller);
} else if (query.has("code")) {
  await remote(config, await signIn(config, query.get("code")));
} else {
  await installation(config);
}
