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
const REFRESH = 5000;

const KIBI = 1024;
const UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];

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
async function workspace(controller) {
  try {
    const answer = await fetch(`${controller}/v1/workspace`);
    return answer.ok ? await answer.json() : null;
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

// 교시: "애초에 모든 리소스는 로컬/원격을 구분할 필요조차 없다."
function volume({ availableBytes, mountPoint, totalBytes }) {
  const item = document.createElement("li");
  const meter = document.createElement("meter");
  meter.max = totalBytes;
  meter.value = totalBytes - availableBytes;
  const free = `${size(availableBytes)} free of ${size(totalBytes)}`;
  item.append(text("strong", mountPoint), meter, text("small", free));
  return item;
}

// 교시: "즉, 하나의 계정이 그 자체로 하나의 클러스터가 되는 것이다."
function card({ info, stopped, telemetry }) {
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
    disks.append(...telemetry.disks.map(volume));
  }
  card.append(title, facts, disks);
  return card;
}

// 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나
// 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가
// 없어야 한다. 사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야
// 한다."
function dashboard(controller, answer) {
  const controllers = Object.values(answer.controllers)
    .sort((a, b) => a.info.name.localeCompare(b.info.name));
  document.querySelector(".controllers").replaceChildren(
    ...controllers.map(card),
  );
  document.querySelector(".dashboard").hidden = false;
  setTimeout(async () => {
    dashboard(controller, (await workspace(controller)) ?? answer);
  }, REFRESH);
}

const config = await (await fetch("config.json")).json();
// 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
const local = await workspace(config.controllerUrl);
if (local) {
  dashboard(config.controllerUrl, local);
} else {
  await installation(config);
}
