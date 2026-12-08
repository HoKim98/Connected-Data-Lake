import { requestText } from "/assets/requests.js";

export const accountDeadline = () => AbortSignal.timeout(8000);

export function accessExpiresAt(session, claims) {
  try { return Number(claims(session.access_token).exp) * 1000 || 0; }
  catch { return 0; }
}

// 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다."
// "지금은 OpenID Connect (혹은 Keycloak) 만을 구현한다."
export class AccountWorkspace {
  constructor({claims, escape, headers, icon, linkOrigin, request, owner}) {
    this.claims = claims;
    this.escape = escape;
    this.headers = headers;
    this.icon = icon;
    this.linkOrigin = linkOrigin;
    this.request = request;
    this.owner = owner;
    this.providers = [];
    this.links = [];
    this.shares = new Map();
  }

  async json(url, method = "GET", body, token = "") {
    // 교시: "기존디자인그대로쓰라고" The account paths of the original answer
    // from the account API of today, in the shape the original reads.
    // The base of a controller the relay reaches carries its `/remote/<key>`
    // path ahead of the API path.
    const {origin, pathname: whole} = new URL(url);
    const at = Math.max(whole.indexOf("/v1/"), 0);
    const base = origin + whole.slice(0, at), pathname = whole.slice(at);
    const today = async (path, value) => {
      const signal = accountDeadline();
      const {response, body: text} = await requestText(base + path, {
        method: value === undefined ? "GET" : "POST",
        headers: {...await this.headers?.(base), "Content-Type": "application/json"},
        ...(value === undefined ? {} : {body: JSON.stringify(value)}),
        signal,
      });
      const result = text ? JSON.parse(text) : null;
      if (!response.ok) throw new Error(result?.error || `The request failed (${response.status}).`);
      return result;
    };
    const provider = entry => ({providerId: entry.issuer, issuer: entry.issuer, clientId: entry.client ?? ""});
    if (pathname === "/v1/accounts" && method === "GET") {
      const [account, list, info, others] = await Promise.all([today("/v1/account").catch(() => null), today("/v1/account/providers"), today("/v1/info").catch(() => ({})), today("/v1/account/links").catch(() => [])]);
      const providers = (list || []).map(provider);
      // 교시: "두 관계는 다대다 관계이자 독립이다." Each account the controller
      // holds, the account of the last sign-in first, under the provider of
      // its issuer and the controller that holds it, as the original names it.
      const holder = user => ({...(providers.find(entry => entry.issuer === user.issuer) || provider({issuer: user.issuer})), ownerController: info.name || info.id || ""});
      return {providers,
        links: [account, ...(others || [])].filter(user => user?.sub).map(user => ({provider: holder(user), user}))};
    }
    if (pathname === "/v1/accounts/providers" && method === "POST") return today("/v1/account/providers", {client: body.clientId, issuer: body.issuer});
    if (pathname === "/v1/accounts/links") return {};
    // 교시: "Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를 얻는다."
    const shared = pathname.match(/^\/v1\/accounts\/providers\/([^/]+)\/share$/);
    if (shared && method === "POST") {
      const issuer = decodeURIComponent(shared[1]);
      const entry = (await today("/v1/account/providers") || []).find(item => item.issuer === issuer) || {};
      const info = await today("/v1/info").catch(() => ({}));
      // 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
      // The page the share names and the life the sharer chose reach the link.
      return today("/v1/account/providers/share", {audience: null, clientId: entry.client ?? "",
        issuer, ownerController: info.id, providerId: issuer,
        destination: body?.destination, ttlSeconds: body?.ttlSeconds});
    }
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
    const pending = this.request?.(url, method, body, token);
    if (pending) return pending.catch(error => {
      error.authorization = token || body?.accessToken;
      throw error;
    });
    const {response, body: text} = await requestText(url, {
      method,
      headers: {"Content-Type": "application/json", ...(token ? {Authorization: `Bearer ${token}`} : {})},
      ...(body === undefined ? {} : {body: JSON.stringify(body)}),
    });
    const value = JSON.parse(text);
    if (!response.ok) {
      const error = new Error(value.error || `The request failed (${response.status}).`);
      error.status = response.status;
      error.authorization = token || body?.accessToken;
      throw error;
    }
    return value;
  }

  // 교시: "콘솔은 stateless frontend 일 뿐이다."
  // The browser reads the anonymous link and the account management system itself.
  async direct(url, body, signal = accountDeadline()) {
    const {response, body: text} = await requestText(url, {signal, ...(body === undefined ? {} : {method: "POST", body})});
    let value;
    try { value = JSON.parse(text); }
    catch (error) { if (response.ok) throw error; }
    if (!response.ok) {
      const error = new Error(`The account provider request failed (${response.status}).`);
      error.status = response.status;
      error.code = value?.error;
      throw error;
    }
    return value;
  }

  // 교시: "Dev 는 자신의 로컬 브라우저에서 이 익명링크로 접속한다."
  async open(key) {
    if (!key || this.invitation?.key === key) return;
    const link = await this.direct(`${this.linkOrigin()}/v1/links/${encodeURIComponent(key)}`);
    const provider = link.payload;
    const metadata = await this.direct(`${provider.issuer}/.well-known/openid-configuration`);
    this.invitation = {provider, metadata, expiresAt: link.expiresAt, key};
  }

  signedIn(session) {
    // 교시: "계정연동 초대링크로 접속했을 때, 이미 같은 계정 공급자의 로그인이 되어있으면 로그인 창을 띄우지 않고 홈 화면으로 이동한다."
    const provider = this.invitation?.provider;
    return !!provider && session?.provider?.issuer === provider.issuer && session.provider.clientId === provider.clientId;
  }

  // 교시: "그러면 드디어 콘솔창에서 로그인창이 뜬다. 로컬 컨트롤러 여부와 상관없이."
  async login(returnTo) {
    const {key, provider, metadata} = this.invitation;
    const encode = value => btoa(String.fromCharCode(...value)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const verifier = encode(crypto.getRandomValues(new Uint8Array(64)));
    const challenge = encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
    const state = encode(crypto.getRandomValues(new Uint8Array(32)));
    const nonce = encode(crypto.getRandomValues(new Uint8Array(32)));
    sessionStorage.setItem("cdl-login", JSON.stringify({invite: key, verifier, state, nonce, returnTo, at: Date.now()}));
    const url = new URL(metadata.authorization_endpoint);
    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이 정보는 로컬 컨트롤러에 있다."
    for (const [name, value] of Object.entries({client_id: provider.clientId, response_type: "code", scope: "openid profile email offline_access",
      redirect_uri: `${location.origin}/auth/callback`, state, nonce, code_challenge: challenge, code_challenge_method: "S256"})) url.searchParams.set(name, value);
    location.assign(url.href);
  }

  async exchange(query, saved) {
    await this.open(saved.invite);
    const {provider, metadata} = this.invitation;
    const result = await this.direct(metadata.token_endpoint, new URLSearchParams({client_id: provider.clientId, code: query.get("code"),
      code_verifier: saved.verifier, grant_type: "authorization_code", redirect_uri: `${location.origin}/auth/callback`}));
    const identity = this.claims(result.id_token);
    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다."
    // This page hands the refresh token of a fresh sign-in to the local controller.
    this.fresh = result.access_token;
    const user = {email: identity.email, name: identity.name, sub: identity.sub, username: identity.preferred_username};
    return {...result, invite: saved.invite, nonce: saved.nonce, provider, user};
  }

  // 교시: "사용자가 로그인에 성공하면, 기존과 같이 동작한다."
  async renew(session, signal = accountDeadline()) {
    const {issuer, clientId} = session.provider;
    const metadata = await this.direct(`${issuer}/.well-known/openid-configuration`, undefined, signal);
    if (metadata.issuer !== issuer || new URL(metadata.token_endpoint).protocol !== "https:") {
      throw new Error("The account provider metadata is invalid.");
    }
    const next = await this.direct(metadata.token_endpoint, new URLSearchParams({client_id: clientId,
      grant_type: "refresh_token", refresh_token: session.refresh_token}), signal);
    if (accessExpiresAt(next, this.claims) <= Date.now()) throw new Error("The account provider returned an expired access token.");
    const identity = this.claims(next.access_token);
    if (identity.iss !== issuer || identity.sub !== session.user.sub) throw new Error("The renewed account identity changed.");
    return {...next, refresh_token: next.refresh_token || session.refresh_token};
  }

  // 교시: "Dev 가 사용자설정 탭에 들어가면 계정 연동 정보를 확인할 수 있다."
  async read(origin, token = "") {
    // 교시: "물론 Dev 도 누군가의 Ops 일 수 있다. 두 관계는 다대다 관계이자 독립이다."
    const owner = this.owner(origin);
    const value = await this.json(`${origin}/v1/accounts`, "GET", undefined, token);
    if (!owner || owner !== this.owner(origin)) throw new Error("The account connection changed. Reconnecting.");
    this.providers = value.providers;
    this.links = value.links;
    return value;
  }

  async link(origin, session) {
    await this.read(origin);
    if (session.access_token !== this.fresh && this.links.some(link => link.provider.providerId === session.provider.providerId && link.user.sub === session.user.sub)) return;
    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이 정보는 로컬 컨트롤러에 있다."
    // The sign-in hands its refresh token so the controller mints its own peer access tokens.
    await this.json(`${origin}/v1/accounts/links`, "POST", {invite: session.invite, accessToken: session.access_token, refreshToken: session.refresh_token});
    await this.read(origin);
  }

  // 교시: "Ops 는 콘솔에서 사용자설정 탭에서 써드파티 계정 관리 시스템을 등록한다."
  async register(origin, form) {
    const input = {issuer: form.get("issuer").trim(), clientId: form.get("clientId").trim()};
    if (form.get("audience").trim()) input.audience = form.get("audience").trim();
    await this.json(`${origin}/v1/accounts/providers`, "POST", input);
    await this.read(origin);
  }

  // 교시: "Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를 얻는다."
  // 교시: "TTL 은 발급자가 옵션값으로 매번 지정하는 소프트리밋과 배포 시의 환경변수로 강제하는 하드리밋으로 구분한다."
  async share(origin, id, form, destination = "/") {
    const lifetime = form.get("ttlSeconds").trim();
    // 교시: "익명링크: 다른 URL 로 리디렉션."
    // 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다."
    const address = new URL(destination, location.origin);
    address.searchParams.set("invite", "{key}");
    const input = {destination: address.href.replace("%7Bkey%7D", "{key}"),
      ...(lifetime ? {ttlSeconds: Number(lifetime)} : {})};
    const link = await this.json(`${origin}/v1/accounts/providers/${encodeURIComponent(id)}/share`, "POST", input);
    this.shares.set(JSON.stringify([id, destination]), {...link, lifetime});
    return link;
  }

  // 교시: "타인과의 공유를 위해서는 반드시 익명링크를 공유하도록 구현한다."
  // 교시: "Dev 가 사용자설정 탭에 들어가면 계정 연동 정보를 확인할 수 있다." "두 관계는 다대다 관계이자 독립이다."
  shareView(destination = "/") {
    const {escape, icon} = this;
    return this.providers.map(provider => {
      const key = JSON.stringify([provider.providerId, destination]), invitation = this.shares.get(key);
      return `<article class="account-card"><div class="account-card-title">${icon("shield-check")}<strong>${escape(new URL(provider.issuer).hostname)}</strong></div><p>${escape(provider.issuer)}</p><p>Client: ${escape(provider.clientId)}</p><p>Audience: ${escape(provider.audience || "Default")}</p><form id="account-share-${escape(provider.providerId)}" class="account-share-form" data-provider="${escape(provider.providerId)}" data-destination="${escape(destination)}"><label>Link lifetime (seconds)<input type="number" name="ttlSeconds" min="1" step="1" value="${escape(invitation?.lifetime || "")}" placeholder="Deployment limit"></label><button class="button small" type="submit">Share invitation</button></form>${invitation ? `<div class="account-invitation"><input aria-label="Invitation link" readonly value="${escape(invitation.url)}"><button class="button icon-button" data-action="account-copy" data-id="${escape(key)}" aria-label="Copy invitation">${icon("copy")}</button></div>` : ""}</article>`;
    }).join("");
  }

  invitationView() {
    const {escape, icon} = this;
    const provider = this.invitation.provider;
    return `<section class="panel login-panel">${icon("data-pond")}<h1>Sign in to connect</h1><p>${escape(new URL(provider.issuer).hostname)}</p><p class="support-note">${escape(provider.issuer)}</p><button class="button primary" data-action="login">Sign in</button></section>`;
  }

  // 교시: "사용자 설정, 응답체계, 원격 데스크톱 등 나열형은 Flex 정렬 혹은 좌측 정렬한다."
  view(local, session) {
    const {escape, icon} = this;
    const providers = this.shareView();
    const connected = this.links.length ? this.links : session?.provider ? [{provider: session.provider, user: session.user}] : [];
    // 교시: "Dev 가 사용자설정 탭에 들어가면 계정 연동 정보를 확인할 수 있다." "두 관계는 다대다 관계이자 독립이다."
    // An invitation binds the account of the last sign-in alone, so its card alone holds the invitation.
    const links = connected.map(({provider, user}, index) => `<article class="account-card"><div class="account-card-title">${icon("user")}<strong>${escape(user.name || user.username)}</strong></div><p>${escape(user.email || user.username)}</p><p>${escape(provider.issuer)}</p><p>Client: ${escape(provider.clientId)}</p><p>Audience: ${escape(provider.audience || "Default")}</p><p>Controller: ${escape(provider.ownerController)}</p>${index ? "" : `<p><button class="button" type="button" data-action="account-invite">Invite a computer to this account</button></p>`}</article>`).join("");
    return `<div class="account-sections">${local ? `<section class="panel"><div class="panel-head"><h2>Account providers</h2></div><div class="panel-body"><div class="account-grid">${providers}</div><form id="account-provider-form" class="account-provider-form"><label>Issuer URL<input type="url" name="issuer" required placeholder="https://accounts.example.com/realms/team" autocomplete="url"></label><label>Client ID<input name="clientId" required autocomplete="off"></label><label>Audience<input name="audience" autocomplete="off" placeholder="Optional"></label><button class="button primary" type="submit">Add provider</button></form></div></section>` : ""}<section class="panel"><div class="panel-head"><h2>Linked accounts</h2></div><div class="panel-body">${links ? `<div class="account-grid">${links}</div>` : `<p>Open a shared account invitation to connect an account.</p>`}</div></section></div>`;
  }
}
