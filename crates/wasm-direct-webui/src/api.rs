use alloc::{format, string::ToString, vec, vec::Vec};
use serde_json::{Value, json};
use wasm_direct_console::{Config, auth};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse};

async fn token(config: &Config, body: &[u8]) -> Result<Value> {
    let input: Value = serde_json::from_slice(body)?;
    let grant = input["grant_type"]
        .as_str()
        .ok_or(ErrorKind::InvalidInput)?;
    let mut fields = vec![
        ("grant_type", grant.to_string()),
        ("client_id", config.client_id.clone()),
    ];
    match grant {
        "authorization_code" => {
            let code = input["code"]
                .as_str()
                .filter(|code| !code.is_empty() && code.len() <= 4096)
                .ok_or(ErrorKind::InvalidInput)?;
            let verifier = input["code_verifier"]
                .as_str()
                .filter(|v| {
                    (43..=128).contains(&v.len())
                        && v.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b"-._~".contains(&b)
                        })
                })
                .ok_or(ErrorKind::InvalidInput)?;
            fields.extend([
                ("code", code.to_string()),
                ("code_verifier", verifier.to_string()),
                (
                    "redirect_uri",
                    format!("{}/auth/callback", config.console_origin),
                ),
            ]);
        }
        "refresh_token" => {
            let refresh = input["refresh_token"]
                .as_str()
                .filter(|token| !token.is_empty() && token.len() <= 16_384)
                .ok_or(ErrorKind::InvalidInput)?;
            fields.push(("refresh_token", refresh.to_string()));
        }
        _ => bail!(InvalidInput, "unsupported OAuth grant"),
    }
    if let Some(secret) = &config.client_secret {
        fields.push(("client_secret", secret.clone()));
    }
    let body = fields
        .iter()
        .map(|(key, value)| format!("{key}={}", auth::form_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    let url = format!("{}/protocol/openid-connect/token", config.issuer);
    let reply = wasm_direct_tls_request(&url, body.as_bytes()).await?;
    Ok(serde_json::from_slice(&reply)?)
}

async fn wasm_direct_tls_request(url: &str, body: &[u8]) -> Result<Vec<u8>> {
    let response = wasm_direct_console::auth::post_form(url, body).await?;
    if response.status >= 500 {
        bail!(
            ConnectionAborted,
            "로그인 서버에 연결하지 못했습니다. 다시 연결해 주세요."
        );
    }
    if response.status != 200 {
        bail!(
            PermissionDenied,
            "Keycloak rejected the authorization grant"
        );
    }
    Ok(response.body)
}

async fn dispatch(
    config: &'static Config,
    path: &str,
    method: &str,
    bearer: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    let user = auth::authenticate(config, bearer).await?;
    if method == "GET" && path == "/api/workspace" {
        return super::controllers::workspace_encoded(config, &user).await;
    }
    if method == "GET" && path == "/api/resources" {
        return super::controllers::document_encoded(config, &user).await;
    }
    if path == "/api/controllers" || path.starts_with("/api/controllers/") {
        return super::controllers::user_encoded(
            config, &user, method, path, body,
        )
        .await;
    }
    // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless
    // frontend 일 뿐이다."
    match (method, path) {
        ("GET", "/api/user") => Ok(serde_json::to_vec(&json!({"user":user,
            "accountUrl":format!("{}/account",config.issuer)}))?),
        ("GET", "/api/drivers") => Ok(serde_json::to_vec(&config.drivers)?),
        _ => Err(ErrorKind::NotFound.into()),
    }
}

pub async fn handle(mut handle: HttpHandle) -> Result<HttpResponse> {
    let path = handle.path().to_string();
    let method = handle.method().to_string();
    let page_route = path == "/"
        || matches!(
            path.split('/').nth(1),
            Some(
                "dashboards"
                    | "resources"
                    | "topology"
                    | "filesystems"
                    | "settings"
                    | "devices"
                    | "desktop"
                    | "channels"
                    | "response-system"
            )
        );
    let config = super::config::load().await?;
    // 교시: "Windows 설치의 경우, Winget 으로 패키징하라."
    #[cfg(feature = "winget")]
    if path.starts_with(super::winget::consts::PREFIX) {
        return super::winget::respond(handle, config).await;
    }
    // 교시: "https://get.mobilex.kr/ 설치 스크립트 담당자 뭐하지?"
    if matches!(method.as_str(), "GET" | "HEAD")
        && path == "/"
        && !config.assets.installation.is_empty()
    {
        return super::assets::respond_at(
            handle,
            config,
            &config.assets.installation,
        )
        .await;
    }
    if matches!(method.as_str(), "GET" | "HEAD")
        && (path.starts_with("/assets/") || path.starts_with("/install/"))
    {
        return super::assets::respond(handle, config).await;
    }
    if method == "GET"
        && path.starts_with("/api/agents/")
        && path.ends_with("/stream")
    {
        return super::controllers::stream(config, handle, &path).await;
    }
    if method == "GET" && (page_route || path == "/auth/callback") {
        // 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈
        // SCRATCH 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image
        // volume 형태로 마운트해 서빙해야 한다."
        let template =
            super::assets::text(config, &config.assets.document).await?;
        let mut page = None;
        if page_route && !cfg!(feature = "accounts") {
            if let Ok(Some(token)) = page_token(config, &handle).await {
                if let Ok(user) = auth::authenticate(config, &token).await {
                    // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며,
                    // 콘솔은 stateless frontend 일 뿐이다."
                    let mut seed = serde_json::to_vec(
                        &json!({"config":public_config(config),"user":user}),
                    )?;
                    seed.pop();
                    seed.extend_from_slice(b",\"tokens\":");
                    seed.extend_from_slice(&serde_json::to_vec(
                        &json!({"access_token":token}),
                    )?);
                    seed.push(b'}');
                    let seed = alloc::string::String::from_utf8(seed)?
                        .replace('<', "\\u003c");
                    page=Some(template.replace("<!--WORKSPACE-->",&format!("<script id=\"workspace-data\" type=\"application/json\">{seed}</script>")));
                }
            }
        }
        if page_route || path == "/auth/callback" {
            // Keep icon symbols in the document so a view change does not
            // fetch an external SVG before painting its controls.
            let symbols = super::assets::text(config, &config.assets.symbols)
                .await?
                .replacen(
                    "<svg ",
                    "<svg class=\"icon-sprite\" aria-hidden=\"true\" ",
                    1,
                )
                .replace("id=\"", "id=\"cdl-icon-");
            let html = if let Some(page) = page.take() {
                page
            } else {
                // Public settings arrive with the page, including a callback
                // whose authenticated workspace has not been opened yet.
                let seed = serde_json::to_string(
                    &json!({"config":public_config(config)}),
                )?
                .replace('<', "\\u003c");
                template.replace(
                    "<!--WORKSPACE-->",
                    &format!("<script id=\"workspace-data\" type=\"application/json\">{seed}</script>"),
                )
            };
            page = Some(html.replace("<!--ICONS-->", &symbols));
        }
        let bytes = page
            .as_ref()
            .map_or(template.as_bytes(), |page| page.as_bytes());
        let mut response = handle.ok().await?;
        response.append_header("Content-Type", "text/html; charset=utf-8");
        response.append_header("X-Content-Type-Options", "nosniff");
        response.append_header("Referrer-Policy", "no-referrer");
        response.append_header("Cache-Control", "no-store");
        // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야
        // 한다." Discovery and the page policy use the same native origins.
        let controllers = controller_origins(config)
            .into_iter()
            .flat_map(|origin| [origin.replacen("http", "ws", 1), origin])
            .collect::<Vec<_>>()
            .join(" ");
        // 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며"
        let releases = config.release_manifest.split('/').take(3)
            .collect::<Vec<_>>().join("/");
        // 교시: "타인과의 공유를 위해서는 반드시 익명링크를 공유하도록 구현한다."
        let links = &config.anonymous_link_origin;
        // 교시: "https://relay.mobilex.kr/remote GET 으로 현재 사용자의 token 과 일치하는 key 목록을 조회한 다음, 그 중 하나를 활용하고"
        let relay = &config.relay_origin;
        let relay_socket = relay.replacen("https://", "wss://", 1);
        // 교시: "extension 형태의 콘솔 제어는 console.mobilex.kr 화면을
        // webview 형태로 띄우는 것을 기본으로 하고"
        let editors = super::consts::EDITOR_ANCESTORS;
        response.append_header("Content-Security-Policy", &format!("default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' {controllers} {releases} {links} {relay} {relay_socket}; img-src 'self' data: blob:; media-src 'self' blob:; frame-ancestors {editors}; base-uri 'none'; form-action 'self'"));
        return response.body(bytes).await;
    }
    // 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며, 이
    // 파일들은 당연하겠지만 별도의 컨테이너 이미지 volume mount 로 제공한다."
    if matches!(method.as_str(), "GET" | "HEAD") && path.starts_with("/downloads/") {
        return super::downloads::respond(handle, config, &path, method == "HEAD").await;
    }
    let answer = async {
        if method == "GET" && path == "/healthz" { return Ok(serde_json::to_vec(&json!({"ok":true,"guest":cfg_select! { target_abi = "polyasm" => { "polyasm32" } _ => { "native-validation" } }}))?); }
        if method == "GET" && path == "/api/config" {
            return Ok(serde_json::to_vec(&public_config(config))?);
        }
        if handle.get_header_first("Origin").is_some_and(|origin| origin != config.console_origin) {
            bail!(PermissionDenied, "request origin differs from the configured console");
        }
        if method == "GET" && path == "/api/auth/session" && config.auth_proxy_login.is_some() && !cfg!(feature = "accounts") {
            let token = handle.get_header_first("X-Auth-Request-Access-Token").ok_or(ErrorKind::PermissionDenied)?;
            auth::authenticate(config,token).await?;
            // Only the authenticated exact-path ingress supplies this header.
            // The access token is independently checked against Keycloak JWKS.
            let identity = handle.get_header_first("Authorization").and_then(|value| value.strip_prefix("Bearer "));
            return Ok(serde_json::to_vec(&json!({"access_token":token,"id_token":identity}))?);
        }
        #[cfg(not(feature = "accounts"))]
        let bearer = handle.get_header_first("Authorization").unwrap_or_default().to_string();
        let limit = if path.starts_with("/api/agents/") {32 << 20} else {8 << 20};
        if handle.get_header_first("Content-Length").and_then(|n| n.parse::<u64>().ok()).is_some_and(|n| n > limit) {
            bail!(InvalidInput, "request exceeds 8 MiB");
        }
        let body = handle.body().await?;
        if body.len() as u64 > limit { bail!(InvalidInput, "request exceeds 8 MiB"); }
        cfg_select! {
            feature = "accounts" => {
                if let Some(answer) =
                    super::accounts::dispatch(config, &path, &method, &body)
                        .await?
                {
                    return Ok(answer);
                }
                // 교시: "콘솔은 stateless frontend 일 뿐이다."
                if method == "GET" && path == "/api/drivers" {
                    return Ok(serde_json::to_vec(&config.drivers)?);
                }
                Err(ErrorKind::NotFound.into())
            }
            _ => {
                if method == "POST" && path.starts_with("/api/agents/") {
                    return Ok(serde_json::to_vec(
                        &super::controllers::agent(config, &path, &bearer, &body)
                            .await?,
                    )?);
                }
                if method == "GET"
                    && path.starts_with("/api/controllers/")
                    && path.ends_with("/result")
                {
                    let user =
                        auth::authenticate(config, auth::bearer(Some(&bearer))?)
                            .await?;
                    return super::controllers::completion(config, &user, &path)
                        .await;
                }
                if method == "POST" && path == "/api/auth/token" {
                    return Ok(serde_json::to_vec(&token(config, &body).await?)?);
                }
                dispatch(
                    config, &path, &method, auth::bearer(Some(&bearer))?, &body,
                ).await
            }
        }
    }.await;
    let (status, value) = match answer {
        Ok(value) => (200, value),
        Err(error) => {
            let status = match error.kind() {
                ErrorKind::PermissionDenied => 401,
                ErrorKind::AlreadyExists | ErrorKind::WouldBlock => 409,
                ErrorKind::NotFound => 404,
                ErrorKind::InvalidData | ErrorKind::InvalidInput => 400,
                ErrorKind::TimedOut => 504,
                _ => 500,
            };
            (
                status,
                serde_json::to_vec(&json!({"error":error.to_string()}))?,
            )
        }
    };
    let bytes = value;
    let mut response = handle.response(status).await?;
    if (path.starts_with("/api/agents/") && path.ends_with("/events"))
        || (path.starts_with("/api/controllers/") && path.ends_with("/result"))
    {
        response.append_header("Connection", "close");
    }
    response.append_header("Content-Type", "application/json");
    response.append_header("Cache-Control", "no-store");
    response.append_header("X-Content-Type-Options", "nosniff");
    response.body(bytes).await
}

fn public_config(config: &Config) -> Value {
    // 교시: "릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint 를 가진다."
    let result = json!({"issuer":config.issuer,"clientId":config.client_id,"controllerUrl":config.controller_url,
        "relayOrigin":config.relay_origin,
        "controllerOrigins":controller_origins(config),
        "subsystems":config.controller_installation.as_ref().map(|installation| &installation.subsystems),
        "dashboardTemplates":config.assets.dashboard_templates,"vpn":config.vpn,"downloads":config.downloads,"releaseManifest":config.release_manifest,"authProxyLogin":config.auth_proxy_login,"authProxyLogout":config.auth_proxy_logout});
    #[cfg(feature = "accounts")]
    let result = {
        let mut result = result;
        super::accounts::public(config, &mut result);
        result
    };
    result
}

// 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
// Config::validate has already parsed this loopback socket address.
fn controller_origins(config: &Config) -> Vec<alloc::string::String> {
    let mut address = config
        .controller_url
        .strip_prefix("http://")
        .unwrap()
        .parse::<core::net::SocketAddr>()
        .unwrap();
    let mut origins = vec![config.controller_url.clone()];
    if let Some(port) = address.port().checked_add(1) {
        address.set_port(port);
        origins.push(format!("http://{address}"));
    }
    // 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
    for origin in &config.controller_origins {
        if !origins.contains(origin) {
            origins.push(origin.clone());
        }
    }
    origins
}

async fn page_token(
    config: &Config,
    handle: &HttpHandle,
) -> Result<Option<alloc::string::String>> {
    if let Some(token) = handle
        .get_header_first("Authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
    {
        return Ok(Some(token.to_string()));
    }
    let (Some(cookie), Some(url)) = (
        handle.get_header_first("Cookie"),
        config.auth_proxy_auth_url.as_deref(),
    ) else {
        return Ok(None);
    };
    let Some(address) = url.strip_prefix("http://") else {
        return Ok(None);
    };
    let (host, path) = address.split_once('/').unwrap_or((address, ""));
    let (name, port) =
        host.rsplit_once(':').map_or((host, 80), |(host, port)| {
            (host, port.parse().unwrap_or(80))
        });
    let address = core::net::SocketAddr::new(
        wasm_direct_tls::resolve(name).await?.into(),
        port,
    );
    let mut client = wasm_direct_http::HttpClient::connect(address).await?;
    let result: Result<_> = async {
        let mut request = client.get(&format!("/{path}"));
        request.header("Host", host)?;
        request.header("Cookie", cookie)?;
        let response = request.send().await?.response().await?;
        let token = if response.status() == 202 || response.status() == 204 {
            response
                .headers()
                .into_iter()
                .find(|header| {
                    header
                        .name
                        .eq_ignore_ascii_case("X-Auth-Request-Access-Token")
                })
                .and_then(|header| core::str::from_utf8(header.value).ok())
                .map(ToString::to_string)
        } else {
            None
        };
        let _ = response.body().await?;
        Ok(token)
    }
    .await;
    let closed = client.close().await;
    let token = result?;
    closed?;
    Ok(token)
}
