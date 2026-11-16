use alloc::{format, string::String, string::ToString, vec, vec::Vec};

use serde_json::{Value, json};
use wasm_direct_console::config::Config;
use wasm_direct_core::result::Result;
use wasm_direct_http::{HttpHandle, HttpResponse};

// 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수 시설과 UI/UX
// 외엔 아무 기능도 없어야 한다." "다시 말해, 모든 백엔드 기능 또한 로컬
// 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다."
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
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
        return super::winget::respond(handle, &config).await;
    }
    // 교시: "https://get.mobilex.kr/ 설치 스크립트 담당자 뭐하지?"
    if matches!(method.as_str(), "GET" | "HEAD")
        && path == "/"
        && !config.assets.installation.is_empty()
    {
        return super::assets::respond_at(
            handle,
            &config,
            &config.assets.installation,
        )
        .await;
    }
    if matches!(method.as_str(), "GET" | "HEAD")
        && (path.starts_with("/assets/") || path.starts_with("/install/"))
    {
        return super::assets::respond(handle, &config).await;
    }
    if method == "GET" && (page_route || path == "/auth/callback") {
        // 교시: "Web 배포 시 static 및 public 에 해당하는 리소스는 별도의 빈
        // SCRATCH 컨테이너 이미지에 단순 ADD/COPY 로 모두 담아 Pod 에서 image
        // volume 형태로 마운트해 서빙해야 한다."
        let template =
            super::assets::text(&config, &config.assets.document).await?;
        // Keep icon symbols in the document so a view change does not
        // fetch an external SVG before painting its controls.
        let symbols = super::assets::text(&config, &config.assets.symbols)
            .await?
            .replacen(
                "<svg ",
                "<svg class=\"icon-sprite\" aria-hidden=\"true\" ",
                1,
            )
            .replace("id=\"", "id=\"cdl-icon-");
        // Public settings arrive with the page.
        let seed =
            serde_json::to_string(&json!({"config":public_config(&config)}))?
                .replace('<', "\\u003c");
        let page = template
            .replace(
                "<!--WORKSPACE-->",
                &format!("<script id=\"workspace-data\" type=\"application/json\">{seed}</script>"),
            )
            .replace("<!--ICONS-->", &symbols);
        let mut response = handle.ok().await?;
        response.append_header("Content-Type", "text/html; charset=utf-8");
        response.append_header("X-Content-Type-Options", "nosniff");
        response.append_header("Referrer-Policy", "no-referrer");
        response.append_header("Cache-Control", "no-store");
        // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야
        // 한다." Discovery and the page policy use the same native origins.
        let controllers = controller_origins(&config)
            .into_iter()
            .flat_map(|origin| [origin.replacen("http", "ws", 1), origin])
            .collect::<Vec<_>>()
            .join(" ");
        // 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다." The
        // browser reaches the anonymous links, the relay, the releases and
        // every account management system that Ops registers.
        let editors = super::consts::EDITOR_ANCESTORS;
        response.append_header("Content-Security-Policy", &format!("default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self' {controllers} https: wss:; img-src 'self' data: blob:; media-src 'self' blob:; frame-ancestors {editors}; base-uri 'none'; form-action 'self'"));
        return response.body(page.as_bytes()).await;
    }
    // 교시: "설치 파일 등 일체는 get.mobilex.kr 에서 제공해야 하며, 이
    // 파일들은 당연하겠지만 별도의 컨테이너 이미지 volume mount 로 제공한다."
    if matches!(method.as_str(), "GET" | "HEAD")
        && path.starts_with("/downloads/")
    {
        return super::downloads::respond(
            handle,
            &config,
            &path,
            method == "HEAD",
        )
        .await;
    }
    let (status, value) = match (method.as_str(), path.as_str()) {
        ("GET", "/healthz") => (
            200,
            json!({"ok":true,"guest":cfg_select! { target_abi = "polyasm" => { "polyasm32" } _ => { "native-validation" } }}),
        ),
        ("GET", "/api/config") => (200, public_config(&config)),
        _ => (404, json!({"error":"Not found"})),
    };
    let mut response = handle.response(status).await?;
    response.append_header("Content-Type", "application/json");
    response.append_header("Cache-Control", "no-store");
    response.append_header("X-Content-Type-Options", "nosniff");
    response.body(serde_json::to_vec(&value)?).await
}

fn public_config(config: &Config) -> Value {
    // 교시: "릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint 를 가진다."
    // 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다."
    json!({"accounts":cfg_select! { feature = "accounts" => { true } _ => { false } },
        "anonymousLinkOrigin":config.anonymous_link_origin,
        "controllerOrigins":controller_origins(config),"controllerUrl":config.controller_url,
        "downloads":config.downloads,"relayOrigin":config.relay_origin,"releaseManifest":config.release_manifest})
}

// 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
fn controller_origins(config: &Config) -> Vec<String> {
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
    origins
}
