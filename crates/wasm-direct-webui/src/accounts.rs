//! The stateless console discovers identity only through an account invitation.
mod consts;

use alloc::vec::Vec;
use serde_json::{Value, json};
use wasm_direct_console::{Config, oidc};
use wasm_direct_core::{error::ErrorKind, result::Result};

// 교시: "Dev 는 자신의 로컬 브라우저에서 이 익명링크로 접속한다."
// "그러면 드디어 콘솔창에서 로그인창이 뜬다. 로컬 컨트롤러 여부와 상관없이."
pub(super) async fn dispatch(
    config: &Config,
    path: &str,
    method: &str,
    body: &[u8],
) -> Result<Option<Vec<u8>>> {
    // 교시: "사용자가 로그인에 성공하면, 기존과 같이 동작한다."
    if path == consts::REFRESH && method == "POST" {
        let input: Value = serde_json::from_slice(body)?;
        let provider: oidc::Provider =
            serde_json::from_value(input["provider"].clone())?;
        let result = oidc::refresh(&provider, &input).await?;
        return Ok(Some(serde_json::to_vec(&result)?));
    }
    let Some(path) = path.strip_prefix(consts::INVITES) else {
        return Ok(None);
    };
    let (key, exchange) = path
        .strip_suffix(consts::TOKEN)
        .map_or((path, false), |key| (key, true));
    let invitation =
        oidc::invitation(&config.anonymous_link_origin, key).await?;
    let provider = invitation.payload;
    let result = if method == "GET" && !exchange {
        let metadata = provider.discover().await?;
        json!({"provider":provider,"metadata":metadata,"expiresAt":invitation.expires_at})
    } else if method == "POST" && exchange {
        let input: Value = serde_json::from_slice(body)?;
        oidc::exchange(&provider, &config.console_origin, &input).await?
    } else {
        return Err(ErrorKind::NotFound.into());
    };
    Ok(Some(serde_json::to_vec(&result)?))
}

pub(super) fn public(config: &Config, result: &mut Value) {
    // 교시: "console.mobilex.kr 링크로 접속해서는 로그인할 수 없고,
    // 로그인 기능 자체가 없어야 한다. 오직 로컬 컨트롤러 제어만 가능하다."
    result["issuer"] = Value::Null;
    result["clientId"] = Value::Null;
    result["authProxyLogin"] = Value::Null;
    result["authProxyLogout"] = Value::Null;
    result["accounts"] = true.into();
    result["anonymousLinkOrigin"] = config.anonymous_link_origin.clone().into();
}
