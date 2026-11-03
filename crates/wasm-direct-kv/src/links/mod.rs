//! Public expiring links served by one resident PolyASM guest work.

mod consts;
mod model;
mod owner;
mod store;
mod transport;

use alloc::{string::ToString, vec::Vec};
use wasm_direct_core::{
    error::ErrorKind, futures::TryStreamExt, result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse};

use self::model::{Answer, Client, Config, Link};

async fn body(handle: &mut HttpHandle, maximum: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let chunks = handle.byte_chunks();
    wasm_direct_core::futures::pin_mut!(chunks);
    while let Some(chunk) = chunks.try_next().await? {
        if bytes.len() + chunk.len() > maximum {
            return Err(ErrorKind::InvalidInput.into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn response(handle: HttpHandle, answer: Answer) -> Result<HttpResponse> {
    let mut response = handle.response(answer.status).await?;
    response.append_header(consts::CONTENT_TYPE, consts::HEADER_JSON);
    response.append_header(consts::CACHE_CONTROL, consts::NO_STORE);
    response.append_header(consts::ALLOW_ORIGIN, consts::PUBLIC_ORIGIN);
    response.append_header(consts::ALLOW_METHODS, consts::METHODS);
    response.append_header(consts::ALLOW_HEADERS, consts::REQUEST_HEADERS);
    // 교시: "KV 와 Relay 가 항상 20 쓰레드에서 60초간 무한한 동시 부하
    // 요청에서도 5ms 내에 반응할 수 있도록 실시간성을 보장해라."
    // Public records expose connection timing and retain reusable transport.
    response.append_header(consts::TIMING_ORIGIN, consts::PUBLIC_ORIGIN);
    response.body(serde_json::to_vec(&answer.body)?).await
}

// 교시: "https://go.mobilex.kr/<짧은 TTL key> 형식으로 익명링크 공유 기능을 구현한다."
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    dispatch(handle).await
}

pub async fn owner() -> Result<()> {
    let config = Config::read().await?;
    owner::run(config).await
}

async fn dispatch(mut handle: HttpHandle) -> Result<HttpResponse> {
    // 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
    let method = handle.method().to_string();
    let path = handle.path().split('?').next().unwrap().to_string();
    if (path == consts::LINKS_ROUTE || path.starts_with(consts::LINK_PREFIX))
        && method == consts::OPTIONS
    {
        return response(
            handle,
            Answer::new(consts::HTTP_OK, serde_json::Value::Null),
        )
        .await;
    }
    let public_key = path.strip_prefix('/').filter(|key| !key.contains('/'));
    let api_key = path.strip_prefix(consts::LINK_PREFIX);
    // 교시: "리디렉션은 GET만 접수하고 Authorization 헤더를 무시한다."
    if public_key.is_some()
        && path != crate::consts::HEALTH_ROUTE
        && method != consts::GET
    {
        let mut response =
            handle.response(consts::HTTP_METHOD_NOT_ALLOWED).await?;
        response.append_header(consts::ALLOW, consts::GET);
        response.append_header(consts::CACHE_CONTROL, consts::NO_STORE);
        return response.body(Vec::new()).await;
    }
    let request = if path == crate::consts::HEALTH_ROUTE
        && method == consts::GET
    {
        Client::Health
    } else if path == consts::LINKS_ROUTE && method == consts::POST {
        Client::Create(serde_json::from_slice(
            &body(&mut handle, consts::BODY_BYTES).await?,
        )?)
    } else if let Some(key) = api_key
        && method == consts::PUT
        && key_is_valid(key)
    {
        // 교시: "기존 `Link` JSON과 절대 `expiresAt` 값을 그대로
        // 보관하는 멱등 내부 `PUT /v1/links/<key>`를 제공하며"
        let link: Link = serde_json::from_slice(
            &body(&mut handle, consts::BODY_BYTES).await?,
        )?;
        Client::Put(key.to_string(), link)
    } else if let Some(key) = api_key.or(public_key)
        && method == consts::GET
        && key_is_valid(key)
    {
        Client::Get(key.to_string())
    } else {
        return response(
                handle,
                Answer::new(consts::HTTP_NOT_FOUND, serde_json::json!({(consts::FIELD_ERROR): consts::LINK_EXPIRED})),
            )
            .await;
    };
    // 교시: "익명링크: 다른 URL 로 리디렉션."
    // Each destination occupies one Location header value.
    let destination = match &request {
        Client::Create(create) => Some(create.destination.as_str()),
        Client::Put(_, link) => Some(link.destination.as_str()),
        _ => None,
    };
    if destination.is_some_and(|value| {
        value.is_empty()
            || value
                .bytes()
                .any(|byte| byte <= b' ' || byte == consts::ASCII_DELETE)
    }) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let lookup = matches!(&request, Client::Get(_));
    let answer = transport::client(request).await?;
    if lookup && answer.status == consts::HTTP_OK {
        let link: Link = serde_json::from_value(answer.body.clone())?;
        // 교시: "https://go.mobilex.kr/<짧은 TTL key> 형식으로
        // 익명링크 공유 기능을 구현한다."
        // Consensus can finish after the submitted lookup's expiry.
        // The HTTP response uses the stored absolute deadline unchanged.
        if link.expires_at <= transport::now().await? {
            return response(
                handle,
                Answer::new(
                    consts::HTTP_NOT_FOUND,
                    serde_json::json!({(consts::FIELD_ERROR): consts::LINK_EXPIRED}),
                ),
            )
            .await;
        }
        if public_key.is_some() {
            // 교시: "익명링크: 다른 URL 로 리디렉션. GET 요청만 접수.
            // Authorization 헤더 불필요 (무시)."
            let mut response = handle.response(consts::HTTP_REDIRECT).await?;
            response.append_header(consts::LOCATION, &link.destination);
            response.append_header(consts::CACHE_CONTROL, consts::NO_STORE);
            response
                .append_header(consts::TIMING_ORIGIN, consts::PUBLIC_ORIGIN);
            return response.body(Vec::new()).await;
        }
    }
    response(handle, answer).await
}

fn key_is_valid(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= consts::KEY_MAXIMUM
        && key.bytes().all(|byte| consts::PREFIXES.contains(&byte))
}
