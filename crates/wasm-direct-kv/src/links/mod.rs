//! Public links and the private Raft endpoints of a single shard member.

mod consts;
mod model;
mod owner;
mod raft;
mod store;
mod transport;

use alloc::{format, string::ToString, vec::Vec};
use wasm_direct_core::{
    error::ErrorKind,
    fs,
    futures::{self, FutureExt, TryStreamExt},
    path::PathBuf,
    result::Result,
};
use wasm_direct_http::{HttpHandle, HttpResponse};

use self::{
    model::{Answer, Client, Config},
    transport::{Message, Reply},
};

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

async fn response(
    handle: HttpHandle,
    config: &Config,
    answer: Answer,
) -> Result<HttpResponse> {
    let mut response = handle.response(answer.status).await?;
    response.append_header(consts::CONTENT_TYPE, consts::HEADER_JSON);
    response.append_header(consts::CACHE_CONTROL, consts::NO_STORE);
    response.append_header(consts::ALLOW_ORIGIN, &config.console_origin);
    response.append_header(consts::ALLOW_METHODS, consts::METHODS);
    response.append_header(consts::ALLOW_HEADERS, consts::CONTENT_TYPE);
    response.append_header(consts::CONNECTION, consts::CLOSE);
    response.body(serde_json::to_vec(&answer.body)?).await
}

// 교시: "https://go.mobilex.kr/<짧은 TTL key> 형식으로 익명링크 공유 기능을 구현한다."
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    let config: Config = serde_json::from_slice(
        &fs::read(&PathBuf::try_from(consts::CONFIG)?).await?,
    )?;
    config.check()?;
    // 교시: "kv 에 그 어떤 종류의 host 구현도 개입할 수 없다.
    // 난 분명 guest 코드를 작성하라고 했다."
    // The first guest work owns the shard. Its HTTP response is flushed
    // before the work continues receiving eDMA requests for that shard.
    // The gateway already keeps an async guest work alive until it ends.
    if let Some(listener) = owner::bind().await? {
        let owner = owner::run(config.clone(), listener).fuse();
        let request = dispatch(handle, &config).fuse();
        futures::pin_mut!(owner, request);
        let response = futures::select_biased! {
            result = owner => {
                result?;
                return Err(ErrorKind::ConnectionAborted.into());
            },
            result = request => result,
        };
        owner.await?;
        response
    } else {
        dispatch(handle, &config).await
    }
}

async fn dispatch(
    mut handle: HttpHandle,
    config: &Config,
) -> Result<HttpResponse> {
    let method = handle.method().to_string();
    let path = handle.path().split('?').next().unwrap().to_string();
    if method == consts::OPTIONS {
        return response(
            handle,
            &config,
            Answer::new(200, serde_json::Value::Null),
        )
        .await;
    }
    if path == consts::RPC_ROUTE && method == consts::POST {
        let request = serde_json::from_slice(
            &body(&mut handle, consts::FRAME_BYTES).await?,
        )?;
        let Reply::Raft(answer) =
            transport::local(Message::Raft(request)).await?
        else {
            return Err(ErrorKind::InvalidData.into());
        };
        return response(
            handle,
            &config,
            Answer::new(200, serde_json::to_value(answer)?),
        )
        .await;
    }
    if path == consts::CLIENT_ROUTE && method == consts::POST {
        let request = serde_json::from_slice(
            &body(&mut handle, consts::BODY_BYTES).await?,
        )?;
        let Reply::Client(answer) =
            transport::local(Message::Client(request)).await?
        else {
            return Err(ErrorKind::InvalidData.into());
        };
        return response(
            handle,
            &config,
            Answer::new(200, serde_json::to_value(answer)?),
        )
        .await;
    }
    let public_key = path.strip_prefix('/').filter(|key| !key.contains('/'));
    let api_key = path.strip_prefix(consts::LINK_PREFIX);
    let request =
        if path == crate::consts::HEALTH_ROUTE && method == consts::GET {
            Client::Health
        } else if path == consts::LINKS_ROUTE && method == consts::POST {
            Client::Create(serde_json::from_slice(
                &body(&mut handle, consts::BODY_BYTES).await?,
            )?)
        } else if let Some(key) = api_key.or(public_key)
            && method == consts::GET
            && key.len() == consts::KEY_LENGTH
            && key.bytes().all(|byte| consts::PREFIXES.contains(&byte))
        {
            Client::Get(key.to_string())
        } else {
            return response(
                handle,
                &config,
                Answer::new(404, serde_json::json!({"error":"Link expired"})),
            )
            .await;
        };
    let answer = transport::client(&config, request).await?;
    if let Some(key) = public_key
        && answer.status == 200
        && path != crate::consts::HEALTH_ROUTE
    {
        // 교시: "타인과의 공유를 위해서는 반드시 익명링크를 공유하도록
        // 구현한다."
        let location = format!("{}/?invite={key}", config.console_origin);
        let mut response = handle.response(307).await?;
        response.append_header(consts::LOCATION, &location);
        response.append_header(consts::CACHE_CONTROL, consts::NO_STORE);
        response.append_header(consts::CONNECTION, consts::CLOSE);
        return response.body(Vec::new()).await;
    }
    response(handle, &config, answer).await
}
