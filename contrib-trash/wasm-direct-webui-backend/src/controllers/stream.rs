//! Resident controller exchanges use the same durable report operations.

use alloc::{format, string::ToString};
use serde::Deserialize;
use wasm_direct_console::{Config, control::transport, model::tenant};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    result::Result,
};
use wasm_direct_fs::Filesystem;
use wasm_direct_http::{HttpHandle, HttpResponse};
use wasm_direct_tls::websocket::Client;

pub async fn serve(
    config: &'static Config,
    handle: HttpHandle,
    path: &str,
) -> Result<HttpResponse> {
    let parts = path.split('/').collect::<alloc::vec::Vec<_>>();
    if parts.len() != 6
        || parts[1] != "api"
        || parts[2] != "agents"
        || !super::valid_id(parts[3])
        || !super::valid_id(parts[4])
        || parts[5] != "stream"
    {
        return handle.response(404).await?.body(b"not found").await;
    }
    if handle
        .get_header_first("Origin")
        .is_some_and(|origin| origin != config.console_origin)
    {
        return handle.response(403).await?.body(b"origin rejected").await;
    }
    let fd = handle.as_raw_fd();
    let websocket = handle.upgrade_ws().await?;
    // HTTP owns the upgraded descriptor on every exit, including a rejected
    // credential. Replies after this point are WebSocket messages.
    let _ = exchange(config, fd, parts[3], parts[4]).await;
    websocket.close().await
}

async fn exchange(
    config: &'static Config,
    fd: RawFd,
    owner: &str,
    id: &str,
) -> Result<()> {
    let mut connection = Client::accepted(fd);
    let (mut receiver, sender) = connection.split();
    // 교시: "브라우저에서 한번 로그인한 후로는 브라우저를 닫아도
    // 컨트롤러 서버와 직접 통신하여 상태를 갱신하거나 제어할 수 있어야 한다."
    // A resident stream owns each receive until its message or connection
    // ends. Do not start and discard a host timer for each incoming message.
    let first = receiver
        .recv_limit(crate::consts::STREAM_AUTH_MAXIMUM)
        .await?
        .ok_or(ErrorKind::UnexpectedEof)?;
    if !first.text {
        bail!(
            PermissionDenied,
            "controller stream must authenticate first"
        );
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Authentication {
        authorization: alloc::string::String,
    }
    let authentication: Authentication = serde_json::from_slice(&first.bytes)?;
    let authorized = async {
        let secret = authentication
            .authorization
            .strip_prefix("Controller ")
            .ok_or(ErrorKind::PermissionDenied)?;
        let (channel, _) =
            super::read_channel(Filesystem::new(&config.data_root), owner, id)
                .await?;
        if channel.revoked || tenant(&channel.user.sub) != owner {
            return Err(ErrorKind::PermissionDenied.into());
        }
        super::verify_credential(secret, &channel.credential_hash)
    }
    .await;
    if let Err(error) = authorized {
        transport::send(
            sender,
            transport::status(error.kind()),
            error.to_string().as_bytes(),
        )
        .await?;
        return Err(error);
    }
    transport::send(sender, 200, transport::PROTOCOL).await?;
    loop {
        let Some(message) = transport::receive(&mut receiver).await? else {
            return Ok(());
        };
        let operation = match message.kind {
            transport::REPORT => "sync",
            transport::EVENTS => "events",
            _ => bail!(InvalidInput, "unknown controller stream operation"),
        };
        // Credential checks, snapshots, command ordering and acknowledgements
        // remain in the existing filesystem-backed report path.
        let result = super::agent(
            config,
            &format!("/api/agents/{owner}/{id}/{operation}"),
            &authentication.authorization,
            &message.bytes,
        )
        .await;
        match result {
            Ok(value) => {
                transport::send(sender, 200, &serde_json::to_vec(&value)?)
                    .await?;
            }
            Err(error) => {
                let status = transport::status(error.kind());
                transport::send(sender, status, error.to_string().as_bytes())
                    .await?;
                if status == 401 || status == 404 {
                    return Ok(());
                }
            }
        }
    }
}
