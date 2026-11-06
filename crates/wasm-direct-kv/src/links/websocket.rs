//! Reused namespace connections retain complete committed batch responses.

use alloc::string::String;
use wasm_direct_core::{error::ErrorKind, fd::AsRawFd, result::Result};
use wasm_direct_http::{HttpHandle, HttpResponse};
use wasm_direct_tls::websocket::Client as Connection;

use super::{
    consts,
    model::{Answer, BatchValues, BorrowedValue},
    transport,
};

// 교시: "연결 재사용 상태의 요청 제출부터 본문 수신 완료까지"
// The existing eDMA WebSocket transport owns the accepted HTTP descriptor.
// Each complete message retains its original client, sequence and expiry.
pub async fn serve(
    handle: HttpHandle,
    namespace: String,
) -> Result<HttpResponse> {
    let fd = handle.as_raw_fd();
    let websocket = handle.upgrade_ws().await?;
    let mut connection = Connection::accepted(fd);
    let answer = async {
        let mut local = transport::Session::open().await?;
        let answer = async {
            let (mut receiver, sender) = connection.split();
            while let Some(message) =
                receiver.recv_limit(consts::BATCH_BYTES).await?
            {
                let bytes = if message.text {
                    message.bytes
                } else {
                    miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
                        &message.bytes,
                        consts::BATCH_BYTES,
                    )
                    .map_err(|_| ErrorKind::InvalidData)?
                };
                let bytes = local.batch(&namespace, &bytes).await?;
                let mut answer: Answer<BatchValues<BorrowedValue<'_>>> =
                    serde_json::from_slice(&bytes)?;
                // 교시: "기존 유효 링크와 TTL을 보존하고"
                // A resumed committed outcome retains every absolute deadline.
                let now = transport::now().await?;
                let mut changed = false;
                for value in &mut answer.body.values {
                    if value.as_ref().is_some_and(|value| value.1 <= now) {
                        *value = None;
                        changed = true;
                    }
                }
                let bytes = if changed {
                    serde_json::to_vec(&answer)?
                } else {
                    bytes
                };
                // 교시: "초당 백만건 이상의 Mixed 처리가 가능하도록
                // 실시간성을 보장해라."
                // The complete JSON frame reaches its browser consumer
                // directly, retaining every value and absolute expiry.
                sender.send(true, &bytes).await?;
            }
            Ok::<_, wasm_direct_core::error::Error>(())
        }
        .await;
        let closed = local.close().await;
        answer.and(closed)
    }
    .await;
    let closed = connection.close().await;
    let response = websocket.close().await;
    answer.and(closed)?;
    response
}
