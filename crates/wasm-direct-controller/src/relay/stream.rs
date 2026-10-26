//! Reuse the eDMA WebSocket connection for resident controller exchanges.

use alloc::{boxed::Box, format};
use core::time::Duration;
use wasm_direct_console::{User, control::transport, model::tenant};
use wasm_direct_core::{
    error::ErrorKind,
    futures::future::{Either, select},
    result::Result,
};
use wasm_direct_tls::{Halt, websocket::Client};

use super::{Identity, Progress, Stop, consts};
use crate::Settings;

#[derive(Default)]
pub(crate) struct Connection {
    socket: Option<Client>,
}

impl Connection {
    pub async fn call(
        &mut self,
        settings: &Settings,
        identity: &Identity,
        user: &User,
        operation: u16,
        bytes: &[u8],
        cancelled: Option<&crate::shutdown::Signal>,
        progress: Option<&Progress>,
    ) -> Result<transport::Message> {
        let stop = Stop::with_cancel(
            settings,
            Duration::from_secs(consts::REQUEST_SECONDS),
            cancelled,
        )
        .await?;
        let result = {
            let work = async {
                if stop.halted() {
                    return Err(ErrorKind::Interrupted.into());
                }
                if self.socket.is_none() {
                    // 교시: "모든 검증은 Chrome headless 로 console.mobilex.kr
                    // 에 ho.kim 계정으로 접속해서 직접
                    // 화면과 로그를 보면서
                    // 제어하는 방식만 허용한다."
                    if let Some(progress) = progress {
                        progress.stage("stream-connect").await?;
                    }
                    let url = format!(
                        "{}/api/agents/{}/{}/stream",
                        settings
                            .config
                            .console_origin
                            .replacen("http", "ws", 1),
                        tenant(&user.sub),
                        identity.id
                    );
                    self.socket = Some(Client::connect(&url).await?);
                    if let Some(progress) = progress {
                        progress.stage("stream-authenticate").await?;
                    }
                    let (mut receiver, sender) =
                        self.socket.as_mut().unwrap().split();
                    sender
                        .send(
                            true,
                            &serde_json::to_vec(&serde_json::json!({
                                "authorization":format!("Controller {}", identity.secret)
                            }))?,
                        )
                        .await?;
                    if let Some(progress) = progress {
                        progress.stage("stream-authentication-reply").await?;
                    }
                    let answer = transport::receive(&mut receiver)
                        .await?
                        .ok_or(ErrorKind::UnexpectedEof)?;
                    if answer.kind != 200 {
                        return Ok(answer);
                    }
                    if answer.bytes != transport::PROTOCOL {
                        return Err(ErrorKind::InvalidData.into());
                    }
                }
                let (mut receiver, sender) =
                    self.socket.as_mut().unwrap().split();
                if let Some(progress) = progress {
                    progress.stage("stream-report").await?;
                }
                transport::send(sender, operation, bytes).await?;
                if let Some(progress) = progress {
                    progress.stage("stream-report-reply").await?;
                }
                transport::receive(&mut receiver)
                    .await?
                    .ok_or_else(|| ErrorKind::UnexpectedEof.into())
            };
            let exchange = Box::pin(work);
            match select(exchange, stop.halting()).await {
                Either::Left((answer, _)) => answer,
                Either::Right(((), exchange)) => {
                    drop(exchange);
                    Err(if stop.expired() {
                        ErrorKind::TimedOut
                    } else {
                        ErrorKind::Interrupted
                    }
                    .into())
                }
            }
        };
        if result.is_err() {
            // A dropped constructor submits its descriptor close to core.
            wasm_direct_core::future::yield_now().await;
        }
        stop.finish().await;
        // A failed exchange cannot share its unread bytes with a later one.
        // The durable journal decides what is acknowledged after reconnecting.
        if !matches!(&result, Ok(answer) if answer.kind == 200) {
            let _ = self.close().await;
        }
        result
    }

    pub async fn close(&mut self) -> Result<()> {
        match self.socket.take() {
            Some(socket) => socket.close().await,
            None => Ok(()),
        }
    }
}
