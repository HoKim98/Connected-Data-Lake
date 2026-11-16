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
        let result = async {
            let authenticate = self.socket.is_none();
            if authenticate {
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
                let connecting = Box::pin(Client::connect(&url));
                self.socket = Some(
                    match select(connecting, stop.halting()).await {
                        Either::Left((answer, _)) => answer?,
                        Either::Right(((), connecting)) => {
                            // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를
                            // 통해서만 가능하고, 예외는 없다."
                            // Retain the constructor's storage through CQ.
                            if let Ok(socket) = connecting.await {
                                let _ = socket.close().await;
                            }
                            return Err(ErrorKind::Interrupted.into());
                        }
                    },
                );
            }
            let fd = self.socket.as_ref().unwrap().socket_fd().unwrap();
            let work = async {
                if stop.halted() {
                    return Err(ErrorKind::Interrupted.into());
                }
                if authenticate {
                    // 교시: "모든 검증은 Chrome headless 로 console.mobilex.kr
                    // 에 ho.kim 계정으로 접속해서 직접
                    // 화면과 로그를 보면서
                    // 제어하는 방식만 허용한다."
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
                    // 교시: "VPN 설정은 컨트롤러 종료나 재부팅 혹은
                    // 컨테이너 재시작 시 휘발되도록 보장되어야 한다."
                    // Interrupt the native transport, then consume its eDMA
                    // completion before releasing the exchange storage.
                    crate::http::shutdown(fd);
                    let _ = exchange.await;
                    Err(if stop.expired() {
                        ErrorKind::TimedOut
                    } else {
                        ErrorKind::Interrupted
                    }
                    .into())
                }
            }
        }
        .await;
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
