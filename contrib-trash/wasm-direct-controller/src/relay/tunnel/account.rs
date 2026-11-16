//! One relay connection owns its credential in the local account queue.

mod consts;

use super::{Registration, session::Target};
use alloc::{format, string::String};
use wasm_direct_core::{builtins, error::ErrorKind, result::Result};

// 교시: "token 이 일치하면 동일한 사용자 접근으로 간주한다."
// "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub(super) struct Credential {
    url: String,
    origin: String,
    subject: String,
    token: String,
    lease: String,
    registered: bool,
}

impl Credential {
    #[cfg(all(windows, feature = "lifecycle"))]
    pub(super) async fn open(
        registration: &Registration,
        target: &Target,
    ) -> Result<Option<Self>> {
        let mut credential = Self::new(registration, target).await?;
        if let Some(credential) = &mut credential {
            credential.register().await?;
        }
        Ok(credential)
    }

    pub(super) async fn new(
        registration: &Registration,
        target: &Target,
    ) -> Result<Option<Self>> {
        if registration.provider.is_none() || registration.token.is_empty() {
            return Ok(None);
        }
        let mut bytes = [0_u8; consts::LEASE_BYTES];
        builtins::clock::fill_random(&mut bytes).await?;
        let credential = Self {
            url: format!(
                "{}{}{}",
                consts::HTTP_PREFIX,
                target.address,
                crate::accounts::RELAY,
            ),
            origin: target.origin.clone(),
            subject: registration.subject.clone(),
            token: registration.token.clone(),
            lease: wasm_direct_fs::hex(&bytes),
            registered: false,
        };
        Ok(Some(credential))
    }

    // 교시: "전용으로 만들어 작업을 비동기 제출+대기하는 식으로"
    // A retried admission retains the same owner if its HTTP reply is lost.
    pub(super) async fn register(&mut self) -> Result<()> {
        if !self.registered {
            self.request(consts::POST).await?;
            self.registered = true;
        }
        Ok(())
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    // The admitted streams finish before their credential owner closes.
    pub(super) async fn close(self) -> Result<()> {
        self.request(consts::DELETE).await
    }

    async fn request(&self, method: &str) -> Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "subject":self.subject,"token":self.token,"lease":self.lease,
        }))?;
        let response = wasm_direct_tls::request(wasm_direct_tls::Request {
            method,
            url: &self.url,
            headers: &[
                (consts::ORIGIN_HEADER, &self.origin),
                (consts::CONTENT_TYPE_HEADER, consts::JSON_CONTENT_TYPE),
            ],
            body: &body,
        })
        .await?;
        if response.status != consts::OK {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(())
    }
}
