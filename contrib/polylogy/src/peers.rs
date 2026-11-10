//! The other polylogy nodes, reached over their gateways with the
//! wasm-direct-http client: their graphs, their devices, and the calls this
//! node forwards to the machine a placement names.

use alloc::{format, string::String, vec::Vec};
use core::net::SocketAddr;

use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use wasm_direct_core::error::ErrorKind;
use wasm_direct_http::HttpClient;

use crate::{Fault, Result, api::kind_of};

/// One peer gateway.
#[derive(Clone, Debug)]
pub struct Peer {
    pub name: String,
    pub addr: SocketAddr,
}

impl Peer {
    /// Parses `address:port`.
    pub fn parse(text: &str) -> Result<Self> {
        let addr = text.trim().parse::<SocketAddr>().map_err(|_| {
            Fault::new(
                ErrorKind::InvalidInput,
                format!("peer {text} names an address:port"),
            )
        })?;
        Ok(Self {
            name: String::from(text.trim()),
            addr,
        })
    }

    /// Every configured peer.
    pub fn all(peers: &[String]) -> Result<Vec<Self>> {
        peers.iter().map(|peer| Self::parse(peer)).collect()
    }

    /// `GET path`, answered as JSON.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.call(path, None).await
    }

    /// `POST path` with a JSON body, answered as JSON.
    pub async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.call(path, Some(::serde_json::to_vec(body)?)).await
    }

    /// `POST path` with a JSON `payload`, or `GET path` without one,
    /// answered as JSON.
    async fn call<T: DeserializeOwned>(
        &self,
        path: &str,
        payload: Option<Vec<u8>>,
    ) -> Result<T> {
        let mut client = HttpClient::connect(self.addr).await?;
        let answer = async {
            let request = match payload {
                Some(payload) => {
                    let mut builder = client.post(path);
                    builder.header("content-type", "application/json")?;
                    builder.body(payload).await?
                }
                None => client.get(path).send().await?,
            };
            let response = request.response().await?;
            let status = response.status();
            let body = response.body().await?;
            Ok::<_, Fault>((status, body))
        }
        .await;
        if let Err(error) = client.close().await {
            ::wasm_direct_core::tracing::warn!(
                "failed to close a client: {error}"
            );
        }
        let (status, body) = answer?;
        self.decode(path, status, &body)
    }

    fn decode<T: DeserializeOwned>(
        &self,
        path: &str,
        status: u16,
        body: &[u8],
    ) -> Result<T> {
        if !(200..300).contains(&status) {
            let message = ::serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|value| {
                    value
                        .pointer("/error/message")
                        .or_else(|| value.get("message"))
                        .and_then(Value::as_str)
                        .map(String::from)
                })
                .unwrap_or_else(|| String::from_utf8_lossy(body).into_owned());
            return Err(Fault::new(
                kind_of(status),
                format!("{} {path} answers {status}: {message}", self.name),
            ));
        }
        Ok(::serde_json::from_slice(body)?)
    }
}
