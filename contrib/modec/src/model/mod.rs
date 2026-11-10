//! Local model HTTP on the existing wasm-direct socket and timer operations.

use alloc::{string::String, vec::Vec};
use core::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::pin,
};

use base64::Engine;
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::future::{Either, select},
    result::Result,
};
use wasm_direct_http::wire::{HttpRequest, encode};

pub use self::budget::Budget;
pub use self::owner::{Client, Manager, Session};
pub use self::transport::Transport;
use self::{stream::JsonStream, wire::ResponseDecoder};

mod budget;
mod owner;
mod stream;
mod transport;
mod wire;

/// The direct HTTP transport used by local judgment and response models.
/// Process adapters remain a separate transport chosen by the stage router.
pub struct Request<'a> {
    pub endpoint: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub body: Option<&'a Value>,
    pub stream_json: bool,
}

impl Request<'_> {
    fn prepare(&self) -> Result<(Vec<IpAddr>, u16, Vec<u8>, bool)> {
        // Validate
        let (authority, addresses, port) = target(self.endpoint)?;
        absolute_path(self.path)?;
        let body = self
            .body
            .map(serde_json::to_vec)
            .transpose()?
            .unwrap_or_default();
        let stream = self.stream_json
            && self.body.is_some_and(|body| body["stream"] == true);
        let headers = if self.body.is_some() {
            &[("Content-Type", "application/json")][..]
        } else {
            &[]
        };
        let request = encode(HttpRequest {
            method: self.method,
            host: authority,
            path: self.path,
            headers,
            body: &body,
        })?;
        Ok((addresses, port, request, stream))
    }

    pub async fn send(self, budget: Budget) -> Result<Value> {
        let (addresses, port, request, stream) = self.prepare()?;

        // Connect
        let fd = connect(&addresses, port, budget).await?;
        let result =
            budget.run(exchange(fd.as_raw_fd(), &request, stream)).await;

        // Close
        let closed = fd.close().await;
        result.and_then(|value| closed.map(|()| value))
    }

    /// The request owner stays alive across cancellation and acknowledges the
    /// socket close. Dropping a consumer only signals this owner.
    async fn owned(
        self,
        budget: Budget,
        stopped: impl Future<Output = ()>,
    ) -> (Result<Value>, Result<()>) {
        let (addresses, port, request, stream) = match self.prepare() {
            Ok(prepared) => prepared,
            Err(error) => return (Err(error), Ok(())),
        };
        let fd = match connect(&addresses, port, budget).await {
            Ok(fd) => fd,
            Err(error) => return (Err(error), Ok(())),
        };
        let result = {
            let stopped = pin!(stopped);
            let receive =
                pin!(budget.run(exchange(fd.as_raw_fd(), &request, stream)));
            match select(stopped, receive).await {
                Either::Left(_) => Err(ErrorKind::Interrupted.into()),
                Either::Right((result, _)) => result,
            }
        };
        let closed = fd.close().await;
        (result, closed)
    }
}

/// Keep modec's loopback-only model transport without DNS, proxies, or
/// redirects. The current core socket address ABI represents IPv4 only.
fn loopback(endpoint: &str) -> Result<(&str, &str, u16)> {
    let rest = endpoint
        .strip_prefix("http://")
        .ok_or(ErrorKind::InvalidInput)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, rest) =
            rest.split_once(']').ok_or(ErrorKind::InvalidInput)?;
        let port = if rest.is_empty() {
            80
        } else {
            rest.strip_prefix(':')
                .ok_or(ErrorKind::InvalidInput)?
                .parse::<u16>()
                .map_err(|_| ErrorKind::InvalidInput)?
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (
            host,
            port.parse::<u16>().map_err(|_| ErrorKind::InvalidInput)?,
        )
    } else {
        (authority, 80)
    };
    if !matches!(
        host.parse(),
        Ok(IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST))
    ) && !host.eq_ignore_ascii_case("localhost")
    {
        bail!(InvalidInput, "model endpoint must use loopback HTTP");
    }
    Ok((authority, host, port))
}

fn absolute_path(path: &str) -> Result<()> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['#', '\\'])
    {
        bail!(
            InvalidInput,
            "local model path must be an absolute HTTP path"
        );
    }
    Ok(())
}

fn target(endpoint: &str) -> Result<(&str, Vec<IpAddr>, u16)> {
    let (authority, host, port) = loopback(endpoint)?;
    let addresses = match host.parse() {
        Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)) => {
            alloc::vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        }
        Ok(IpAddr::V6(Ipv6Addr::LOCALHOST)) => {
            // Do not call the core's unimplemented V6 conversion. Retain
            // the requested endpoint instead of silently changing its peer.
            return Err(ErrorKind::AddrNotAvailable.into());
        }
        _ if host.eq_ignore_ascii_case("localhost") => {
            alloc::vec![IpAddr::V4(Ipv4Addr::LOCALHOST),]
        }
        _ => bail!(InvalidInput, "model endpoint must use loopback HTTP"),
    };
    Ok((authority, addresses, port))
}

async fn connect(
    addresses: &[IpAddr],
    port: u16,
    budget: Budget,
) -> Result<OwnedFd> {
    let mut error = ErrorKind::ConnectionRefused.into();
    for address in addresses {
        match budget
            .run(builtins::socket::connect_tcp(SocketAddr::new(
                *address, port,
            )))
            .await
        {
            Ok(fd) => return Ok(fd),
            Err(value) => error = value,
        }
    }
    Err(error)
}

/// Copied from the TLS client's plain receive loop; the additional body view
/// feeds modec's original NDJSON rule before the complete HTTP response.
async fn exchange(fd: RawFd, request: &[u8], stream: bool) -> Result<Value> {
    // Send
    let mut rest = request;
    while !rest.is_empty() {
        let count =
            builtins::socket::send(rest, fd, rest.len() as u64, false).await?;
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        rest = &rest[count as usize..];
    }

    // Receive
    let mut decoder = ResponseDecoder::new();
    let mut json_stream = JsonStream::default();
    let mut received = 0;
    let mut content_type = String::new();
    let mut chunk = Vec::new();
    loop {
        chunk.clear();
        // One available fragment, rather than filling the whole buffer.
        let closed =
            builtins::socket::recv(fd, &mut chunk, 16_384, true).await? == 0;
        let complete = decoder.push(&chunk)?;
        if content_type.is_empty()
            && let Some((status, headers)) = decoder.head()
        {
            if !(200..300).contains(&status) {
                bail!(InvalidData, "local model returned HTTP {status}");
            }
            content_type = headers
                .iter()
                .find(|(name, _)| name == "content-type")
                .map_or("application/octet-stream", |(_, value)| value.as_str())
                .into();
        }
        if stream && content_type.contains("ndjson") {
            let body = decoder.body();
            if let Some(result) = json_stream.push(&body[received..])? {
                return Ok(result);
            }
            received = body.len();
        }
        if closed || complete {
            let response = decoder.finish(closed)?;
            if stream && content_type.contains("ndjson") {
                bail!(
                    UnexpectedEof,
                    "model stream closed before a complete JSON object"
                );
            }
            return if content_type.starts_with("application/json") {
                Ok(serde_json::from_slice(&response.body)?)
            } else {
                Ok(json!({
                    "bytes":base64::engine::general_purpose::STANDARD.encode(&response.body),
                    "content_type":content_type
                }))
            };
        }
    }
}
