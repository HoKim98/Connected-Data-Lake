//! Account-scoped controller discovery for workspace notifications and VPN
//! peers.

use alloc::{format, string::String, vec::Vec};
use core::{
    net::{SocketAddr, SocketAddrV4},
    pin::pin,
};

use wasm_direct_console::{controller_info::ControllerInfo, user::User};
use wasm_direct_core::{
    builtins::time,
    error::ErrorKind,
    futures::{
        StreamExt,
        future::{Either, select},
        stream,
    },
    result::Result,
    serde::BytesDeserialize,
};
use wasm_direct_dns::resolver::Resolver;
use wasm_direct_http::wire::HttpRequest;
use wasm_direct_tls::{response::Response, trust::Trust};

use super::{
    Relay,
    consts::{
        AUTHORIZATION, HEX, PORT, RELAY,
        directory::{DIRECTORY, DIRECTORY_WAIT, GET, IDENTITY_BATCH, INFO, OK},
    },
};

impl Relay {
    /// Reads account membership at an existing relay address. The subject's
    /// directory only supplies candidate UUIDs. Each candidate must also
    /// answer with its own identity through the account-key namespace.
    pub(crate) async fn keys_at(
        address: SocketAddr,
        trust: &Trust,
        user: &User,
    ) -> Result<Vec<String>> {
        let token = Self::token(user);
        match Self::discovery_get(address, trust, &token, DIRECTORY).await {
            Ok(response) if response.status == OK => {
                return response.body.as_slice().parse_json_bytes().await;
            }
            Ok(response) if matches!(response.status, 401 | 403) => {
                return Err(ErrorKind::PermissionDenied.into());
            }
            Ok(response) if response.status < 500 => {
                return Err(ErrorKind::InvalidData.into());
            }
            Err(error) if user.key.is_none() => return Err(error),
            _ => {}
        }
        if user.key.as_deref().is_none_or(str::is_empty) || user.sub.is_empty()
        {
            return Err(ErrorKind::InvalidData.into());
        }
        let console = Self::console(user);
        let response =
            Self::discovery_get(address, trust, &console, DIRECTORY).await?;
        if response.status != OK {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut hints: Vec<String> =
            response.body.as_slice().parse_json_bytes().await?;
        hints.retain(|key| {
            key.len() == 36
                && key.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        HEX.contains(&b)
                    }
                })
        });
        hints.sort_unstable();
        hints.dedup();
        let checks = stream::iter(
            hints
                .iter()
                .map(|key| Self::member(address, trust, &token, key)),
        )
        .buffer_unordered(IDENTITY_BATCH);
        let mut checks = pin!(checks);
        let mut deadline = pin!(time::sleep(DIRECTORY_WAIT));
        let mut members = Vec::new();
        while let Either::Left((Some(member), _)) =
            select(checks.next(), deadline.as_mut()).await
        {
            members.extend(member);
        }
        if members.is_empty() {
            return Err(ErrorKind::NotFound.into());
        }
        members.sort_unstable();
        Ok(members)
    }

    async fn member(
        address: SocketAddr,
        trust: &Trust,
        token: &str,
        key: &str,
    ) -> Option<String> {
        let path = format!("{DIRECTORY}/{key}{INFO}");
        let response = Self::discovery_get(address, trust, token, &path)
            .await
            .ok()?;
        if response.status != OK {
            return None;
        }
        let info: ControllerInfo =
            response.body.as_slice().parse_json_bytes().await.ok()?;
        (info.id == key).then_some(info.id)
    }

    pub(crate) async fn keys(
        trust: &Trust,
        user: &User,
    ) -> Result<Vec<String>> {
        let lookup = async { Resolver::open().await?.resolve(RELAY).await };
        let deadline = time::sleep(DIRECTORY_WAIT);
        let addresses = match select(pin!(lookup), pin!(deadline)).await {
            Either::Left((result, _)) => result?,
            Either::Right(_) => return Err(ErrorKind::TimedOut.into()),
        };
        let address = addresses.first().ok_or(ErrorKind::NotFound)?;
        Self::keys_at(
            SocketAddr::V4(SocketAddrV4::new(*address, PORT)),
            trust,
            user,
        )
        .await
    }

    async fn discovery_get(
        address: SocketAddr,
        trust: &Trust,
        token: &str,
        path: &str,
    ) -> Result<Response> {
        let headers = [(AUTHORIZATION, token)];
        let request = HttpRequest {
            method: GET,
            host: RELAY,
            path,
            headers: &headers,
            body: &[],
        };
        let read = Response::fetch(address, trust, request);
        let deadline = time::sleep(DIRECTORY_WAIT);
        match select(pin!(read), pin!(deadline)).await {
            Either::Left((result, _)) => result,
            Either::Right(_) => Err(ErrorKind::TimedOut.into()),
        }
    }
}
