//! The reach of the controller to the other machines of the account.

mod consts;

use alloc::{string::String, vec::Vec};
use core::{net::SocketAddr, pin::pin};

use wasm_direct_core::{
    builtins::time,
    error::ErrorKind,
    futures::future::{Either, select},
    result::Result,
};
use wasm_direct_http::{HttpClient, HttpHandle, HttpMethod, HttpResponse};

use crate::http::Http;

use self::consts::{OK, PREFIX, QUERY, ROUTE, SLASH, WAIT};

// 교시: "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야
// 한다." and "애초에 모든 리소스는 로컬/원격을 구분할 필요조차 없다." and
// "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다."
/// The reach of the local HTTP owner to the HTTP owners of the other
/// machines of the account: `GET /v1/peers/<key>/v1/<route>` answers the
/// `GET /v1/<route>` of the machine of the key, its query included, through
/// the HTTP client of wasm-direct-http at its address in the network of the
/// account, so the console reads the files, drives and network of every
/// machine through its local controller alone. It holds no task, timer or
/// poll, so the controller at rest spends zero CPU on it.
pub struct Peer;

impl Peer {
    /// Registers the reach at `/v1/peers/<key>/v1/<route>` of the local HTTP
    /// owner `http`, the HTTP owner of the machine of a key standing at
    /// `peer` of the key in the network of the account.
    pub fn reach(http: &mut Http, peer: fn(&str) -> Option<SocketAddr>) {
        http.register(ROUTE, move || {
            Some(move |handle| Self::send(handle, peer))
        })
    }

    /// Answers the request `handle` with the body of the answer of the
    /// machine of its key: a key without an address answers 404, a machine
    /// that answers nothing within `WAIT`, measured by the sleep of the eDMA
    /// runtime, 504 through `TimedOut`, an answer other than 200
    /// `InvalidData`, and a connection that fails the status of its error.
    async fn send(
        mut handle: HttpHandle,
        peer: fn(&str) -> Option<SocketAddr>,
    ) -> Result<HttpResponse> {
        let asked = async {
            // 교시: "남은일같은소리하네복구다끝냈냐고" A `POST` goes on with
            // its body, the change of the files of another machine.
            let body = match *handle.method() {
                HttpMethod::POST => Some(handle.body().await?),
                _ => None,
            };
            let path = handle
                .path()
                .strip_prefix(PREFIX)
                .ok_or(ErrorKind::NotFound)?;
            let slash = path.find(SLASH).ok_or(ErrorKind::NotFound)?;
            let (key, route) = path.split_at(slash);
            let address = peer(key).ok_or(ErrorKind::NotFound)?;
            let mut forwarded;
            let route = if let Some(query) = handle.query_str() {
                forwarded = String::with_capacity(
                    route.len() + QUERY.len_utf8() + query.len(),
                );
                forwarded.push_str(route);
                forwarded.push(QUERY);
                forwarded.push_str(query);
                forwarded.as_str()
            } else {
                route
            };
            let slept = time::sleep(WAIT);
            let asked = Self::get(address, route, body);
            match select(pin!(asked), pin!(slept)).await {
                Either::Left((body, _)) => body,
                Either::Right(_) => Err(ErrorKind::TimedOut.into()),
            }
        };
        match asked.await {
            Ok(body) => Http::ok(handle).await?.body(body).await,
            Err(error) => Http::fault(handle, error).await,
        }
    }

    /// Asks `GET route` of the HTTP owner at `address`, or `POST route` with
    /// `body` when given, over one connection of its own and answers the
    /// body of its 200.
    async fn get(
        address: SocketAddr,
        route: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let mut client = HttpClient::connect(address).await?;
        let asked = async {
            let request = match body {
                Some(body) => client.post(route).body(body).await?,
                None => client.get(route).send().await?,
            };
            let response = request.response().await?;
            match response.status() {
                OK => response.body().await,
                _ => Err(ErrorKind::InvalidData.into()),
            }
        };
        let body = asked.await;
        client.close().await?;
        body
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec::Vec};
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};

    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::{pipe, socket},
        default::TryDefault,
        fd::AsRawFd,
        future::spawn_local,
        futures::future::join,
        pipe::TypedPipe2,
        result::Result,
    };
    use wasm_direct_http::{HttpClient, HttpHandle};

    use crate::http::Http;

    use super::Peer;

    /// The key of the case whose machine has no address.
    const ABSENT: &str = "0";

    /// The key of the case of the other machine.
    const KEY: &str = "00000000-0000-0000-0000-000000000001";

    /// The local HTTP owner of the case.
    const LOCAL: SocketAddr = SocketAddr::new(LOOPBACK, 17_348);

    /// The address of the case for both machines.
    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// The HTTP owner of the other machine of the case.
    const REMOTE: SocketAddr = SocketAddr::new(LOOPBACK, 17_349);

    /// The key of the case whose machine accepts and answers nothing.
    const SILENT: &str = "1";

    /// The address of the case that accepts and answers nothing.
    const STILL: SocketAddr = SocketAddr::new(LOOPBACK, 17_350);

    /// Asks `GET path` of the local HTTP owner of the case and answers its
    /// status and body.
    async fn ask(path: &str) -> Result<(u16, Vec<u8>)> {
        let mut client = HttpClient::connect(LOCAL).await?;
        let response = client.get(path).send().await?.response().await?;
        let answer = (response.status(), response.body().await?);
        client.close().await?;
        Ok(answer)
    }

    /// The reach carries `GET /v1/peers/<key>/v1/case?path=/` to the HTTP
    /// owner of the other machine, which answers its own path and query, a
    /// key without an address answers 404, a machine that answers nothing
    /// 504, and a route the other machine lacks the status of
    /// `InvalidData`; the stops then end both HTTP owners with `Ok(())`.
    #[test]
    fn a_route_of_another_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let mut remote =
                Http::listen(REMOTE, log.tx.detach()).await.unwrap();
            remote.register("^/v1/case$", || {
                Some(|handle: HttpHandle| async move {
                    let query = handle.query_str().unwrap_or_default();
                    let body = format!("{} {query}", handle.path());
                    Http::ok(handle).await?.body(body.into_bytes()).await
                })
            });
            let mut local = Http::listen(LOCAL, log.tx.detach()).await.unwrap();
            Peer::reach(&mut local, |key| match key {
                ABSENT => None,
                SILENT => Some(STILL),
                _ => Some(REMOTE),
            });
            let still = socket::bind_tcp(STILL).await.unwrap();
            socket::listen(still.as_raw_fd(), 1).await.unwrap();
            let stops = [remote.stop(), local.stop()];
            let root: TypedPipe2<Result<()>> = pipe::pipe2(2).await.unwrap();
            let asked = spawn_local(async move {
                let reached =
                    ask(&format!("/v1/peers/{KEY}/v1/case?path=/")).await?;
                let absent = ask("/v1/peers/0/v1/case").await?;
                let silent = ask("/v1/peers/1/v1/case").await?;
                let lacking = ask(&format!("/v1/peers/{KEY}/v1/lack")).await?;
                for stop in stops.iter().chain(&stops) {
                    stop.send(None).await?;
                }
                still.close().await?;
                Result::Ok((reached, absent.0, silent.0, lacking.0))
            });
            let served =
                join(remote.run(root.tx.detach()), local.run(root.tx.detach()));
            let ((remote, local), asked) = join(served, asked).await;
            remote.unwrap();
            local.unwrap();
            root.rx.next().await.unwrap().unwrap();
            root.rx.next().await.unwrap().unwrap();
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
            let (reached, absent, silent, lacking) = asked.unwrap();
            assert_eq!(reached, (200, b"/v1/case path=/".to_vec()));
            assert_eq!(absent, 404);
            assert_eq!(silent, 504);
            assert_ne!(lacking, 200);
        });
    }

    #[cfg(feature = "vpn")]
    #[test]
    fn account_and_workspace_are_read_only_on_the_peer_listener() {
        use wasm_direct_console::user::User;
        use wasm_direct_core::{
            clap::Command, path::PathBuf, serde::BytesDeserialize,
        };

        use crate::{
            account::Account, settings::Settings, workspace::Workspace,
        };

        const LISTENER: SocketAddr = SocketAddr::new(LOOPBACK, 17_389);
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let log: TypedPipe2<String> = pipe::pipe2(4).await.unwrap();
            let root: TypedPipe2<Result<()>> = pipe::pipe2(3).await.unwrap();
            let path = PathBuf::try_from(".peer-account-case.json").unwrap();
            let mut settings = Settings::load(&path).await.unwrap();
            settings.account = Some(User {
                email: None,
                issuer: String::from("https://example.com"),
                key: Some(String::from("local-only")),
                name: None,
                sub: String::from("peer-case"),
                username: None,
            });
            settings.save(&path).await.unwrap();
            let switches =
                Workspace::switch(Account::switch(Command::new("peer-case")))
                    .get_matches_from([
                        "peer-case",
                        "--account",
                        "--workspace",
                    ]);
            let account = Account::open(path.clone(), &switches, None)
                .await
                .unwrap()
                .unwrap();
            let workspace =
                Workspace::open(&switches, None, log.tx.detach(), path.clone())
                    .await
                    .unwrap()
                    .unwrap();
            let mut http =
                Http::listen(LISTENER, log.tx.detach()).await.unwrap();
            account.register_peer(&mut http);
            workspace.register_peer(&mut http);
            let (account_stop, workspace_stop, http_stop) =
                (account.stop(), workspace.stop(), http.stop());
            let asked = async move {
                let mut client = HttpClient::connect(LISTENER).await.unwrap();
                let response = client.get("/v1/account").send().await.unwrap();
                let response = response.response().await.unwrap();
                assert_eq!(response.status(), 200);
                let body = response.body().await.unwrap();
                let user: User =
                    body.as_slice().parse_json_bytes().await.unwrap();
                assert_eq!(user.sub, "peer-case");
                assert!(user.key.is_none());
                client.close().await.unwrap();
                let mut client = HttpClient::connect(LISTENER).await.unwrap();
                let response = client.get("/v1/workspace").send().await.unwrap();
                let response = response.response().await.unwrap();
                assert_eq!(response.status(), 200);
                response.body().await.unwrap();
                client.close().await.unwrap();
                for route in ["/v1/account", "/v1/workspace"] {
                    let mut client =
                        HttpClient::connect(LISTENER).await.unwrap();
                    let response =
                        client.post(route).body(Vec::new()).await.unwrap();
                    let response = response.response().await.unwrap();
                    assert_eq!(response.status(), 405);
                    client.close().await.unwrap();
                }
                http_stop.send(None).await.unwrap();
                http_stop.send(None).await.unwrap();
                account_stop.await.unwrap();
                workspace_stop.await.unwrap();
            };
            let owners = join(
                http.run(root.tx.detach()),
                join(
                    account.run(root.tx.detach()),
                    workspace.run(None, root.tx.detach()),
                ),
            );
            let ((served, (account, workspace)), ()) =
                join(owners, spawn_local(asked)).await;
            served.unwrap();
            account.unwrap();
            workspace.unwrap();
            assert_eq!(
                Settings::load(&path)
                    .await
                    .unwrap()
                    .account
                    .unwrap()
                    .key
                    .as_deref(),
                Some("local-only"),
            );
            wasm_direct_core::builtins::fs::unlink(&path).await.unwrap();
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        });
    }
}
