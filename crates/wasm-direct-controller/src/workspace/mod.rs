//! The workspace of the account of the controller.

mod consts;

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use core::net::{SocketAddr, SocketAddrV4};

use wasm_direct_console::{
    controller::Controller, document::Document, snapshot_ref::SnapshotRef,
    user::User,
};
use wasm_direct_core::{
    builtins::{clock, pipe},
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::ErrorKind,
    fd::RawFd,
    future::spawn_local,
    futures::future::join_all,
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
};
use wasm_direct_dns::resolver::Resolver;
use wasm_direct_http::{HttpHandle, HttpResponse, wire::HttpRequest};
use wasm_direct_tls::{response::Response, trust::Trust};

use crate::{http::Http, relay::Relay};

use self::consts::{
    ANSWER, AUTHORIZATION, CONTENT_TYPE, ENV, GET, ID, INFO, JSON, LIST, OK,
    PORT, QUEUE, RELAY, REMOTE, ROUTE, TELEMETRY,
};

/// A message to the workspace owner.
enum Message {
    /// A new account of a sign-in, from the task that follows the pipe of
    /// the accounts.
    Account(User),
    /// A request: the sending end of the pipe that takes the workspace.
    Request(TypedTx<Result<Document>, RawFd>),
    /// The stop of the root owner, which ends the owner.
    Stop,
}

// 교시: "DGX Spark 37 등을 포함해 모든 타입과 아키텍처의 운영체계가 모두 하나의
// 계정에 연결되어 네트워크, 가상사설망, 파일시스템, 원격데스크톱 등이 동작해야
// 한다. 즉, 하나의 계정이 그 자체로 하나의 클러스터가 되는 것이다." and
// "https://relay.mobilex.kr/remote GET 으로 현재 사용자의 token 과 일치하는 key
// 목록을 조회한 다음" and "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬
// 컨트롤러를 통해야 한다." and "동기화나 lock 이 필요한 모든 작업은 lock 이
// 아니라 wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
// 작업 큐를 구성해 처리해야 한다." and "Clap CLI 명령인자(환경변수도 지원) 로
// 명시적으로 특정 서브시스템만 활성화하는 방식으로 각 에이전트가 절대 충돌할
// 일이 없도록 구현할 수 있다."
/// The workspace owner of the controller: it holds the account of the last
/// sign-in and answers `GET /v1/workspace` of the local HTTP owner with the
/// console `Document` of every controller of that account, the one cluster
/// of the account: the keys the relay lists under the token of the account
/// at `https://relay.mobilex.kr/remote`, and for each key the identity and
/// the telemetry its local HTTP owner answers through
/// `https://relay.mobilex.kr/remote/<key>/...`, asked together. It waits on
/// the eDMA recv of one pipe for each account the relay owner hands it,
/// which a task of its own takes from the pipe of the accounts, and for each
/// request, so every eDMA read of the owner runs to its completion; the
/// switch `--workspace` turns it on, with zero requests the scheduler gives
/// it zero CPU, and its stop on the same pipe ends it.
pub struct Workspace {
    accounts: TypedPipe2<User>,
    queue: TypedPipe2<Message>,
}

impl Workspace {
    /// Adds the switch `--workspace` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_WORKSPACE`, to the Clap
    /// command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        command.arg(switch)
    }

    /// Opens the pipes of the workspace owner through one eDMA work each
    /// when the switch stands in `switches`, else answers `None`.
    pub async fn open(switches: &ArgMatches) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let accounts = pipe::pipe2(QUEUE).await?;
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Some(Self { accounts, queue }))
    }

    /// Answers a detached sending end of the pipe that takes each new
    /// account of a sign-in.
    pub fn accounts(&self) -> TypedTx<User, RawFd> {
        self.accounts.tx.detach()
    }

    /// Registers the workspace at `/v1/workspace` of the local HTTP owner,
    /// each request handed to this owner through a detached sending end of
    /// its pipe.
    pub fn register(&self, http: &mut Http) {
        let requests = self.queue.tx.detach();
        http.register(ROUTE, move || {
            Some(move |handle| Self::send(handle, requests))
        })
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// The stop of the owner for the root owner: it hands the owner `Stop`
    /// through a detached sending end of its pipe, which ends `run`.
    pub fn stop(&self) -> impl Future<Output = Result<()>> + use<> {
        let queue = self.queue.tx.detach();
        async move { queue.send(Message::Stop).await }
    }

    /// Spawns the task that follows the pipe of the accounts and answers
    /// each request under `account`, the account of the last sign-in, and
    /// then under each new account, until its stop; then closes the owning
    /// sending end of the accounts, which ends that task, awaits its end
    /// and closes the pipes inside the work of the owner. A fault hands its
    /// outcome to the root owner through `root`, and the owner then waits
    /// for its stop, so the stop lands on an open pipe.
    pub async fn run(
        self,
        account: Option<User>,
        root: TypedTx<Result<()>, RawFd>,
    ) -> Result<()> {
        let accounts = self.accounts.rx.detach();
        let tx = self.queue.tx.detach();
        let followed = spawn_local(Self::follow(accounts, tx));
        let outcome = self.serve(account).await;
        if outcome.is_err() {
            root.send(outcome).await?;
            let rx = &self.queue.rx;
            while let Ok(Message::Account(_) | Message::Request(_)) =
                rx.next().await
            {}
        }
        let closed = self.accounts.tx.close().await;
        let closed = closed.and(followed.await);
        let closed = closed.and(self.accounts.rx.close().await);
        let closed = closed.and(self.queue.rx.close().await);
        closed.and(self.queue.tx.close().await)
    }

    /// Reads the name servers and the certificate authorities of the
    /// machine once, then waits on the eDMA recv of its pipe: an account
    /// takes the place of the one at hand, a request takes the workspace of
    /// the account at hand through the pipe of the request, and the stop
    /// ends it.
    async fn serve(&self, mut account: Option<User>) -> Result<()> {
        let resolver = Resolver::open().await?;
        let trust = Trust::open().await?;
        loop {
            match self.queue.rx.next().await? {
                Message::Account(user) => account = Some(user),
                Message::Request(answer) => {
                    let user = account.as_ref();
                    let document = Self::document(&resolver, &trust, user);
                    answer.send(document.await).await?;
                }
                Message::Stop => return Ok(()),
            }
        }
    }

    /// Hands each account of `accounts` to the workspace owner through `tx`,
    /// until the owning sending end of the accounts closes.
    async fn follow(
        accounts: TypedRx<User, RawFd>,
        tx: TypedTx<Message, RawFd>,
    ) -> Result<()> {
        while let Ok(user) = accounts.next().await {
            tx.send(Message::Account(user)).await?;
        }
        Ok(())
    }

    /// The workspace of `account`: every controller the relay lists under
    /// its token, each with the identity and the telemetry its local HTTP
    /// owner answers, asked together; a key whose controller answers no
    /// identity stays out, a controller that answers no telemetry stands
    /// without it, and no account answers an empty workspace.
    async fn document(
        resolver: &Resolver,
        trust: &Trust,
        account: Option<&User>,
    ) -> Result<Document> {
        let mut controllers = BTreeMap::new();
        let Some(user) = account else {
            return Ok(Document { controllers });
        };
        let addresses = resolver.resolve(RELAY).await?;
        let address = addresses.first().ok_or(ErrorKind::NotFound)?;
        let address = SocketAddr::V4(SocketAddrV4::new(*address, PORT));
        let token = Relay::token(user);
        let keys = Self::get(address, trust, &token, LIST).await?;
        let keys: Vec<String> = keys.body.as_slice().parse_json_bytes().await?;
        let now = clock::wall_clock_now().await?.as_millisecond();
        let records = keys
            .iter()
            .map(|key| Self::controller(address, trust, &token, key, now));
        for record in join_all(records).await {
            if let Some(record) = record? {
                controllers.insert(record.info.id.clone(), record);
            }
        }
        Ok(Document { controllers })
    }

    /// The record of the controller of `key`, seen at `now`: its identity
    /// and its telemetry through the relay, or `None` when it answers no
    /// identity.
    async fn controller(
        address: SocketAddr,
        trust: &Trust,
        token: &str,
        key: &str,
        now: i64,
    ) -> Result<Option<Controller>> {
        let path = format!("{REMOTE}{key}{INFO}");
        let info = Self::get(address, trust, token, &path).await?;
        if info.status != OK {
            return Ok(None);
        }
        let info = info.body.as_slice().parse_json_bytes().await?;
        let path = format!("{REMOTE}{key}{TELEMETRY}");
        let telemetry = Self::get(address, trust, token, &path).await?;
        let telemetry = match telemetry.status {
            OK => Some(telemetry.body.as_slice().parse_json_bytes().await?),
            _ => None,
        };
        let snapshot = SnapshotRef {
            revision: u64::MIN,
            captured_at: now,
        };
        Ok(Some(Controller {
            info,
            last_seen: now,
            snapshot,
            stopped: false,
            telemetry,
        }))
    }

    /// Asks the relay at `address` for `path` under `token` over one TLS
    /// connection.
    async fn get(
        address: SocketAddr,
        trust: &Trust,
        token: &str,
        path: &str,
    ) -> Result<Response> {
        let request = HttpRequest {
            method: GET,
            host: RELAY,
            path,
            headers: &[(AUTHORIZATION, token)],
            body: &[],
        };
        Response::fetch(address, trust, request).await
    }

    /// Answers the request `handle` with the workspace in JSON, or with the
    /// status of the error of its request.
    async fn send(
        handle: HttpHandle,
        requests: TypedTx<Message, RawFd>,
    ) -> Result<HttpResponse> {
        let body = match Self::request(requests).await {
            Ok(document) => document.to_json_bytes().await,
            Err(error) => Err(error),
        };
        let body = match body {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    /// Hands the workspace owner a request through `requests` and waits on
    /// the eDMA recv of a pipe of its own for the workspace.
    async fn request(requests: TypedTx<Message, RawFd>) -> Result<Document> {
        let pipe = pipe::pipe2(ANSWER).await?;
        let answer = pipe.tx.detach();
        let outcome = async {
            requests.send(Message::Request(answer)).await?;
            pipe.rx.next().await?
        };
        let outcome = outcome.await;
        pipe.rx.close().await?;
        pipe.tx.close().await?;
        outcome
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String};
    use core::net::SocketAddr;

    use wasm_direct_console::user::User;
    use wasm_direct_core::{
        RuntimeBuilder, builtins, default::TryDefault, fd::AsRawFd,
        futures::future::join, serde::BytesSerialize,
    };
    use wasm_direct_dns::resolver::Resolver;
    use wasm_direct_http::{
        HttpHandle, HttpRoutePattern, HttpServer, StaticHttpRouter,
    };
    use wasm_direct_tls::trust::Trust;

    use crate::{http::Http, identity::Identity, relay::Relay};

    use super::{
        Workspace,
        consts::{INFO, TELEMETRY},
    };

    /// No account answers an empty workspace; under the token of the case
    /// account of this run (its subject ends with 8 random bytes drawn
    /// through eDMA, so each parallel or consecutive run and the relay case
    /// hold tokens of their own) the workspace lists the one controller the
    /// case registers at the relay, with the identity its local HTTP owner
    /// sends from a port of its own (the http and relay cases bind theirs
    /// beside it on the parallel harness) through `Http::ok` as the
    /// controller does (`close` for each relay request) and without
    /// telemetry, since that owner answers 404 with `close` there; the case
    /// serves its two local connections to the end in place, so the proxy in
    /// front of the relay keeps zero connections behind its answers, and the
    /// session ends through `Relay::session` once the workspace arrived, so
    /// every eDMA read of it completes.
    #[test]
    fn workspace_of_an_account() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let identity = Identity::read().await.unwrap();
            let key = identity.info().id.clone();
            let body = identity.info().to_json_bytes().await.unwrap();
            let resolver = Resolver::open().await.unwrap();
            let trust = Trust::open().await.unwrap();
            let none = Workspace::document(&resolver, &trust, None).await;
            assert!(none.unwrap().controllers.is_empty());
            let mut run = 0_u64.to_ne_bytes();
            builtins::clock::fill_random(&mut run).await.unwrap();
            let run = u64::from_ne_bytes(run);
            let user = User {
                email: None,
                issuer: String::from("https://auth.mobilex.kr/realms/test"),
                name: None,
                sub: format!("workspace-case-{key}-{run:016x}"),
                username: None,
            };
            let router = StaticHttpRouter::<&str>::default();
            let local = SocketAddr::from(([127, 0, 0, 1], 17_328));
            let mut server = HttpServer::bind_with_router(local, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static("^/v1/info$");
            let served = body.clone();
            server.register(INFO, route, move || {
                let body = served.clone();
                Some(move |handle: HttpHandle| {
                    let body = body.clone();
                    async move { Http::ok(handle).await?.body(body).await }
                })
            });
            let route = HttpRoutePattern::from_static("^/v1/telemetry$");
            server.register(TELEMETRY, route, || {
                Some(|handle: HttpHandle| async move {
                    let mut response = handle.response(404).await?;
                    response.append_header("connection", "close");
                    response.send().await
                })
            });
            let wss = Relay::connect(&resolver, &trust, &key, &user).await;
            let wss = wss.unwrap();
            let serving = async {
                for _ in [INFO, TELEMETRY] {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let document = Workspace::document(&resolver, &trust, Some(&user));
            let relayed = Relay::session(wss, local, document);
            let (served, document) = join(serving, relayed).await;
            served.unwrap();
            let document = document.unwrap().unwrap();
            assert_eq!(document.controllers.len(), 1);
            let record = &document.controllers[&key];
            assert_eq!(record.info.id, key);
            assert_eq!(record.last_seen, record.snapshot.captured_at);
            assert!(!record.stopped);
            assert!(record.telemetry.is_none());
        })
    }
}
