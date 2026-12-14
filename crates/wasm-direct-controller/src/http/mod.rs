//! The local HTTP owner of the controller.

mod consts;
mod watch;

pub use self::watch::Watch;

use alloc::{
    collections::BTreeSet,
    format,
    rc::Rc,
    string::String,
    vec::Vec,
};
use core::{
    cell::{Cell, RefCell},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::pin,
    sync::atomic::{AtomicU8, AtomicU64, Ordering},
};

use wasm_direct_core::{
    builtins::{pipe, socket},
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::{Error, ErrorKind},
    fd::{AsRawFd, RawFd},
    futures::future::{Either, select},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
    runtime,
};
use wasm_direct_http::{
    HttpHandle, HttpMethod, HttpResponse, HttpResponseBuilder,
    HttpRoutePattern, HttpServer, StaticHttpRouter,
};

#[cfg(feature = "vpn")]
use self::consts::METHOD_NOT_ALLOWED;
use self::consts::{
    ABSENT, ADDRESS, ALLOW_HEADERS, ALLOW_METHODS, ALLOW_ORIGIN,
    ALLOW_PRIVATE_NETWORK, ANY, BACKLOG, CLOSE, CONNECTION, CONSOLE, ENV,
    EVERY, FORBIDDEN, ID, MAX_AGE, NOT_FOUND, OK, ORIGIN, PREFLIGHT_AGE, QUEUE,
    TRUE, VARY,
};

/// The server of the owner and its routes, keyed by their patterns.
type Server = HttpServer<StaticHttpRouter<&'static str>>;

// 교시: "결함은 늘 우리 코드 탓"
/// The connections the HTTP owners of the process accepted since its start,
/// for the line of the watch that ends a controller whose local HTTP owner
/// answers nothing (DataPond-ARM 643: from 2026-12-11 11:04:03 KST on 110
/// connections of 127.0.0.1:17832 stood established and none accepted,
/// while the thread of the owner waited on its port with a bound of 1 s).
static ACCEPTED: AtomicU64 = AtomicU64::new(0);
/// The accepted connections the HTTP owners of the process closed since its
/// start, so the line of the watch names the connections still held.
static CLOSED: AtomicU64 = AtomicU64::new(0);
/// The await the accept loop of an HTTP owner stands at: `0` the accept and
/// the orders, `2` the line of a failed accept, `3` the connection that
/// wakes the accept at the stop; each work closes its own connection, so
/// `1`, the close of an ended connection by the owner, no longer comes.
static STAGE: AtomicU8 = AtomicU8::new(0);

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다. 다시 말해, 모든 백엔드 기능 또한
// 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다." and "Clap CLI
// 명령인자(환경변수도 지원) 로 명시적으로 특정 서브시스템만 활성화하는 방식으로
// 각 에이전트가 절대 충돌할 일이 없도록 구현할 수 있다."
/// The local HTTP owner of the controller: the server of wasm-direct-http at
/// the `controllerUrl` of the console, `http://127.0.0.1:17832`, that waits
/// on the eDMA accept of its listening socket and serves each connection in a
/// work of its own through the routes the subsystem owners register. The
/// owner holds the socket of each live connection, and each work hands its
/// descriptor back on the pipe of the owner at its end, so the owner closes
/// it. The switch `--http` turns it on; the first stop of the root owner on
/// the pipe of the owner closes the listening socket, the second shuts down
/// each connection still live through its eDMA work, and the owner waits for
/// the end of each connection work, closes its pipe through its own eDMA
/// works and hands that outcome to the root owner; each fault of a
/// connection end or of a shutdown hands one line to the log owner through
/// its detached sender.
pub struct Http {
    address: SocketAddr,
    log: TypedTx<String, RawFd>,
    queue: TypedPipe2<Option<RawFd>>,
    server: Server,
}

impl Http {
    /// Adds the switch `--http` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_HTTP`, to the Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        command.arg(switch)
    }

    /// Binds the listening socket at the address of the local controller
    /// and opens the pipe of the owner through their eDMA works when the
    /// switch stands in `switches`, else answers `None`; the route of every
    /// path that no other route takes answers 404 through `absent`, and
    /// each fault line goes to the log owner through `log`.
    pub async fn bind(
        switches: &ArgMatches,
        log: TypedTx<String, RawFd>,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        Self::listen(ADDRESS, log).await.map(Some)
    }

    // 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능
    // VPN 을 뚫어 사용하라고 했다." and "로컬이든 원격이든 리소스에 대한 모든
    // 접근은 로컬 컨트롤러를 통해야 한다."
    /// Binds the listening socket at `address` and opens the pipe of the
    /// owner through their eDMA works, such as the address of this machine
    /// in the network of the account that the controllers of its other
    /// machines reach; the route of every path that no other route takes
    /// answers 404 through `absent`, and each fault line goes to the log
    /// owner through `log`.
    pub async fn listen(
        address: SocketAddr,
        log: TypedTx<String, RawFd>,
    ) -> Result<Self> {
        let router = StaticHttpRouter::default();
        let server =
            HttpServer::bind_with_router(address, BACKLOG, router).await?;
        let queue = pipe::pipe2(QUEUE).await?;
        let mut http = Self {
            address,
            log,
            queue,
            server,
        };
        http.route(ABSENT, EVERY, || Some(Self::absent));
        Ok(http)
    }

    /// The address this owner bound for its listener.
    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// A sending end of the pipe of the owner for the root owner: the first
    /// `None` it sends closes the listening socket, so the subsystem owners
    /// end with zero new connections, and the second ends every live
    /// connection and `run`. The owner holds the owning end until `run`
    /// closes it, so this end closes nothing when it drops.
    #[inline]
    pub fn stop(&self) -> TypedTx<Option<RawFd>, RawFd> {
        self.queue.tx.detach()
    }

    /// The connections the HTTP owners of the process accepted since its
    /// start, those of them still held unclosed and the await their accept
    /// loop last stood at (`STAGE`), for the line of the watch.
    pub(crate) fn progress() -> (u64, u64, u8) {
        let closed = CLOSED.load(Ordering::Relaxed);
        let accepted = ACCEPTED.load(Ordering::Relaxed);
        let held = accepted.saturating_sub(closed);
        (accepted, held, STAGE.load(Ordering::Relaxed))
    }

    // 교시: "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를
    // 통해야 한다." and "로컬 네트워크 접근 권한 등 일체 권한을 허용해야만
    // 테스트할 수 있다."
    /// Registers `handler` for the requests whose path matches the pattern
    /// `route`; an `OPTIONS` request of the route takes the preflight answer
    /// of the CORS protocol, and a request that no route takes answers 404
    /// through `absent`.
    pub fn register<F, FH, Fut>(&mut self, route: &'static str, handler: F)
    where
        F: FnMut() -> Option<FH> + 'static,
        FH: FnMut(HttpHandle) -> Fut + 'static,
        Fut: Future<Output = Result<HttpResponse>> + 'static,
    {
        self.route(route, route, handler)
    }

    /// Registers `handler` under `key` for the requests whose path matches
    /// the pattern `route`, an `OPTIONS` request taking the preflight
    /// answer; the router of wasm-direct-http asks its routes in the order
    /// of their keys (`server.rs:1500-1512`).
    fn route<F, FH, Fut>(
        &mut self,
        key: &'static str,
        route: &'static str,
        mut handler: F,
    ) where
        F: FnMut() -> Option<FH> + 'static,
        FH: FnMut(HttpHandle) -> Fut + 'static,
        Fut: Future<Output = Result<HttpResponse>> + 'static,
    {
        let pattern = HttpRoutePattern::from_static(route);
        self.server.register(key, pattern, move || {
            let mut handler = handler()?;
            Some(move |handle: HttpHandle| match *handle.method() {
                HttpMethod::OPTIONS => Either::Left(Self::preflight(handle)),
                _ => Either::Right(handler(handle)),
            })
        })
    }

    // 교시: "콘솔은 리소스 취합과 컨트롤러 중계, 그리고 관련된 필수 시설과
    // UI/UX 외엔 아무 기능도 없어야 한다." and "로컬이든 원격이든 리소스에
    // 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
    /// Starts the `200` answer of `handle`, which the console page reads
    /// across origins: a request of the console origin takes the header
    /// that lets that origin read it, a request of any other origin takes
    /// zero such headers, and every answer names the origin in `vary` and
    /// `close` in `connection`, the server side of RFC 9112 clause 9.6, so
    /// its client closes the connection after the answer and the stop of
    /// the controller ends with zero connections kept.
    pub async fn ok(handle: HttpHandle) -> Result<HttpResponseBuilder> {
        Self::start(handle, OK).await
    }

    // 교시: "그 어떤 거부, 대기, 금지, 미지원, 권한부족 따위가 코드 수준에서
    // 존재할 수 없다." and "릴레이: 신원증명 및 다른 컨트롤러를 중계. REST API
    // 및 WS 중계."
    /// Answers a request that no route takes with 404 and the headers of
    /// `ok`, so the console page reads the status of a route the controller
    /// lacks.
    async fn absent(handle: HttpHandle) -> Result<HttpResponse> {
        Self::start(handle, NOT_FOUND).await?.send().await
    }

    /// Answers a route that accepts only GET.
    #[cfg(feature = "vpn")]
    pub(crate) async fn get_only(handle: HttpHandle) -> Result<HttpResponse> {
        let mut response = Self::start(handle, METHOD_NOT_ALLOWED).await?;
        response.append_header("allow", "GET");
        response.send().await
    }

    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    // and "릴레이: 신원증명 및 다른 컨트롤러를 중계. REST API 및 WS 중계."
    /// Answers `handle` with the status that wasm-direct-http names for
    /// `error` (`HttpHandle::status_of`, `server.rs:248`) and the headers
    /// of `ok`, so the console page reads the status of a failed request
    /// and every error answer names `close`, as the relay asks.
    pub async fn fault(
        handle: HttpHandle,
        error: Error,
    ) -> Result<HttpResponse> {
        let status = <HttpHandle>::status_of(&error);
        Self::start(handle, status).await?.send().await
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다." and "모든 기능이 바로
    // 수행되고"
    /// Starts the answer of `handle` with `status` and the headers of `ok`.
    pub(crate) async fn start(
        handle: HttpHandle,
        status: u16,
    ) -> Result<HttpResponseBuilder> {
        let console = handle.get_header_first(ORIGIN) == Some(CONSOLE);
        let mut response = handle.response(status).await?;
        if console {
            response.append_header(ALLOW_ORIGIN, CONSOLE);
        }
        response.append_header(CONNECTION, CLOSE);
        response.append_header(VARY, ORIGIN);
        Ok(response)
    }

    // 교시: "릴레이: 신원증명 및 다른 컨트롤러를 중계. REST API 및 WS 중계."
    /// Answers the preflight `handle` of the console origin with `204` and
    /// the headers that allow that origin, every method and request header
    /// and the private network of the local controller. The browser can
    /// reuse this permission for `PREFLIGHT_AGE` seconds. The preflight
    /// of any other origin with `403` and zero such headers; every preflight
    /// names `close` in `connection`, as `ok` does.
    async fn preflight(handle: HttpHandle) -> Result<HttpResponse> {
        let mut response = match handle.get_header_first(ORIGIN) {
            Some(CONSOLE) => {
                let mut response = handle.empty().await?;
                response.append_header(ALLOW_HEADERS, ANY);
                response.append_header(ALLOW_METHODS, ANY);
                response.append_header(ALLOW_ORIGIN, CONSOLE);
                response.append_header(ALLOW_PRIVATE_NETWORK, TRUE);
                response.append_header(MAX_AGE, PREFLIGHT_AGE);
                response
            }
            _ => handle.response(FORBIDDEN).await?,
        };
        response.append_header(CONNECTION, CLOSE);
        response.append_header(VARY, ORIGIN);
        response.send().await
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// Serves every connection until the two stops of the root owner and
    /// the end of each connection work, then closes the pipe of the owner
    /// inside the work of the owner and hands the outcome to the root owner
    /// through `root`; a failure of the listening socket reaches the root
    /// owner at once, so the root owner sends the stops.
    pub async fn run(self, root: TypedTx<Result<()>, RawFd>) -> Result<()> {
        let Self {
            address,
            log,
            queue,
            server,
        } = self;
        let outcome = Self::serve(server, address, &queue, &root, &log).await;
        let closed = queue.rx.close().await;
        let closed = closed.and(queue.tx.close().await);
        root.send(outcome.and(closed)).await
    }

    /// The address a connection of the owner itself reaches the listening
    /// socket at `address` through: the loopback address of its family in
    /// place of an unspecified one.
    fn wake(address: SocketAddr) -> SocketAddr {
        match address.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
            }
            IpAddr::V6(ip) if ip.is_unspecified() => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), address.port())
            }
            _ => address,
        }
    }

    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
    // 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
    // 작업 큐를 구성해 처리해야 한다." and "제거 과정엔 종료 과정이 당연히
    // 포함된다."
    /// Accepts each connection of `server` beside the read of the pipe
    /// `queue` and serves it in a work of its own through
    /// `HttpServer::handle_raw_many`, the work closing its socket as its last
    /// act, as `handle_spawned` of wasm-direct-http closes it after
    /// `handle_many` (`server.rs:1790-1840`), and leaving the set of the
    /// connections the owner holds ahead of that close; the first stop
    /// closes the listening socket, and the second shuts down each
    /// connection still held through `builtins::socket::shutdown`, so the
    /// eDMA read of its work ends at the end of the stream and the work
    /// ends; past the second stop each work hands its descriptor back on
    /// `queue` once it closed it, and the owner reads its pipe on until the
    /// set stands empty. The read of the pipe waits beside every accept, so
    /// each read runs to its completion. A fault of a connection end or of a
    /// shutdown, and an accept its client reset or aborted, hand one line to
    /// the log owner through `log`, and the owner serves on.
    async fn serve(
        mut server: Server,
        address: SocketAddr,
        queue: &TypedPipe2<Option<RawFd>>,
        root: &TypedTx<Result<()>, RawFd>,
        log: &TypedTx<String, RawFd>,
    ) -> Result<()> {
        // 교시: "결함은 늘 우리 코드 탓" Each work handed its descriptor
        // back through the pipe for the owner to close, so once the pipe
        // stood the owner closed no connection while it accepted and served
        // on (DataPond-ARM 644: from 2026-12-11 13:4x KST on each of 4,553
        // connections of 127.0.0.1:17832 stood in CLOSE_WAIT, 47 a minute,
        // and a request the owner could not parse took no end in 8.8 s
        // against 70 ms on DataPond-VM). The work now closes its own socket,
        // and the set of the works, on the thread of the owner alone, names
        // the connections the second stop shuts down.
        let held = Rc::new(RefCell::new(BTreeSet::<RawFd>::new()));
        let mut stopped = false;
        let ending = Rc::new(Cell::new(false));
        // The descriptors the works past the second stop are yet to hand
        // back, so the owner ends after the last of them in place of
        // closing the pipe under its sender.
        let told = Rc::new(Cell::new(0_usize));
        let mut ordered = pin!(queue.rx.next());
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // One accept stands in flight from the bind to the close of the
        // listening socket and is never dropped while it waits, as the read
        // of the pipe is not: an accept dropped each time a connection ended
        // left its eDMA accept behind (DataPond-ARM 632 under TCG: from
        // 18:43 KST on 107 connections stood established at 17832 with zero
        // accepted and new ones were refused, while the owner ran on). The
        // accept stays pinned across the orders of the pipe, which need no
        // server, as the link owner of wasm-direct-kv keeps its accept
        // (`owner.rs:201-245`), and a new one starts only after it ends.
        let ended = loop {
            let accepted = {
                let mut accepting = pin!(server.accept());
                loop {
                    match select(accepting.as_mut(), ordered.as_mut()).await {
                        Either::Left((accepted, _)) => break Some(accepted),
                        Either::Right((order, _)) => match order? {
                            // A work hands its descriptor back past the
                            // second stop alone.
                            Some(_) => ordered.set(queue.rx.next()),
                            None => {
                                stopped = true;
                                STAGE.store(3, Ordering::Relaxed);
                                ordered.set(queue.rx.next());
                                // The accept in flight ends on a connection
                                // of the owner itself ahead of the close, as
                                // the link owner of wasm-direct-kv ends its
                                // accept (`owner.rs:215-229`); the accepted
                                // connection closes unserved.
                                let wake = Self::wake(address);
                                match socket::connect_tcp(wake).await {
                                    Ok(woke) => {
                                        let accepted = accepting.as_mut().await;
                                        let closed = woke.close().await;
                                        if let Ok(Some(fd)) = accepted {
                                            fd.close().await?;
                                        }
                                        closed?;
                                    }
                                    Err(error) => {
                                        let line = format!(
                                            "failed to wake the accept: \
                                             {error}"
                                        );
                                        let _ = log.send(line).await;
                                    }
                                }
                                break None;
                            }
                        },
                    }
                }
            };
            match accepted {
                None => break None,
                Some(Ok(Some(fd))) => {
                    ACCEPTED.fetch_add(1, Ordering::Relaxed);
                    let id = fd.as_raw_fd();
                    held.borrow_mut().insert(id);
                    let handled = server.handle_raw_many(id);
                    let (queue, log) = (queue.tx.detach(), log.detach());
                    let (held, ending, told) =
                        (Rc::clone(&held), Rc::clone(&ending), Rc::clone(&told));
                    runtime::spawn_local(async move {
                        handled.await;
                        // The descriptor leaves the set ahead of its close,
                        // so the second stop never shuts down a descriptor
                        // closed here, whose number the system may hand on.
                        held.borrow_mut().remove(&id);
                        let tell = ending.get();
                        if tell {
                            told.set(told.get() + 1);
                        }
                        CLOSED.fetch_add(1, Ordering::Relaxed);
                        if let Err(error) = fd.close().await {
                            let line =
                                format!("failed to end a connection: {error}");
                            let _ = log.send(line).await;
                        }
                        if tell && let Err(error) = queue.send(Some(id)).await
                        {
                            let line =
                                format!("failed to end a connection: {error}");
                            let _ = log.send(line).await;
                        }
                    });
                }
                // A connection its client reset or aborted ahead of its
                // accept names that connection alone, so the owner accepts
                // on, as `handle_multishot` of wasm-direct-http does
                // (`server.rs:2122-2126`).
                Some(Err(error))
                    if matches!(
                        *error.kind(),
                        ErrorKind::ConnectionAborted
                            | ErrorKind::ConnectionReset
                    ) =>
                {
                    let line =
                        format!("failed to accept a connection: {error}");
                    STAGE.store(2, Ordering::Relaxed);
                    let _ = log.send(line).await;
                    STAGE.store(0, Ordering::Relaxed);
                }
                Some(accepted) => break Some(accepted.map(drop)),
            }
        };
        let closed = server.close().await;
        match ended {
            Some(accepted) => root.send(accepted.and(closed)).await?,
            None => closed?,
        }
        loop {
            match ordered.as_mut().await? {
                Some(_) => told.set(told.get().saturating_sub(1)),
                None if !stopped => stopped = true,
                None => {
                    ending.set(true);
                    // The set is read whole ahead of the shutdowns, as a
                    // work that ends during one leaves it.
                    let live: Vec<RawFd> =
                        held.borrow().iter().copied().collect();
                    for raw in live {
                        if !held.borrow().contains(&raw) {
                            continue;
                        }
                        if let Err(error) = socket::shutdown(raw).await {
                            let line = format!(
                                "failed to shut a connection down: \
                                         {error}"
                            );
                            let _ = log.send(line).await;
                        }
                    }
                }
            }
            if ending.get() && held.borrow().is_empty() && told.get() == 0 {
                break Ok(());
            }
            ordered.set(queue.rx.next());
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::{string::String, vec::Vec};
    use alloc::rc::Rc;
    use core::{
        cell::Cell,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::{self, pipe, socket},
        clap::Command,
        default::TryDefault,
        error::ErrorKind,
        fd::{AsRawFd, OwnedFd},
        future::spawn_local,
        futures::future::join,
        pipe::TypedPipe2,
        result::Result,
    };
    use wasm_direct_http::{
        HeaderMap, HttpClient, HttpHandle,
        wire::{self, HttpRequest, HttpResponse, ResponseDecoder},
    };

    use super::{
        Http,
        consts::{ALLOW_ORIGIN, CLOSE, CONNECTION, CONSOLE, ID, ORIGIN},
    };

    /// The address of the case, apart from the controller of the machine.
    const CASE: SocketAddr = SocketAddr::new(LOOPBACK, 17_339);

    /// The loopback address of the case.
    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// The origin of a page other than the console page.
    const OTHER: &str = "https://other.example";

    /// The status, the `access-control-allow-origin` header, the `connection`
    /// header and the body of each answer.
    type Answers = Vec<(u16, Option<String>, Option<String>, Vec<u8>)>;

    /// The status of an answer, its `access-control-` headers and its
    /// `connection` header, sorted.
    type Allowed = (u16, Vec<(String, String)>);

    /// Requests each of `paths` from a page of `origin` over one connection
    /// to the local controller.
    async fn fetch(paths: &[&str], origin: &str) -> Result<Answers> {
        let mut client = HttpClient::connect(CASE).await?;
        let mut answers = Vec::new();
        for path in paths {
            let mut request = client.get(path);
            request.header(ORIGIN, origin)?;
            let response = request.send().await?.response().await?;
            let status = response.status();
            let allowed = response.headers().get_str(ALLOW_ORIGIN);
            let allowed = allowed.map(String::from);
            let connection = response.headers().get_str(CONNECTION);
            let connection = connection.map(String::from);
            answers.push((status, allowed, connection, response.body().await?));
        }
        client.close().await?;
        Ok(answers)
    }

    /// Sends a request of `method` (the preflight of a `POST` of JSON for
    /// `OPTIONS`) from a page of `origin` to `path` over one connection,
    /// framed and read through the wire framing of wasm-direct-http, which
    /// asks for the close of the connection, and answers its status, its
    /// `access-control-` headers and its `connection` header.
    async fn wired(method: &str, path: &str, origin: &str) -> Result<Allowed> {
        let headers = [
            ("access-control-request-headers", "content-type"),
            ("access-control-request-method", "POST"),
            ("access-control-request-private-network", "true"),
            (ORIGIN, origin),
        ];
        let request = HttpRequest {
            method,
            host: "127.0.0.1",
            path,
            headers: &headers,
            body: &[],
        };
        let bytes = wire::encode(request)?;
        let fd = socket::connect_tcp(CASE).await?;
        socket::send_exact(bytes, fd.as_raw_fd()).await?;
        let mut decoder = ResponseDecoder::new();
        let closed = loop {
            let mut bytes = Vec::new();
            // The read on first progress of wasm-direct-http (`lib.rs:798`).
            let read = socket::recv(fd.as_raw_fd(), &mut bytes, 4_096, true);
            match read.await? {
                0 => break true,
                _ if decoder.push(&bytes)? => break false,
                _ => {}
            }
        };
        fd.close().await?;
        let HttpResponse {
            status, headers, ..
        } = decoder.finish(closed)?;
        let mut allowed = Vec::new();
        for (name, value) in headers {
            if name.starts_with("access-control-") || name == "connection" {
                allowed.push((name, value));
            }
        }
        allowed.sort_unstable();
        Ok((status, allowed))
    }

    /// Asks `path` over one connection that the client keeps after the whole
    /// answer against the `close` of the request, as `nc` keeps it, and
    /// answers its socket.
    async fn kept(path: &str) -> Result<OwnedFd> {
        let request = HttpRequest {
            method: "GET",
            host: "127.0.0.1",
            path,
            headers: &[],
            body: &[],
        };
        let bytes = wire::encode(request)?;
        let fd = socket::connect_tcp(CASE).await?;
        socket::send_exact(bytes, fd.as_raw_fd()).await?;
        let mut decoder = ResponseDecoder::new();
        loop {
            let mut bytes = Vec::new();
            socket::recv(fd.as_raw_fd(), &mut bytes, 4_096, true).await?;
            if decoder.push(&bytes)? {
                break Ok(fd);
            }
        }
    }

    /// The owner stays off without its switch, listens at the address it
    /// takes, the address of the case apart from the controller of the
    /// machine, and over four connections side by side
    /// answers a registered route with its body again and again on one
    /// connection, an unregistered one with 404 and a route that fails
    /// with `InvalidInput` with 400 through `fault` again and again on one
    /// connection, and the preflight of a route with 204; the console
    /// origin takes the headers that let it read the answer and allow every
    /// method, request header and the private network, and another origin
    /// takes zero such headers and a preflight answer of 403; every answer
    /// names `close` in `connection`, a request that asks for the close of
    /// its connection, as the relay asks, and the 404 of an unregistered
    /// route and the 400 of `fault` among them; the first stop closes the
    /// listening socket, the second shuts down the connection a client keeps
    /// against `close` while that client waits on the owner, and the owner
    /// ends and hands `Ok(())` to the root owner; the client then reads the
    /// end of the stream.
    #[test]
    fn switch_routes_and_address() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = Http::switch(Command::new(ID));
            let off = command.try_get_matches_from([ID]).unwrap();
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let bound = Http::bind(&off, log.tx.detach()).await.unwrap();
            assert!(bound.is_none());
            let mut http = Http::listen(CASE, log.tx.detach()).await.unwrap();
            http.register("^/v1/info$", || {
                Some(|handle: HttpHandle| async move {
                    Http::ok(handle).await?.body(b"info".to_vec()).await
                })
            });
            http.register("^/v1/fault$", || {
                Some(|handle: HttpHandle| async move {
                    Http::fault(handle, ErrorKind::InvalidInput.into()).await
                })
            });
            #[cfg(all(
                feature = "vpn",
                any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ))]
            crate::vpn::Vpn::register_down(&mut http, "disabled");
            let stop = http.stop();
            let queue: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            // The requests run as a task of their own, so the scheduler
            // polls them apart from the owner, which stays in the work that
            // started its accept (`HttpServer::from_bound_socket`).
            let asked = spawn_local(async move {
                let paths = [
                    "/v1/info",
                    "/v1/absent",
                    "/v1/fault",
                    "/v1/info",
                    "/v1/absent",
                    "/v1/fault",
                ];
                let fetched =
                    join(fetch(&paths, CONSOLE), fetch(&paths, OTHER));
                let info = "/v1/info";
                let preflights = join(
                    wired("OPTIONS", info, CONSOLE),
                    wired("OPTIONS", info, OTHER),
                );
                let closes = async {
                    let closed = wired("GET", info, CONSOLE).await;
                    let gone = wired("GET", "/v1/absent", CONSOLE).await;
                    (closed, gone, wired("GET", "/v1/fault", CONSOLE).await)
                };
                let asked = join(join(fetched, preflights), closes).await;
                #[cfg(all(
                    feature = "vpn",
                    any(
                        target_os = "linux",
                        target_os = "macos",
                        target_os = "windows"
                    )
                ))]
                let echo = wired("POST", "/v1/vpn/echo", CONSOLE).await;
                let kept = kept(info).await?;
                stop.send(None).await?;
                stop.send(None).await?;
                #[cfg(all(
                    feature = "vpn",
                    any(
                        target_os = "linux",
                        target_os = "macos",
                        target_os = "windows"
                    )
                ))]
                assert_eq!(echo?.0, 503);
                Result::Ok((asked, kept))
            });
            let served = http.run(queue.tx.detach());
            let (served, asked) = join(served, asked).await;
            served.unwrap();
            assert!(queue.rx.next().await.unwrap().is_ok());
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
            let (asked, kept) = asked.unwrap();
            let (((console, other), (allowed, denied)), (closed, gone, fault)) =
                asked;
            let mut bytes = Vec::<u8>::new();
            let read = socket::recv(kept.as_raw_fd(), &mut bytes, 4_096, true);
            assert_eq!(read.await.unwrap(), 0);
            kept.close().await.unwrap();
            let allow = Some(String::from(CONSOLE));
            let ends = Some(String::from(CLOSE));
            let read = (200, allow.clone(), ends.clone(), b"info".to_vec());
            let absent = (404, allow.clone(), ends.clone(), Vec::new());
            let failed = (400, allow, ends.clone(), Vec::new());
            let answers = [
                read.clone(),
                absent.clone(),
                failed.clone(),
                read,
                absent,
                failed,
            ];
            assert_eq!(console.unwrap(), answers);
            let unread = (200, None, ends.clone(), b"info".to_vec());
            let absent = (404, None, ends.clone(), Vec::new());
            let failed = (400, None, ends, Vec::new());
            let answers = [
                unread.clone(),
                absent.clone(),
                failed.clone(),
                unread,
                absent,
                failed,
            ];
            assert_eq!(other.unwrap(), answers);
            let all = [
                ("access-control-allow-headers", "*"),
                ("access-control-allow-methods", "*"),
                ("access-control-allow-origin", CONSOLE),
                ("access-control-allow-private-network", "true"),
                ("access-control-max-age", "60"),
                ("connection", "close"),
            ];
            let all = all.map(|(name, value)| (name.into(), value.into()));
            assert_eq!(allowed.unwrap(), (204, all.to_vec()));
            let close = (String::from("connection"), String::from("close"));
            assert_eq!(denied.unwrap(), (403, [close.clone()].to_vec()));
            let origin = all[2].clone();
            let headers = [origin, close].to_vec();
            assert_eq!(closed.unwrap(), (200, headers.clone()));
            assert_eq!(gone.unwrap(), (404, headers.clone()));
            assert_eq!(fault.unwrap(), (400, headers));
        })
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Two clients at a time open, ask and close `ROUNDS` times, so the end
    /// of one connection reaches the owner while its accept waits for the
    /// next (DataPond-ARM 632: 107 connections established at 17832 and
    /// none accepted); every connection takes its answer, and the two stops
    /// end the accept still waiting at the close.
    #[test]
    fn connections_that_end_while_the_accept_waits_are_each_served() {
        /// A second address of the cases, so they run side by side.
        const SPARE: SocketAddr = SocketAddr::new(LOOPBACK, 17_340);
        /// The rounds of two connections each.
        const ROUNDS: usize = 64;

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let (before, _, _) = Http::progress();
            let log: TypedPipe2<String> = pipe::pipe2(64).await.unwrap();
            let mut http = Http::listen(SPARE, log.tx.detach()).await.unwrap();
            http.register("^/v1/info$", || {
                Some(|handle: HttpHandle| async move {
                    Http::ok(handle).await?.body(b"info".to_vec()).await
                })
            });
            let stop = http.stop();
            let queue: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let asked = spawn_local(async move {
                let one = async || -> Result<(u16, Vec<u8>)> {
                    let mut client = HttpClient::connect(SPARE).await?;
                    let request = client.get("/v1/info");
                    let response = request.send().await?.response().await?;
                    let status = response.status();
                    let body = response.body().await?;
                    client.close().await?;
                    Ok((status, body))
                };
                let mut answers = Vec::new();
                for _ in 0..ROUNDS {
                    let (first, second) = join(one(), one()).await;
                    answers.extend([first?, second?]);
                }
                stop.send(None).await?;
                stop.send(None).await?;
                Result::Ok(answers)
            });
            let served = http.run(queue.tx.detach());
            let (served, asked) = join(served, asked).await;
            served.unwrap();
            assert!(queue.rx.next().await.unwrap().is_ok());
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
            let answers = asked.unwrap();
            assert_eq!(answers.len(), ROUNDS * 2);
            let info = (200, b"info".to_vec());
            assert!(answers.iter().all(|answer| *answer == info));
            // Each accepted connection counts for the line of the watch.
            let (after, _, _) = Http::progress();
            assert!(after - before >= (ROUNDS * 2) as u64);
        })
    }

    // 교시: "결함은 늘 우리 코드 탓"
    /// A client that sends the head of the relay and ends its connection
    /// ahead of the answer, by a shutdown and a close as the relay ends a
    /// stream its page left (DataPond-ARM 644: 2,113 connections of
    /// 127.0.0.1:17832 stood in CLOSE_WAIT under the controller), or by a
    /// close alone, leaves no connection held by the owner.
    #[test]
    fn connections_their_client_ends_ahead_of_the_answer_are_closed() {
        /// A third address of the cases, so they run side by side.
        const LEFT: SocketAddr = SocketAddr::new(LOOPBACK, 17_341);
        /// The connections of each kind.
        const ROUNDS: usize = 32;

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let log: TypedPipe2<String> = pipe::pipe2(64).await.unwrap();
            let mut http = Http::listen(LEFT, log.tx.detach()).await.unwrap();
            http.register("^/v1/info$", || {
                Some(|handle: HttpHandle| async move {
                    Http::ok(handle).await?.body(b"info".to_vec()).await
                })
            });
            let stop = http.stop();
            let queue: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let rounds = Rc::new(Cell::new(0_usize));
            let counted = Rc::clone(&rounds);
            let asked = spawn_local(async move {
                let request = HttpRequest {
                    method: "GET",
                    host: "127.0.0.1",
                    path: "/v1/info",
                    headers: &[],
                    body: &[],
                };
                let bytes = wire::encode(request)?;
                for round in 0..ROUNDS * 2 {
                    let fd = socket::connect_tcp(LEFT).await?;
                    socket::send_exact(bytes.clone(), fd.as_raw_fd()).await?;
                    if round % 2 == 0 {
                        socket::shutdown(fd.as_raw_fd()).await?;
                    }
                    fd.close().await?;
                    counted.set(round + 1);
                }
                let mut held = u64::MAX;
                for _ in 0..60 {
                    builtins::time::sleep(Duration::from_millis(50)).await?;
                    held = Http::progress().1;
                    if held == 0 {
                        break;
                    }
                }
                // The second stop shuts down each connection still held, so
                // the owner ends whatever the count it names.
                stop.send(None).await?;
                stop.send(None).await?;
                Result::Ok(held)
            });
            let served = http.run(queue.tx.detach());
            let (served, asked) = join(served, asked).await;
            served.unwrap();
            assert_eq!(rounds.get(), ROUNDS * 2);
            assert_eq!(asked.unwrap(), 0, "connections the owner still holds");
            assert!(queue.rx.next().await.unwrap().is_ok());
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }
}
