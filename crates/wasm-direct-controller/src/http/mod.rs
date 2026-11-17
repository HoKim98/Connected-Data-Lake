//! The local HTTP owner of the controller.

mod consts;

use core::pin::pin;

use wasm_direct_core::{
    builtins::pipe,
    clap::{Arg, ArgAction, ArgMatches, Command},
    fd::RawFd,
    futures::future::{Either, select},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_http::{
    HttpHandle, HttpMethod, HttpResponse, HttpResponseBuilder,
    HttpRoutePattern, HttpServer, StaticHttpRouter,
};

use self::consts::{
    ABSENT, ADDRESS, ALLOW_HEADERS, ALLOW_METHODS, ALLOW_ORIGIN,
    ALLOW_PRIVATE_NETWORK, ANY, BACKLOG, CLOSE, CONNECTION, CONSOLE, ENV,
    EVERY, FORBIDDEN, ID, NOT_FOUND, OK, ORIGIN, STOPS, TRUE, VARY,
};

/// The server of the owner and its routes, keyed by their patterns.
type Server = HttpServer<StaticHttpRouter<&'static str>>;

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다. 다시 말해, 모든 백엔드 기능 또한
// 로컬 컨트롤러가 맡으며, 콘솔은 stateless frontend 일 뿐이다." and "Clap CLI
// 명령인자(환경변수도 지원) 로 명시적으로 특정 서브시스템만 활성화하는 방식으로
// 각 에이전트가 절대 충돌할 일이 없도록 구현할 수 있다."
/// The local HTTP owner of the controller: the server of wasm-direct-http at
/// the `controllerUrl` of the console, `http://127.0.0.1:17832`, that waits
/// on the eDMA accept of its listening socket and serves each connection in a
/// task of its own through the routes the subsystem owners register. The
/// switch `--http` turns it on; the stop of the root owner on the pipe of
/// the owner, or the failure of the listening socket, ends it: the owner
/// closes the listening socket and its pipe through their own eDMA works
/// and hands that outcome to the root owner.
pub struct Http {
    queue: TypedPipe2<Result<()>>,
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
    /// path that no other route takes answers 404 through `absent`.
    pub async fn bind(switches: &ArgMatches) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let router = StaticHttpRouter::default();
        let server =
            HttpServer::bind_with_router(ADDRESS, BACKLOG, router).await?;
        let queue = pipe::pipe2(STOPS).await?;
        let mut http = Self { queue, server };
        http.route(ABSENT, EVERY, || Some(Self::absent));
        Ok(Some(http))
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// A sending end of the pipe of the owner for the root owner: the
    /// outcome it sends ends `run`. The owner holds the owning end until
    /// `run` closes it, so this end closes nothing when it drops.
    #[inline]
    pub fn stop(&self) -> TypedTx<Result<()>, RawFd> {
        self.queue.tx.detach()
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

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다." and "모든 기능이 바로
    // 수행되고"
    /// Starts the answer of `handle` with `status` and the headers of `ok`.
    async fn start(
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
    /// and the private network of the local controller, and the preflight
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
                response
            }
            _ => handle.response(FORBIDDEN).await?,
        };
        response.append_header(CONNECTION, CLOSE);
        response.append_header(VARY, ORIGIN);
        response.send().await
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// Serves every connection until the stop of the root owner or the
    /// failure of the listening socket, closes the listening socket and the
    /// pipe of the owner inside the work of the owner, then hands the
    /// outcome to the root owner through `root`.
    pub async fn run(self, root: TypedTx<Result<()>, RawFd>) -> Result<()> {
        let Self { queue, mut server } = self;
        let outcome = Self::serve(&mut server, &queue).await;
        let closed = server.close().await;
        let closed = closed.and(queue.rx.close().await);
        let closed = closed.and(queue.tx.close().await);
        root.send(outcome.and(closed)).await
    }

    /// Serves every connection of `server` until the stop on the pipe
    /// `queue` arrives or the listening socket fails, and answers that
    /// outcome; the read of the pipe runs to its completion either way,
    /// since its slot lives in its future.
    async fn serve(
        server: &mut Server,
        queue: &TypedPipe2<Result<()>>,
    ) -> Result<()> {
        let served = pin!(server.try_loop_forever());
        let stopped = pin!(queue.rx.next());
        match select(served, stopped).await {
            Either::Left((outcome, stopped)) => {
                queue.tx.send(Ok(())).await?;
                stopped.await??;
                outcome
            }
            Either::Right((stopped, _)) => stopped?,
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::{string::String, vec::Vec};

    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::{pipe, socket},
        clap::Command,
        default::TryDefault,
        fd::AsRawFd,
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
        consts::{
            ADDRESS, ALLOW_ORIGIN, CLOSE, CONNECTION, CONSOLE, ID, ORIGIN,
        },
    };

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
        let mut client = HttpClient::connect(ADDRESS).await?;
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
        let fd = socket::connect_tcp(ADDRESS).await?;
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

    /// The owner stays off without its switch, binds the address of the
    /// local controller with it, and over four connections side by side
    /// answers a registered route with its body again and again on one
    /// connection, an unregistered one with 404 again and again on one
    /// connection, and the preflight of a route with 204; the console
    /// origin takes the headers that let it read the answer and allow every
    /// method, request header and the private network, and another origin
    /// takes zero such headers and a preflight answer of 403; every answer
    /// names `close` in `connection`, a request that asks for the close of
    /// its connection, as the relay asks, and the 404 of an unregistered
    /// route among them; the stop ends the owner, which hands `Ok(())` to
    /// the root owner.
    #[test]
    fn switch_routes_and_address() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = || Http::switch(Command::new(ID));
            let off = command().try_get_matches_from([ID]).unwrap();
            assert!(Http::bind(&off).await.unwrap().is_none());
            let on = command().try_get_matches_from([ID, "--http"]).unwrap();
            let mut http = Http::bind(&on).await.unwrap().unwrap();
            http.register("^/v1/info$", || {
                Some(|handle: HttpHandle| async move {
                    Http::ok(handle).await?.body(b"info".to_vec()).await
                })
            });
            let stop = http.stop();
            let queue: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            // The requests run as a task of their own, so the scheduler
            // polls them apart from the owner, which stays in the work that
            // started its accept (`HttpServer::from_bound_socket`).
            let asked = spawn_local(async move {
                let paths =
                    ["/v1/info", "/v1/absent", "/v1/info", "/v1/absent"];
                let fetched =
                    join(fetch(&paths, CONSOLE), fetch(&paths, OTHER));
                let info = "/v1/info";
                let preflights = join(
                    wired("OPTIONS", info, CONSOLE),
                    wired("OPTIONS", info, OTHER),
                );
                let closes = async {
                    let closed = wired("GET", info, CONSOLE).await;
                    (closed, wired("GET", "/v1/absent", CONSOLE).await)
                };
                let asked = join(join(fetched, preflights), closes).await;
                stop.send(Ok(())).await.map(|()| asked)
            });
            let served = http.run(queue.tx.detach());
            let (served, asked) = join(served, asked).await;
            served.unwrap();
            assert!(queue.rx.next().await.unwrap().is_ok());
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
            let (((console, other), (allowed, denied)), (closed, gone)) =
                asked.unwrap();
            let allow = Some(String::from(CONSOLE));
            let ends = Some(String::from(CLOSE));
            let read = (200, allow.clone(), ends.clone(), b"info".to_vec());
            let absent = (404, allow, ends.clone(), Vec::new());
            let answers = [read.clone(), absent.clone(), read, absent];
            assert_eq!(console.unwrap(), answers);
            let unread = (200, None, ends.clone(), b"info".to_vec());
            let absent = (404, None, ends, Vec::new());
            let answers = [unread.clone(), absent.clone(), unread, absent];
            assert_eq!(other.unwrap(), answers);
            let all = [
                ("access-control-allow-headers", "*"),
                ("access-control-allow-methods", "*"),
                ("access-control-allow-origin", CONSOLE),
                ("access-control-allow-private-network", "true"),
                ("connection", "close"),
            ];
            let all = all.map(|(name, value)| (name.into(), value.into()));
            assert_eq!(allowed.unwrap(), (204, all.to_vec()));
            let close = (String::from("connection"), String::from("close"));
            assert_eq!(denied.unwrap(), (403, [close.clone()].to_vec()));
            let origin = all[2].clone();
            let headers = [origin, close].to_vec();
            assert_eq!(closed.unwrap(), (200, headers.clone()));
            assert_eq!(gone.unwrap(), (404, headers));
        })
    }
}
