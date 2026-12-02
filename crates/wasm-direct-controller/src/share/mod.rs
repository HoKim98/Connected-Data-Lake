//! The anonymous links of the controller.

mod consts;

use alloc::{string::String, vec::Vec};
use core::net::{SocketAddr, SocketAddrV4};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins::pipe,
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::ErrorKind,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
};
use wasm_direct_dns::resolver::Resolver;
use wasm_direct_http::{HttpHandle, HttpResponse, wire::HttpRequest};
use wasm_direct_tls::{response::Response, trust::Trust};

use crate::http::Http;

use self::consts::{
    ANSWER, CONSOLE, CONTENT_TYPE, ENV, GO, ID, INVITE, JSON, KEY, KIND, LINKS,
    PORT, POST, QUEUE, ROUTE,
};

// 교시: "이 익명링크는 파일시스템 공유 초대링크, 원격 데스크톱 초대링크, 권한
// 요청, 계정 연동 등 다양한 목적으로 사용될 수 있다." and "TTL 은 발급자가
// 옵션값으로 매번 지정하는 소프트리밋과 배포 시의 환경변수로 강제하는
// 하드리밋으로 구분한다."
/// The body of a share: the provider, the console page the link reaches
/// with `{key}` in place of its key, and its time to live in seconds the
/// sharer chose; the destination stands as `INVITE` when it names no page of
/// the console with `{key}`, and the time to live as the maximum of the
/// service when it names none.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Asked {
    destination: Option<String>,
    #[serde(flatten)]
    provider: Payload,
    ttl_seconds: Option<u64>,
}

/// The anonymous link of a provider in the form the link service takes
/// (`Create` of `crates/wasm-direct-kv`, `src/links/model.rs`): its time to
/// live in seconds, `None` for the maximum of the service.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Link<'a> {
    destination: &'a str,
    kind: &'a str,
    payload: &'a Payload,
    ttl_seconds: Option<u64>,
}

/// The OpenID Connect provider of an anonymous link in the form the
/// invitation read of the console takes: its audience, its client, its
/// issuer, the controller that owns it and its id, the pair of the last two
/// as the account of the console holds it.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Payload {
    audience: Option<String>,
    client_id: String,
    issuer: String,
    owner_controller: String,
    provider_id: String,
}

/// A request to the share owner: the share it asks for, beside the sending
/// end of the pipe that takes the answer of the link service.
struct Request {
    answer: TypedTx<Result<Vec<u8>>, RawFd>,
    asked: Asked,
}

// 교시: "(3) Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
// 얻는다. (4) Ops 는 이 익명링크를 사용자들에게 뿌린다." and "익명링크:
// https://go.mobilex.kr/<짧은 TTL key> 형식으로 익명링크 공유 기능을 구현한다."
// and "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core task
// spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를 전용으로
// 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
// and "Clap CLI 명령인자(환경변수도 지원) 로 명시적으로 특정 서브시스템만
// 활성화하는 방식으로 각 에이전트가 절대 충돌할 일이 없도록 구현할 수 있다."
/// The share owner of the controller: it waits on the eDMA recv of its pipe
/// for the requests the local HTTP owner hands it from
/// `/v1/account/providers/share`, where `POST` with one OpenID Connect
/// provider in JSON makes its anonymous link at `go.mobilex.kr` (the console
/// page with the key of the link as its invitation) and answers the JSON of
/// the link service: the `url`, the `key` and the `expiresAt` of the link.
/// It asks the name servers the machine names at each link through
/// `Resolver` and anchors the TLS connection in the certificate authorities
/// of the machine through `Trust`. The switch `--share` turns it on; with
/// zero requests it waits on its pipe, so the scheduler gives it zero CPU,
/// and its stop on the same pipe ends it.
pub struct Share {
    queue: TypedPipe2<Option<Request>>,
}

impl Share {
    /// Adds the switch `--share` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_SHARE`, to the Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        command.arg(switch)
    }

    /// Opens the pipe of the share owner through one eDMA work when the
    /// switch stands in `switches`, else answers `None`.
    pub async fn open(switches: &ArgMatches) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Some(Self { queue }))
    }

    /// Registers the share button at `/v1/account/providers/share` of the
    /// local HTTP owner, each request handed to this owner through a
    /// detached sending end of its pipe.
    pub fn register(&self, http: &mut Http) {
        let queue = self.queue.tx.detach();
        http.register(ROUTE, move || {
            Some(move |handle| Self::send(handle, queue))
        })
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// The stop of the owner for the root owner: it hands the owner `None`
    /// through a detached sending end of its pipe, which ends `run`.
    pub fn stop(&self) -> impl Future<Output = Result<()>> + use<> {
        let queue = self.queue.tx.detach();
        async move { queue.send(None).await }
    }

    /// Answers each request of its pipe until its stop, then closes the pipe
    /// inside the work of the owner; a fault hands its outcome to the root
    /// owner through `root`, and the owner then waits for its stop, so the
    /// stop lands on an open pipe.
    pub async fn run(self, root: TypedTx<Result<()>, RawFd>) -> Result<()> {
        let outcome = self.serve().await;
        if outcome.is_err() {
            root.send(outcome).await?;
            while let Ok(Some(_)) = self.queue.rx.next().await {}
        }
        let closed = self.queue.rx.close().await;
        closed.and(self.queue.tx.close().await)
    }

    /// Reads the certificate authorities of the
    /// machine once, then waits on the eDMA recv of its pipe for each
    /// request and answers it through the pipe of the request, until its
    /// stop.
    async fn serve(&self) -> Result<()> {
        let trust = Trust::open().await?;
        while let Some(request) = self.queue.rx.next().await? {
            let Request { answer, asked } = request;
            let Asked {
                destination,
                provider,
                ttl_seconds,
            } = asked;
            let destination = destination.filter(|destination| {
                destination.starts_with(CONSOLE) && destination.contains(KEY)
            });
            let destination = destination.as_deref().unwrap_or(INVITE);
            let link = Self::link(&trust, &provider, destination, ttl_seconds);
            answer.send(link.await).await?;
        }
        Ok(())
    }

    /// Makes the anonymous link of `provider` at `go.mobilex.kr` toward
    /// `destination` with the time to live `life` in seconds (`None` for the
    /// maximum of the service) over one TLS connection and answers the body
    /// of the answer of the link service.
    async fn link(
        trust: &Trust,
        provider: &Payload,
        destination: &str,
        life: Option<u64>,
    ) -> Result<Vec<u8>> {
        let addresses = Resolver::open().await?.resolve(GO).await?;
        let address = addresses.first().ok_or(ErrorKind::NotFound)?;
        let address = SocketAddr::V4(SocketAddrV4::new(*address, PORT));
        let link = Link {
            destination,
            kind: KIND,
            payload: provider,
            ttl_seconds: life,
        };
        let body = link.to_json_bytes().await?;
        let request = HttpRequest {
            method: POST,
            host: GO,
            path: LINKS,
            headers: &[(CONTENT_TYPE, JSON)],
            body: &body,
        };
        let response = Response::fetch(address, trust, request).await?;
        Ok(response.body.to_vec())
    }

    /// Answers the request `handle` with the answer of the link service in
    /// JSON, or with the status of the error of its request.
    async fn send(
        mut handle: HttpHandle,
        queue: TypedTx<Option<Request>, RawFd>,
    ) -> Result<HttpResponse> {
        let body = match Self::request(&mut handle, queue).await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    /// Hands the share owner the provider of the body of `handle` through
    /// `queue` and waits on the eDMA recv of a pipe of its own for the
    /// answer of the link service.
    async fn request(
        handle: &mut HttpHandle,
        queue: TypedTx<Option<Request>, RawFd>,
    ) -> Result<Vec<u8>> {
        let asked = handle.body().await?.parse_json_bytes().await?;
        let pipe = pipe::pipe2(ANSWER).await?;
        let answer = pipe.tx.detach();
        let outcome = async {
            queue.send(Some(Request { answer, asked })).await?;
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
    use core::net::{SocketAddr, SocketAddrV4};

    use serde::Deserialize;
    use wasm_direct_core::{
        RuntimeBuilder, default::TryDefault, print::println,
        serde::BytesDeserialize,
    };
    use wasm_direct_dns::resolver::Resolver;
    use wasm_direct_http::wire::HttpRequest;
    use wasm_direct_tls::{response::Response, trust::Trust};

    use super::{
        Payload, Share,
        consts::{GO, INVITE, PORT},
    };

    /// The time to live of the link of the case: the shortest the link
    /// service takes that still answers the read of the case, since the
    /// service counts whole seconds and a life of one second ends with the
    /// second it starts in; the record of the case leaves the service by
    /// itself two seconds after it is made.
    const LIFE: u64 = 2;

    /// The answer of the link service to a link it makes.
    #[derive(Deserialize)]
    struct Made {
        key: String,
        url: String,
    }

    /// The anonymous link of a provider: the link service answers its key
    /// and its URL under `go.mobilex.kr`, and the link answers 307 toward
    /// the console page with that key as its invitation. The case prints the
    /// key and the life of each link it makes on the standard output through
    /// one eDMA write, so every live record of the case stands named.
    #[test]
    fn link_of_a_provider() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let resolver = Resolver::open().await.unwrap();
            let trust = Trust::open().await.unwrap();
            let provider = Payload {
                audience: None,
                client_id: String::from("data-pond"),
                issuer: String::from("https://auth.mobilex.kr/realms/test"),
                owner_controller: String::from(
                    "8dbb10cc-2526-4f3a-b042-89c90c89db36",
                ),
                provider_id: String::from(
                    "deeda4e6-d92f-8d9e-838f-49bb950dd3b2",
                ),
            };
            let made = Share::link(&trust, &provider, INVITE, Some(LIFE));
            let made = made.await;
            let made: Made = made.unwrap().parse_json_bytes().await.unwrap();
            println!("LINK key={} life={LIFE} s", made.key);
            assert_eq!(made.url, format!("https://{GO}/{}", made.key));
            let addresses = resolver.resolve(GO).await.unwrap();
            let address = SocketAddrV4::new(addresses[0], PORT);
            let path = format!("/{}", made.key);
            let request = HttpRequest {
                method: "GET",
                host: GO,
                path: &path,
                headers: &[],
                body: &[],
            };
            let address = SocketAddr::V4(address);
            let answer = Response::fetch(address, &trust, request).await;
            let answer = answer.unwrap();
            assert_eq!(answer.status, 307);
            let mut headers = answer.headers.iter();
            let location = headers.find(|(name, _)| name == "location");
            let location = location.map(|(_, value)| value.as_str());
            let invite = INVITE.replace("{key}", &made.key);
            assert_eq!(location, Some(invite.as_str()));
        })
    }
}
