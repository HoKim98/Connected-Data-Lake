//! The account of the controller.

mod consts;

use serde::{Serialize, de::DeserializeOwned};
use wasm_direct_console::{provider::Provider, user::User};
use wasm_direct_core::{
    builtins::pipe,
    clap::{Arg, ArgAction, ArgMatches, Command},
    fd::RawFd,
    path::PathBuf,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
};
use wasm_direct_http::{HttpHandle, HttpMethod, HttpResponse};

use crate::{http::Http, settings::Settings};

use self::consts::{
    ANSWER, CONTENT_TYPE, ENV, ID, JSON, PROVIDERS, QUEUE, ROUTE,
};

/// A change a request makes to the settings file.
enum Change {
    /// The account of a sign-in.
    Account(User),
    /// A third-party account management system, which takes the place of
    /// the one of the same issuer.
    Provider(Provider),
}

/// A request to the account owner: its change, or `None` to read, beside the
/// sending end of the pipe that takes the settings as the owner leaves them.
struct Request {
    answer: TypedTx<Result<Settings>, RawFd>,
    change: Option<Change>,
}

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이
// 정보는 로컬 컨트롤러에 있다." and "Dev 가 사용자설정 탭에 들어가면 계정 연동
// 정보를 확인할 수 있다." and "동기화나 lock 이 필요한 모든 작업은 lock 이
// 아니라 wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
// 작업 큐를 구성해 처리해야 한다." and "Clap CLI 명령인자(환경변수도 지원) 로
// 명시적으로 특정 서브시스템만 활성화하는 방식으로 각 에이전트가 절대 충돌할
// 일이 없도록 구현할 수 있다." and "(1) 로컬 컨트롤러를 보유한 Ops 는 콘솔에서
// 사용자설정 탭에서 써드파티 계정 관리 시스템을 등록한다."
/// The account owner of the controller, the one owner of the settings file
/// while the controller runs: it waits on the eDMA recv of its pipe for the
/// requests the local HTTP owner hands it from `/v1/account`, where `GET`
/// answers the account the controller stands registered to and `POST` with
/// the account of a sign-in in JSON registers it in the settings file, and
/// from `/v1/account/providers`, where `GET` answers the third-party account
/// management systems the operator registered and `POST` with one OpenID
/// Connect provider in JSON registers it in the place of the one of the same
/// issuer; it reads the file at each request, so an edit of the user reaches
/// the next start, and each answer leaves through a pipe of its request; the
/// account of a sign-in under another issuer or subject also leaves on the
/// pipe of the owner that follows it, when one does. The switch `--account`
/// turns it on; with zero requests it waits on its pipe, so the scheduler
/// gives it zero CPU, and its stop on the same pipe ends it.
pub struct Account {
    follower: Option<TypedTx<User, RawFd>>,
    path: PathBuf,
    queue: TypedPipe2<Option<Request>>,
}

impl Account {
    /// Adds the switch `--account` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_ACCOUNT`, to the Clap
    /// command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        command.arg(switch)
    }

    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다." and
    // "이후, 해당 컨트롤러는 콘솔의 릴레이 서버에 등록된다."
    /// Opens the pipe of the account owner of the settings file `path`
    /// through one eDMA work when the switch stands in `switches`, else
    /// answers `None`; each later account of a sign-in under another issuer
    /// or subject, once the settings file holds it, leaves on `follower`,
    /// the sending end of the pipe of the owner that follows the account,
    /// when given.
    pub async fn open(
        path: PathBuf,
        switches: &ArgMatches,
        follower: Option<TypedTx<User, RawFd>>,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Some(Self {
            follower,
            path,
            queue,
        }))
    }

    /// Registers the account at `/v1/account` and the third-party account
    /// management systems at `/v1/account/providers` of the local HTTP
    /// owner, each request handed to this owner through a detached sending
    /// end of its pipe.
    pub fn register(&self, http: &mut Http) {
        let queue = self.queue.tx.detach();
        http.register(ROUTE, move || {
            Some(move |handle| {
                let pick = |settings: Settings| settings.account;
                Self::send(handle, queue, Change::Account, pick)
            })
        });
        http.register(PROVIDERS, move || {
            Some(move |handle| {
                let pick = |settings: Settings| settings.providers;
                Self::send(handle, queue, Change::Provider, pick)
            })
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

    /// Waits on the eDMA recv of its pipe for each request and answers it
    /// through the pipe of the request, until its stop.
    async fn serve(&self) -> Result<()> {
        while let Some(request) = self.queue.rx.next().await? {
            let Request { answer, change } = request;
            answer.send(self.settle(change).await).await?;
        }
        Ok(())
    }

    /// Reads the settings file and answers its settings, after it writes
    /// `change` into the file when given and hands an account under another
    /// issuer or subject to the follower; a fault answers its error, and
    /// settings beyond the 4 KiB of the file leave the file as it stands.
    async fn settle(&self, change: Option<Change>) -> Result<Settings> {
        let mut settings = Settings::load(&self.path).await?;
        let Some(change) = change else {
            return Ok(settings);
        };
        let follows = match change {
            Change::Account(account) => {
                let follows = settings.account.as_ref().is_none_or(|stood| {
                    stood.issuer != account.issuer || stood.sub != account.sub
                });
                let follows = follows.then(|| account.clone());
                settings.account = Some(account);
                follows
            }
            Change::Provider(provider) => {
                let providers = &mut settings.providers;
                providers.retain(|stood| stood.issuer != provider.issuer);
                providers.push(provider);
                None
            }
        };
        settings.save(&self.path).await?;
        if let (Some(follower), Some(account)) = (&self.follower, follows) {
            follower.send(account).await?;
        }
        Ok(settings)
    }

    /// Answers the request `handle` with the part `pick` of the settings in
    /// JSON, or with the status of the error of its request.
    async fn send<T, V>(
        mut handle: HttpHandle,
        queue: TypedTx<Option<Request>, RawFd>,
        change: fn(T) -> Change,
        pick: fn(Settings) -> V,
    ) -> Result<HttpResponse>
    where
        T: DeserializeOwned,
        V: Serialize,
    {
        let body = match Self::request(&mut handle, queue, change).await {
            Ok(settings) => pick(settings).to_json_bytes().await,
            Err(error) => Err(error),
        };
        let body = match body {
            Ok(body) => body,
            Err(error) => return Ok(handle.handle_error(error).await),
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    /// Hands the account owner the request of `handle` through `queue`, the
    /// `change` of its body for a `POST`, and waits on the eDMA recv of a
    /// pipe of its own for the settings the owner leaves.
    async fn request<T>(
        handle: &mut HttpHandle,
        queue: TypedTx<Option<Request>, RawFd>,
        change: fn(T) -> Change,
    ) -> Result<Settings>
    where
        T: DeserializeOwned,
    {
        let change = match handle.method() {
            HttpMethod::POST => {
                Some(change(handle.body().await?.parse_json_bytes().await?))
            }
            _ => None,
        };
        let pipe = pipe::pipe2(ANSWER).await?;
        let answer = pipe.tx.detach();
        let outcome = async {
            queue.send(Some(Request { answer, change })).await?;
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
    use alloc::{format, vec::Vec};
    use core::net::SocketAddr;

    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::{self, pipe},
        clap::Command,
        default::TryDefault,
        fd::AsRawFd,
        fs,
        futures::future::join,
        path::PathBuf,
        result::Result,
    };
    use wasm_direct_http::{
        HttpClient, HttpRoutePattern, HttpServer, StaticHttpRouter,
    };

    use crate::settings::Settings;

    use super::{
        Account, Change,
        consts::{ID, PROVIDERS, ROUTE},
    };

    /// The status and the body of each answer.
    type Answers = Vec<(u16, Vec<u8>)>;

    /// Asks each path of `requests` once, one connection each, at `address`:
    /// a `POST` of its body, or a `GET` for `None`.
    async fn fetch(
        address: SocketAddr,
        requests: &[(&str, Option<&[u8]>)],
    ) -> Result<Answers> {
        let mut answers = Vec::new();
        for (path, body) in requests {
            let mut client = HttpClient::connect(address).await?;
            let request = match body {
                Some(body) => client.post(path).body(body.to_vec()).await?,
                None => client.get(path).send().await?,
            };
            let response = request.response().await?;
            answers.push((response.status(), response.body().await?));
            client.close().await?;
        }
        Ok(answers)
    }

    /// The switch stands only when given; the account owner answers `null`
    /// before the first sign-in, registers the account of a `POST` in the
    /// settings file beside the settings the user edited after the start and
    /// answers it, answers it to each later `GET`, answers a body out of form
    /// with 400 and an account beyond the 4 KiB of the settings file with 413
    /// while the account that stood stays in place; it answers `[]` before
    /// the first provider, registers a provider and answers the list, lets a
    /// provider of the same issuer take its place and answers a provider
    /// without its issuer with 400; the account of the first sign-in leaves
    /// on the pipe of the follower, and the same account signed in again
    /// stays; the case serves each connection to the end in place and ends
    /// the owner through its stop, so it ends with every work done.
    #[test]
    fn account_of_sign_ins() {
        let command = || Account::switch(Command::new(ID));
        let off = command().try_get_matches_from([ID]).unwrap();
        let on = command().try_get_matches_from([ID, "--account"]).unwrap();

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 47_325));
        // The working directory of the case: the crate under cargo, the home
        // directory of the user in a virtual machine.
        let path = PathBuf::try_from(".account-case.json").unwrap();
        runtime.block_on(async {
            let none = Account::open(path.clone(), &off, None).await;
            assert!(none.unwrap().is_none());
            let follower = pipe::pipe2(2).await.unwrap();
            let follows = Some(follower.tx.detach());
            let account = Account::open(path.clone(), &on, follows).await;
            let account = account.unwrap().unwrap();
            let queue = account.queue.tx.detach();
            // The edit of the user after the start.
            let mut edited = Settings::load(&path).await.unwrap();
            edited.log_files = 3;
            edited.save(&path).await.unwrap();
            // An account beyond the 4 KiB of the settings file.
            let name = "b".repeat(4_096);
            let large = format!(r#"{{"iss":"b","name":"{name}","sub":"b"}}"#);
            let claims = concat!(
                r#"{"iss":"https://keycloak.example.com/realms/test","#,
                r#""name":"Ho Kim","sub":"a"}"#,
            );
            let first = concat!(
                r#"{"client":"console","#,
                r#""issuer":"https://keycloak.example.com/realms/test"}"#,
            );
            let second = concat!(
                r#"{"client":"dashboard","#,
                r#""issuer":"https://keycloak.example.com/realms/test"}"#,
            );
            let (a, p) = ("/v1/account", "/v1/account/providers");
            let requests: [(&str, Option<&[u8]>); 11] = [
                (a, None),
                (a, Some(claims.as_bytes())),
                (a, None),
                (a, Some(br#"{"name":"Ho Kim","sub":"a"}"#)),
                (a, Some(large.as_bytes())),
                (p, None),
                (p, Some(first.as_bytes())),
                (p, Some(second.as_bytes())),
                (p, Some(br#"{"client":"a"}"#)),
                (a, None),
                (a, Some(claims.as_bytes())),
            ];
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            server.register(ROUTE, route, move || {
                Some(move |handle| {
                    let pick = |settings: Settings| settings.account;
                    Account::send(handle, queue, Change::Account, pick)
                })
            });
            let route = HttpRoutePattern::from_static(PROVIDERS);
            server.register(PROVIDERS, route, move || {
                Some(move |handle| {
                    let pick = |settings: Settings| settings.providers;
                    Account::send(handle, queue, Change::Provider, pick)
                })
            });
            let server = async move {
                for _ in requests {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let root = pipe::pipe2::<Result<()>>(1).await.unwrap();
            let stop = account.stop();
            let asked = async {
                let asked = join(server, fetch(address, &requests)).await;
                stop.await.map(|()| asked)
            };
            let owned = account.run(root.tx.detach());
            let (owned, asked) = join(owned, asked).await;
            owned.unwrap();
            let (server, answers) = asked.unwrap();
            let saved = fs::read(&path).await;
            builtins::fs::unlink(&path).await.unwrap();
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
            let followed = follower.rx.next().await.unwrap();
            follower.tx.close().await.unwrap();
            let after = follower.rx.next().await;
            follower.rx.close().await.unwrap();
            server.unwrap();
            let registered = concat!(
                r#"{"email":null,"#,
                r#""issuer":"https://keycloak.example.com/realms/test","#,
                r#""name":"Ho Kim","sub":"a","username":null}"#,
            );
            let answers = answers.unwrap();
            let statuses = answers.iter().map(|answer| answer.0);
            let statuses: Vec<_> = statuses.collect();
            let ok = [200, 200, 200, 400, 413, 200, 200, 200, 400, 200, 200];
            assert_eq!(statuses, ok);
            assert_eq!(answers[0].1, b"null");
            for answer in [1, 2, 9, 10] {
                assert_eq!(answers[answer].1, registered.as_bytes());
            }
            // The first sign-in follows; the second of the same account
            // stays.
            let followed = (followed.issuer.as_str(), followed.sub.as_str());
            let issuer = "https://keycloak.example.com/realms/test";
            assert_eq!(followed, (issuer, "a"));
            assert!(after.is_err());
            assert_eq!(answers[5].1, b"[]");
            assert_eq!(answers[6].1, format!("[{first}]").as_bytes());
            assert_eq!(answers[7].1, format!("[{second}]").as_bytes());
            let file = format!(
                concat!(
                    r#"{{"account":{},"logFiles":3,"#,
                    r#""providers":[{}]}}"#,
                ),
                registered, second,
            );
            assert_eq!(saved.unwrap(), file.as_bytes());
        })
    }
}
