//! The account of the controller.

mod consts;

use alloc::{format, string::String, vec::Vec};
use core::{
    net::{SocketAddr, SocketAddrV4},
    pin::pin,
    str,
};

use ring::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    hmac::{HMAC_SHA256, Key, sign, verify},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_direct_console::{provider::Provider, user::User};
use wasm_direct_core::{
    builtins::{clock, pipe, time},
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::{Error, ErrorKind},
    fd::RawFd,
    futures::future::{Either, select},
    path::PathBuf,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
};
use wasm_direct_dns::resolver::Resolver;
use wasm_direct_http::{
    HttpHandle, HttpMethod, HttpResponse,
    base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD},
    wire::HttpRequest,
};
use wasm_direct_tls::{response::Response, trust::Trust};

use crate::{http::Http, identity::Identity, settings::Settings};

use self::consts::{
    AGENT, ANSWER, AUTHORIZATION, BEARER, BODY, BROWSER, CONSENT, CONTENT_TYPE,
    DEST, DISCOVERY, DOCUMENT, EMAIL, ENTITIES, ENV, FRAMES, GATE, GET, GO,
    HOST, HTML, HTTPS, ID, INVITE, INVITED, JOIN, JOINED, JOINED_PAGE, JSON,
    KEY, KIND, LIFE, LINK, LINKS, MINT, MINT_BYTES, MINTED, MOZILLA,
    NAME, ORIGIN, PAGE, POLICY, PORT, POST, PROVIDERS, QUEUE, REALM, RELAY,
    REMOTE, ROUTE, SAME_ORIGIN, SCHEME, SHELL, SITE, SUBJECT, TEXT, USERNAME,
    VERIFY_TIMEOUT,
};

/// A change a request makes to the settings file.
enum Change {
    /// The account of a sign-in.
    Account(User),
    /// The go.mobilex.kr link of the direct invitation link of the mint,
    /// which takes the place of the one before.
    Go(String),
    /// The mint of the direct invitation links of the account, made once
    /// the account stands and anew with the key it mints, and kept until the
    /// account or its key changes.
    Mint,
    /// A third-party account management system, which takes the place of
    /// the one of the same issuer.
    Provider(Provider),
}

/// The OpenID Connect discovery document of an issuer in its JSON form: the
/// issuer it names and its userinfo endpoint (OpenID Connect Discovery 1.0
/// clause 3).
#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    userinfo_endpoint: String,
}

/// The account of a direct invitation link in the payload of its
/// go.mobilex.kr link: its user name and its issuer.
#[derive(Serialize)]
struct Holder<'a> {
    account: &'a str,
    issuer: &'a str,
}

// 교시: "아예 계정에 직접 초대받는 구현도 추가하라. 즉, 초대 링크를 받으면 그
// 즉시 로컬 컨트롤러가 해당 계정에 등록되도록 한다."
/// The direct invitation of an account in the JSON form of the token of its
/// link: the key of the controller that minted it, the issuer and the
/// subject of the account, and the mint of that controller.
#[derive(Serialize, Deserialize)]
struct Invitation {
    controller: String,
    issuer: String,
    mint: String,
    sub: String,
}

/// The direct invitation link of an account in the JSON form of the answer
/// of the link service: its `url`, and its go.mobilex.kr form `go` once the
/// link service makes one.
#[derive(Serialize, Deserialize)]
struct Link {
    url: String,
    go: Option<String>,
}

/// The go.mobilex.kr link of a direct invitation link in the form the link
/// service takes (`Create` of `crates/wasm-direct-kv`, `src/links/model.rs`):
/// its destination, its kind, its account and its time to live in seconds.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Record<'a> {
    destination: &'a str,
    kind: &'a str,
    payload: Holder<'a>,
    ttl_seconds: u64,
}

/// A request to the account owner: its change, or `None` to read, beside the
/// sending end of the pipe that takes the settings as the owner leaves them.
struct Request {
    answer: TypedTx<Result<Settings>, RawFd>,
    change: Option<Change>,
}

/// The go.mobilex.kr link the link service answers at
/// `/v1/links/<key>` in its JSON form (`Link` of `crates/wasm-direct-kv`,
/// `src/links/model.rs`): its destination.
#[derive(Deserialize)]
struct Stood {
    destination: String,
}

/// The answer of a userinfo endpoint in its JSON form: the subject of the
/// access token it took (OpenID Connect Core 1.0 clause 5.3.2).
#[derive(Deserialize)]
struct Subject {
    sub: String,
}

/// The access token of a sign-in beside its claims in the body of a `POST`
/// of `/v1/account` (RFC 6749 clause 5.1).
#[derive(Serialize, Deserialize)]
struct Token {
    access_token: String,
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
/// the account of a sign-in and its access token in JSON registers it in the
/// settings file once the userinfo endpoint of its issuer answers its
/// subject under that token, and keeps the account it replaces among the
/// other accounts of the controller, which `/v1/account/links` answers to
/// `GET`, and
/// from `/v1/account/providers`, where `GET` answers the third-party account
/// management systems the operator registered and `POST` with one OpenID
/// Connect provider in JSON registers it in the place of the one of the same
/// issuer; from `/v1/account/invite`, where `GET` answers the direct
/// invitation link of the account under the mint of the controller, from
/// `/v1/account/mint/<mint>`, which answers the account for that mint
/// alone, and from that link at `/v1/account/invite/<token>`, which asks
/// the controller of the link for the account of its mint through the
/// relay, and where a CLI client registers the account that answer names
/// at once and a browser reads its consent page with one Yes, whose `POST`
/// registers it; it reads the file at each request, so an edit
/// of the user reaches the next start, and each answer leaves through a pipe
/// of its request; the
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

    // 교시: "아예 계정에 직접 초대받는 구현도 추가하라. 즉, 초대 링크를 받으면
    // 그 즉시 로컬 컨트롤러가 해당 계정에 등록되도록 한다. 이때, CLI 환경에서
    // curl 등으로 링크를 들어가도 즉시 계정 등록되도록 한다."
    /// Registers the account at `/v1/account`, its direct invitation link at
    /// `/v1/account/invite`, the other accounts at `/v1/account/links`, its
    /// mint at `/v1/account/mint/<mint>` and each
    /// such link at `/v1/account/invite/<token>`, and the third-party account
    /// management systems at `/v1/account/providers` of the local HTTP
    /// owner, each request handed to this owner through a detached sending
    /// end of its pipe.
    pub fn register(&self, http: &mut Http) {
        let queue = self.queue.tx.detach();
        let address = http.address();
        http.register(ROUTE, move || {
            Some(move |handle| Self::sign(handle, queue))
        });
        http.register(INVITE, move || {
            Some(move |handle| Self::link(handle, queue, address))
        });
        http.register(LINKS, move || {
            Some(move |handle| Self::linked(handle, queue))
        });
        http.register(MINT, move || {
            Some(move |handle| Self::minted(handle, queue))
        });
        http.register(INVITED, move || {
            Some(move |handle| Self::invite(handle, queue, address))
        });
        http.register(PROVIDERS, move || {
            Some(move |handle| {
                let pick = |settings: Settings| settings.providers;
                Self::send(handle, queue, Change::Provider, pick)
            })
        })
    }

    /// Shares the registered account with the other controllers of its VPN.
    #[cfg(feature = "vpn")]
    pub(crate) fn register_peer(&self, http: &mut Http) {
        let queue = self.queue.tx.detach();
        http.register(ROUTE, move || {
            Some(move |handle: HttpHandle| async move {
                if *handle.method() != HttpMethod::GET {
                    return Http::get_only(handle).await;
                }
                let body = async {
                    let mut account = Self::ask(queue, None).await?.account;
                    if let Some(account) = &mut account {
                        account.key = None;
                    }
                    account.to_json_bytes().await
                };
                Self::json(handle, body.await).await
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
    /// issuer, subject or key to the follower, whose mint then leaves, so a
    /// link minted before that change opens nothing; the mint takes 32 random
    /// bytes of the machine once an account stands and none stood, and so do
    /// the key of an account that lacks one, which then leaves for the
    /// follower, and its mint beside it, so every link of the mint carries an
    /// account with its key; a fault
    /// answers its error; an account under another issuer or subject keeps
    /// the one it replaces among the other accounts, the oldest of which
    /// leave while the settings exceed the 4 KiB of the file, and settings
    /// beyond those 4 KiB without them leave the file as it stands.
    async fn settle(&self, change: Option<Change>) -> Result<Settings> {
        let mut settings = Settings::load(&self.path).await?;
        let Some(change) = change else {
            return Ok(settings);
        };
        let follows = match change {
            Change::Account(account) => {
                let follows = settings.account.as_ref().is_none_or(|stood| {
                    stood.issuer != account.issuer
                        || stood.sub != account.sub
                        || stood.key != account.key
                });
                if follows {
                    settings.mint = None;
                }
                // 교시: "두 관계는 다대다 관계이자 독립이다."
                let same = |user: &User| {
                    user.issuer == account.issuer && user.sub == account.sub
                };
                settings.links.retain(|link| !same(link));
                if let Some(stood) = settings.account.take()
                    && !same(&stood)
                {
                    settings.links.push(stood);
                }
                settings.account = Some(account);
                follows
            }
            Change::Mint => {
                let Some(account) = &mut settings.account else {
                    return Ok(settings);
                };
                if settings.mint.is_some() && account.key.is_some() {
                    return Ok(settings);
                }
                settings.mint = Some(Self::random().await?);
                match account.key {
                    Some(_) => false,
                    None => {
                        account.key = Some(Self::random().await?);
                        true
                    }
                }
            }
            Change::Go(go) => {
                settings.go = Some(go);
                false
            }
            Change::Provider(provider) => {
                let providers = &mut settings.providers;
                providers.retain(|stood| stood.issuer != provider.issuer);
                providers.push(provider);
                false
            }
        };
        // 교시: "JSON 설정 파일은 4KiB 를 초과할 수 없다."
        let mut saved = settings.save(&self.path).await;
        while let Err(error) = &saved
            && *error.kind() == ErrorKind::FileTooLarge
            && !settings.links.is_empty()
        {
            settings.links.remove(0);
            saved = settings.save(&self.path).await;
        }
        saved?;
        if follows
            && let Some(follower) = &self.follower
            && let Some(account) = &settings.account
        {
            follower.send(account.clone()).await?;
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
        Self::json(handle, body).await
    }

    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다."
    /// Answers the request `handle` of `/v1/account` with the account in
    /// JSON: a `POST` registers the account of the claims of its body
    /// through `queue` once `verify` finds the subject of those claims under
    /// the access token beside them, and every other request reads it; a
    /// body without the token answers 400 and a token of another subject or
    /// of no sign-in answers 403, each with the settings unchanged. The
    /// account takes the key the settings hold for it as the account or as
    /// one of the other accounts, else 32 new random
    /// bytes of the machine, so the access token of the sign-in and the key
    /// stay on the machine; a key of the body counts for zero.
    async fn sign(
        mut handle: HttpHandle,
        queue: TypedTx<Option<Request>, RawFd>,
    ) -> Result<HttpResponse> {
        let body = async {
            let change = match handle.method() {
                HttpMethod::POST => {
                    let body = handle.body().await?;
                    let mut account: User =
                        body.as_slice().parse_json_bytes().await?;
                    let token: Token =
                        body.as_slice().parse_json_bytes().await?;
                    Self::verify(&account, &token.access_token).await?;
                    let Settings {
                        account: stood,
                        links,
                        ..
                    } = Self::ask(queue, None).await?;
                    let mut stood = stood.into_iter().chain(links);
                    let stood = stood.find(|stood| {
                        stood.issuer == account.issuer
                            && stood.sub == account.sub
                    });
                    account.key = match stood.and_then(|stood| stood.key) {
                        Some(key) => Some(key),
                        None => Some(Self::random().await?),
                    };
                    Some(Change::Account(account))
                }
                _ => None,
            };
            Self::ask(queue, change)
                .await?
                .account
                .to_json_bytes()
                .await
        };
        let body = body.await;
        Self::json(handle, body).await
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
        Self::ask(queue, change).await
    }

    /// Hands the account owner `change`, or `None` to read, through `queue`
    /// and waits on the eDMA recv of a pipe of its own for the settings the
    /// owner leaves.
    async fn ask(
        queue: TypedTx<Option<Request>, RawFd>,
        change: Option<Change>,
    ) -> Result<Settings> {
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

    /// Answers the request `handle` with the direct invitation link of the
    /// account the controller stands registered to in JSON, under the key of
    /// the controller and its mint, beside its go.mobilex.kr form, `null`
    /// before the first sign-in.
    async fn link(
        handle: HttpHandle,
        queue: TypedTx<Option<Request>, RawFd>,
        address: SocketAddr,
    ) -> Result<HttpResponse> {
        let body = async {
            let Settings {
                account, go, mint, ..
            } = Self::ask(queue, Some(Change::Mint)).await?;
            let link = match (account, mint) {
                (Some(account), Some(mint)) => {
                    let identity = Identity::read().await?;
                    let invitation = Invitation {
                        controller: identity.info().id.clone(),
                        issuer: account.issuer,
                        mint,
                        sub: account.sub,
                    };
                    let token = invitation.to_json_bytes().await?;
                    let token = URL_SAFE_NO_PAD.encode(token);
                    let url = format!("http://{address}{LINK}{token}");
                    let page = format!("{JOIN}{token}");
                    let name = account.username.as_deref();
                    let payload = Holder {
                        account: name.unwrap_or(&invitation.sub),
                        issuer: &invitation.issuer,
                    };
                    let go = Self::go(queue, go, &page, payload).await.ok();
                    Some(Link { url, go })
                }
                _ => None,
            };
            link.to_json_bytes().await
        };
        Self::json(handle, body.await).await
    }

    // 교시: "Dev 가 사용자설정 탭에 들어가면 계정 연동 정보를 확인할 수 있다."
    /// Answers the request `handle` with the other accounts the controller
    /// stands registered to in JSON, the oldest first, each without its key,
    /// so the keys stay on the machine.
    async fn linked(
        handle: HttpHandle,
        queue: TypedTx<Option<Request>, RawFd>,
    ) -> Result<HttpResponse> {
        let body = async {
            let mut links = Self::ask(queue, None).await?.links;
            for link in &mut links {
                link.key = None;
            }
            links.to_json_bytes().await
        };
        Self::json(handle, body.await).await
    }

    /// Answers the request `handle` of the mint of a direct invitation link,
    /// whose path names a nonce and the HMAC-SHA256 of that nonce under the
    /// mint, so the mint itself never crosses the relay: when that HMAC is
    /// the HMAC under the mint of the settings, compared in constant time,
    /// it answers the account the controller stands registered to in JSON
    /// with its key sealed by `seal` for that HMAC, which only a holder of
    /// the mint opens, else 404, the answer of settings that hold no mint.
    async fn minted(
        handle: HttpHandle,
        queue: TypedTx<Option<Request>, RawFd>,
    ) -> Result<HttpResponse> {
        let body = async {
            let asked = handle.path().rsplit('/').next().unwrap_or_default();
            let Settings { account, mint, .. } = Self::ask(queue, None).await?;
            let split = asked.split_at_checked(MINT_BYTES + MINT_BYTES);
            let (nonce, proof) = split.unwrap_or_default();
            let mint = mint.ok_or(ErrorKind::NotFound)?;
            let mint = Key::new(HMAC_SHA256, mint.as_bytes());
            let tag = Self::bytes(proof).unwrap_or_default();
            let proven = verify(&mint, nonce.as_bytes(), &tag).is_ok();
            let mut account = account.filter(|_| proven);
            let account = account.as_mut().ok_or(ErrorKind::NotFound)?;
            let key = account.key.take().ok_or(ErrorKind::NotFound)?;
            account.key = Some(Self::seal(&mint, proof, key).await?);
            account.to_json_bytes().await
        }
        .await;
        Self::json(handle, body).await
    }

    /// Seals `key` by ChaCha20-Poly1305 under `sealing` of `mint` and
    /// `proof` with a random nonce, and answers the nonce, the sealed key and
    /// its tag in lowercase hex.
    async fn seal(mint: &Key, proof: &str, key: String) -> Result<String> {
        let mut nonce = [0; NONCE_LEN];
        clock::fill_random(&mut nonce).await?;
        let once = Nonce::assume_unique_for_key(nonce);
        let mut sealed = key.into_bytes();
        let sealing = Self::sealing(mint, proof)?;
        sealing
            .seal_in_place_append_tag(once, Aad::empty(), &mut sealed)
            .map_err(|_| ErrorKind::InvalidInput)?;
        Ok(Self::hexed(&[&nonce, &sealed]))
    }

    /// Opens `sealed`, the nonce, the sealed key and its tag `seal` made for
    /// `proof` under `mint`, and answers the key when it opens as 64
    /// lowercase hex digits, else `None`.
    fn unseal(mint: &Key, proof: &str, mut sealed: Vec<u8>) -> Option<String> {
        let (once, ciphertext) = sealed.split_at_mut_checked(NONCE_LEN)?;
        let once = Nonce::try_assume_unique_for_key(once).ok()?;
        let sealing = Self::sealing(mint, proof).ok()?;
        let key = sealing.open_in_place(once, Aad::empty(), ciphertext).ok()?;
        let length = key.len();
        sealed.copy_within(NONCE_LEN..NONCE_LEN + length, 0);
        sealed.truncate(length);
        let key = String::from_utf8(sealed).ok()?;
        Self::hex(&key).then_some(key)
    }

    /// The ChaCha20-Poly1305 key of the key of an account for a link of
    /// `mint`: the HMAC-SHA256 of `proof`, the HMAC of the nonce of the ask,
    /// under `mint`.
    fn sealing(mint: &Key, proof: &str) -> Result<LessSafeKey> {
        let tag = sign(mint, proof.as_bytes());
        let key = UnboundKey::new(&CHACHA20_POLY1305, tag.as_ref());
        Ok(LessSafeKey::new(key.map_err(|_| ErrorKind::InvalidInput)?))
    }

    /// Answers whether `key` is 64 lowercase hex digits, the form of a key.
    fn hex(key: &str) -> bool {
        let digit =
            |one: char| one.is_ascii_hexdigit() && !one.is_ascii_uppercase();
        key.len() == MINT_BYTES + MINT_BYTES && key.chars().all(digit)
    }

    /// Answers 32 random bytes of the machine in lowercase hex, the form of a
    /// mint and of a key.
    async fn random() -> Result<String> {
        let mut bytes = [0; MINT_BYTES];
        clock::fill_random(&mut bytes).await?;
        Ok(Self::hexed(&[&bytes]))
    }

    /// Answers the byte slices in order in lowercase hex.
    fn hexed(parts: &[&[u8]]) -> String {
        use core::fmt::Write as _;

        // Each byte writes into one string of its final length, with no
        // string of its own.
        let length = parts.iter().map(|part| part.len()).sum::<usize>();
        let mut hexed = String::with_capacity(length * 2);
        for byte in parts.iter().flat_map(|part| part.iter()) {
            let _ = write!(hexed, "{byte:02x}");
        }
        hexed
    }

    /// Answers the bytes of the hex digits `text`, `None` for an odd count
    /// of digits or a character outside them.
    fn bytes(text: &str) -> Option<Vec<u8>> {
        let byte = |two: &[u8]| {
            let two = str::from_utf8(two).ok().filter(|two| two.len() == 2)?;
            u8::from_str_radix(two, 16).ok()
        };
        text.as_bytes().chunks(2).map(byte).collect()
    }

    /// Answers the request `handle` with `body` in JSON, or with the status
    /// of its error.
    async fn json(
        handle: HttpHandle,
        body: Result<Vec<u8>>,
    ) -> Result<HttpResponse> {
        let body = match body {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    // 교시: "CLI 환경과 브라우저 환경을 구분해, 브라우저 환경에서는 어느 인증
    // 집단의 어느 계정 (계정명 등 표시 포함) 에 가입할 의사가 있는지 동의를
    // 묻는 레이아웃을 보인다. 예 버튼만 둔다, 아니오 하고싶으면 브라우저를
    // 끄거나 뒤로가기하면 되니까 중복기능이다. 예 버튼은 길고 강조한다.
    // 사용자명도 강조한다. CLI 환경에서는 본인이 무엇을 하는지 명확히 알고
    // 있다고 가정하므로, 동의 창을 띄우지 않는다"
    /// Answers the request `handle` of a direct invitation link: a browser,
    /// which sends `sec-fetch-mode` or a `user-agent` of `Mozilla/` outside
    /// PowerShell, reads the consent page of the account of the link unless
    /// it sends the `POST` of a top-level page (`sec-fetch-dest`) of the
    /// same origin (`sec-fetch-site`), or of the origin of the consent page
    /// when it sends no `sec-fetch-site`, the Yes of that consent page, and
    /// every other request registers that account through `queue` and reads
    /// the line, or the page for a browser, that names it; the account of
    /// the link is the one the controller of the link answers for its mint
    /// through `check`; no other page frames an answer, and a token out of
    /// form or a mint no controller of the account made answers the status
    /// of its error and registers nothing.
    async fn invite(
        handle: HttpHandle,
        queue: TypedTx<Option<Request>, RawFd>,
        address: SocketAddr,
    ) -> Result<HttpResponse> {
        let agent = handle.get_header_first(AGENT).unwrap_or_default();
        let browser = handle.get_header_first(BROWSER).is_some()
            || (agent.starts_with(MOZILLA) && !agent.contains(SHELL));
        let post = matches!(handle.method(), HttpMethod::POST);
        let site = match handle.get_header_first(SITE) {
            Some(site) => {
                site == SAME_ORIGIN
                    && handle.get_header_first(DEST) == Some(DOCUMENT)
            }
            None => handle
                .get_header_first(ORIGIN)
                .is_some_and(|origin| origin == format!("http://{address}")),
        };
        let consent = browser && !(post && site);
        let token = handle.path().rsplit('/').next().unwrap_or_default();
        let token = URL_SAFE_NO_PAD.decode(token);
        let body = async {
            let token =
                token.map_err(|_| Error::from(ErrorKind::InvalidData))?;
            let invitation: Invitation = token.parse_json_bytes().await?;
            let Some(account) = Self::check(&invitation).await? else {
                return Ok(None);
            };
            if !consent {
                let change = Some(Change::Account(account.clone()));
                Self::ask(queue, change).await?;
            }
            let line = |text: &str| String::from(text);
            let page = |template| Self::fill(template, &account, Self::escape);
            Ok(Some(match (browser, consent) {
                (true, true) => PAGE.replace(BODY, &page(CONSENT)),
                (true, false) => PAGE.replace(BODY, &page(JOINED_PAGE)),
                (false, _) => Self::fill(JOINED, &account, line),
            }))
        };
        let body: Result<Option<String>> = body.await;
        let body = match body {
            Ok(Some(body)) => body,
            Ok(None) => return Http::start(handle, 503).await?.send().await,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, if browser { HTML } else { TEXT });
        response.append_header(POLICY, FRAMES);
        response.body(body.into_bytes()).await
    }

    // 교시: "아예 계정에 직접 초대받는 구현도 추가하라. 즉, 초대 링크를 받으면
    // 그 즉시 로컬 컨트롤러가 해당 계정에 등록되도록 한다."
    /// Asks the controller that minted `invitation` for the account of its
    /// mint through the relay with a random nonce and its HMAC-SHA256 under
    /// the mint, under the token of the gate of the account the
    /// invitation names and then under its bare token, the registration of a
    /// minter that lacks its key, over one TLS connection to the first address
    /// the name of the relay resolves to (the form of `Relay::fetch`,
    /// `src/relay/mod.rs:299-318`), and answers that account with the key it
    /// opens through `unseal` when it is the account the invitation names; a
    /// key or a mint with a character outside `KEY`, another account and
    /// a key sealed under no holder of the mint answer `PermissionDenied`.
    /// If neither token succeeds and either relay response failed with 5xx,
    /// `None` tells the caller that verification is temporarily unavailable.
    async fn check(invitation: &Invitation) -> Result<Option<User>> {
        let Invitation {
            controller,
            issuer,
            mint,
            sub,
        } = invitation;
        let plain = |text: &String| text.chars().all(|one| KEY.contains(one));
        if !plain(controller) || !plain(mint) {
            return Err(Error::from(ErrorKind::PermissionDenied));
        }
        let addresses = Resolver::open().await?.resolve(RELAY).await?;
        let address = addresses.first().ok_or(ErrorKind::NotFound)?;
        let address = SocketAddr::V4(SocketAddrV4::new(*address, PORT));
        let gate = format!("{BEARER}{issuer}{SUBJECT}{sub}{GATE}");
        let bare = &gate[..gate.len() - GATE.len()];
        let nonce = Self::random().await?;
        let mint = Key::new(HMAC_SHA256, mint.as_bytes());
        let proof = Self::hexed(&[sign(&mint, nonce.as_bytes()).as_ref()]);
        let path = format!("{REMOTE}{controller}{MINTED}{nonce}{proof}");
        let trust = Trust::open().await?;
        let mut unavailable = false;
        for token in [gate.as_str(), bare] {
            let request = HttpRequest {
                method: GET,
                host: RELAY,
                path: &path,
                headers: &[(AUTHORIZATION, token)],
                body: &[],
            };
            let response = Response::fetch(address, &trust, request).await?;
            if response.status != 200 {
                unavailable |= (500..600).contains(&response.status);
                continue;
            }
            let mut account: User = response.body.parse_json_bytes().await?;
            let sealed = account.key.as_deref().and_then(Self::bytes);
            let key =
                sealed.and_then(|sealed| Self::unseal(&mint, &proof, sealed));
            if account.issuer == *issuer && account.sub == *sub && key.is_some()
            {
                account.key = key;
                return Ok(Some(account));
            }
        }
        if unavailable {
            return Ok(None);
        }
        Err(Error::from(ErrorKind::PermissionDenied))
    }

    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다."
    /// Asks the userinfo endpoint that the discovery document of the issuer
    /// of `account` names for the subject of the access token `token`, and
    /// answers `Ok` when that subject is the subject of `account`; a document
    /// that names another issuer, an answer other than 200 and another
    /// subject answer `PermissionDenied`, and the token leaves only for the
    /// endpoint of a document of the same issuer.
    pub async fn verify(account: &User, token: &str) -> Result<()> {
        match select(
            pin!(Self::verify_subject(account, token)),
            pin!(time::sleep(VERIFY_TIMEOUT)),
        )
        .await
        {
            Either::Left((result, _)) => result,
            Either::Right((slept, _)) => {
                slept?;
                Err(ErrorKind::TimedOut.into())
            }
        }
    }

    async fn verify_subject(account: &User, token: &str) -> Result<()> {
        let trust = Trust::open().await?;
        let url = format!("{}{DISCOVERY}", account.issuer);
        let discovery: Discovery =
            Self::read(&trust, GET, &url, &[], &[]).await?;
        if discovery.issuer != account.issuer {
            return Err(Error::from(ErrorKind::PermissionDenied));
        }
        let bearer = format!("{BEARER}{token}");
        let headers = [(AUTHORIZATION, bearer.as_str())];
        let endpoint = &discovery.userinfo_endpoint;
        let subject: Subject =
            Self::read(&trust, GET, endpoint, &headers, &[]).await?;
        match subject.sub == account.sub {
            true => Ok(()),
            false => Err(Error::from(ErrorKind::PermissionDenied)),
        }
    }

    // 교시: "로컬 컨트롤러가 없으면 설치하라는 안내를 하게 하라. 브라우저에선
    // 레이아웃으로, CLI 에선 status code 와 메세지로."
    /// Answers the go.mobilex.kr link `kept` of the settings while the link
    /// service answers it with the destination `page`, the console page of
    /// the direct invitation; else makes the go.mobilex.kr link of `page` for
    /// the account `payload` for `LIFE` seconds through the link service,
    /// keeps it in the settings through `queue` and answers it.
    async fn go(
        queue: TypedTx<Option<Request>, RawFd>,
        kept: Option<String>,
        page: &str,
        payload: Holder<'_>,
    ) -> Result<String> {
        let trust = Trust::open().await?;
        if let Some(kept) = kept {
            let key = kept.rsplit('/').next().unwrap_or_default();
            let stood = format!("{GO}/{key}");
            let stood: Result<Stood> =
                Self::read(&trust, GET, &stood, &[], &[]).await;
            if stood.is_ok_and(|stood| stood.destination == page) {
                return Ok(kept);
            }
        }
        let record = Record {
            destination: page,
            kind: KIND,
            payload,
            ttl_seconds: LIFE,
        };
        let body = record.to_json_bytes().await?;
        let headers = [(CONTENT_TYPE, JSON)];
        let made: Link = Self::read(&trust, POST, GO, &headers, &body).await?;
        Self::ask(queue, Some(Change::Go(made.url.clone()))).await?;
        Ok(made.url)
    }

    /// Reads the JSON document that `method` with `headers` and `body`
    /// answers at the `https` URL `url` over one TLS connection to the first
    /// address its host resolves to (the form of `check`); a URL of another
    /// scheme answers `InvalidData` and an answer other than 200 or 201
    /// answers `PermissionDenied`.
    async fn read<T>(
        trust: &Trust,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let place = url.strip_prefix(HTTPS).ok_or(ErrorKind::InvalidData)?;
        let (host, path) =
            place.split_at(place.find('/').unwrap_or(place.len()));
        let addresses = Resolver::open().await?.resolve(host).await?;
        let address = addresses.first().ok_or(ErrorKind::NotFound)?;
        let address = SocketAddr::V4(SocketAddrV4::new(*address, PORT));
        let request = HttpRequest {
            method,
            host,
            path,
            headers,
            body,
        };
        let response = Response::fetch(address, trust, request).await?;
        match response.status {
            200 | 201 => response.body.parse_json_bytes().await,
            _ => Err(Error::from(ErrorKind::PermissionDenied)),
        }
    }

    /// Fills `template` with the authentication group of `account`, the host
    /// and the realm of its issuer, and with its user name, full name and
    /// email address, each written through `mark`; the user name stands for
    /// the full name or the subject when the account lacks it.
    fn fill(
        template: &str,
        account: &User,
        mark: fn(&str) -> String,
    ) -> String {
        let issuer = account.issuer.as_str();
        let host = issuer.split(SCHEME).nth(1).unwrap_or(issuer);
        let host = host.split('/').next().unwrap_or(host);
        let realm = issuer.rsplit('/').next().unwrap_or(issuer);
        let username = account.username.as_ref().or(account.name.as_ref());
        let username = username.unwrap_or(&account.sub);
        let name = account.name.as_deref().unwrap_or_default();
        let email = account.email.as_deref().unwrap_or_default();
        let places = [
            (HOST, host),
            (REALM, realm),
            (NAME, name),
            (EMAIL, email),
            (USERNAME, username),
        ];
        let fill = |page: String, (place, text): &(&str, &str)| {
            page.replace(place, &mark(text))
        };
        places.iter().fold(String::from(template), fill)
    }

    /// Writes `text` for a page, each character of `ENTITIES` as its
    /// character reference.
    fn escape(text: &str) -> String {
        let mut escaped = String::with_capacity(text.len());
        for character in text.chars() {
            let entity = ENTITIES.iter().find(|entity| entity.0 == character);
            match entity {
                Some((_, reference)) => escaped.push_str(reference),
                None => escaped.push(character),
            }
        }
        escaped
    }
}

#[cfg(all(test, feature = "relay"))]
mod cases {
    use alloc::{format, string::String, vec::Vec};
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
        HeaderMap, HttpClient, HttpRoutePattern, HttpServer, StaticHttpRouter,
        base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD},
    };

    use crate::settings::Settings;

    use super::{
        Account, Change,
        consts::{
            AGENT, BROWSER, CONTENT_TYPE, DEST, FRAMES, ID, INVITE, INVITED,
            LINKS, ORIGIN, POLICY, PROVIDERS, ROUTE, SITE,
        },
    };

    #[test]
    fn invitation_page_uses_each_accounts_issuer_and_identity() {
        for (host, realm, subject, name, marked_name) in [
            ("identity.one.example", "field-east", "east-user", "East <User>", "East &lt;User&gt;"),
            ("identity.two.example", "field-west", "west-user", "West & User", "West &amp; User"),
        ] {
            let account = super::User {
                email: None,
                issuer: format!("https://{host}/realms/{realm}"),
                key: None,
                name: Some(String::from(name)),
                sub: String::from(subject),
                username: Some(String::from(subject)),
            };
            let page = Account::fill(
                "{host}|{realm}|{username}|{name}|{email}",
                &account,
                Account::escape,
            );
            assert_eq!(page, format!("{host}|{realm}|{subject}|{marked_name}|"));
        }
    }

    /// The status and the body of each answer.
    type Answers = Vec<(u16, Vec<u8>)>;

    /// The status, the media type and the body of each answer.
    type Pages = Vec<(u16, Option<String>, String)>;

    /// The path of a request, its headers, and whether it posts.
    type Asked<'a> = (&'a str, &'a [(&'a str, &'a str)], bool);

    /// Opens each path of `requests` once, one connection each, at
    /// `address`: a `POST` of an empty body or a `GET`, with its headers;
    /// every answer of 200 to a direct invitation link carries `FRAMES`.
    async fn open(
        address: SocketAddr,
        requests: &[Asked<'_>],
    ) -> Result<Pages> {
        let mut answers = Vec::new();
        for (path, headers, post) in requests {
            let mut client = HttpClient::connect(address).await?;
            let mut request = match post {
                true => client.post(path),
                false => client.get(path),
            };
            for &(name, value) in *headers {
                request.header(name, value)?;
            }
            let request = match post {
                true => request.body(Vec::new()).await?,
                false => request.send().await?,
            };
            let response = request.response().await?;
            let kind = response.headers().get_str(CONTENT_TYPE);
            let kind = kind.map(String::from);
            let status = response.status();
            if status == 200 && path.contains("/invite/") {
                let policy = response.headers().get_str(POLICY);
                assert_eq!(policy, Some(FRAMES));
            }
            let body = response.body().await?;
            let body = String::from_utf8(body).unwrap_or_default();
            answers.push((status, kind, body));
            client.close().await?;
        }
        Ok(answers)
    }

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
    /// stays; a sign-in of another account follows and keeps the first among
    /// the other accounts, `[]` before it, and the first signed in again
    /// follows and keeps the other; the case serves each connection to the
    /// end in place and ends
    /// the owner through its stop, so it ends with every work done.
    #[test]
    fn account_of_sign_ins() {
        let command = || Account::switch(Command::new(ID));
        let off = command().try_get_matches_from([ID]).unwrap();
        let on = command().try_get_matches_from([ID, "--account"]).unwrap();

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_325));
        // The working directory of the case: the crate under cargo, the home
        // directory of the user in a virtual machine.
        let path = PathBuf::try_from(".account-case.json").unwrap();
        runtime.block_on(async {
            let none = Account::open(path.clone(), &off, None).await;
            assert!(none.unwrap().is_none());
            let follower = pipe::pipe2(3).await.unwrap();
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
            let other = concat!(
                r#"{"iss":"https://keycloak.example.com/realms/test","#,
                r#""name":"Dev","sub":"b"}"#,
            );
            let (a, p) = ("/v1/account", "/v1/account/providers");
            let l = "/v1/account/links";
            let requests: [(&str, Option<&[u8]>); 15] = [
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
                (l, None),
                (a, Some(other.as_bytes())),
                (l, None),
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
            let route = HttpRoutePattern::from_static(LINKS);
            server.register(LINKS, route, move || {
                Some(move |handle| Account::linked(handle, queue))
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
            let mut followed = Vec::new();
            for _ in 0..3 {
                let user = follower.rx.next().await.unwrap();
                followed.push(user.sub);
            }
            follower.tx.close().await.unwrap();
            let after = follower.rx.next().await;
            follower.rx.close().await.unwrap();
            server.unwrap();
            let registered = concat!(
                r#"{"email":null,"#,
                r#""issuer":"https://keycloak.example.com/realms/test","#,
                r#""name":"Ho Kim","sub":"a","username":null}"#,
            );
            let linked = concat!(
                r#"{"email":null,"#,
                r#""issuer":"https://keycloak.example.com/realms/test","#,
                r#""name":"Dev","sub":"b","username":null}"#,
            );
            let answers = answers.unwrap();
            let statuses = answers.iter().map(|answer| answer.0);
            let statuses: Vec<_> = statuses.collect();
            let ok = [
                200, 200, 200, 400, 413, 200, 200, 200, 400, 200, 200, 200,
                200, 200, 200,
            ];
            assert_eq!(statuses, ok);
            assert_eq!(answers[0].1, b"null");
            for answer in [1, 2, 9, 10, 14] {
                assert_eq!(answers[answer].1, registered.as_bytes());
            }
            // The first sign-in follows; the second of the same account
            // stays; another account follows and keeps the first among the
            // other accounts, and the first again follows and keeps it.
            assert_eq!(followed, ["a", "b", "a"]);
            assert!(after.is_err());
            assert_eq!(answers[5].1, b"[]");
            assert_eq!(answers[6].1, format!("[{first}]").as_bytes());
            assert_eq!(answers[7].1, format!("[{second}]").as_bytes());
            assert_eq!(answers[11].1, b"[]");
            assert_eq!(answers[12].1, linked.as_bytes());
            assert_eq!(answers[13].1, format!("[{registered}]").as_bytes());
            let file = format!(
                concat!(
                    r#"{{"account":{},"links":[{}],"logFiles":3,"#,
                    r#""providers":[{}]}}"#,
                ),
                registered, linked, second,
            );
            assert_eq!(saved.unwrap(), file.as_bytes());
        })
    }

    /// The direct invitation link between two controllers of one account
    /// through the relay: the first stands at the relay under the key of the
    /// machine; its `/v1/account/invite` answers `null` before the first
    /// sign-in and then the link under that key and its mint, the same link
    /// at each ask, each beside a go.mobilex.kr form of its own; at the
    /// second, a browser
    /// that opens that link with `GET` reads the consent page of the account
    /// the first answers for its mint, the user name emphasized, the realm and
    /// the host of its issuer, its full name with each character of `ENTITIES`
    /// as its reference and the one Yes button, while the settings of the
    /// second stay; a link of the same account with a mint the first never made
    /// answers 403 and registers nothing, and a token out of form answers 400;
    /// a browser `POST` of another site or of a frame reads the consent page
    /// and changes nothing; a CLI client that opens the link registers the
    /// account and reads the line that names it; the `POST` of the Yes of a
    /// browser and the CLI of PowerShell register it again and read the page
    /// and the line that name it.
    #[test]
    fn invitation_of_an_account() {
        use wasm_direct_console::user::User;
        use wasm_direct_core::{
            error::Error, futures::future::join3, serde::BytesSerialize,
        };
        use wasm_direct_tls::trust::Trust;

        use crate::{identity::Identity, relay::Relay};

        use super::consts::MINT;

        let on = Account::switch(Command::new(ID));
        let on = on.try_get_matches_from([ID, "--account"]).unwrap();

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let minter = SocketAddr::from(([127, 0, 0, 1], 17_331));
        let joiner = SocketAddr::from(([127, 0, 0, 1], 17_332));
        // The working directory of the case: the crate under cargo, the home
        // directory of the user in a virtual machine.
        let first = PathBuf::try_from(".account-minter-case.json").unwrap();
        let second = PathBuf::try_from(".account-invitation-case.json");
        let second = second.unwrap();
        runtime.block_on(async {
            let identity = Identity::read().await.unwrap();
            let key = identity.info().id.clone();
            let trust = Trust::open().await.unwrap();
            let mut run = 0_u64.to_ne_bytes();
            builtins::clock::fill_random(&mut run).await.unwrap();
            let run = u64::from_ne_bytes(run);
            let issuer = "https://auth.mobilex.kr/realms/test";
            let sub = format!("account-case-{key}-{run:016x}");
            let user = User {
                email: None,
                issuer: String::from(issuer),
                key: None,
                name: Some(String::from("Ho <Kim>")),
                sub: sub.clone(),
                username: Some(String::from("ho.kim")),
            };
            let account = user.to_json_bytes().await.unwrap();
            let minting = Account::open(first.clone(), &on, None).await;
            let minting = minting.unwrap().unwrap();
            let joining = Account::open(second.clone(), &on, None).await;
            let joining = joining.unwrap().unwrap();
            let queue = minting.queue.tx.detach();
            let router = StaticHttpRouter::<&str>::default();
            let mut minted = HttpServer::bind_with_router(minter, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            minted.register(ROUTE, route, move || {
                Some(move |handle| {
                    let pick = |settings: Settings| settings.account;
                    Account::send(handle, queue, Change::Account, pick)
                })
            });
            let route = HttpRoutePattern::from_static(INVITE);
            minted.register(INVITE, route, move || {
                Some(move |handle| Account::link(handle, queue, minter))
            });
            let route = HttpRoutePattern::from_static(MINT);
            minted.register(MINT, route, move || {
                Some(move |handle| Account::minted(handle, queue))
            });
            let queue = joining.queue.tx.detach();
            let router = StaticHttpRouter::<&str>::default();
            let mut joined = HttpServer::bind_with_router(joiner, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            joined.register(ROUTE, route, move || {
                Some(move |handle| {
                    let pick = |settings: Settings| settings.account;
                    Account::send(handle, queue, Change::Account, pick)
                })
            });
            let route = HttpRoutePattern::from_static(INVITED);
            joined.register(INVITED, route, move || {
                Some(move |handle| Account::invite(handle, queue, joiner))
            });
            // The five asks of the case and the ten checks of the second.
            let minted = async move {
                for _ in 0..15 {
                    let fd = minted.accept().await?.unwrap();
                    minted.handle_raw_many(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                minted.close().await
            };
            let joined = async move {
                for _ in 0..14 {
                    let fd = joined.accept().await?.unwrap();
                    joined.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                joined.close().await
            };
            let link = "/v1/account/invite";
            let asked = async {
                let made = [
                    (link, None),
                    ("/v1/account", Some(account.as_slice())),
                    (link, None),
                    (link, None),
                    ("/v1/account", None),
                ];
                let made = fetch(minter, &made).await?;
                let url = String::from_utf8(made[2].1.clone());
                let url = url.unwrap_or_default();
                let go = r#""go":"https://go.mobilex.kr/"#;
                assert!(url.contains(go), "{url}");
                let url = url.split(r#""url":""#).nth(1).unwrap_or_default();
                let url = url.split('"').next().unwrap_or_default();
                let minter_origin = format!("http://{minter}");
                let invited =
                    String::from(url.strip_prefix(&minter_origin).unwrap());
                let token = invited.rsplit('/').next().unwrap_or_default();
                let token = URL_SAFE_NO_PAD.decode(token).unwrap_or_default();
                let token = String::from_utf8(token).unwrap_or_default();
                let mint = token.split(r#""mint":""#).nth(1);
                let mint = mint.and_then(|rest| rest.split('"').next());
                let mint = String::from(mint.unwrap_or_default());
                let forged = token.replace(&mint, &"0".repeat(64));
                let forged = URL_SAFE_NO_PAD.encode(forged);
                let forged = format!("{link}/{forged}");
                let navigate = |site, dest| {
                    [(BROWSER, "navigate"), (SITE, site), (DEST, dest)]
                };
                let page = navigate("none", "document");
                let yes = navigate("same-origin", "document");
                let away = navigate("cross-site", "document");
                let frame = navigate("same-origin", "iframe");
                let safari =
                    "Mozilla/5.0 (Macintosh) Version/15.6 Safari/605.1.15";
                let old = [(AGENT, safari)];
                let old_away = [(AGENT, safari), (ORIGIN, "https://example.com")];
                let joiner_origin = format!("http://{joiner}");
                let old_yes =
                    [(AGENT, safari), (ORIGIN, joiner_origin.as_str())];
                let shell = concat!(
                    "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) ",
                    "WindowsPowerShell/5.1.26100.1",
                );
                let shell = [(AGENT, shell)];
                let invited = invited.as_str();
                let requests: [Asked<'_>; 14] = [
                    (invited, &page, false),
                    ("/v1/account", &[], false),
                    (forged.as_str(), &[], false),
                    ("/v1/account/invite/a", &[], false),
                    (invited, &away, true),
                    (invited, &frame, true),
                    (invited, &old, false),
                    (invited, &old_away, true),
                    ("/v1/account", &[], false),
                    (invited, &[], false),
                    ("/v1/account", &[], false),
                    (invited, &yes, true),
                    (invited, &shell, false),
                    (invited, &old_yes, true),
                ];
                let opened = open(joiner, &requests).await?;
                Ok::<_, Error>((made, opened, token, mint))
            };
            let root = pipe::pipe2::<Result<()>>(1).await.unwrap();
            let stops = join(minting.stop(), joining.stop());
            let work = async {
                let served = join3(minted, joined, asked).await;
                let (first, second) = stops.await;
                first.and(second).map(|()| served)
            };
            let wss = Relay::connect(&trust, &key, &user).await.unwrap();
            let relayed = Relay::session(wss, minter, work);
            let owned = join(
                minting.run(root.tx.detach()),
                joining.run(root.tx.detach()),
            );
            let (owned, relayed) = join(owned, relayed).await;
            builtins::fs::unlink(&first).await.unwrap();
            builtins::fs::unlink(&second).await.unwrap();
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
            owned.0.unwrap();
            owned.1.unwrap();
            let (minted, joined, asked) = relayed.unwrap().unwrap();
            minted.unwrap();
            joined.unwrap();
            let (made, answers, token, mint) = asked.unwrap();
            let statuses = made.iter().map(|answer| answer.0);
            assert_eq!(statuses.collect::<Vec<_>>(), [200; 5]);
            assert_eq!(made[0].1, b"null");
            assert_eq!(made[1].1, account);
            // The second ask answers the go link the first one kept.
            assert_eq!(made[2].1, made[3].1);
            assert_eq!(mint.len(), 64);
            assert!(mint.bytes().all(|byte| byte.is_ascii_hexdigit()));
            let invitation = format!(
                r#"{{"controller":"{key}","issuer":"{issuer}","mint":"{mint}","sub":"{sub}"}}"#
            );
            assert_eq!(token, invitation);
            let statuses = answers.iter().map(|answer| answer.0);
            let statuses: Vec<_> = statuses.collect();
            let mut answered = [200; 14];
            answered[2] = 403;
            answered[3] = 400;
            assert_eq!(statuses, answered);
            let html = Some(String::from("text/html; charset=utf-8"));
            let text = Some(String::from("text/plain; charset=utf-8"));
            for answer in [1, 8] {
                assert_eq!(answers[answer].2, "null");
            }
            // The second registers the account with the key the first
            // minted beside its mint and sealed for the HMAC of its ask.
            let keyed = String::from_utf8(made[4].1.clone()).unwrap();
            assert!(keyed.contains(r#""key":""#), "{keyed}");
            assert_eq!(answers[10].2, keyed);
            let consent = &answers[0];
            assert_eq!(consent.1, html);
            for part in [
                "<dd>test realm of auth.mobilex.kr</dd>",
                r#"<dd class="user">ho.kim</dd>"#,
                "<dd>Ho &lt;Kim&gt;</dd>",
                r#"<form method="post"><button type="submit">Yes</button>"#,
            ] {
                assert!(consent.2.contains(part), "{part}");
            }
            assert_eq!(consent.2.matches("<button").count(), 1);
            for answer in [4, 5, 6, 7] {
                assert_eq!(&answers[answer], consent);
            }
            let line = concat!(
                "This computer joined ho.kim of the test realm of ",
                "auth.mobilex.kr.\n",
            );
            for answer in [9, 12] {
                let answer = &answers[answer];
                assert_eq!((&answer.1, answer.2.as_str()), (&text, line));
            }
            for answer in [11, 13] {
                let page = &answers[answer];
                assert_eq!(page.1, html);
                for part in [
                    "<h1>This computer joined the account</h1>",
                    "<dd>test realm of auth.mobilex.kr</dd>",
                    r#"<dd class="user">ho.kim</dd>"#,
                ] {
                    assert!(page.2.contains(part), "{part}");
                }
            }
        })
    }

    /// The route of the account registers the claims of a `POST` only under
    /// an access token their issuer answers for their subject: the claims
    /// without the token answer 400, under a token the test realm of
    /// auth.mobilex.kr never issued 403, and under an issuer outside
    /// `https` 400, while the account stays `null`; the case serves each
    /// connection to the end in place and ends the owner through its stop.
    #[test]
    fn sign_in_under_its_token() {
        let on = Account::switch(Command::new(ID));
        let on = on.try_get_matches_from([ID, "--account"]).unwrap();

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_334));
        // The working directory of the case: the crate under cargo, the home
        // directory of the user in a virtual machine.
        let path = PathBuf::try_from(".sign-in-case.json").unwrap();
        runtime.block_on(async {
            let account = Account::open(path.clone(), &on, None).await;
            let account = account.unwrap().unwrap();
            let queue = account.queue.tx.detach();
            let claims = concat!(
                r#"{"iss":"https://auth.mobilex.kr/realms/test","#,
                r#""sub":"059a7357-e05e-4421-be20-239bd78e4571""#,
            );
            let bare = format!("{claims}}}");
            let forged = format!(r#"{claims},"access_token":"a"}}"#);
            let plain = concat!(
                r#"{"access_token":"a","#,
                r#""iss":"http://auth.mobilex.kr/realms/test","sub":"a"}"#,
            );
            let a = "/v1/account";
            let requests: [(&str, Option<&[u8]>); 4] = [
                (a, Some(bare.as_bytes())),
                (a, Some(forged.as_bytes())),
                (a, Some(plain.as_bytes())),
                (a, None),
            ];
            let router = StaticHttpRouter::<&str>::default();
            let mut server = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static(ROUTE);
            server.register(ROUTE, route, move || {
                Some(move |handle| Account::sign(handle, queue))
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
            builtins::fs::unlink(&path).await.unwrap();
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
            server.unwrap();
            let answers = answers.unwrap();
            let statuses = answers.iter().map(|answer| answer.0);
            let statuses: Vec<_> = statuses.collect();
            assert_eq!(statuses, [400, 403, 400, 200]);
            assert_eq!(answers[3].1, b"null");
        })
    }
}
